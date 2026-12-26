//! Managed Linux project cache and typed broker lifecycle.
//! The broker owns the actual generation, process, disk, and retirement.
//! Project rows record intent and observed receipts only; no app-side path
//! or cached identity substitutes for a root decision.
use super::{
    Action, DesiredMachine, DestroyRevision, MachineRun, Phase, ProjectLogs, ProjectScope,
    ProjectState, attempt_id, check_name, generation, machine_mut, manifest_snapshot,
};
use crate::{
    application::{
        exec::{ExecResult, GuestExit},
        exit::{self, Failure},
    },
    backends::micro::host_command as backend,
};
use anyhow::{Context as _, Result, bail};
use host_command::{
    HoldReason, LogKind, Observation, Operation, Outcome, ReadyReceipt, StoppedReceipt, TargetKey,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::Duration};

const QUERY: Duration = Duration::from_secs(4);
const EFFECT: Duration = Duration::from_secs(130);
const CREATE_STATUS: Duration = Duration::from_secs(30);

/// Exact declared key and cached root evidence for one managed attempt.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunCache {
    key: TargetKey,
    ready: Option<ReadyReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_dispatch_id: Option<String>,
    stopped: Option<StoppedReceipt>,
}

fn cache<'a>(scope: &ProjectScope, name: &str, run: &'a MachineRun) -> Result<&'a RunCache> {
    let cached = run.v3.as_ref().context("managed V3 cache is missing")?;
    cached.key.validate()?;
    if cached.key.owner != scope.owner
        || cached.key.machine != name
        || cached.key.generation != run.generation
        || cached.key.attempt != run.attempt_id
        || run.disk_id.as_deref() != Some(cached.key.disk_id.as_str())
    {
        bail!("managed V3 cache does not match project row");
    }
    validate_phase(run.phase, cached)?;
    Ok(cached)
}
fn validate_phase(phase: Phase, cached: &RunCache) -> Result<()> {
    let phase_valid = match phase {
        Phase::Starting => cached.stopped.is_none(),
        Phase::Ready | Phase::Stopping => cached.ready.is_some() && cached.stopped.is_none(),
        Phase::Stopped | Phase::Destroying => cached.ready.is_some() && cached.stopped.is_some(),
        _ => false,
    };
    if !phase_valid {
        bail!("V3 cached receipt phase is inconsistent");
    }
    if let Some(id) = &cached.pending_dispatch_id
        && (id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || id.bytes().all(|b| b == b'0')
            || cached.ready.as_ref().is_some_and(|r| &r.dispatch_id != id))
    {
        bail!("V3 cached dispatch identity is inconsistent");
    }
    if let (Some(ready), Some(stopped)) = (&cached.ready, &cached.stopped)
        && ready.commit_sha256 != stopped.commit_sha256
    {
        bail!("V3 cached terminal belongs to another launch");
    }
    Ok(())
}
fn mutation_cache<'a>(
    scope: &ProjectScope,
    name: &str,
    run: &'a MachineRun,
) -> Result<&'a RunCache> {
    let cached = cache(scope, name, run)?;
    let manifest = manifest_snapshot(scope)?;
    if manifest.fingerprint != format!("sha256:{}", cached.key.manifest_sha256) {
        bail!("managed V3 declared manifest changed; no effect admitted");
    }
    Ok(cached)
}

#[derive(Clone, Copy)]
enum DesiredKinds {
    Empty,
    Other,
    Micro,
    Mixed,
}
impl DesiredKinds {
    const fn classify(wants_micro: bool, other_backend: bool) -> Self {
        match (wants_micro, other_backend) {
            (false, false) => Self::Empty,
            (false, true) => Self::Other,
            (true, false) => Self::Micro,
            (true, true) => Self::Mixed,
        }
    }
    const fn wants_micro(self) -> bool {
        matches!(self, Self::Micro | Self::Mixed)
    }
    const fn has_other(self) -> bool {
        matches!(self, Self::Other | Self::Mixed)
    }
}
#[derive(Clone, Copy)]
enum CachedRows {
    Empty,
    V3,
    Legacy,
    Mixed,
}
impl CachedRows {
    const fn classify(cached_v3: bool, legacy_row: bool) -> Self {
        match (cached_v3, legacy_row) {
            (false, false) => Self::Empty,
            (true, false) => Self::V3,
            (false, true) => Self::Legacy,
            (true, true) => Self::Mixed,
        }
    }
    const fn has_v3(self) -> bool {
        matches!(self, Self::V3 | Self::Mixed)
    }
    const fn has_legacy(self) -> bool {
        matches!(self, Self::Legacy | Self::Mixed)
    }
}
#[derive(Clone, Copy)]
struct RouteFacts {
    desired: DesiredKinds,
    rows: CachedRows,
    available: backend::BrokerAvailability,
    desired_count: usize,
}
fn choose_route(facts: RouteFacts) -> Result<bool> {
    if !facts.rows.has_v3() && !facts.desired.wants_micro() {
        return Ok(false);
    }
    if !facts.rows.has_v3() && facts.available == backend::BrokerAvailability::Absent {
        return Ok(false);
    }
    if facts.available != backend::BrokerAvailability::Qualified {
        return exit::fail(
            Failure::Uncertain,
            "V3 broker unavailable or refused; no legacy fallback",
        );
    }
    if facts.desired.has_other() || facts.rows.has_legacy() {
        return exit::fail(
            Failure::Unsupported,
            "V3 requires a fresh managed microVM project; legacy or mixed records are not adopted",
        );
    }
    if facts.desired_count != 1 {
        return exit::fail(
            Failure::Unsupported,
            "initial V3 catalog admits exactly one enrolled machine per project",
        );
    }
    Ok(true)
}
pub(super) fn route(
    scope: &ProjectScope,
    current: &ProjectState,
    desired: &BTreeMap<String, DesiredMachine>,
) -> Result<bool> {
    let selected = choose_route(RouteFacts {
        desired: DesiredKinds::classify(
            desired.values().any(|spec| spec.backend == "micro"),
            desired.values().any(|spec| spec.backend != "micro"),
        ),
        rows: CachedRows::classify(
            current.machines.values().any(|run| run.v3.is_some()),
            current.machines.values().any(|run| run.v3.is_none()),
        ),
        available: backend::availability(),
        desired_count: desired.len(),
    })?;
    if selected {
        for (name, run) in &current.machines {
            mutation_cache(scope, name, run)?;
        }
    }
    Ok(selected)
}

fn call(key: &TargetKey, op: Operation, timeout: Duration) -> Result<Outcome> {
    backend::execute(key, op, timeout).map_err(|failure| {
        let kind = match failure {
            crate::application::host_session_v3::ClientFailure::Hold => Failure::Unsupported,
            crate::application::host_session_v3::ClientFailure::Uncertain => Failure::Uncertain,
        };
        exit::error(kind, failure.to_string())
    })
}
fn outcome_failure(outcome: &Outcome) -> anyhow::Error {
    match outcome {
        Outcome::Hold { .. } => exit::error(
            Failure::Unsupported,
            "root broker refused the exact V3 operation",
        ),
        _ => exit::error(
            Failure::Uncertain,
            "V3 root receipt unavailable or operation outcome unconfirmed",
        ),
    }
}
fn observed(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
    timeout: Duration,
) -> Result<Observation> {
    let cached = cache(scope, name, run)?;
    let outcome = call(&cached.key, Operation::Status, timeout)?;
    match outcome {
        Outcome::Observed { state } => {
            match &state {
                Observation::Ready { ready }
                    if cached.ready.as_ref().is_some_and(|old| old != ready)
                        || cached
                            .pending_dispatch_id
                            .as_ref()
                            .is_some_and(|old| old != &ready.dispatch_id) =>
                {
                    bail!("V3 ready receipt differs from cached exact commit")
                }
                Observation::Stopped { stopped }
                    if cached
                        .ready
                        .as_ref()
                        .is_none_or(|old| old.commit_sha256 != stopped.commit_sha256)
                        || cached.stopped.as_ref().is_some_and(|old| old != stopped) =>
                {
                    bail!("V3 stopped receipt differs from cached exact attempt")
                }
                Observation::Purged {
                    terminal_v3_sha256, ..
                } if cached
                    .stopped
                    .as_ref()
                    .is_none_or(|old| &old.terminal_v3_sha256 != terminal_v3_sha256) =>
                {
                    bail!("V3 retirement differs from cached exact terminal")
                }
                _ => {}
            }
            Ok(state)
        }
        other => Err(outcome_failure(&other)),
    }
}
pub(super) fn observe(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
    timeout: Duration,
) -> Result<Option<String>> {
    match observed(scope, name, run, timeout)? {
        Observation::Ready { .. } => Ok(Some("running".into())),
        Observation::Stopped { .. } | Observation::Purged { .. } => Ok(Some("stopped".into())),
        Observation::Uncertain => exit::fail(
            Failure::Uncertain,
            "V3 root cannot confirm exact runtime state",
        ),
    }
}

pub(super) fn plan(
    scope: &ProjectScope,
    current: &ProjectState,
    desired: &BTreeMap<String, DesiredMachine>,
    order: &[String],
) -> Result<Vec<(String, Action)>> {
    if current
        .machines
        .keys()
        .any(|name| !desired.contains_key(name))
    {
        bail!("V3 project removes a recorded machine; stop and destroy explicitly");
    }
    let mut actions = Vec::with_capacity(order.len());
    for name in order {
        check_name(name)?;
        let spec = desired.get(name).context("V3 plan changed")?;
        let action = if let Some(run) = current.machines.get(name) {
            if &run.desired != spec {
                bail!("V3 enrolled project specification changed; no update or adoption");
            }
            match (run.phase, observed(scope, name, run, QUERY)?) {
                (Phase::Ready, Observation::Ready { .. }) => Action::Keep,
                (Phase::Starting, Observation::Ready { .. }) => Action::Recover,
                (Phase::Stopped, Observation::Stopped { .. }) => {
                    return exit::fail(Failure::Unsupported, "V3 Resume is not yet qualified");
                }
                _ => {
                    return exit::fail(
                        Failure::Uncertain,
                        "V3 prior operation is unresolved; no retry or adoption",
                    );
                }
            }
        } else {
            Action::Create
        };
        actions.push((name.clone(), action));
    }
    Ok(actions)
}

pub(super) fn apply(
    scope: &ProjectScope,
    current: &mut ProjectState,
    name: &str,
    action: Action,
    spec: &DesiredMachine,
) -> Result<&'static str> {
    if action == Action::Create {
        return create(scope, current, name, spec);
    }
    let run = current.machines.get(name).context("V3 run missing")?;
    mutation_cache(scope, name, run)?;
    if !matches!(action, Action::Keep | Action::Recover) {
        return exit::fail(
            Failure::Unsupported,
            "V3 Resume and policy changes are not yet qualified",
        );
    }
    let Observation::Ready { ready } = observed(scope, name, run, QUERY)? else {
        return exit::fail(Failure::Uncertain, "V3 readiness unconfirmed");
    };
    if spec.exec && !ready.capabilities.exec2 {
        return exit::fail(
            Failure::Uncertain,
            "V3 ready receipt lacks admitted exec channel",
        );
    }
    let run = machine_mut(current, name)?;
    run.v3.as_mut().context("V3 cache missing")?.ready = Some(ready);
    run.phase = Phase::Ready;
    scope.save(current)?;
    Ok(action.label())
}
fn create(
    scope: &ProjectScope,
    current: &mut ProjectState,
    name: &str,
    spec: &DesiredMachine,
) -> Result<&'static str> {
    let witness = prepare_create_intent(scope, current, name, spec)?;
    let outcome = witness.dispatch(EFFECT);
    if let Ok(Outcome::Uncertain {
        dispatch_id: Some(id),
    }) = &outcome
    {
        let run = machine_mut(current, name)?;
        run.v3
            .as_mut()
            .context("V3 cache missing")?
            .pending_dispatch_id = Some(id.clone());
        scope.save(current).map_err(|_| {
            exit::error(
                Failure::Uncertain,
                "V3 dispatch cache write failed; no resend",
            )
        })?;
    }
    let ready = resolve_create(outcome, || {
        let run = current
            .machines
            .get(name)
            .context("V3 starting cache missing")?;
        mutation_cache(scope, name, run)?;
        observed(scope, name, run, CREATE_STATUS)
    })?;
    if spec.exec && !ready.capabilities.exec2 {
        return exit::fail(
            Failure::Uncertain,
            "V3 ready receipt lacks admitted exec channel",
        );
    }
    let run = machine_mut(current, name)?;
    run.v3.as_mut().context("V3 cache missing")?.ready = Some(ready);
    run.phase = Phase::Ready;
    scope.save(current).map_err(|error| {
        exit::error(
            Failure::Uncertain,
            format!("V3 local receipt cache write failed: {error}"),
        )
    })?;
    Ok("create")
}

fn prepare_create_intent(
    scope: &ProjectScope,
    current: &mut ProjectState,
    name: &str,
    spec: &DesiredMachine,
) -> Result<crate::application::host_session_v3::CreateWitness> {
    if current.machines.contains_key(name) {
        return exit::fail(
            Failure::Uncertain,
            "V3 Create already has a recorded intent; no resend",
        );
    }
    let generation = generation()?;
    let attempt = attempt_id()?;
    let declaration = backend::CreateDeclaration {
        owner: &scope.owner,
        machine: name,
        generation: &generation,
        attempt: &attempt,
        image_path: std::path::Path::new(&spec.image),
        image_digest: &spec.digest,
        cpu: spec.cpu,
        memory_mib: spec.memory,
        exec_allowed: spec.exec,
    };
    let witness = backend::prepare_create(&scope.manifest, &declaration)?;
    let key = witness.key().clone();
    current.machines.insert(
        name.to_owned(),
        MachineRun {
            desired: spec.clone(),
            generation,
            attempt_id: attempt,
            disk_id: Some(key.disk_id.clone()),
            operation: Some("create".into()),
            phase: Phase::Starting,
            utm_import: None,
            v3: Some(RunCache {
                key,
                ready: None,
                pending_dispatch_id: None,
                stopped: None,
            }),
            #[cfg(all(test, target_os = "linux"))]
            checked_stop: None,
            launch_events: crate::metrics::LaunchEvents::default(),
        },
    );
    // This is a durable, local cache of the exact intent before dispatch.
    // A failure leaves it unresolved; no later Create resends the attempt.
    scope.save(current)?;
    Ok(witness)
}

/// Uncertainty after the one mutation permits exactly one fresh read-only
/// Status; it never sends Create again. A previously refused operation is
/// not resolved to success by observing a different dispatch.
fn resolve_create(
    outcome: std::result::Result<Outcome, crate::application::host_session_v3::ClientFailure>,
    observe: impl FnOnce() -> Result<Observation>,
) -> Result<ReadyReceipt> {
    use crate::application::host_session_v3::ClientFailure;
    let expected_dispatch = match outcome {
        Ok(Outcome::Ready { ready }) => return Ok(ready),
        Ok(Outcome::Uncertain { dispatch_id }) => dispatch_id,
        Err(ClientFailure::Uncertain) => None,
        Ok(other) => return Err(outcome_failure(&other)),
        Err(failure @ ClientFailure::Hold) => {
            return Err(exit::error(Failure::Unsupported, failure.to_string()));
        }
    };
    let observation = observe().map_err(|_| {
        exit::error(
            Failure::Uncertain,
            "V3 Create unresolved after read-only Status; no resend",
        )
    })?;
    let Observation::Ready { ready } = observation else {
        return exit::fail(
            Failure::Uncertain,
            "V3 Create unresolved after read-only Status; no resend",
        );
    };
    if expected_dispatch.is_some_and(|id| id != ready.dispatch_id) {
        return exit::fail(
            Failure::Uncertain,
            "V3 observed Ready differs from original Create dispatch",
        );
    }
    Ok(ready)
}

fn exact_ready<'a>(
    scope: &ProjectScope,
    name: &str,
    run: &'a MachineRun,
) -> Result<(&'a TargetKey, &'a ReadyReceipt)> {
    let cached = mutation_cache(scope, name, run)?;
    if run.phase != Phase::Ready {
        bail!("V3 run is not recorded Ready");
    }
    let ready = cached.ready.as_ref().context("V3 ready receipt missing")?;
    Ok((&cached.key, ready))
}
fn bytes(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        bail!("invalid V3 binary extent");
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair)?;
            Ok(u8::from_str_radix(text, 16)?)
        })
        .collect()
}
pub(super) fn exec(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
    argv: Vec<String>,
    timeout: Duration,
) -> Result<ExecResult> {
    let (key, ready) = exact_ready(scope, name, run)?;
    let timeout_ms = u32::try_from(timeout.as_millis()).context("V3 Exec timeout too long")?;
    let outcome = call(
        key,
        Operation::Exec {
            commit_sha256: ready.commit_sha256.clone(),
            argv,
            timeout_ms,
        },
        timeout.saturating_add(Duration::from_secs(2)),
    )?;
    decode_guest_exec(outcome)
}

fn decode_guest_exec(outcome: Outcome) -> Result<ExecResult> {
    let Outcome::ExecResult {
        exit,
        stdout_hex,
        stderr_hex,
        ..
    } = outcome
    else {
        return Err(outcome_failure(&outcome));
    };
    let code = match exit {
        host_command::GuestExit::Code { code } => i32::from(code),
        host_command::GuestExit::Signal { signal } => 128 + i32::from(signal),
    };
    Ok(ExecResult {
        exit: GuestExit::Code(code),
        stdout: bytes(&stdout_hex)?,
        stderr: bytes(&stderr_hex)?,
    })
}
pub(super) fn stats(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
) -> Result<(serde_json::Value, &'static str)> {
    let (key, ready) = exact_ready(scope, name, run)?;
    let outcome = call(
        key,
        Operation::Stats {
            commit_sha256: ready.commit_sha256.clone(),
        },
        QUERY,
    )?;
    let Outcome::StatsPage { sample, .. } = outcome else {
        return Err(outcome_failure(&outcome));
    };
    let sample = available_sample(sample);
    let status = if sample.is_some() {
        "ok"
    } else {
        "unavailable"
    };
    Ok((serde_json::json!({"status":status,"sample":sample}), status))
}
fn available_sample(
    sample: Option<host_command::GuestSample>,
) -> Option<host_command::GuestSample> {
    sample.filter(|s| {
        [
            s.cpu_total_ticks,
            s.cpu_busy_ticks,
            s.uptime_ms,
            s.mem_total_bytes,
            s.mem_available_bytes,
        ]
        .into_iter()
        .any(|v| v.is_some())
    })
}

pub(super) fn logs(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
    timeout: Duration,
) -> Result<ProjectLogs> {
    let cached = mutation_cache(scope, name, run)?;
    let ready = cached.ready.as_ref().context("V3 ready receipt missing")?;
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .context("V3 log deadline overflow")?;
    let provider = log_page(
        &cached.key,
        &ready.commit_sha256,
        LogKind::Provider,
        deadline.saturating_duration_since(std::time::Instant::now()),
    )?;
    let agent = log_page(
        &cached.key,
        &ready.commit_sha256,
        LogKind::GuestAgent,
        deadline.saturating_duration_since(std::time::Instant::now()),
    )?;
    Ok(ProjectLogs { provider, agent })
}
fn log_page(
    key: &TargetKey,
    commit: &str,
    log_kind: LogKind,
    timeout: Duration,
) -> Result<Option<String>> {
    let outcome = call(
        key,
        Operation::Logs {
            commit_sha256: commit.to_owned(),
            log_kind,
            cursor: None,
            max_bytes: 16 * 1024,
        },
        timeout,
    )?;
    match outcome {
        Outcome::Hold {
            reason: HoldReason::Unsupported,
        } => Ok(None),
        Outcome::LogsPage {
            bytes_hex,
            complete,
            gap,
            truncated,
            ..
        } => {
            let raw = bytes(&bytes_hex)?;
            let mut text: String = crate::secrets::redact(&String::from_utf8_lossy(&raw))
                .chars()
                .filter(|ch| !ch.is_control() || matches!(ch, '\n' | '\t'))
                .collect();
            if gap {
                text.insert_str(0, "[earlier log data no longer available]\n");
            }
            if !complete || truncated {
                text.push_str("\n[additional log data omitted]\n");
            }
            Ok(Some(text))
        }
        other => Err(outcome_failure(&other)),
    }
}

pub(super) fn stop(
    scope: &ProjectScope,
    current: &mut ProjectState,
    name: &str,
    force: bool,
) -> Result<()> {
    if force {
        return exit::fail(Failure::Denied, "V3 force Stop is denied");
    }
    let run = current.machines.get(name).context("V3 run missing")?;
    let cached = mutation_cache(scope, name, run)?;
    let state = observed(scope, name, run, QUERY)?;
    let stopped = match stop_decision(run.phase, state)? {
        StopDecision::Record(stopped) => stopped,
        StopDecision::Dispatch(ready) => {
            let key = cached.key.clone();
            machine_mut(current, name)?.phase = Phase::Stopping;
            scope.save(current)?;
            let outcome = call(
                &key,
                Operation::Stop {
                    commit_sha256: ready.commit_sha256,
                },
                EFFECT,
            )?;
            let Outcome::Stopped { stopped } = outcome else {
                return Err(outcome_failure(&outcome));
            };
            stopped
        }
    };
    let run = machine_mut(current, name)?;
    run.v3.as_mut().context("V3 cache missing")?.stopped = Some(stopped);
    run.phase = Phase::Stopped;
    scope.save(current).map_err(|error| {
        exit::error(
            Failure::Uncertain,
            format!("V3 local receipt cache write failed: {error}"),
        )
    })
}
#[derive(Debug)]
enum StopDecision {
    Dispatch(ReadyReceipt),
    Record(StoppedReceipt),
}
fn stop_decision(phase: Phase, state: Observation) -> Result<StopDecision> {
    match (phase, state) {
        (Phase::Stopped | Phase::Stopping, Observation::Stopped { stopped }) => {
            Ok(StopDecision::Record(stopped))
        }
        (Phase::Ready, Observation::Ready { ready }) => Ok(StopDecision::Dispatch(ready)),
        _ => exit::fail(Failure::Uncertain, "V3 Stop intent unresolved; no resend"),
    }
}
pub(super) fn confirmed_stopped(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
) -> Result<bool> {
    mutation_cache(scope, name, run)?;
    Ok(matches!(
        (run.phase, observed(scope, name, run, QUERY)?),
        (
            Phase::Stopped | Phase::Destroying,
            Observation::Stopped { .. } | Observation::Purged { .. }
        )
    ))
}
pub(super) fn destroy_revision(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
) -> Result<DestroyRevision> {
    if !confirmed_stopped(scope, name, run)? {
        bail!("V3 stopped proof is missing");
    }
    let cached = mutation_cache(scope, name, run)?;
    let stopped = cached
        .stopped
        .as_ref()
        .context("V3 exact terminal receipt cache missing")?;
    Ok(DestroyRevision::V3 {
        run: serde_json::to_vec(run)?,
        terminal_v3_sha256: stopped.terminal_v3_sha256.clone(),
    })
}
pub(super) fn purge(scope: &ProjectScope, current: &mut ProjectState, name: &str) -> Result<()> {
    let run = current.machines.get(name).context("V3 run missing")?;
    let cached = mutation_cache(scope, name, run)?;
    let state = observed(scope, name, run, QUERY)?;
    let key = cached.key.clone();
    let terminal = cached
        .stopped
        .as_ref()
        .context("V3 exact stopped receipt missing")?
        .terminal_v3_sha256
        .clone();
    if purge_decision(run.phase, state, &terminal)? {
        machine_mut(current, name)?.phase = Phase::Destroying;
        scope.save(current)?;
        let outcome = call(
            &key,
            Operation::Purge {
                terminal_v3_sha256: terminal,
            },
            EFFECT,
        )?;
        if !matches!(outcome, Outcome::Purged { .. }) {
            return Err(outcome_failure(&outcome));
        }
    }
    // Only the app cache row is removed after exact broker retirement.
    // The broker owns all actual disk, custody, CID, and ledger cleanup.
    current.machines.remove(name);
    scope.save(current).map_err(|error| {
        exit::error(
            Failure::Uncertain,
            format!("V3 local receipt cache write failed: {error}"),
        )
    })
}

/// True is fresh dispatch; false is record-only completion after actual root evidence.
fn purge_decision(phase: Phase, state: Observation, terminal: &str) -> Result<bool> {
    match (phase, state) {
        (
            Phase::Destroying,
            Observation::Purged {
                terminal_v3_sha256, ..
            },
        ) if terminal_v3_sha256 == terminal => Ok(false),
        (Phase::Stopped, Observation::Stopped { stopped })
            if stopped.terminal_v3_sha256 == terminal =>
        {
            Ok(true)
        }
        _ => exit::fail(Failure::Uncertain, "V3 Purge intent unresolved; no resend"),
    }
}
pub(super) fn require_unavailable_hold() -> Result<()> {
    exit::fail(
        Failure::Unsupported,
        "managed Linux growth requires the authenticated V3 host broker; no legacy provider fallback",
    )
}

/// Resolve only a lexical manifest-relative declaration for root catalog lookup.
pub(super) fn declared_image(root: &std::path::Path, requested: &str) -> Result<String> {
    if requested.is_empty()
        || requested.len() > 1024
        || !requested.split('/').all(|part| {
            !part.is_empty()
                && part.len() <= 255
                && !matches!(part, "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    {
        bail!("V3 image must be a canonical manifest-relative declaration");
    }
    root.join(requested)
        .to_str()
        .map(str::to_owned)
        .context("V3 image path is not UTF-8")
}

#[cfg(test)]
mod tests {
    use super::{
        Phase, RouteFacts, RunCache, StopDecision, choose_route, declared_image, purge_decision,
        stop_decision, validate_phase,
    };
    use host_command::{
        GuestCapabilities, HoldReason, Observation, Outcome, ReadyReceipt, StoppedReceipt,
        TargetKey, WaitKind,
    };
    fn ready() -> ReadyReceipt {
        ReadyReceipt {
            commit_sha256: "1".repeat(64),
            dispatch_id: "2".repeat(64),
            capabilities: GuestCapabilities {
                peer_v2: true,
                exec2: true,
                flush: true,
            },
        }
    }
    fn stopped() -> StoppedReceipt {
        StoppedReceipt {
            terminal_v3_sha256: "3".repeat(64),
            commit_sha256: "1".repeat(64),
            flush_receipt_sha256: "4".repeat(64),
            wait_kind: WaitKind::Exited,
            wait_code: 0,
        }
    }
    fn cache() -> RunCache {
        RunCache {
            key: TargetKey {
                owner: format!("p{}", "5".repeat(64)),
                machine: "dev".into(),
                generation: "1".repeat(32),
                attempt: "2".repeat(32),
                disk_id: "2".repeat(32),
                manifest_rel: "projects/p.yaml".into(),
                manifest_sha256: "6".repeat(64),
            },
            ready: Some(ready()),
            pending_dispatch_id: None,
            stopped: None,
        }
    }
    #[test]
    fn v3_cache_phase_requires_exact_ready_and_terminal_receipts() {
        let mut cached = cache();
        assert!(validate_phase(Phase::Ready, &cached).is_ok());
        assert!(validate_phase(Phase::Stopped, &cached).is_err());
        cached.stopped = Some(stopped());
        assert!(validate_phase(Phase::Stopped, &cached).is_ok());
        assert!(validate_phase(Phase::Ready, &cached).is_err());
        cached.stopped.as_mut().unwrap().commit_sha256 = "f".repeat(64);
        assert!(validate_phase(Phase::Stopped, &cached).is_err());
    }
    #[test]
    fn v3_uncertain_stop_never_resends_and_recovers_only_terminal() {
        assert!(matches!(
            stop_decision(Phase::Ready, Observation::Ready { ready: ready() }).unwrap(),
            StopDecision::Dispatch(_)
        ));
        assert!(stop_decision(Phase::Stopping, Observation::Ready { ready: ready() }).is_err());
        assert!(matches!(
            stop_decision(Phase::Stopping, Observation::Stopped { stopped: stopped() }).unwrap(),
            StopDecision::Record(_)
        ));
        assert!(stop_decision(Phase::Ready, Observation::Stopped { stopped: stopped() }).is_err());
    }
    #[test]
    fn v3_uncertain_purge_only_recovers_exact_completed_retirement() {
        let terminal = "3".repeat(64);
        assert!(
            purge_decision(
                Phase::Stopped,
                Observation::Stopped { stopped: stopped() },
                &terminal
            )
            .unwrap()
        );
        assert!(
            purge_decision(
                Phase::Destroying,
                Observation::Stopped { stopped: stopped() },
                &terminal
            )
            .is_err()
        );
        let retired = Observation::Purged {
            terminal_v3_sha256: terminal.clone(),
            retirement_sha256: "7".repeat(64),
        };
        assert!(!purge_decision(Phase::Destroying, retired.clone(), &terminal).unwrap());
        assert!(purge_decision(Phase::Destroying, retired, &"8".repeat(64)).is_err());
    }
    #[test]
    fn v3_image_declaration_is_relative_without_host_file_probe() {
        let root = std::path::Path::new("/home/fixture/project");
        assert_eq!(
            declared_image(root, "images/base").unwrap(),
            "/home/fixture/project/images/base"
        );
        for bad in [
            "/tmp/base",
            "../base",
            "./base",
            "images//base",
            "images/../base",
        ] {
            assert!(declared_image(root, bad).is_err());
        }
    }
    #[test]
    fn v3_route_leaves_non_micro_projects_alone_and_refuses_mixed_or_legacy() {
        let nonmicro = RouteFacts {
            desired: super::DesiredKinds::Other,
            rows: super::CachedRows::Legacy,
            available: super::backend::BrokerAvailability::Qualified,
            desired_count: 1,
        };
        assert!(!choose_route(nonmicro).unwrap());
        let mixed = RouteFacts {
            desired: super::DesiredKinds::Mixed,
            rows: super::CachedRows::Empty,
            available: super::backend::BrokerAvailability::Qualified,
            desired_count: 2,
        };
        assert!(choose_route(mixed).is_err());
        let legacy = RouteFacts {
            desired: super::DesiredKinds::Micro,
            rows: super::CachedRows::Legacy,
            available: super::backend::BrokerAvailability::Qualified,
            desired_count: 1,
        };
        assert!(choose_route(legacy).is_err());
        let v3 = RouteFacts {
            desired: super::DesiredKinds::Micro,
            rows: super::CachedRows::Empty,
            available: super::backend::BrokerAvailability::Qualified,
            desired_count: 1,
        };
        assert!(choose_route(v3).unwrap());
        let lost = RouteFacts {
            desired: super::DesiredKinds::Micro,
            rows: super::CachedRows::V3,
            available: super::backend::BrokerAvailability::Absent,
            desired_count: 1,
        };
        assert!(choose_route(lost).is_err());
    }
    #[test]
    fn v3_present_or_uncertain_namespace_never_uses_legacy_route() {
        use super::backend::BrokerAvailability::{Absent, Qualified, Refused};
        let facts = |available, cached_v3, wants_micro| RouteFacts {
            desired: super::DesiredKinds::classify(wants_micro, !wants_micro),
            rows: super::CachedRows::classify(cached_v3, false),
            available,
            desired_count: 1,
        };
        assert!(choose_route(facts(Refused, false, true)).is_err());
        assert!(choose_route(facts(Refused, true, true)).is_err());
        assert!(choose_route(facts(Absent, true, true)).is_err());
        assert!(!choose_route(facts(Absent, false, true)).unwrap()); // static old diagnostics only; actual apply fenced
        assert!(choose_route(facts(Qualified, false, true)).unwrap());
        assert!(!choose_route(facts(Refused, false, false)).unwrap()); // unrelated backend unchanged
    }
    #[test]
    fn v3_create_uncertainty_one_read_only_status_matches_original_dispatch() {
        use std::cell::Cell;
        let calls = Cell::new(0);
        let expected = ready();
        let receipt = super::resolve_create(
            Ok(Outcome::Uncertain {
                dispatch_id: Some(expected.dispatch_id.clone()),
            }),
            || {
                calls.set(calls.get() + 1);
                Ok(Observation::Ready {
                    ready: expected.clone(),
                })
            },
        )
        .unwrap();
        assert_eq!(receipt, expected);
        assert_eq!(calls.get(), 1);
        assert!(
            super::resolve_create(
                Ok(Outcome::Uncertain {
                    dispatch_id: Some("f".repeat(64))
                }),
                || Ok(Observation::Ready { ready: ready() })
            )
            .is_err()
        );
        assert!(
            super::resolve_create(
                Err(crate::application::host_session_v3::ClientFailure::Uncertain),
                || Ok(Observation::Uncertain)
            )
            .is_err()
        );
        calls.set(0);
        assert!(
            super::resolve_create(
                Ok(Outcome::Hold {
                    reason: HoldReason::Unsupported
                }),
                || {
                    calls.set(calls.get() + 1);
                    Ok(Observation::Uncertain)
                }
            )
            .is_err()
        );
        assert_eq!(
            super::resolve_create(Ok(Outcome::Ready { ready: ready() }), || {
                calls.set(calls.get() + 1);
                Ok(Observation::Uncertain)
            })
            .unwrap(),
            ready()
        );
        assert_eq!(calls.get(), 0);
    }
    #[test]
    fn v3_cached_uncertain_dispatch_cannot_be_replaced_by_different_ready() {
        let mut cached = cache();
        cached.pending_dispatch_id = Some("f".repeat(64));
        assert!(validate_phase(Phase::Ready, &cached).is_err());
        cached.pending_dispatch_id = Some("2".repeat(64));
        assert!(validate_phase(Phase::Ready, &cached).is_ok());
        cached.pending_dispatch_id = Some("0".repeat(64));
        assert!(validate_phase(Phase::Ready, &cached).is_err());
    }
    #[test]
    fn v3_typed_exec_preserves_binary_output_and_guest_exit_not_hold() {
        let result = super::decode_guest_exec(Outcome::ExecResult {
            commit_sha256: "1".repeat(64),
            exit: host_command::GuestExit::Code { code: 17 },
            stdout_hex: "ff0061".into(),
            stderr_hex: "ff0a".into(),
        })
        .unwrap();
        assert_eq!(result.exit, super::GuestExit::Code(17));
        assert_eq!(result.stdout, [255, 0, 97]);
        assert_eq!(result.stderr, [255, 10]);
        assert!(
            super::decode_guest_exec(Outcome::Hold {
                reason: HoldReason::Unsupported
            })
            .is_err()
        );
    }
    #[test]
    fn v3_empty_metrics_are_unavailable_not_fabricated_zero() {
        let empty = host_command::GuestSample {
            cpu_total_ticks: None,
            cpu_busy_ticks: None,
            uptime_ms: None,
            mem_total_bytes: None,
            mem_available_bytes: None,
        };
        assert!(super::available_sample(Some(empty.clone())).is_none());
        assert!(super::available_sample(None).is_none());
        let present = host_command::GuestSample {
            uptime_ms: Some(0),
            ..empty
        };
        assert_eq!(
            super::available_sample(Some(present.clone())),
            Some(present)
        );
    }
}
