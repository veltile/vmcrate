//! Local Apple Virtualization project beta. State is private to the manifest
//! path, so ordinary single-VM commands cannot accidentally address its disks.

use crate::{
    api::{self, BackendKind},
    cli::{ProjectAction, ProjectOutput},
    ctx::Ctx,
    operation_lock::{AdmissionMode, OperationLocks},
    project::{MachineSpec, ProjectDocument},
    state::State,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DesiredMachine {
    image: String,
    digest: String,
    cpu: u32,
    memory: u32,
    exec: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Prepared,
    CreatePending,
    ResumePending,
    Starting,
    Ready,
    Stopping,
    Stopped,
    Destroying,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MachineRun {
    desired: DesiredMachine,
    generation: String,
    #[serde(default)]
    attempt_id: String,
    #[serde(default)]
    disk_id: Option<String>,
    #[serde(default)]
    operation: Option<String>,
    phase: Phase,
    #[serde(default)]
    launch_events: crate::metrics::LaunchEvents,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectState {
    owner: String,
    machines: BTreeMap<String, MachineRun>,
}

struct ProjectScope {
    ctx: Ctx,
    manifest: PathBuf,
    owner: String,
    observation: std::sync::Arc<dyn crate::application::project::ProjectRuntimeObservation>,
}

struct ProviderObservation {
    cfg: crate::config::Config,
    owner: String,
}

impl crate::application::project::ProjectRuntimeObservation for ProviderObservation {
    fn observe(
        &self,
        _key: &crate::application::project::ProjectScopeKey,
        run: &crate::application::project::MachineKey,
        generation: &str,
        attempt_id: &str,
        budget: crate::application::project::ProbeBudget,
    ) -> std::result::Result<
        Option<crate::application::project::RuntimeObservation>,
        crate::application::project::Diagnostic,
    > {
        use crate::application::project::{Diagnostic, ProbeBudget, RuntimeObservation};
        api::observe_project_run_detail_until(
            &self.cfg,
            &run.machine,
            &self.owner,
            generation,
            attempt_id,
            budget.deadline,
        )
        .map(|observation| {
            observation.map(|o| RuntimeObservation {
                state: o.state,
                attempt_id: o.attempt_id,
            })
        })
        .map_err(|error| {
            if api::is_backend_query_timeout(&error) {
                ProbeBudget::deadline_diagnostic()
            } else {
                Diagnostic {
                    code: "runtime_observation_failed",
                    message: format!("{error:#}"),
                }
            }
        })
    }
}

impl crate::application::project::ProjectQueries for ProjectScope {
    fn project_report(
        &self,
        scope_key: &crate::application::project::ProjectScopeKey,
        budget: crate::application::project::ProbeBudget,
    ) -> std::result::Result<
        crate::application::project::ProjectReport,
        crate::application::project::Diagnostic,
    > {
        use crate::application::project::*;
        if scope_key.0 != self.manifest {
            return Err(Diagnostic {
                code: "scope_disagreement",
                message: "requested project scope does not match opened manifest".into(),
            });
        }
        let state = self.read().map_err(|error| Diagnostic {
            code: "project_read_failed",
            message: format!("{error:#}"),
        })?;
        let now = std::time::SystemTime::now();
        let mut machines = Vec::with_capacity(state.machines.len());
        for (name, run) in state.machines {
            let key = MachineKey {
                scope: scope_key.clone(),
                machine: name.clone(),
            };
            let observation = budget.require_remaining().and_then(|()| {
                self.observation
                    .observe(scope_key, &key, &run.generation, &run.attempt_id, budget)
            });
            machines.push(project_machine_report(
                key,
                &run,
                observation,
                now,
                "project_registry_and_provider",
            ));
        }
        Ok(ProjectReport {
            scope: scope_key.clone(),
            machines,
            freshness: Freshness {
                observed_at: now,
                source: "project_registry_and_provider",
            },
        })
    }

    fn guest_sample(
        &self,
        exact_run: &crate::application::project::VerifiedRunKey,
        _budget: crate::application::project::ProbeBudget,
    ) -> std::result::Result<
        crate::application::project::GuestSampleReport,
        crate::application::project::Diagnostic,
    > {
        use crate::application::project::*;
        Ok(GuestSampleReport { run: exact_run.clone(), binding: Binding::Unknown("binding_unconfirmed".into()),
            diagnostics: vec![Diagnostic { code: "binding_unconfirmed", message: "legacy observation does not prove the current attempt; guest query was not issued".into() }] })
    }
}

fn project_machine_report(
    key: crate::application::project::MachineKey,
    run: &MachineRun,
    observation: Result<
        Option<crate::application::project::RuntimeObservation>,
        crate::application::project::Diagnostic,
    >,
    observed_at: std::time::SystemTime,
    source: &'static str,
) -> crate::application::project::MachineReport {
    use crate::application::project::*;
    let phase = match run.phase {
        Phase::Prepared => RecordedPhase::Prepared,
        Phase::CreatePending => RecordedPhase::CreatePending,
        Phase::ResumePending => RecordedPhase::ResumePending,
        Phase::Starting => RecordedPhase::Starting,
        Phase::Ready => RecordedPhase::Ready,
        Phase::Stopping => RecordedPhase::Stopping,
        Phase::Stopped => RecordedPhase::Stopped,
        Phase::Destroying => RecordedPhase::Destroying,
    };
    let (binding, conditions, diagnostics) = match observation {
        Ok(Some(observed)) => match observed.state.as_str() {
            "running" => {
                let binding = if observed.attempt_id.as_deref() == Some(&run.attempt_id) {
                    Binding::Verified(RunKey {
                        machine: key.clone(),
                        generation: run.generation.clone(),
                        attempt: run.attempt_id.clone(),
                    })
                } else {
                    Binding::Unknown("binding_unconfirmed".into())
                };
                (
                    binding.clone(),
                    vec![
                        Condition::Runtime(RuntimePhase::Running),
                        Condition::Binding(binding),
                    ],
                    Vec::new(),
                )
            }
            "stopped" => (
                Binding::Missing,
                vec![
                    Condition::Runtime(RuntimePhase::Stopped),
                    Condition::Binding(Binding::Missing),
                ],
                Vec::new(),
            ),
            "agent_unreachable" => {
                let binding = Binding::Unknown("agent_unreachable".into());
                (
                    binding.clone(),
                    vec![Condition::Binding(binding)],
                    vec![Diagnostic {
                        code: "agent_unreachable",
                        message: "guest agent is unreachable".into(),
                    }],
                )
            }
            _ => {
                let binding = Binding::Unknown("process_unknown".into());
                (
                    binding.clone(),
                    vec![Condition::Binding(binding)],
                    vec![Diagnostic {
                        code: "process_unknown",
                        message: "runtime process state is unknown".into(),
                    }],
                )
            }
        },
        Ok(None)
            if matches!(
                run.phase,
                Phase::Prepared | Phase::Stopped | Phase::Destroying
            ) =>
        {
            (
                Binding::Missing,
                vec![
                    Condition::Runtime(RuntimePhase::Stopped),
                    Condition::Binding(Binding::Missing),
                ],
                Vec::new(),
            )
        }
        Ok(None) => {
            let b = Binding::Unknown("runtime_observation_absent".into());
            (
                b.clone(),
                vec![Condition::Binding(b)],
                vec![Diagnostic {
                    code: "runtime_observation_absent",
                    message: "no runtime record was observed".into(),
                }],
            )
        }
        Err(diagnostic) => {
            let binding = Binding::Unknown(diagnostic.code.into());
            (
                binding.clone(),
                vec![Condition::Binding(binding)],
                vec![diagnostic],
            )
        }
    };
    MachineReport {
        key,
        phase,
        desired: Some(format!("{:?}", run.desired)),
        admitted: Some(format!("{:?}", run.desired)),
        conditions,
        diagnostics,
        binding,
        disk_id: run.disk_id.clone(),
        operation_id: run.operation.clone(),
        freshness: Freshness {
            observed_at,
            source,
        },
    }
}

/// Classification used at lifecycle proof and provider-action boundaries.
/// Provider errors remain unknown because this layer cannot inspect the
/// provider's receipt without changing the existing command contract.
pub(crate) enum ProofVerdict {
    Valid,
    Missing,
    Invalid(String),
    Unknown(String),
}

pub(crate) fn classify_provider_result(result: Result<()>) -> ProofVerdict {
    match result {
        Ok(()) => ProofVerdict::Valid,
        Err(error) => ProofVerdict::Unknown(format!("{error:#}")),
    }
}

fn classify_ownership_result(result: Option<Result<()>>) -> ProofVerdict {
    match result {
        None => ProofVerdict::Missing,
        Some(Ok(())) => ProofVerdict::Valid,
        Some(Err(error)) => ProofVerdict::Invalid(format!("{error:#}")),
    }
}

pub(crate) fn require_valid(verdict: ProofVerdict, context: &str) -> Result<()> {
    match verdict {
        ProofVerdict::Valid => Ok(()),
        ProofVerdict::Missing => bail!("{context}: proof is missing"),
        ProofVerdict::Invalid(reason) => bail!("{context}: invalid proof: {reason}"),
        ProofVerdict::Unknown(reason) => bail!("{context}: proof outcome is unknown: {reason}"),
    }
}

impl ProjectScope {
    fn open(parent: &Ctx, file: impl AsRef<Path>) -> Result<Self> {
        let file = file.as_ref();
        let manifest = file
            .canonicalize()
            .with_context(|| format!("cannot open project manifest {}", file.display()))?;
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let mut cfg = parent.cfg.clone();
        cfg.backend = BackendKind::Micro;
        cfg.state_dir = cfg.state_dir.join("p").join(&owner[..25]);
        let observation = std::sync::Arc::new(ProviderObservation { cfg, owner });
        Self::open_with_observation(parent, manifest, observation)
    }

    fn open_with_observation(
        parent: &Ctx,
        manifest: PathBuf,
        observation: std::sync::Arc<dyn crate::application::project::ProjectRuntimeObservation>,
    ) -> Result<Self> {
        if !manifest.is_file() {
            bail!("project manifest must be a file");
        }
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let mut cfg = parent.cfg.clone();
        cfg.backend = BackendKind::Micro;
        cfg.state_dir = cfg.state_dir.join("p").join(&owner[..25]);
        for path in [cfg.state_dir.parent().unwrap(), cfg.state_dir.as_path()] {
            match fs::symlink_metadata(path) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => bail!("project state path must be a directory, not a link"),
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let state = State::new(cfg.state_dir.clone());
        Ok(Self {
            ctx: Ctx { cfg, state },
            manifest,
            owner,
            observation,
        })
    }

    fn read(&self) -> Result<ProjectState> {
        self.decode_state(fs::read(self.ctx.state.dir.join("project.json")))
    }

    fn decode_state(&self, bytes: std::io::Result<Vec<u8>>) -> Result<ProjectState> {
        let state: ProjectState = match bytes {
            Ok(bytes) => serde_json::from_slice(&bytes).context("invalid project state")?,
            Err(error) if error.kind() == ErrorKind::NotFound => ProjectState {
                owner: self.owner.clone(),
                machines: BTreeMap::new(),
            },
            Err(error) => return Err(error.into()),
        };
        if state.owner != self.owner {
            bail!("project state is owned by a different manifest");
        }
        for (name, run) in &state.machines {
            check_name(name)?;
            if run.generation.len() != 32 || !run.generation.bytes().all(|b| b.is_ascii_hexdigit())
            {
                bail!("invalid stored run generation for {name}");
            }
            if run.attempt_id.len() != 32 || !run.attempt_id.bytes().all(|b| b.is_ascii_hexdigit())
            {
                bail!("invalid stored start attempt ID for {name}");
            }
        }
        Ok(state)
    }

    fn save(&self, state: &ProjectState) -> Result<()> {
        crate::fsx::write_atomic(
            &self.ctx.state.dir.join("project.json"),
            &serde_json::to_string_pretty(state)?,
            0o600,
        )
    }

    fn lock(&self) -> Result<OperationLocks> {
        self.ctx.state.ensure()?;
        OperationLocks::acquire_from_env(&self.ctx.state, AdmissionMode::Exclusive, &[])
    }

    fn observe(&self, name: &str, run: &MachineRun) -> Result<Option<String>> {
        api::observe_project_run(
            &self.ctx.cfg,
            name,
            &self.owner,
            &run.generation,
            &run.attempt_id,
        )
    }
}

fn check_name(name: &str) -> Result<()> {
    crate::security::check_vm_name(name)?;
    if name.len() > 24 || name != name.to_ascii_lowercase() {
        bail!("local project machine names must be lowercase and at most 24 bytes");
    }
    // These are runtime-owned entries, not usable guest names.
    if matches!(
        name,
        "images" | "logs" | "reservations" | "locks" | "receipts"
    ) {
        bail!("project machine name '{name}' is reserved");
    }
    Ok(())
}

fn generation() -> Result<String> {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes
        .into_iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn attempt_id() -> Result<String> {
    generation()
}

fn event_time_ms() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
}

fn decide_machine(root: &Path, spec: MachineSpec) -> Result<(String, DesiredMachine)> {
    check_name(&spec.name)?;
    if spec.mode.as_deref() != Some("micro") || spec.driver.as_deref() != Some("micro") {
        bail!(
            "{}: the project beta requires mode: micro and driver: micro",
            spec.name
        );
    }
    if spec.profile.is_some() || spec.ttl.is_some() || spec.disk_gb.is_some() {
        bail!(
            "{}: profile, ttl and disk_gb are not enforced by this beta",
            spec.name
        );
    }
    if spec
        .readiness
        .as_deref()
        .is_some_and(|value| value != "agent")
    {
        bail!("{}: only guest-agent readiness is supported", spec.name);
    }
    let rule = |value: Option<Option<String>>, label: &str, default| -> Result<bool> {
        match value {
            None => Ok(default),
            Some(Some(mode)) if mode == "allow" => Ok(true),
            Some(Some(mode)) if mode == "deny" => Ok(false),
            _ => bail!(
                "{}: explicit empty {label} rule is not supported",
                spec.name
            ),
        }
    };
    if rule(spec.policy_network, "network", false)?
        || rule(spec.policy_transfer, "transfer", false)?
        || rule(spec.policy_tty, "tty", false)?
    {
        bail!(
            "{}: this beta does not grant network, transfer or TTY access",
            spec.name
        );
    }
    let exec = rule(spec.policy_exec, "exec", false)?;
    let image = root
        .join(spec.image.context("local image bundle required")?)
        .canonicalize()?;
    let image = image
        .to_str()
        .filter(|path| !path.contains(['\r', '\n']))
        .context("unsupported local image path")?
        .to_owned();
    for file in ["vmlinux", "rootfs.ext4"] {
        if !fs::metadata(Path::new(&image).join(file))?.is_file() {
            bail!("image requires regular files vmlinux and rootfs.ext4");
        }
    }
    let digest = spec.image_digest.context("imageDigest is required")?;
    let cpu = spec.cpu.unwrap_or(1);
    let memory = spec.memory_mib.unwrap_or(512);
    if cpu > 8 || !(256..=8192).contains(&memory) {
        bail!(
            "{}: admission limits are 1–8 vCPUs and 256–8192 MiB RAM",
            spec.name
        );
    }
    Ok((
        spec.name,
        DesiredMachine {
            image,
            digest,
            cpu,
            memory,
            exec,
        },
    ))
}

fn desired(scope: &ProjectScope) -> Result<BTreeMap<String, DesiredMachine>> {
    let ProjectDocument { machines } =
        crate::project::load(&scope.manifest).map_err(|error| match error {
            crate::project::LoadError::Invalid(violations) => {
                let issues = violations
                    .into_iter()
                    .map(|issue| format!("{}: {}", issue.field_path, issue.code))
                    .collect::<Vec<_>>()
                    .join("; ");
                anyhow::anyhow!("invalid project: {issues}")
            }
            crate::project::LoadError::Parse(message) => {
                anyhow::anyhow!("invalid project YAML: {message}")
            }
            crate::project::LoadError::Io(error) => error.into(),
        })?;
    let root = scope.manifest.parent().context("manifest has no parent")?;
    let desired: BTreeMap<_, _> = machines
        .into_iter()
        .map(|spec| decide_machine(root, spec))
        .collect::<Result<_>>()?;
    if desired.values().map(|m| u64::from(m.cpu)).sum::<u64>() > 8
        || desired.values().map(|m| u64::from(m.memory)).sum::<u64>() > 8192
    {
        bail!("combined project limit is 8 vCPUs and 8192 MiB");
    }
    Ok(desired)
}

#[derive(Clone, Copy)]
enum Action {
    Create,
    Start,
    Keep,
    UpdatePolicy,
    Recover,
}

impl Action {
    fn label(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Start => "start",
            Self::Keep => "unchanged",
            Self::UpdatePolicy => "update-policy",
            Self::Recover => "record-ready",
        }
    }
}

fn preflight_purge_markers(
    scope: &ProjectScope,
    desired: &BTreeMap<String, DesiredMachine>,
) -> Result<()> {
    for name in desired.keys() {
        api::require_project_purge_marker_absent(&scope.ctx.cfg, name)?;
    }
    Ok(())
}

fn plan(
    scope: &ProjectScope,
    current: &ProjectState,
    desired: &BTreeMap<String, DesiredMachine>,
) -> Result<Vec<(String, Action)>> {
    // Re-observe after earlier checks (and, on apply, under the project
    // lock). This check never replaces the runtime provider lock.
    preflight_purge_markers(scope, desired)?;
    for name in current.machines.keys() {
        if !desired.contains_key(name) {
            bail!("removing '{name}' requires explicit project stop and destroy");
        }
    }
    let mut actions = Vec::new();
    for (name, spec) in desired {
        let socket = scope
            .ctx
            .state
            .dir
            .join("micro")
            .join(name)
            .join("rpc.sock");
        if socket.as_os_str().as_encoded_bytes().len() >= 104 {
            bail!("'{name}': project socket path is too long; choose a shorter VMCRATE_STATE_DIR");
        }
        let action = match current.machines.get(name) {
            None => {
                if !api::project_slot_vacant(&scope.ctx.cfg, name)? {
                    bail!("'{name}' has unowned runtime state; refusing adoption");
                }
                api::require_project_create_history_absent(&scope.ctx.cfg, name, &scope.owner)?;
                Action::Create
            }
            Some(run) => {
                let mut previous = run.desired.clone();
                previous.exec = spec.exec;
                if &previous != spec {
                    bail!(
                        "'{name}' has a changed machine specification; stop and destroy before replacing it"
                    );
                }
                let observed = scope.observe(name, run)?;
                match (run.phase, observed.as_deref()) {
                    (Phase::Stopping, None) => {
                        bail!("'{name}' has no matching stop receipt; refusing resume")
                    }
                    (Phase::Starting, None) => {
                        // The disk alone cannot prove that the prior attempt
                        // has terminated. Reconcile it via the bound stop.
                        bail!(
                            "'{name}': reconciliation_required: interrupted start has no confirmed running VM or matching terminal proof; confirm project stop before resume"
                        );
                    }
                    (
                        Phase::Prepared
                        | Phase::CreatePending
                        | Phase::ResumePending
                        | Phase::Stopped,
                        None,
                    ) => Action::Start,
                    (Phase::Ready, Some("running")) if run.desired.exec != spec.exec => {
                        Action::UpdatePolicy
                    }
                    (Phase::Ready, Some("running")) => Action::Keep,
                    (Phase::Starting, Some("running")) => Action::Recover,
                    _ => bail!(
                        "'{name}' has unconfirmed state ({:?}, {observed:?}); inspect project status",
                        run.phase
                    ),
                }
            }
        };
        actions.push((name.clone(), action));
    }
    Ok(actions)
}

fn verify_images(desired: &BTreeMap<String, DesiredMachine>) -> Result<()> {
    let mut hashes = BTreeMap::new();
    for spec in desired.values() {
        let actual = match hashes.entry(spec.image.as_str()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(api::micro_bundle_digest(Path::new(&spec.image))?)
            }
        };
        if actual != &spec.digest {
            bail!("project image digest mismatch; refusing to start any machines");
        }
    }
    Ok(())
}

fn guest_ready(
    capabilities: crate::backends::micro::AgentCapabilities,
    exec_allowed: bool,
) -> std::result::Result<(), String> {
    if !capabilities.peer_v2 {
        return Err("capability missing: v2 peer".into());
    }
    if !capabilities.flush {
        return Err("capability missing: flush".into());
    }
    if exec_allowed && !capabilities.exec2 {
        return Err("capability missing: exec2".into());
    }
    Ok(())
}

/// Poll only the already-launched attempt. All calls and sleeps share the
/// original readiness deadline; a pending reply cannot restart the budget.
fn wait_for_starting_guest(
    name: &str,
    exec_allowed: bool,
    deadline: Instant,
    mut observe: impl FnMut(Instant) -> Result<api::ProjectStartObservation>,
    now: impl Fn() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> Result<()> {
    use api::ProjectStartObservation;
    let mut reason = "guest agent did not become ready".to_owned();
    loop {
        if now() >= deadline {
            bail!("{name}: {reason}; state remains Starting");
        }
        let observation = observe(deadline).map_err(|error| {
            // A final status probe can time out within the shared budget.
            // Preserve the latest readiness finding (e.g. missing EXEC2)
            // while still returning the timeout without any extra retries.
            if api::is_backend_query_timeout(&error) {
                error.context(format!("{name}: {reason}; state remains Starting"))
            } else {
                error
            }
        })?;
        if now() >= deadline {
            bail!("{name}: {reason}; state remains Starting");
        }
        match observation {
            ProjectStartObservation::PendingSpawn => {
                reason = "spawn reservation did not hand off before the readiness deadline".into();
            }
            ProjectStartObservation::Runtime(Some(runtime)) if runtime.state == "running" => {
                match guest_ready(runtime.capabilities, exec_allowed) {
                    Ok(()) => return Ok(()),
                    Err(unready) => reason = unready,
                }
            }
            ProjectStartObservation::Runtime(None) => {
                reason = "guest agent did not become ready (runtime not yet reported)".into();
            }
            ProjectStartObservation::Runtime(Some(runtime))
                if runtime.state == "agent_unreachable" =>
            {
                reason = "guest agent did not become ready (agent_unreachable)".into();
            }
            ProjectStartObservation::Runtime(Some(runtime)) => {
                bail!(
                    "{name}: guest agent did not become ready ({:?}); use project status",
                    runtime.state
                );
            }
        }
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            bail!("{name}: {reason}; state remains Starting");
        }
        sleep(remaining.min(Duration::from_millis(250)));
    }
}

/// Complete a start only after the caller has confirmed the guest agent.
fn complete_start_after_agent(
    run: &mut MachineRun,
    resolve_created_disk: impl FnOnce() -> Result<Option<String>>,
    mut event_time: impl FnMut() -> Option<u64>,
) -> Result<()> {
    // For a fresh start, do not change the run or emit success timestamps
    // until the required on-disk identity can actually be read and parsed.
    if let Some(disk_id) = resolve_created_disk()? {
        run.disk_id = Some(disk_id);
        run.launch_events.disk_attached_ms = event_time();
    }
    let completed_at = event_time();
    run.launch_events.agent_negotiated_ms = completed_at;
    run.launch_events.ready_ms = completed_at;
    run.phase = Phase::Ready;
    Ok(())
}

fn read_created_disk_id(disk_path: &Path, name: &str) -> Result<String> {
    let disk: serde_json::Value = serde_json::from_slice(
        &fs::read(disk_path)
            .with_context(|| format!("{name}: create did not produce disk.json"))?,
    )?;
    Ok(disk
        .get("disk_id")
        .and_then(serde_json::Value::as_str)
        .context("disk.json missing disk_id")?
        .to_owned())
}

fn apply(scope: &ProjectScope) -> Result<i32> {
    let desired = desired(scope)?;
    preflight_purge_markers(scope, &desired)?;
    api::verify_project_runtime(&scope.ctx.cfg)?;
    verify_images(&desired)?;
    let _guard = scope.lock()?;
    let mut current = scope.read()?;
    let actions = plan(scope, &current, &desired)?;
    for (name, action) in actions {
        let spec = &desired[&name];
        if matches!(action, Action::Keep | Action::UpdatePolicy) {
            let run_snapshot = &current.machines[&name];
            let observation = api::observe_project_run_detail(
                &scope.ctx.cfg,
                &name,
                &scope.owner,
                &run_snapshot.generation,
                &run_snapshot.attempt_id,
            )?;
            if !observation.as_ref().is_some_and(|o| o.state == "running") {
                bail!(
                    "{name}: guest is not running; state remains {:?}",
                    run_snapshot.phase
                );
            }
            guest_ready(observation.unwrap().capabilities, spec.exec)
                .map_err(|reason| anyhow::anyhow!("{name}: {reason}; state remains Ready"))?;
            let run = current.machines.get_mut(&name).unwrap();
            run.phase = Phase::Ready;
            run.desired.exec = spec.exec;
            scope.save(&current)?;
            println!("{name}\t{}", action.label());
            continue;
        }
        if matches!(action, Action::Recover) {
            let run = &current.machines[&name];
            let observed = api::observe_project_run_detail(
                &scope.ctx.cfg,
                &name,
                &scope.owner,
                &run.generation,
                &run.attempt_id,
            )?;
            let observation = observed
                .as_ref()
                .filter(|o| o.state == "running")
                .context("recovery guest is not running; state remains Starting")?;
            guest_ready(observation.capabilities, spec.exec)
                .map_err(|reason| anyhow::anyhow!("{name}: {reason}; state remains Starting"))?;
            api::require_project_disk(&scope.ctx.cfg, &name, &scope.owner, &spec.digest)
                .with_context(|| {
                    format!("{name}: recovery disk proof failed; state remains Starting")
                })?;
            let disk_path = scope
                .ctx
                .state
                .dir
                .join("micro")
                .join(&name)
                .join("disk.json");
            let disk: serde_json::Value =
                serde_json::from_slice(&fs::read(&disk_path).with_context(|| {
                    format!("{name}: recovery disk.json missing; state remains Starting")
                })?)?;
            let disk_id = disk
                .get("disk_id")
                .and_then(serde_json::Value::as_str)
                .context("recovery disk.json missing disk_id; state remains Starting")?
                .to_owned();
            if current.machines[&name]
                .disk_id
                .as_deref()
                .is_some_and(|old| old != disk_id)
            {
                bail!("{name}: recovery disk identity mismatch; state remains Starting");
            }
            let run = current.machines.get_mut(&name).unwrap();
            run.disk_id = Some(disk_id);
            run.phase = Phase::Ready;
            run.launch_events
                .disk_attached_ms
                .get_or_insert_with(|| event_time_ms().unwrap_or(0));
            run.launch_events.ready_ms = event_time_ms();
            run.desired.exec = spec.exec;
            scope.save(&current)?;
            println!("{name}\t{}", action.label());
            continue;
        }
        if let Action::Create = action {
            current.machines.insert(
                name.clone(),
                MachineRun {
                    desired: spec.clone(),
                    generation: generation()?,
                    attempt_id: attempt_id()?,
                    disk_id: None,
                    operation: Some("create".into()),
                    phase: Phase::CreatePending,
                    launch_events: crate::metrics::LaunchEvents::default(),
                },
            );
            scope.save(&current)?;
        }
        let prior_phase = current.machines[&name].phase;
        let create_intent = prior_phase == Phase::CreatePending
            || prior_phase == Phase::Prepared && current.machines[&name].disk_id.is_none();
        let resuming = matches!(prior_phase, Phase::Stopped | Phase::ResumePending)
            || (prior_phase == Phase::Prepared && current.machines[&name].disk_id.is_some());
        if resuming {
            api::require_project_disk(&scope.ctx.cfg, &name, &scope.owner, &spec.digest)
                .with_context(|| format!("{name}: disk proof failed; state preserved"))?;
            let disk_path = scope
                .ctx
                .state
                .dir
                .join("micro")
                .join(&name)
                .join("disk.json");
            let disk: serde_json::Value = serde_json::from_slice(
                &fs::read(&disk_path)
                    .with_context(|| format!("{name}: disk.json missing; state preserved"))?,
            )?;
            let expected_disk_id = current.machines[&name].disk_id.clone();
            if disk.get("disk_id").and_then(serde_json::Value::as_str)
                != expected_disk_id.as_deref()
            {
                bail!("{name}: disk identity mismatch; state preserved");
            }
        }
        let run = current.machines.get_mut(&name).unwrap();
        run.desired.exec = spec.exec;
        if !matches!(action, Action::Create) {
            run.attempt_id = attempt_id()?;
        }
        if create_intent {
            run.phase = Phase::CreatePending;
            run.operation = Some("create".into());
        }
        run.launch_events = crate::metrics::LaunchEvents {
            admitted_ms: event_time_ms(),
            image_verified_ms: event_time_ms(),
            disk_attached_ms: run.disk_id.as_ref().and_then(|_| event_time_ms()),
            ..Default::default()
        };
        if resuming {
            run.phase = Phase::ResumePending;
            run.operation = Some("resume".into());
        }
        scope.save(&current)?;
        let cfg = &scope.ctx.cfg;
        if create_intent && api::project_slot_vacant(cfg, &name)? {
            api::clone_with_digest(
                cfg,
                &name,
                &spec.image,
                &spec.cpu.to_string(),
                &spec.memory.to_string(),
                Some(&spec.digest),
            )?;
        }
        api::set_project_spawn_intent(cfg, &name, if resuming { "resume" } else { "create" })?;
        api::set_project_attempt(cfg, &name, &current.machines[&name].attempt_id)?;
        if resuming {
            api::set_expected_disk_id(
                cfg,
                &name,
                current.machines[&name]
                    .disk_id
                    .as_deref()
                    .context("resume has no recorded disk_id")?,
            )?;
        }
        api::set_resources(cfg, &name, &spec.cpu.to_string(), &spec.memory.to_string())?;
        api::bind_project_run(
            cfg,
            &name,
            &scope.owner,
            &current.machines[&name].generation,
        )?;
        let mut args = api::build_run_args(cfg, false, "linux", "no", &[], &scope.ctx.state.dir)?;
        args.push(name.clone());
        current.machines.get_mut(&name).unwrap().phase = Phase::Starting;
        scope.save(&current)?;
        api::run_detached(cfg, &args, &scope.ctx.state.log_file(&name)).with_context(|| {
            format!("{name}: start not confirmed; inspect project status and its log")
        })?;
        current
            .machines
            .get_mut(&name)
            .unwrap()
            .launch_events
            .provider_started_ms = event_time_ms();
        scope.save(&current)?;
        let run = &current.machines[&name];
        if run.phase != Phase::Starting {
            bail!("{name}: startup observation requires a recorded Starting attempt");
        }
        let expected = api::StartingProjectRun {
            name: &name,
            owner: &scope.owner,
            generation: &run.generation,
            attempt_id: &run.attempt_id,
            disk_id: run.disk_id.as_deref(),
        };
        wait_for_starting_guest(
            &name,
            spec.exec,
            Instant::now() + Duration::from_secs(35),
            |deadline| api::observe_starting_project_run(&scope.ctx.cfg, &expected, deadline),
            Instant::now,
            std::thread::sleep,
        )?;
        complete_start_after_agent(
            current.machines.get_mut(&name).unwrap(),
            || {
                if resuming {
                    return Ok(None);
                }
                let disk_path = scope
                    .ctx
                    .state
                    .dir
                    .join("micro")
                    .join(&name)
                    .join("disk.json");
                read_created_disk_id(&disk_path, &name).map(Some)
            },
            event_time_ms,
        )?;
        scope.save(&current)?;
        println!("{name}\trunning");
    }
    Ok(0)
}

fn stop(scope: &ProjectScope, force: bool) -> Result<i32> {
    let _guard = scope.lock()?;
    let mut current = scope.read()?;
    let mut targets = Vec::new();
    for (name, run) in &current.machines {
        let observed = scope.observe(name, run)?;
        let stop_runtime = match (run.phase, observed.as_deref()) {
            (Phase::Stopped, None) => false,
            (Phase::Stopping, None) => true,
            (Phase::Starting, None) if run.disk_id.as_deref().is_some_and(|id| !id.is_empty()) => {
                true
            }
            (Phase::Prepared | Phase::CreatePending, None) => false,
            (
                Phase::Ready | Phase::Starting | Phase::Stopping,
                Some("running" | "stopped" | "agent_unreachable"),
            ) => true,
            _ => {
                bail!("{name}: cannot safely confirm the runtime binding; retained disk and state")
            }
        };
        targets.push((name.clone(), stop_runtime));
    }
    for (name, stop_runtime) in targets {
        if stop_runtime {
            if current.machines[&name].phase != Phase::Stopping {
                current.machines.get_mut(&name).unwrap().phase = Phase::Stopping;
                scope.save(&current)?;
            }
            let run = &current.machines[&name];
            let outcome = classify_provider_result(api::stop_project_run(
                &scope.ctx.cfg,
                &name,
                &scope.owner,
                &run.generation,
                &run.attempt_id,
                force,
            ));
            require_valid(
                outcome,
                &format!(
                    "{name}: stop not confirmed; --force skips guest flush and may lose writes"
                ),
            )?;
        }
        current.machines.get_mut(&name).unwrap().phase = Phase::Stopped;
        scope.save(&current)?;
        println!("{name}\tstopped");
    }
    Ok(0)
}

fn destroy(scope: &ProjectScope, confirmed: bool) -> Result<i32> {
    let _guard = scope.lock()?;
    let mut current = scope.read()?;
    for (name, run) in &current.machines {
        if !matches!(run.phase, Phase::Stopped | Phase::Destroying)
            || scope.observe(name, run)?.is_some()
        {
            bail!("{name}: stop and confirm the project is stopped before destroy");
        }
        require_valid(
            classify_ownership_result(Some(api::validate_project_disk(
                &scope.ctx.cfg,
                name,
                &scope.owner,
                &run.desired.digest,
            ))),
            &format!("{name}: disk ownership proof"),
        )?;
    }
    for name in current.machines.keys().cloned().collect::<Vec<_>>() {
        if !confirmed {
            println!("{name}\twould delete its virtual disk");
            continue;
        }
        let generation = current.machines[&name].generation.clone();
        let run = &current.machines[&name];
        if !matches!(run.phase, Phase::Stopped | Phase::Destroying)
            || scope.observe(&name, run)?.is_some()
        {
            bail!(
                "{name}: destroy changed during operation; completed machines are removed, pending machines remain"
            );
        }
        require_valid(
            classify_ownership_result(Some(api::validate_project_disk(
                &scope.ctx.cfg,
                &name,
                &scope.owner,
                &run.desired.digest,
            ))),
            &format!(
                "{name}: destroy binding changed; completed machines are removed, pending machines remain"
            ),
        )?;
        if current.machines[&name].phase != Phase::Destroying {
            current.machines.get_mut(&name).unwrap().phase = Phase::Destroying;
            scope.save(&current)?;
        }
        let attempt = current.machines[&name].attempt_id.clone();
        let disk_id = current.machines[&name]
            .disk_id
            .clone()
            .context("missing recorded disk identity")?;
        let purge = api::purge_project_run(
            &scope.ctx.cfg,
            &name,
            &scope.owner,
            &generation,
            &attempt,
            &disk_id,
        );
        require_valid(
            classify_provider_result(purge),
            &format!(
                "{name}: purge refused; completed machines are removed, pending machines remain"
            ),
        )?;
        current.machines.remove(&name);
        scope.save(&current)?;
        println!("{name}\tdestroyed");
    }
    Ok(0)
}

pub(super) fn run(parent: &Ctx, action: ProjectAction) -> Result<i32> {
    let file = match &action {
        ProjectAction::Plan { file, .. }
        | ProjectAction::Apply { file }
        | ProjectAction::Status { file, .. }
        | ProjectAction::Exec { file, .. }
        | ProjectAction::Stats { file, .. }
        | ProjectAction::Logs { file, .. }
        | ProjectAction::Stop { file, .. }
        | ProjectAction::Destroy { file, .. } => file,
        ProjectAction::Tui { file } => {
            return crate::commands::tui::run_project(parent, Path::new(file));
        }
        ProjectAction::Validate { .. } => unreachable!("handled by the project command"),
    };
    let scope = ProjectScope::open(parent, file)?;
    match action {
        ProjectAction::Plan { json, output, .. } => {
            let desired = desired(&scope)?;
            preflight_purge_markers(&scope, &desired)?;
            api::verify_project_runtime(&scope.ctx.cfg)?;
            verify_images(&desired)?;
            let actions = plan(&scope, &scope.read()?, &desired)?;
            if let Some(output) = output {
                match output {
                    ProjectOutput::Human => crate::commands::project::format::plan_human(
                        actions
                            .iter()
                            .map(|(name, action)| (name.as_str(), action.label())),
                    ),
                    ProjectOutput::Json => {
                        let report = query_project_report(&scope)?;
                        let legacy = legacy_plan_json(&scope, &actions)?;
                        let mut value = legacy;
                        value["version"] = serde_json::json!(2);
                        value["report"] = serde_json::to_value(&report)?;
                        println!("{}", serde_json::to_string_pretty(&value)?);
                    }
                }
            } else if json {
                let rows: Vec<_> = actions.iter().map(|(name, action)| serde_json::json!({"machine_id":name,"action":action.label(),"blockers":[]})).collect();
                let fingerprint =
                    format!("sha256:{:x}", Sha256::digest(fs::read(&scope.manifest)?));
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({"project":scope.manifest,"machines":rows,"fingerprint":fingerprint})
                    )?
                );
            } else {
                for (name, action) in actions {
                    println!("{name}\t{}", action.label());
                }
            }
            Ok(0)
        }
        ProjectAction::Apply { .. } => apply(&scope),
        ProjectAction::Stop { force, .. } => stop(&scope, force),
        ProjectAction::Destroy { confirm, .. } => destroy(&scope, confirm),
        ProjectAction::Status { json, output, .. } => {
            if let Some(output) = output {
                let report = query_project_report(&scope)?;
                match output {
                    ProjectOutput::Human => crate::commands::project::format::report_human(&report),
                    ProjectOutput::Json => println!(
                        "{}",
                        crate::commands::project::format::report_json(&report)?
                    ),
                }
                return Ok(i32::from(report.machines.iter().any(|m| {
                    !matches!(m.phase, crate::application::project::RecordedPhase::Ready | crate::application::project::RecordedPhase::Stopped)
                        || !m.diagnostics.is_empty()
                        || m.conditions.iter().any(|c| matches!(c,
                            crate::application::project::Condition::Binding(crate::application::project::Binding::Unknown(_) | crate::application::project::Binding::Invalid(_))
                            | crate::application::project::Condition::Runtime(crate::application::project::RuntimePhase::Stopped) if m.phase == crate::application::project::RecordedPhase::Ready
                        ))
                })));
            }
            let current = scope.read()?;
            if current.machines.is_empty() && !json {
                println!("no machines applied");
            }
            let mut code = 0;
            let mut rows = Vec::new();
            for (name, run) in &current.machines {
                let mut provider_state = String::from("unknown");
                match scope.observe(name, run) {
                    Ok(Some(state)) => {
                        provider_state = state.clone();
                        if !json {
                            println!("{name}\t{provider_state}\t{:?}", run.phase);
                        }
                        if run.phase != Phase::Ready || state != "running" {
                            code = 1;
                        }
                    }
                    Ok(None)
                        if matches!(
                            run.phase,
                            Phase::Prepared | Phase::Stopped | Phase::Destroying
                        ) =>
                    {
                        provider_state = "stopped".into();
                        if !json {
                            println!("{name}\tstopped\t{:?}", run.phase);
                        }
                    }
                    Ok(None) => {
                        if !json {
                            println!("{name}\tunknown (no runtime record)\t{:?}", run.phase);
                        }
                        code = 1;
                    }
                    Err(error) => {
                        if !json {
                            println!("{name}\tunknown\t{error:#}");
                        }
                        code = 1;
                    }
                }
                if run.phase != Phase::Ready && run.phase != Phase::Stopped {
                    code = 1;
                }
                let progress = crate::metrics::launch_progress(
                    &run.launch_events,
                    event_time_ms().unwrap_or(0),
                );
                rows.push(serde_json::json!({"machine_id":name,"lifecycle_phase":run.phase,"provider_state":provider_state,"agent_readiness":if run.phase == Phase::Ready {"ready"} else {"not_ready"},"age_ms":progress.age_ms,"last_stage":progress.last_successful_stage,"launch":progress,"binding_verified":provider_state == "running"}));
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({"version":1,"machines":rows})
                    )?
                );
            }
            Ok(code)
        }
        ProjectAction::Exec {
            machine,
            timeout,
            command,
            ..
        } => {
            check_name(&machine)?;
            let _guard = scope.lock()?;
            let current = scope.read()?;
            let run = ready_machine(&scope, &current, &machine)?;
            // The last admitted rules are authoritative until the manifest
            // is applied; changed/un-applied documents cannot grant rights.
            if !run.desired.exec || !desired(&scope)?.get(&machine).is_some_and(|s| s.exec) {
                bail!("exec denied by project policy for '{machine}'");
            }
            let observed = api::observe_project_run_detail(
                &scope.ctx.cfg,
                &machine,
                &scope.owner,
                &run.generation,
                &run.attempt_id,
            )?;
            let Some(observed) = observed else {
                bail!("{machine}: project runtime binding is missing");
            };
            let permission = api::admit_guest_operation(
                u128::from_str_radix(&run.attempt_id, 16).unwrap_or_default(),
                Some(u128::from_str_radix(&run.attempt_id, 16).unwrap_or_default()),
                api::NegotiatedAgent {
                    protocol: if observed.capabilities.peer_v2 { 2 } else { 1 },
                    can_flush: observed.capabilities.flush,
                    can_exec2: observed.capabilities.exec2,
                    can_stats: true,
                },
                api::GuestOperation::Exec,
                run.desired.exec,
            );
            if observed.state != "running" {
                bail!("{machine}: project exec requires a running machine");
            }
            match permission {
                api::GuestPermission::Unsupported => {
                    bail!("{machine}: requires a running v2 exec2 peer");
                }
                api::GuestPermission::UnverifiedAttempt => {
                    bail!("{machine}: attempt binding is unconfirmed");
                }
                api::GuestPermission::PolicyDenied => {
                    bail!("{machine}: exec denied by project policy");
                }
                api::GuestPermission::Allowed => {}
            }
            // Re-read both the project registry and vmcrate's instance marker
            // at the authorization boundary. Name-based status alone does not
            // prove that this attempt still owns the slot.
            let latest = scope.read()?;
            let latest_run = latest
                .machines
                .get(&machine)
                .context("project machine disappeared before exec")?;
            if latest.owner != scope.owner
                || latest_run.attempt_id != run.attempt_id
                || latest_run.generation != run.generation
                || latest_run.phase != Phase::Ready
            {
                bail!("{machine}: project owner/attempt binding changed before exec");
            }
            let instance = fs::read_to_string(
                scope
                    .ctx
                    .state
                    .dir
                    .join("micro")
                    .join(&machine)
                    .join("instance.conf"),
            )
            .with_context(|| format!("{machine}: cannot re-read runtime binding before exec"))?;
            let fields: BTreeMap<_, _> = instance
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect();
            if fields.get("OWNER_RUN_ID") != Some(&scope.owner.as_str())
                || fields.get("ATTEMPT_ID") != Some(&run.attempt_id.as_str())
            {
                bail!("{machine}: runtime owner/attempt binding changed before exec");
            }
            crate::commands::remote::exec_project_named(
                &scope.ctx,
                &machine,
                Some(timeout),
                command,
                &scope.owner,
                &run.attempt_id,
            )
        }
        ProjectAction::Stats { machine, .. } => {
            check_name(&machine)?;
            let current = scope.read()?;
            let sampled_at = event_time_ms();
            let run = current
                .machines
                .get(&machine)
                .context("machine is not admitted in this project")?;
            let (guest, guest_status) = if run.phase != Phase::Ready
                || scope.observe(&machine, run)?.as_deref() != Some("running")
            {
                (
                    serde_json::json!({"status":"not_ready","sample":null}),
                    "not_ready",
                )
            } else {
                match api::vm_project_guest_stats(
                    &scope.ctx.cfg,
                    &machine,
                    &scope.owner,
                    &run.attempt_id,
                ) {
                    Ok(value) => {
                        let status = format!("{:?}", value.status).to_ascii_lowercase();
                        let guest = serde_json::json!({"status":status,"sample":value.sample});
                        (
                            guest,
                            if value.status == crate::metrics::GuestStatsStatus::Ok {
                                "ok"
                            } else {
                                "unavailable"
                            },
                        )
                    }
                    Err(_) => (
                        serde_json::json!({"status":"unreachable","sample":null}),
                        "unreachable",
                    ),
                }
            };
            let output = serde_json::json!({"version":1,"machine_id":machine,"guest":{"sampled_at_ms":sampled_at,"age_ms":sampled_at.map(|_| 0_u64),"status":guest_status,"observation":guest},"host":{"sampled_at_ms":null,"age_ms":null,"status":"unsupported","sample":null}});
            println!("{}", serde_json::to_string_pretty(&output)?);
            Ok(i32::from(guest_status != "ok"))
        }
        ProjectAction::Tui { .. } => unreachable!("routed before opening the project"),
        ProjectAction::Logs { machine, .. } => {
            check_name(&machine)?;
            if !scope.read()?.machines.contains_key(&machine) {
                bail!("machine is not admitted in this project");
            }
            // vmcrate currently owns only this provider/launcher stream. Boot
            // console and guest-agent logs are not exported by the contract.
            // Keep the streams explicit so missing sources cannot be mistaken
            // for an empty successful guest log.
            println!("[provider]");
            let log = crate::logging::read_tail(&scope.ctx.state.log_file(&machine), 32 * 1024)
                .unwrap_or_default();
            let safe = crate::secrets::redact(&log);
            print!(
                "{}",
                safe.chars()
                    .filter(|ch| !ch.is_control() || matches!(ch, '\n' | '\t'))
                    .collect::<String>()
            );
            println!("\n[boot] unavailable\n[agent] unavailable");
            Ok(0)
        }
        ProjectAction::Validate { .. } => unreachable!("handled by the project command"),
    }
}

fn query_project_report(
    scope: &ProjectScope,
) -> Result<crate::application::project::ProjectReport> {
    use crate::application::project::{ProbeBudget, ProjectQueries, ProjectScopeKey};
    let key = ProjectScopeKey(scope.manifest.clone());
    let budget = ProbeBudget {
        deadline: Instant::now() + Duration::from_secs(2),
    };
    scope
        .project_report(&key, budget)
        .map_err(|diagnostic| anyhow::anyhow!("{}: {}", diagnostic.code, diagnostic.message))
}

fn legacy_plan_json(
    scope: &ProjectScope,
    actions: &[(String, Action)],
) -> Result<serde_json::Value> {
    let rows: Vec<_> = actions.iter().map(|(name, action)| serde_json::json!({"machine_id":name,"action":action.label(),"blockers":[]})).collect();
    let fingerprint = format!("sha256:{:x}", Sha256::digest(fs::read(&scope.manifest)?));
    Ok(serde_json::json!({"project":scope.manifest,"machines":rows,"fingerprint":fingerprint}))
}

fn ready_machine<'a>(
    scope: &ProjectScope,
    current: &'a ProjectState,
    name: &str,
) -> Result<&'a MachineRun> {
    let run = current
        .machines
        .get(name)
        .context("machine is not admitted in this project")?;
    if run.phase != Phase::Ready || scope.observe(name, run)?.as_deref() != Some("running") {
        bail!("{name}: admitted guest is not ready");
    }
    Ok(run)
}

/// A viewport limits provider work, not the registry rows available for navigation.
pub(in crate::commands) struct TuiViewport {
    pub(in crate::commands) selected: Option<crate::application::project::MachineKey>,
    pub(in crate::commands) offset: usize,
    pub(in crate::commands) rows: usize,
}

/// Diagnostic used only by the terminal view; these rows have not been probed.
pub(in crate::commands) const TUI_PROBE_QUEUED: &str = "runtime_observation_queued";

const TUI_STATE_LIMIT: u64 = 2 * 1024 * 1024;
const TUI_PROBE_LIMIT: usize = 64;

fn read_tui_registry(scope: &ProjectScope) -> Result<ProjectState> {
    let path = scope.ctx.state.dir.join("project.json");
    let bytes = (|| -> std::io::Result<Vec<u8>> {
        // Do not wait for a named pipe or follow a link when opening the registry.
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "project registry is not a regular file",
            ));
        }
        let file = options.open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "project registry is not a regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.take(TUI_STATE_LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > TUI_STATE_LIMIT {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "project registry exceeds the TUI read limit (2 MiB)",
            ));
        }
        Ok(bytes)
    })();
    scope.decode_state(bytes)
}

/// Open a scoped reader without creating state or taking a lifecycle lock.
/// Emit a registry-only preview before starting any provider commands.
pub(in crate::commands) fn tui_report(
    parent: &Ctx,
    manifest: &Path,
    budget: crate::application::project::ProbeBudget,
    viewport: TuiViewport,
    preview: impl FnOnce(crate::application::project::ProjectReport),
    cancelled: impl Fn() -> bool,
) -> Result<crate::application::project::ProjectReport> {
    use crate::application::project::{
        Diagnostic, Freshness, MachineKey, ProjectReport, ProjectScopeKey,
    };
    let scope = ProjectScope::open(parent, manifest)?;
    crate::project::load(&scope.manifest).map_err(|error| match error {
        crate::project::LoadError::Io(error) => anyhow::Error::from(error),
        crate::project::LoadError::Parse(_) | crate::project::LoadError::Invalid(_) => {
            anyhow::anyhow!("invalid project manifest")
        }
    })?;
    let state = read_tui_registry(&scope)?;
    let scope_key = ProjectScopeKey(scope.manifest.clone());
    let registry = state.machines.into_iter().collect::<Vec<_>>();
    let now = std::time::SystemTime::now();
    let mut report = ProjectReport {
        scope: scope_key.clone(),
        machines: registry
            .iter()
            .map(|(name, run)| {
                project_machine_report(
                    MachineKey {
                        scope: scope_key.clone(),
                        machine: name.clone(),
                    },
                    run,
                    Err(Diagnostic {
                        code: TUI_PROBE_QUEUED,
                        message: "runtime has not been probed for this viewport".into(),
                    }),
                    now,
                    "project_registry",
                )
            })
            .collect(),
        freshness: Freshness {
            observed_at: now,
            source: "project_registry",
        },
    };
    preview(report.clone());
    let selected = viewport
        .selected
        .filter(|key| key.scope == scope_key)
        .and_then(|key| {
            registry
                .binary_search_by(|(name, _)| name.cmp(&key.machine))
                .ok()
        });
    let offset = viewport
        .offset
        .min(registry.len().saturating_sub(viewport.rows));
    let end = offset.saturating_add(viewport.rows).min(registry.len());
    let candidates = selected
        .into_iter()
        .chain((offset..end).filter(|index| Some(*index) != selected));
    for index in candidates.take(TUI_PROBE_LIMIT) {
        if cancelled() || budget.remaining().is_zero() {
            break;
        }
        let (name, run) = &registry[index];
        let key = MachineKey {
            scope: scope_key.clone(),
            machine: name.clone(),
        };
        let observation =
            scope
                .observation
                .observe(&scope_key, &key, &run.generation, &run.attempt_id, budget);
        let observed_at = std::time::SystemTime::now();
        report.machines[index] = project_machine_report(
            key,
            run,
            observation,
            observed_at,
            "project_registry_and_provider",
        );
        report.freshness = Freshness {
            observed_at,
            source: "project_registry_and_provider",
        };
    }
    Ok(report)
}

#[cfg(test)]
mod readiness_deadline_tests {
    use super::*;
    use std::cell::Cell;

    fn pending_run() -> MachineRun {
        MachineRun {
            desired: DesiredMachine {
                image: "/synthetic-image".to_owned(),
                digest: format!("sha256:{}", "a".repeat(64)),
                cpu: 1,
                memory: 512,
                exec: false,
            },
            generation: "a".repeat(32),
            attempt_id: "b".repeat(32),
            disk_id: None,
            operation: Some("create".into()),
            phase: Phase::Starting,
            launch_events: crate::metrics::LaunchEvents {
                provider_started_ms: Some(99),
                ..Default::default()
            },
        }
    }

    #[test]
    fn successful_create_records_ready_after_disk_proof_with_distinct_ticks() {
        let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "project-create-proof");
        let disk_path = fixture.join("disk.json");
        let disk_id = "c".repeat(32);
        fs::write(
            &disk_path,
            serde_json::json!({"disk_id": disk_id}).to_string(),
        )
        .unwrap();
        let mut run = pending_run();
        let tick = Cell::new(99);
        complete_start_after_agent(
            &mut run,
            || {
                assert_eq!(tick.get(), 99, "no timestamp before local proof");
                read_created_disk_id(&disk_path, "worker").map(Some)
            },
            || {
                tick.set(tick.get() + 1);
                Some(tick.get())
            },
        )
        .unwrap();
        assert_eq!(run.phase, Phase::Ready);
        assert_eq!(run.disk_id, Some(disk_id));
        assert_eq!(run.launch_events.disk_attached_ms, Some(100));
        assert_eq!(run.launch_events.agent_negotiated_ms, Some(101));
        assert_eq!(run.launch_events.ready_ms, Some(101));
        let progress = crate::metrics::launch_progress(&run.launch_events, 110);
        assert_eq!(
            progress.last_successful_stage,
            Some(crate::metrics::LaunchStage::Ready)
        );
        assert_eq!(progress.age_ms, Some(9));
    }

    #[test]
    fn missing_or_invalid_created_disk_does_not_record_ready_or_change_starting() {
        let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "project-create-proof");
        let disk_path = fixture.join("disk.json");
        let mut run = pending_run();
        let initial = serde_json::to_vec(&run).unwrap();
        for input in [None, Some("{"), Some("{\"disk_id\":null}")] {
            if let Some(input) = input {
                fs::write(&disk_path, input).unwrap();
            }
            let result = complete_start_after_agent(
                &mut run,
                || read_created_disk_id(&disk_path, "worker").map(Some),
                || panic!("disk failure must not sample any success timestamp"),
            );
            assert!(result.is_err());
            assert_eq!(serde_json::to_vec(&run).unwrap(), initial);
        }
    }

    #[test]
    fn successful_resume_keeps_existing_disk_proof_and_timestamp() {
        let mut run = pending_run();
        let disk_id = "c".repeat(32);
        run.disk_id = Some(disk_id.clone());
        run.launch_events.disk_attached_ms = Some(98);
        run.operation = Some("resume".into());
        complete_start_after_agent(&mut run, || Ok(None), || Some(102)).unwrap();
        assert_eq!(run.disk_id, Some(disk_id));
        assert_eq!(run.launch_events.disk_attached_ms, Some(98));
        assert_eq!(run.launch_events.agent_negotiated_ms, Some(102));
        assert_eq!(run.launch_events.ready_ms, Some(102));
    }

    #[test]
    fn exact_pending_observations_do_not_extend_the_original_deadline() {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(600);
        let clock = Cell::new(start);
        let mut probes = 0;
        let mut sleeps = Vec::new();
        let outcome = wait_for_starting_guest(
            "worker",
            false,
            deadline,
            |shared_deadline| {
                assert_eq!(shared_deadline, deadline);
                assert!(clock.get() < deadline);
                probes += 1;
                Ok(api::ProjectStartObservation::PendingSpawn)
            },
            || clock.get(),
            |pause| {
                sleeps.push(pause);
                clock.set(clock.get() + pause);
            },
        );
        assert!(
            outcome
                .unwrap_err()
                .to_string()
                .contains("did not hand off")
        );
        assert_eq!(probes, 3);
        assert_eq!(sleeps, [250, 250, 100].map(Duration::from_millis));
        assert_eq!(clock.get(), deadline);
    }
}
