//! The UTM project lifecycle over the registered stopped import: manifest
//! admission, planning, the approved launch, the checked shutdown, the
//! deletion admission, and the guest-channel refusals.
//!
//! The prepared/commit split and owner-bound journal distinguish a
//! refusal before dispatch from a possibly dispatched effect. Post-send
//! errors preserve the receipt and never authorize a second dispatch. The launch, the stop and the delete address only
//! the exact registered package of the bound receipt — never a name — and
//! each accepts a transition only from the independent owned readback.

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use super::Action;
use super::{DesiredMachine, MachineRun, Phase, ProjectScope, ProjectState};
use crate::application::exit::{self, Failure};
use crate::project::MachineSpec;
use anyhow::{Context as _, Result, bail};
use std::collections::BTreeMap;
use std::path::Path;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use crate::backends::utm::ControlProgress;
/// The backend flow module: the prepared/commit actions and the reviewed
/// native runtime (`utmctl` behind the application admission).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use crate::backends::utm::lifecycle as flow;

/// Read-only admission of one UTM manifest machine into the project's
/// desired set. The defaults and bounds mirror `prepare`, and the image
/// spelling is resolved exactly as `prepare` resolves it (canonical scope
/// parent plus the manifest's relative spelling) so the admitted desired
/// record equals the registered one for the same manifest. The bundle's
/// existence is prepare's admission, never apply's: after an import the
/// registered package, not the source directory, is the launch object.
pub(super) fn decide(root: &Path, spec: &MachineSpec) -> Result<DesiredMachine> {
    crate::backends::utm::check_spec(spec)?;
    let requested = spec
        .image
        .as_deref()
        .context("UTM boot input is not specified")?;
    let image = root
        .join(requested)
        .to_str()
        .filter(|path| !path.contains(['\r', '\n']))
        .context("unsupported local image path")?
        .to_owned();
    let cpu = spec.cpu.unwrap_or(2);
    let memory = spec.memory_mib.unwrap_or(512);
    if !(1..=8).contains(&cpu) || !(128..=4096).contains(&memory) {
        bail!(
            "{}: UTM resource limits are 1-8 vCPUs and 128-4096 MiB",
            spec.name
        );
    }
    Ok(DesiredMachine {
        image,
        digest: spec
            .image_digest
            .clone()
            .context("UTM boot digest is not specified")?,
        cpu,
        memory,
        exec: false,
        network: false,
        backend: "utm".into(),
    })
}

/// A UTM project whose registry is empty has nothing to apply: refuse with
/// the prepare guidance before the project lock is taken, so the refusal
/// creates no project state. The planner repeats the check admitted under
/// the lock.
pub(super) fn refuse_unregistered_apply(
    scope: &ProjectScope,
    desired: &BTreeMap<String, DesiredMachine>,
) -> Result<()> {
    if !desired.values().any(|machine| machine.backend == "utm")
        || !scope.read()?.machines.is_empty()
    {
        return Ok(());
    }
    exit::fail(
        Failure::Unsupported,
        crate::backends::utm::UNREGISTERED.to_owned(),
    )
}

/// The typed guest-channel refusal: this profile has no authenticated
/// channel and the guest agent is not installed — a refusal, never a crash.
pub(super) fn guest_refusal(name: &str) -> anyhow::Error {
    exit::error(
        Failure::Unsupported,
        format!("{name}: {}", crate::backends::utm::GUEST_BLOCKED),
    )
}

/// The pure planner mapping from the recorded phase and the owned readback.
/// Observation failures never reach it, so every arm here is a decision,
/// not a guess. Its consumer is the macOS flow, so it is compiled there.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn plan_action(
    name: &str,
    phase: Phase,
    progress: ControlProgress,
    observed: Option<&str>,
) -> Result<Action> {
    match (phase, progress, observed) {
        (
            Phase::Stopped | Phase::Starting,
            ControlProgress::Idle | ControlProgress::StopConfirmed | ControlProgress::StartPrepared,
            Some("utm_provider_stopped"),
        ) => Ok(Action::Start),
        (
            Phase::ProviderStarted | Phase::Starting,
            ControlProgress::StartConfirmed | ControlProgress::StartMayHaveDispatched,
            Some("utm_provider_started"),
        ) => Ok(Action::Keep),
        _ => bail!(
            "{name} has unconfirmed UTM state ({phase:?}, {progress:?}, {observed:?}); inspect project status; no launch is attempted"
        ),
    }
}

/// Whether the owned readback requires a provider stop to be spent. The
/// owned readback confirming the exact package stopped is itself the stop
/// proof, so a live phase with a stopped readback only completes the
/// record; a started or transitioning readback needs the checked stop.
pub(super) fn stop_required(name: &str, phase: Phase, observed: Option<&str>) -> Result<bool> {
    match (phase, observed) {
        (
            Phase::Stopped | Phase::ProviderStarted | Phase::Starting | Phase::Stopping,
            Some("utm_provider_stopped"),
        ) => Ok(false),
        (
            Phase::ProviderStarted | Phase::Starting | Phase::Stopping,
            Some("utm_provider_started" | "utm_provider_transition"),
        ) => Ok(true),
        _ => bail!(
            "{name}: cannot safely confirm the UTM runtime binding; retained package and state"
        ),
    }
}

/// The typed refusal of `stop --force` on a UTM machine whose stop
/// dispatch would be spent: there is no kill and no default stop
/// method, and no guest-flush step to skip — the checked stop is the
/// only shutdown this profile has.
fn stop_force_refusal(name: &str) -> anyhow::Error {
    exit::error(
        Failure::Unsupported,
        format!(
            "{name}: a UTM project shutdown never uses force; the checked stop dispatches once and verifies the stopped readback or refuses"
        ),
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod flow_impl {
    use super::super::{changed_machine_spec, event_time_ms, machine_mut};
    use super::{
        Action, ControlProgress, DesiredMachine, MachineRun, Phase, ProjectScope, ProjectState,
        flow, plan_action, stop_force_refusal,
    };
    use std::time::Duration;

    const LAUNCH_CONFIRM: Duration = Duration::from_secs(60);
    const STOP_CONFIRM: Duration = Duration::from_secs(30);
    const DELETE_CONFIRM: Duration = Duration::from_secs(20);
    const OBSERVE: Duration = Duration::from_secs(5);
    use crate::application::exit::{self, Failure, FailureContext as _};
    use anyhow::{Result, bail};
    use std::time::Instant;

    /// The receipt this run owns, bound to the exact scope, machine,
    /// generation, attempt and retained reservation. A pending reservation
    /// is a typed refusal before any observation: it must not be retried or
    /// mutated.
    fn bound_receipt(
        scope: &ProjectScope,
        name: &str,
        run: &MachineRun,
    ) -> Result<crate::backends::utm::OwnedImport> {
        let receipt = run.utm_import.clone().ok_or_else(|| {
            exit::error(
                Failure::Unsupported,
                format!(
                    "{name}: no confirmed UTM import receipt is bound to this run; the reservation is pending and must not be retried, stopped or deleted; leave it untouched"
                ),
            )
        })?;
        receipt.check_binding(
            &scope.owner,
            name,
            &run.generation,
            &run.attempt_id,
            run.operation.as_deref(),
        )?;
        receipt.check_desired_digest(&run.desired.digest)?;
        if phase_for(receipt.progress()) != run.phase {
            return exit::fail(
                Failure::Uncertain,
                format!(
                    "{name}: UTM control journal and phase disagree; retained without provider effects"
                ),
            );
        }
        Ok(receipt)
    }

    const fn phase_for(progress: ControlProgress) -> Phase {
        match progress {
            ControlProgress::Idle | ControlProgress::StopConfirmed => Phase::Stopped,
            ControlProgress::StartPrepared | ControlProgress::StartMayHaveDispatched => {
                Phase::Starting
            }
            ControlProgress::StartConfirmed => Phase::ProviderStarted,
            ControlProgress::StopPrepared | ControlProgress::StopMayHaveDispatched => {
                Phase::Stopping
            }
            ControlProgress::DeletePrepared
            | ControlProgress::DeleteMayHaveDispatched
            | ControlProgress::DeleteConfirmed => Phase::Destroying,
        }
    }

    /// One atomic owner-bound update under the project operation lock:
    /// there is no separate phase write that can survive without its proof.
    fn record(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
        progress: ControlProgress,
    ) -> Result<()> {
        let run = machine_mut(current, name)?;
        let receipt = run.utm_import.as_mut().ok_or_else(|| {
            exit::error(
                Failure::Uncertain,
                "cannot persist UTM control without its import receipt",
            )
        })?;
        receipt.set_progress(progress);
        run.phase = phase_for(progress);
        if progress == ControlProgress::StartPrepared {
            run.launch_events = crate::metrics::LaunchEvents::default();
        }
        if progress == ControlProgress::StartConfirmed {
            run.launch_events.provider_started_ms = event_time_ms();
            run.launch_events.ready_ms = None;
        }
        scope.save(current)
    }

    fn dispatch_error(
        current: &ProjectState,
        name: &str,
        possibly_sent: ControlProgress,
    ) -> Failure {
        if current.machines[name]
            .utm_import
            .as_ref()
            .is_some_and(|receipt| receipt.progress() == possibly_sent)
        {
            Failure::Uncertain
        } else {
            Failure::Unsupported
        }
    }

    /// The exact owned provider readback for a bound run: the receipt's
    /// UUID, package, backend and state, never guest readiness.
    pub(in crate::commands::project::lifecycle) fn observe_run(
        scope: &ProjectScope,
        name: &str,
        run: &MachineRun,
    ) -> Result<Option<String>> {
        let receipt = bound_receipt(scope, name, run)?;
        let observed = receipt.observe(OBSERVE).kind_with(Failure::Uncertain, || {
            format!("{name}: UTM observation was not confirmed")
        })?;
        Ok(Some(observed.to_owned()))
    }

    /// Read-only status under the shared report deadline. Use the same
    /// receipt, digest and journal-phase check as lifecycle observations.
    pub(in crate::commands::project::lifecycle) fn observe_run_until(
        scope: &ProjectScope,
        name: &str,
        run: &MachineRun,
        deadline: Instant,
    ) -> Result<&'static str> {
        let receipt = bound_receipt(scope, name, run)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("UTM observation deadline elapsed before provider readback");
        }
        receipt.observe(remaining)
    }

    /// The registered-package identity a dashboard destroy ticket pins: the
    /// run's bound receipt re-proved against the live package (canonical
    /// path, owned directory identity, byte-pinned configuration) — the
    /// same identity guard the CLI destroy admission runs before its
    /// dispatch.
    pub(in crate::commands::project::lifecycle) fn registered_package_identity(
        scope: &ProjectScope,
        name: &str,
        run: &MachineRun,
    ) -> Result<crate::backends::utm::PackageIdentity> {
        let receipt = bound_receipt(scope, name, run)?;
        if matches!(
            receipt.progress(),
            ControlProgress::DeleteMayHaveDispatched | ControlProgress::DeleteConfirmed
        ) {
            flow::reconcile_delete(&receipt, &mut flow::Native, Instant::now() + DELETE_CONFIRM)
                .kind_with(Failure::Uncertain, || {
                    format!("{name}: prior UTM deletion is not independently confirmed")
                })?;
            return Ok(receipt.identity());
        }
        crate::backends::utm::prove_package_identity(&receipt)
    }

    /// Filesystem-only plan for a prepared import. This is a proposed
    /// action, not a provider observation or a launch authorization.
    pub(in crate::commands::project::lifecycle) fn static_plan_arm(
        scope: &ProjectScope,
        name: &str,
        run: &MachineRun,
        spec: &DesiredMachine,
    ) -> Result<&'static str> {
        if !run.is_utm() || &run.desired != spec {
            return Err(changed_machine_spec(name, run));
        }
        let receipt = bound_receipt(scope, name, run)?;
        // Once deletion may have been spent, local absence cannot prove
        // completion. The checked Destroy route alone can reconcile it.
        if !matches!(
            receipt.progress(),
            ControlProgress::DeleteMayHaveDispatched | ControlProgress::DeleteConfirmed
        ) {
            crate::backends::utm::prove_package_identity(&receipt)
                .kind_with(Failure::Uncertain, || {
                    format!("{name}: UTM registered package no longer matches the receipt")
                })?;
        }
        match run.phase {
            Phase::Stopped => Ok("start"),
            Phase::Starting | Phase::ProviderStarted | Phase::Stopping => Ok("verify"),
            Phase::Destroying => Ok("finish-destroy"),
            _ => exit::fail(
                Failure::Uncertain,
                format!("{name}: UTM record is not a confirmed registered import"),
            ),
        }
    }

    /// The plan arm for one registered UTM machine: the desired record must
    /// still match the manifest, and the action follows the owned readback.
    pub(in crate::commands::project::lifecycle) fn plan_arm(
        scope: &ProjectScope,
        name: &str,
        run: &MachineRun,
        spec: &DesiredMachine,
    ) -> Result<Action> {
        let mut previous = run.desired.clone();
        previous.exec = spec.exec;
        if &previous != spec {
            return Err(changed_machine_spec(name, run));
        }
        let receipt = bound_receipt(scope, name, run)?;
        let observed = observe_run(scope, name, run)?;
        plan_action(name, run.phase, receipt.progress(), observed.as_deref())
    }

    /// The dashboard apply proof: re-verify the owned readback behind the
    /// row label, exactly like the Tart proof, so a stale preview cannot
    /// confirm through displayed text.
    pub(in crate::commands::project::lifecycle) fn fence_label(
        scope: &ProjectScope,
        name: &str,
        run: &MachineRun,
        action: Action,
    ) -> Result<&'static str> {
        let receipt = bound_receipt(scope, name, run)?;
        let observed = observe_run(scope, name, run)?;
        if plan_action(name, run.phase, receipt.progress(), observed.as_deref())? != action {
            bail!("{name}: the dashboard UTM apply proof changed; inspect project status");
        }
        match action {
            Action::Start => Ok("start"),
            Action::Keep if receipt.progress() == ControlProgress::StartMayHaveDispatched => {
                Ok("record-provider-started")
            }
            Action::Keep => Ok("unchanged"),
            _ => exit::fail(
                Failure::Unsupported,
                format!("{name}: no UTM dashboard proof"),
            ),
        }
    }

    /// An exact started provider is not an authenticated ready guest. A
    /// prior possibly dispatched start is reconciled, never sent again.
    pub(in crate::commands::project::lifecycle) fn apply_one(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
        action: Action,
        _spec: &DesiredMachine,
    ) -> Result<&'static str> {
        apply_with(scope, current, name, action, &mut flow::Native)
    }

    fn apply_with(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
        action: Action,
        runtime: &mut impl flow::Runtime,
    ) -> Result<&'static str> {
        let receipt = bound_receipt(scope, name, &current.machines[name])?;
        let deadline = Instant::now() + LAUNCH_CONFIRM;
        match (action, receipt.progress()) {
            (Action::Keep, ControlProgress::StartMayHaveDispatched) => {
                flow::reconcile_launch(&receipt, runtime, deadline)
                    .kind_with(Failure::Uncertain, || {
                        format!("{name}: prior UTM start remains unconfirmed")
                    })?;
                record(scope, current, name, ControlProgress::StartConfirmed)
                    .kind_with(Failure::Uncertain, || {
                        format!("{name}: could not persist provider-started proof")
                    })?;
                Ok("recorded-provider-started")
            }
            (Action::Keep, ControlProgress::StartConfirmed) => {
                if runtime.observe(&receipt, OBSERVE)? != "utm_provider_started" {
                    bail!("{name}: the exact registered UTM machine is not confirmed started");
                }
                Ok(action.label())
            }
            (
                Action::Start,
                ControlProgress::Idle
                | ControlProgress::StopConfirmed
                | ControlProgress::StartPrepared,
            ) => start(scope, current, name, runtime, &receipt),
            _ => exit::fail(
                Failure::Uncertain,
                format!(
                    "{name}: this UTM action lacks a proven transition; nothing was dispatched"
                ),
            ),
        }
    }

    fn start(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
        runtime: &mut impl flow::Runtime,
        receipt: &crate::backends::utm::OwnedImport,
    ) -> Result<&'static str> {
        let deadline = Instant::now() + LAUNCH_CONFIRM;
        let prepared = flow::prepare_launch(receipt, runtime, deadline)
            .kind_with(Failure::Unsupported, || {
                format!("{name}: UTM launch was not admitted; nothing was dispatched")
            })?;
        record(scope, current, name, ControlProgress::StartPrepared)?;
        let result = flow::commit_launch(
            &prepared,
            receipt,
            runtime,
            || {
                record(
                    scope,
                    current,
                    name,
                    ControlProgress::StartMayHaveDispatched,
                )
            },
            std::thread::sleep,
        );
        result.kind_with(
            dispatch_error(current, name, ControlProgress::StartMayHaveDispatched),
            || format!("{name}: UTM launch was not confirmed"),
        )?;
        record(scope, current, name, ControlProgress::StartConfirmed)
            .kind_with(Failure::Uncertain, || {
                format!("{name}: could not persist provider-started proof")
            })?;
        Ok("started")
    }

    /// Spend one checked stop or finish one that may already have been sent.
    pub(in crate::commands::project::lifecycle) fn stop_one(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
        stop_runtime: bool,
        force: bool,
    ) -> Result<()> {
        if force && stop_runtime {
            return Err(stop_force_refusal(name));
        }
        if !stop_runtime && current.machines[name].phase == Phase::Stopped {
            return Ok(());
        }
        let receipt = bound_receipt(scope, name, &current.machines[name])?;
        stop_with(
            scope,
            current,
            name,
            stop_runtime,
            &receipt,
            &mut flow::Native,
        )
    }

    #[allow(clippy::too_many_arguments)] // Explicit project transition inputs, no partial context.
    fn stop_with(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
        stop_runtime: bool,
        receipt: &crate::backends::utm::OwnedImport,
        runtime: &mut impl flow::Runtime,
    ) -> Result<()> {
        if receipt.progress() == ControlProgress::StartMayHaveDispatched {
            return exit::fail(
                Failure::Uncertain,
                format!("{name}: reconcile the possibly dispatched start before stop"),
            );
        }
        if !stop_runtime || receipt.progress() == ControlProgress::StopMayHaveDispatched {
            if runtime
                .observe(receipt, OBSERVE)
                .kind_with(Failure::Uncertain, || {
                    format!("{name}: owned UTM stop readback is unavailable")
                })?
                != "utm_provider_stopped"
            {
                return exit::fail(
                    Failure::Uncertain,
                    format!(
                        "{name}: the prior stop lacks owned stopped readback; no stop was dispatched"
                    ),
                );
            }
        } else {
            dispatch_stop(scope, current, name, receipt, runtime)?;
        }
        record(scope, current, name, ControlProgress::StopConfirmed)
            .kind_with(Failure::Uncertain, || {
                format!("{name}: could not persist confirmed UTM stop")
            })
    }

    fn dispatch_stop(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
        receipt: &crate::backends::utm::OwnedImport,
        runtime: &mut impl flow::Runtime,
    ) -> Result<()> {
        if !matches!(
            receipt.progress(),
            ControlProgress::StartConfirmed | ControlProgress::StopPrepared
        ) {
            return exit::fail(
                Failure::Uncertain,
                format!(
                    "{name}: stop has no bound provider-started operation; no stop was dispatched"
                ),
            );
        }
        let prepared = flow::prepare_stop(receipt, runtime, Instant::now() + STOP_CONFIRM)
            .kind_with(Failure::Unsupported, || {
                format!("{name}: checked UTM stop was not admitted; nothing was dispatched")
            })?;
        record(scope, current, name, ControlProgress::StopPrepared)?;
        let result = flow::commit_stop(
            &prepared,
            receipt,
            runtime,
            || record(scope, current, name, ControlProgress::StopMayHaveDispatched),
            std::thread::sleep,
        );
        result.kind_with(
            dispatch_error(current, name, ControlProgress::StopMayHaveDispatched),
            || format!("{name}: checked UTM stop was not confirmed"),
        )?;
        Ok(())
    }

    /// Initial destroy requires exact stopped. Recovery requires both
    /// registry and package absence, not a status error on the old path.
    pub(in crate::commands::project::lifecycle) fn confirm_stopped(
        scope: &ProjectScope,
        name: &str,
        run: &MachineRun,
    ) -> Result<bool> {
        let receipt = bound_receipt(scope, name, run)?;
        match receipt.progress() {
            ControlProgress::DeleteMayHaveDispatched | ControlProgress::DeleteConfirmed => {
                flow::reconcile_delete(
                    &receipt,
                    &mut flow::Native,
                    Instant::now() + DELETE_CONFIRM,
                )
                .kind_with(Failure::Uncertain, || {
                    format!("{name}: prior UTM deletion is not independently confirmed")
                })?;
                Ok(true)
            }
            ControlProgress::Idle
            | ControlProgress::StopConfirmed
            | ControlProgress::DeletePrepared => {
                Ok(observe_run(scope, name, run)?.as_deref() == Some("utm_provider_stopped"))
            }
            _ => Ok(false),
        }
    }

    pub(in crate::commands::project::lifecycle) fn destroy_one(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
    ) -> Result<()> {
        destroy_with(scope, current, name, &mut flow::Native)
    }

    fn destroy_with(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
        runtime: &mut impl flow::Runtime,
    ) -> Result<()> {
        let receipt = bound_receipt(scope, name, &current.machines[name])?;
        let deadline = Instant::now() + DELETE_CONFIRM;
        match receipt.progress() {
            ControlProgress::DeleteMayHaveDispatched | ControlProgress::DeleteConfirmed => {
                flow::reconcile_delete(&receipt, runtime, deadline)
                    .kind_with(Failure::Uncertain, || {
                        format!("{name}: prior UTM deletion is not independently confirmed")
                    })?;
            }
            ControlProgress::Idle
            | ControlProgress::StopConfirmed
            | ControlProgress::DeletePrepared => {
                dispatch_delete(scope, current, name, &receipt, runtime, deadline)?;
            }
            _ => {
                return exit::fail(
                    Failure::Uncertain,
                    format!("{name}: UTM destroy lacks a stopped or previously dispatched record"),
                );
            }
        }
        record(scope, current, name, ControlProgress::DeleteConfirmed)
            .kind_with(Failure::Uncertain, || {
                format!("{name}: could not persist UTM deletion proof")
            })?;
        let confirmed = bound_receipt(scope, name, &current.machines[name])?;
        crate::backends::utm::retire_confirmed_staging(&scope.ctx.state.dir, &confirmed)
            .kind_with(Failure::Uncertain, || {
                format!("{name}: UTM deletion was confirmed but private staging was not retired")
            })?;
        current.machines.remove(name);
        scope.save(current).kind_with(Failure::Uncertain, || {
            format!("{name}: could not retire confirmed UTM project record")
        })
    }

    #[allow(clippy::too_many_arguments)] // Explicit operation scope, proof and deadline.
    fn dispatch_delete(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
        receipt: &crate::backends::utm::OwnedImport,
        runtime: &mut impl flow::Runtime,
        deadline: Instant,
    ) -> Result<()> {
        let prepared = flow::prepare_delete(receipt, runtime, deadline)
            .kind_with(Failure::Unsupported, || {
                format!("{name}: UTM deletion admission is unavailable; nothing was dispatched")
            })?;
        record(scope, current, name, ControlProgress::DeletePrepared)?;
        let result = flow::commit_delete(prepared, receipt, runtime, || {
            record(
                scope,
                current,
                name,
                ControlProgress::DeleteMayHaveDispatched,
            )
        });
        result.kind_with(
            dispatch_error(current, name, ControlProgress::DeleteMayHaveDispatched),
            || format!("{name}: UTM deletion was not independently confirmed"),
        )
    }

    #[cfg(test)]
    mod tests {
        use super::{ControlProgress, Phase, bound_receipt, phase_for, record};
        use crate::commands::project::lifecycle::utm_stop_tests::utm_stop_fixture;

        #[test]
        fn the_durable_phase_tracks_the_receipt_and_never_claims_guest_readiness() {
            let (_fixture, scope, mut current) = utm_stop_fixture(Phase::Stopped);
            let run = current.machines.get_mut("demo").unwrap();
            let identity = |inode: u64| serde_json::json!({"device": 1_u64, "inode": inode});
            let member = |inode: u64| {
                serde_json::json!({"identity": identity(inode), "size": 1,
            "modified_s": 0, "modified_ns": 0, "changed_s": 0, "changed_ns": 0})
            };

            run.utm_import = Some(
                serde_json::from_value(serde_json::json!({
                    "schema": 2,
                    "owner": scope.owner,
                    "machine": "demo",
                    "generation": run.generation,
                    "attempt": run.attempt_id,
                    "reservation": run.operation,
                    "uuid": "16E71E6A-33FE-4EFA-A603-882EC3E3D869",
                    "package": "/private/unused.utm",
                    "package_device": 1,
                    "package_inode": 2,
                    "config_sha256": "a".repeat(64),
                    "boot_digest": run.desired.digest,
                    "documents": {"device": 1, "inode": 3},
                    "staging": {
                    "bundle": identity(11), "data": identity(12),
                    "config": member(13), "kernel": member(14), "initramfs": member(15)
                },
                }))
                .unwrap(),
            );
            for progress in [
                ControlProgress::StartPrepared,
                ControlProgress::StartMayHaveDispatched,
                ControlProgress::StartConfirmed,
                ControlProgress::StopPrepared,
                ControlProgress::StopMayHaveDispatched,
                ControlProgress::StopConfirmed,
                ControlProgress::DeletePrepared,
                ControlProgress::DeleteMayHaveDispatched,
                ControlProgress::DeleteConfirmed,
            ] {
                record(&scope, &mut current, "demo", progress).unwrap();
                let stored = scope.read().unwrap();
                let run = &stored.machines["demo"];
                assert_eq!(
                    bound_receipt(&scope, "demo", run).unwrap().progress(),
                    progress
                );
                assert_eq!(run.phase, phase_for(progress));
                assert!(run.launch_events.ready_ms.is_none());
            }
            current.machines.get_mut("demo").unwrap().phase = Phase::Stopped;
            assert!(bound_receipt(&scope, "demo", &current.machines["demo"]).is_err());
        }
    }
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
mod flow_impl {
    use super::{MachineRun, ProjectScope, ProjectState};
    use crate::application::exit::{self, Failure};
    use anyhow::Result;

    const PLATFORM: &str = "the UTM project lifecycle requires a macOS/arm64 host";

    pub(in crate::commands::project::lifecycle) fn observe_run(
        _scope: &ProjectScope,
        _name: &str,
        _run: &MachineRun,
    ) -> Result<Option<String>> {
        exit::fail(Failure::Unsupported, PLATFORM)
    }

    pub(in crate::commands::project::lifecycle) fn observe_run_until(
        _scope: &ProjectScope,
        _name: &str,
        _run: &MachineRun,
        _deadline: std::time::Instant,
    ) -> Result<&'static str> {
        exit::fail(Failure::Unsupported, PLATFORM)
    }

    pub(in crate::commands::project::lifecycle) fn registered_package_identity(
        _scope: &ProjectScope,
        name: &str,
        _run: &MachineRun,
    ) -> Result<crate::backends::utm::PackageIdentity> {
        exit::fail(Failure::Unsupported, format!("{name}: {PLATFORM}"))
    }

    pub(in crate::commands::project::lifecycle) fn static_plan_arm(
        _scope: &ProjectScope,
        name: &str,
        _run: &MachineRun,
        _spec: &super::DesiredMachine,
    ) -> Result<&'static str> {
        exit::fail(Failure::Unsupported, format!("{name}: {PLATFORM}"))
    }

    pub(in crate::commands::project::lifecycle) fn plan_arm(
        _scope: &ProjectScope,
        name: &str,
        _run: &MachineRun,
        _spec: &super::DesiredMachine,
    ) -> Result<super::super::Action> {
        exit::fail(Failure::Unsupported, format!("{name}: {PLATFORM}"))
    }

    pub(in crate::commands::project::lifecycle) fn fence_label(
        _scope: &ProjectScope,
        name: &str,
        _run: &MachineRun,
        _action: super::super::Action,
    ) -> Result<&'static str> {
        exit::fail(Failure::Unsupported, format!("{name}: {PLATFORM}"))
    }

    pub(in crate::commands::project::lifecycle) fn apply_one(
        _scope: &ProjectScope,
        _current: &mut ProjectState,
        name: &str,
        _action: super::super::Action,
        _spec: &super::DesiredMachine,
    ) -> Result<&'static str> {
        exit::fail(Failure::Unsupported, format!("{name}: {PLATFORM}"))
    }

    pub(in crate::commands::project::lifecycle) fn stop_one(
        _scope: &ProjectScope,
        _current: &mut ProjectState,
        name: &str,
        stop_runtime: bool,
        force: bool,
    ) -> Result<()> {
        if force && stop_runtime {
            return Err(super::stop_force_refusal(name));
        }
        if !stop_runtime {
            return Ok(());
        }
        exit::fail(Failure::Unsupported, format!("{name}: {PLATFORM}"))
    }

    pub(in crate::commands::project::lifecycle) fn confirm_stopped(
        _scope: &ProjectScope,
        name: &str,
        _run: &MachineRun,
    ) -> Result<bool> {
        exit::fail(Failure::Unsupported, format!("{name}: {PLATFORM}"))
    }

    pub(in crate::commands::project::lifecycle) fn destroy_one(
        _scope: &ProjectScope,
        _current: &mut ProjectState,
        name: &str,
    ) -> Result<()> {
        exit::fail(Failure::Unsupported, format!("{name}: {PLATFORM}"))
    }
}

pub(super) use flow_impl::{
    apply_one, confirm_stopped, destroy_one, fence_label, observe_run, observe_run_until, plan_arm,
    registered_package_identity, static_plan_arm, stop_one,
};

#[cfg(test)]
mod tests {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    use super::plan_action;
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    use super::{Action, ControlProgress};
    use super::{Phase, decide, guest_refusal, stop_required};
    use crate::application::exit::{self, Failure};
    use crate::project::{MachineSpec, TargetSpec};
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    use anyhow::Result;

    fn spec() -> MachineSpec {
        MachineSpec {
            name: "demo".into(),
            mode: Some("full".into()),
            driver: Some("utm".into()),
            profile: None,
            image: Some("./guest.utm".into()),
            image_digest: Some(format!("sha256:{}", "a".repeat(64))),
            cpu: None,
            memory_mib: None,
            disk_gb: None,
            readiness: None,
            policy_network: None,
            policy_transfer: None,
            policy_exec: None,
            policy_tty: None,
            ttl: None,
            target: Some(TargetSpec {
                os: "linux".into(),
                arch: "arm64".into(),
            }),
            depends_on: Vec::new(),
            services: Vec::new(),
        }
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn the_plan_follows_only_confirmed_owned_transitions() {
        for (phase, progress, observed, expected) in [
            (
                Phase::Stopped,
                ControlProgress::Idle,
                "utm_provider_stopped",
                Action::Start,
            ),
            (
                Phase::Starting,
                ControlProgress::StartPrepared,
                "utm_provider_stopped",
                Action::Start,
            ),
            (
                Phase::Starting,
                ControlProgress::StartMayHaveDispatched,
                "utm_provider_started",
                Action::Keep,
            ),
            (
                Phase::ProviderStarted,
                ControlProgress::StartConfirmed,
                "utm_provider_started",
                Action::Keep,
            ),
        ] {
            assert_eq!(
                plan_action("demo", phase, progress, Some(observed)).unwrap(),
                expected
            );
        }
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn the_plan_refuses_unconfirmed_or_inconsistent_transitions() {
        for (phase, progress, observed) in [
            (
                Phase::Starting,
                ControlProgress::StartMayHaveDispatched,
                Some("utm_provider_stopped"),
            ),
            (
                Phase::Starting,
                ControlProgress::StartPrepared,
                Some("utm_provider_started"),
            ),
            (
                Phase::Stopped,
                ControlProgress::Idle,
                Some("utm_provider_started"),
            ),
            (
                Phase::ProviderStarted,
                ControlProgress::StartConfirmed,
                Some("utm_provider_stopped"),
            ),
            (
                Phase::ProviderStarted,
                ControlProgress::StartConfirmed,
                Some("utm_provider_transition"),
            ),
            (Phase::Stopped, ControlProgress::Idle, None),
        ] {
            let error = plan_action("demo", phase, progress, observed).unwrap_err();
            assert!(format!("{error:#}").contains("unconfirmed UTM state"));
        }
    }

    #[test]
    fn the_stop_decision_spends_a_dispatch_only_when_required() {
        for (phase, observed, expected) in [
            (Phase::Stopped, Some("utm_provider_stopped"), false),
            (Phase::ProviderStarted, Some("utm_provider_stopped"), false),
            (Phase::Stopping, Some("utm_provider_stopped"), false),
            (Phase::ProviderStarted, Some("utm_provider_started"), true),
            (Phase::Starting, Some("utm_provider_transition"), true),
            (Phase::Stopping, Some("utm_provider_started"), true),
        ] {
            assert_eq!(
                stop_required("demo", phase, observed).unwrap(),
                expected,
                "{phase:?} {observed:?}"
            );
        }
        for (phase, observed) in [
            (Phase::Stopped, Some("utm_provider_started")),
            (Phase::Stopped, None),
            (Phase::ProviderStarted, None),
        ] {
            let error = stop_required("demo", phase, observed).unwrap_err();
            assert!(format!("{error:#}").contains("cannot safely confirm"));
        }
    }

    #[test]
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    fn decide_refuses_unsupported_hosts_before_opening_a_bundle() {
        let error = decide(std::path::Path::new("/unused"), &spec()).unwrap_err();
        assert!(format!("{error:#}").contains("requires a macOS/arm64 host"));
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn decide_resolves_the_prepare_spelling_without_requiring_the_bundle() -> Result<()> {
        let scratch = crate::testutil::TempDir::new(&std::env::temp_dir(), "utm-decide");
        let root = scratch.path().canonicalize()?;
        let admitted = decide(&root, &spec())?;
        // The manifest's own relative spelling is kept, exactly as prepare
        // resolves it.
        assert_eq!(admitted.image, root.join("./guest.utm").to_str().unwrap());
        assert_eq!(admitted.backend, "utm");
        assert!(!admitted.exec && !admitted.network);
        assert_eq!(admitted.cpu, 2);
        assert_eq!(admitted.memory, 512);
        // The pinned bundle's existence is prepare's admission: decide must
        // not touch the filesystem, so an unregistered manifest reaches the
        // planner's prepare guidance instead of a path error.
        let mut absent = spec();
        absent.image = Some("absent.utm".into());
        let admitted = decide(&root, &absent)?;
        assert_eq!(admitted.image, root.join("absent.utm").to_str().unwrap());
        Ok(())
    }

    #[test]
    fn the_guest_refusal_is_typed_unsupported() {
        let error = guest_refusal("demo");
        let typed = error
            .downcast_ref::<exit::CommandError>()
            .expect("the guest refusal must carry its typed failure");
        assert_eq!(typed.failure, Failure::Unsupported);
        assert!(typed.message.contains("guest agent is not installed"));
    }
}
