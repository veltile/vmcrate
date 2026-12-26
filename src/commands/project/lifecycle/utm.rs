//! The UTM project lifecycle over the registered stopped import: manifest
//! admission, planning, the approved launch, the checked shutdown, the
//! deletion admission, and the guest-channel refusals.
//!
//! Everything native goes through the backend's prepared/commit split, so
//! the typed failure boundary is exact: a refusal before a dispatch keeps
//! its own kind (nothing happened), and every error after a dispatch is
//! [`Failure::Uncertain`]. The launch, the stop and the delete address only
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
pub(super) fn plan_action(name: &str, phase: Phase, observed: Option<&str>) -> Result<Action> {
    match (phase, observed) {
        (Phase::Stopped, Some("utm_provider_stopped")) => Ok(Action::Start),
        (Phase::Ready, Some("utm_provider_started")) => Ok(Action::Keep),
        _ => bail!(
            "{name} has unconfirmed UTM state ({phase:?}, {observed:?}); inspect project status; no launch is attempted"
        ),
    }
}

/// Whether the owned readback requires a provider stop to be spent. The
/// owned readback confirming the exact package stopped is itself the stop
/// proof, so a live phase with a stopped readback only completes the
/// record; a started or transitioning readback needs the checked stop.
pub(super) fn stop_required(name: &str, phase: Phase, observed: Option<&str>) -> Result<bool> {
    match (phase, observed) {
        (Phase::Stopped, Some("utm_provider_stopped")) => Ok(false),
        (Phase::Ready | Phase::Starting | Phase::Stopping, Some("utm_provider_stopped")) => {
            Ok(false)
        }
        (
            Phase::Ready | Phase::Starting | Phase::Stopping,
            Some("utm_provider_started" | "utm_provider_transition"),
        ) => Ok(true),
        _ => bail!(
            "{name}: cannot safely confirm the UTM runtime binding; retained package and state"
        ),
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod flow_impl {
    use super::super::{changed_machine_spec, event_time_ms, machine_mut};
    use super::{
        Action, DesiredMachine, MachineRun, Phase, ProjectScope, ProjectState, flow, plan_action,
    };
    use std::time::Duration;

    const LAUNCH_CONFIRM: Duration = Duration::from_secs(60);
    const STOP_CONFIRM: Duration = Duration::from_secs(30);
    const DELETE_CONFIRM: Duration = Duration::from_secs(20);
    const OBSERVE: Duration = Duration::from_secs(5);
    use crate::application::exit::{self, Failure, FailureContext as _};
    use anyhow::{Result, bail};
    use std::fs;
    use std::io::ErrorKind;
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
        Ok(receipt)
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
        crate::backends::utm::prove_package_identity(&receipt)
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
        let observed = observe_run(scope, name, run)?;
        plan_action(name, run.phase, observed.as_deref())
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
        match action {
            Action::Start => {
                let observed = observe_run(scope, name, run)?;
                if observed.as_deref() != Some("utm_provider_stopped") {
                    bail!(
                        "{name}: the dashboard start proof requires the exact owned package confirmed stopped; inspect project status"
                    );
                }
                Ok("start")
            }
            Action::Keep => {
                let observed = observe_run(scope, name, run)?;
                if observed.as_deref() != Some("utm_provider_started") {
                    bail!(
                        "{name}: the dashboard keep proof requires the exact owned package confirmed started; inspect project status"
                    );
                }
                Ok("unchanged")
            }
            _ => exit::fail(
                Failure::Unsupported,
                format!(
                    "{name}: '{}' lacks an admitted UTM dashboard proof",
                    action.label()
                ),
            ),
        }
    }

    /// One admitted UTM apply action. The launch dispatch is the first
    /// effect: prepare refusals keep their kind, commit failures are
    /// Uncertain, and the Ready phase is recorded only after the owned
    /// readback confirmed the exact package started.
    pub(in crate::commands::project::lifecycle) fn apply_one(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
        action: Action,
        _spec: &DesiredMachine,
    ) -> Result<&'static str> {
        match action {
            Action::Keep => {
                let run = &current.machines[name];
                let observed = observe_run(scope, name, run)?;
                if observed.as_deref() != Some("utm_provider_started") {
                    bail!(
                        "{name}: the registered UTM machine is not confirmed started; state remains {:?}",
                        run.phase
                    );
                }
                machine_mut(current, name)?.phase = Phase::Ready;
                scope.save(current)?;
                Ok(action.label())
            }
            Action::Start => {
                let receipt = bound_receipt(scope, name, &current.machines[name])?;
                if current.machines[name].phase != Phase::Starting {
                    machine_mut(current, name)?.phase = Phase::Starting;
                    scope.save(current)?;
                }
                let deadline = Instant::now() + LAUNCH_CONFIRM;
                let mut runtime = flow::Native;
                let prepared = flow::prepare_launch(&receipt, &mut runtime, deadline)
                    .kind_with(Failure::Unsupported, || {
                        format!("{name}: the approved UTM launch is not admitted; nothing was dispatched")
                    })?;
                flow::commit_launch(&prepared, &receipt, &mut runtime, std::thread::sleep)
                    .kind_with(Failure::Uncertain, || {
                        format!("{name}: the UTM start was dispatched but the owned readback never confirmed it")
                    })?;
                let run = machine_mut(current, name)?;
                run.phase = Phase::Ready;
                run.launch_events.provider_started_ms = event_time_ms();
                run.launch_events.ready_ms = event_time_ms();
                scope.save(current)?;
                Ok("started")
            }
            _ => exit::fail(
                Failure::Unsupported,
                format!(
                    "{name}: '{}' is not an admitted UTM apply action",
                    action.label()
                ),
            ),
        }
    }

    /// The typed refusal of `stop --force` on a UTM machine whose stop
    /// dispatch would be spent: there is no kill and no default stop
    /// method, and no guest-flush step to skip — the checked stop is the
    /// only shutdown this profile has.
    pub(in crate::commands::project::lifecycle) fn stop_force_refusal(name: &str) -> anyhow::Error {
        exit::error(
            Failure::Unsupported,
            format!(
                "{name}: a UTM project shutdown never uses force; the checked stop dispatches once and verifies the stopped readback or refuses"
            ),
        )
    }

    /// The checked shutdown of one admitted machine. `--force` is refused
    /// by design: the stop dispatches once and is accepted only from the
    /// owned stopped readback; there is no kill and no default method.
    pub(in crate::commands::project::lifecycle) fn stop_one(
        scope: &ProjectScope,
        name: &str,
        run: &MachineRun,
        force: bool,
    ) -> Result<()> {
        if force {
            return Err(stop_force_refusal(name));
        }
        let receipt = bound_receipt(scope, name, run)?;
        let deadline = Instant::now() + STOP_CONFIRM;
        let mut runtime = flow::Native;
        let prepared = flow::prepare_stop(&receipt, &mut runtime, deadline)
            .kind_with(Failure::Unsupported, || {
                format!("{name}: the checked UTM stop is not admitted; nothing was dispatched")
            })?;
        flow::commit_stop(&prepared, &receipt, &mut runtime, std::thread::sleep)
            .kind_with(Failure::Uncertain, || {
                format!("{name}: the UTM stop was dispatched but the owned readback never confirmed stopped; the recorded phase stays Stopping")
            })?;
        Ok(())
    }

    /// Whether the owned readback confirms the exact registered package
    /// stopped. Destroy requires this before its dispatch.
    pub(in crate::commands::project::lifecycle) fn confirm_stopped(
        scope: &ProjectScope,
        name: &str,
        run: &MachineRun,
    ) -> Result<bool> {
        Ok(observe_run(scope, name, run)?.as_deref() == Some("utm_provider_stopped"))
    }

    /// The deletion admission: shutdown verification first, then the
    /// identity-guarded compare-and-delete of the exact registered package,
    /// then the local cleanup. A package already gone under a persisted
    /// `Destroying` phase completes the previous attempt's cleanup without
    /// a second dispatch.
    pub(in crate::commands::project::lifecycle) fn destroy_one(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
    ) -> Result<()> {
        let receipt = bound_receipt(scope, name, &current.machines[name])?;
        if package_absent(receipt.package())? {
            if current.machines[name].phase != Phase::Destroying {
                return exit::fail(
                    Failure::Uncertain,
                    format!(
                        "{name}: the registered UTM package disappeared outside a destroy; inspect UTM before any further command; nothing was changed"
                    ),
                );
            }
            return cleanup(scope, current, name, &receipt);
        }
        let run = &current.machines[name];
        if !matches!(run.phase, Phase::Stopped | Phase::Destroying)
            || !confirm_stopped(scope, name, run)?
        {
            bail!("{name}: destroy changed during operation");
        }
        if current.machines[name].phase != Phase::Destroying {
            machine_mut(current, name)?.phase = Phase::Destroying;
            scope.save(current)?;
        }
        let deadline = Instant::now() + DELETE_CONFIRM;
        let mut runtime = flow::Native;
        let prepared = flow::prepare_delete(&receipt, &mut runtime, deadline).kind_with(
            Failure::Unsupported,
            || {
                format!(
                    "{name}: the UTM deletion admission is not available; nothing was dispatched"
                )
            },
        )?;
        flow::commit_delete(prepared, &receipt, &mut runtime)
            .kind_with(Failure::Uncertain, || {
                format!("{name}: the UTM delete was dispatched but the removal was not confirmed")
            })?;
        cleanup(scope, current, name, &receipt)
    }

    fn package_absent(package: &str) -> Result<bool> {
        match fs::symlink_metadata(package) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(true),
            Err(error) => Err(error.into()),
            Ok(_) => Ok(false),
        }
    }

    fn cleanup(
        scope: &ProjectScope,
        current: &mut ProjectState,
        name: &str,
        receipt: &crate::backends::utm::OwnedImport,
    ) -> Result<()> {
        let staging = scope
            .ctx
            .state
            .dir
            .join(format!("utm-stage-{}.utm", receipt.reservation()));
        fs::remove_dir_all(&staging)
            .or_else(|error| {
                if error.kind() == ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(error)
                }
            })
            .kind_with(Failure::Uncertain, || {
                format!("{name}: the UTM delete was confirmed but the private staging could not be removed")
            })?;
        current.machines.remove(name);
        scope.save(current)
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

    pub(in crate::commands::project::lifecycle) fn registered_package_identity(
        _scope: &ProjectScope,
        name: &str,
        _run: &MachineRun,
    ) -> Result<crate::backends::utm::PackageIdentity> {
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
        name: &str,
        _run: &MachineRun,
        _force: bool,
    ) -> Result<()> {
        exit::fail(Failure::Unsupported, format!("{name}: {PLATFORM}"))
    }

    pub(in crate::commands::project::lifecycle) fn stop_force_refusal(name: &str) -> anyhow::Error {
        exit::error(Failure::Unsupported, format!("{name}: {PLATFORM}"))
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
    apply_one, confirm_stopped, destroy_one, fence_label, observe_run, plan_arm,
    registered_package_identity, stop_force_refusal, stop_one,
};

#[cfg(test)]
mod tests {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    use super::Action;
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    use super::plan_action;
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
        for (phase, observed, expected) in [
            (Phase::Stopped, Some("utm_provider_stopped"), Action::Start),
            (Phase::Ready, Some("utm_provider_started"), Action::Keep),
        ] {
            assert_eq!(plan_action("demo", phase, observed).unwrap(), expected);
        }
        for (phase, observed) in [
            (Phase::Stopped, Some("utm_provider_started")),
            (Phase::Ready, Some("utm_provider_stopped")),
            (Phase::Ready, Some("utm_provider_transition")),
            (Phase::Stopped, None),
            (Phase::Ready, None),
        ] {
            let error = plan_action("demo", phase, observed).unwrap_err();
            assert!(format!("{error:#}").contains("unconfirmed UTM state"));
        }
    }

    #[test]
    fn the_stop_decision_spends_a_dispatch_only_when_required() {
        for (phase, observed, expected) in [
            (Phase::Stopped, Some("utm_provider_stopped"), false),
            (Phase::Ready, Some("utm_provider_stopped"), false),
            (Phase::Stopping, Some("utm_provider_stopped"), false),
            (Phase::Ready, Some("utm_provider_started"), true),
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
            (Phase::Ready, None),
        ] {
            let error = stop_required("demo", phase, observed).unwrap_err();
            assert!(format!("{error:#}").contains("cannot safely confirm"));
        }
    }

    #[test]
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    fn decide_refuses_unsupported_hosts_before_opening_a_bundle() {
        let error = decide(std::path::Path::new("/unused"), &spec()).unwrap_err();
        let typed = error
            .downcast_ref::<exit::CommandError>()
            .expect("admission refusal must carry its typed failure");
        assert_eq!(typed.failure, Failure::Unsupported);
        assert!(typed.message.contains("requires a macOS/arm64 host"));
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
