//! Pure mapping from already-collected project and provider state to reports.

use std::time::SystemTime;

use super::MachineRun;
use super::Phase;
use crate::application::project::Binding;
use crate::application::project::Condition;
use crate::application::project::Diagnostic;
use crate::application::project::Freshness;
use crate::application::project::MachineKey;
use crate::application::project::MachineReport;
use crate::application::project::ProjectScopeKey;
use crate::application::project::ProviderRuntimePhase;
use crate::application::project::RecordedPhase;
use crate::application::project::RunKey;
use crate::application::project::RuntimeObservation;
use crate::application::project::RuntimePhase;
use crate::project::ProjectDocument;

/// Expose a proposed UTM machine in both views without inventing a runtime
/// or permitting any action on a name: only `prepare --confirm` registers
/// one.
pub(super) fn utm_manifest_rows(
    document: &ProjectDocument,
    key: &ProjectScopeKey,
    observed_at: SystemTime,
) -> Vec<MachineReport> {
    document
        .machines
        .iter()
        .filter(|spec| crate::backends::utm::requested(spec))
        .map(|spec| {
            let binding = Binding::Unknown("utm_no_verified_managed_import".into());
            MachineReport {
                key: MachineKey {
                    scope: key.clone(),
                    machine: spec.name.clone(),
                },
                phase: RecordedPhase::Prepared,
                desired: Some(crate::backends::utm::LABEL.into()),
                admitted: None,
                conditions: vec![Condition::Binding(binding.clone())],
                diagnostics: vec![Diagnostic {
                    code: "utm_prepare_required",
                    message: crate::backends::utm::UNREGISTERED.into(),
                }],
                binding,
                disk_id: None,
                operation_id: None,
                freshness: Freshness {
                    observed_at,
                    source: "manifest",
                },
            }
        })
        .collect()
}

pub(super) fn project_machine_report(
    key: MachineKey,
    run: &MachineRun,
    observation: Result<Option<RuntimeObservation>, Diagnostic>,
    observed_at: SystemTime,
    source: &'static str,
) -> MachineReport {
    let facts = observation_facts(&key, run, observation);
    MachineReport {
        key,
        phase: recorded_phase(run.phase),
        desired: Some(format!("{:?}", run.desired)),
        admitted: Some(format!("{:?}", run.desired)),
        conditions: facts.conditions,
        diagnostics: facts.diagnostics,
        binding: facts.binding,
        disk_id: run.disk_id.clone(),
        operation_id: run.operation.clone(),
        freshness: Freshness {
            observed_at,
            source,
        },
    }
}

const fn recorded_phase(phase: Phase) -> RecordedPhase {
    match phase {
        Phase::Prepared => RecordedPhase::Prepared,
        Phase::CreatePending => RecordedPhase::CreatePending,
        Phase::ResumePending => RecordedPhase::ResumePending,
        Phase::Starting => RecordedPhase::Starting,
        Phase::Ready => RecordedPhase::Ready,
        Phase::ProviderStarted => RecordedPhase::ProviderStarted,
        Phase::Stopping => RecordedPhase::Stopping,
        Phase::Stopped => RecordedPhase::Stopped,
        Phase::Destroying => RecordedPhase::Destroying,
    }
}

struct ObservationFacts {
    binding: Binding,
    conditions: Vec<Condition>,
    diagnostics: Vec<Diagnostic>,
}

impl ObservationFacts {
    fn runtime(phase: RuntimePhase, binding: Binding) -> Self {
        Self {
            binding: binding.clone(),
            conditions: vec![Condition::Runtime(phase), Condition::Binding(binding)],
            diagnostics: Vec::new(),
        }
    }

    fn unverified(reason: &'static str, diagnostic: Diagnostic) -> Self {
        let binding = Binding::Unknown(reason.into());
        Self {
            binding: binding.clone(),
            conditions: vec![Condition::Binding(binding)],
            diagnostics: vec![diagnostic],
        }
    }
}

fn observation_facts(
    key: &MachineKey,
    run: &MachineRun,
    observation: Result<Option<RuntimeObservation>, Diagnostic>,
) -> ObservationFacts {
    match observation {
        Ok(Some(observed)) if run.is_utm() => utm_status_facts(&observed.state),
        Ok(Some(observed)) => runtime_facts(key, run, &observed),
        Ok(None) if run.is_utm() => unverified_runtime(
            "utm_observation_unconfirmed",
            "UTM provider observation is missing",
        ),
        Ok(None)
            if matches!(
                run.phase,
                Phase::Prepared | Phase::Stopped | Phase::Destroying
            ) =>
        {
            ObservationFacts::runtime(RuntimePhase::Stopped, Binding::Missing)
        }
        Ok(None) => unverified_runtime(
            "runtime_observation_absent",
            "no runtime record was observed",
        ),
        Err(diagnostic) => ObservationFacts::unverified(diagnostic.code, diagnostic),
    }
}

fn runtime_facts(
    key: &MachineKey,
    run: &MachineRun,
    observed: &RuntimeObservation,
) -> ObservationFacts {
    match observed.state.as_str() {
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
            ObservationFacts::runtime(RuntimePhase::Running, binding)
        }
        "stopped" => ObservationFacts::runtime(RuntimePhase::Stopped, Binding::Missing),
        "agent_unreachable" => {
            unverified_runtime("agent_unreachable", "guest agent is unreachable")
        }
        // This can mean an outside removal. It is not a confirmed stop.
        "unlisted" => unverified_runtime(
            "tart_vm_unlisted",
            "the recorded process is gone and Tart no longer lists the VM; it was removed outside vmcrate",
        ),
        _ => unverified_runtime("process_unknown", "runtime process state is unknown"),
    }
}

fn unverified_runtime(code: &'static str, message: &str) -> ObservationFacts {
    ObservationFacts::unverified(
        code,
        Diagnostic {
            code,
            message: message.into(),
        },
    )
}

fn utm_status_facts(state: &str) -> ObservationFacts {
    let (phase, code, message) = match state {
        "utm_provider_started" => (
            Some(ProviderRuntimePhase::Started),
            "utm_provider_started",
            "UTM reports started; guest readiness and command channel are unverified",
        ),
        "utm_provider_stopped" => (
            Some(ProviderRuntimePhase::Stopped),
            "utm_provider_stopped",
            "UTM reports stopped; no Veltile guest shutdown receipt is available",
        ),
        "utm_provider_transition" => (
            Some(ProviderRuntimePhase::Transition),
            "utm_provider_transition",
            "UTM reports a transition; guest readiness is unverified",
        ),
        _ => (
            None,
            "utm_observation_unconfirmed",
            "UTM provider observation is invalid",
        ),
    };
    let mut facts = ObservationFacts::unverified(
        "utm_no_authenticated_guest_binding",
        Diagnostic {
            code,
            message: message.into(),
        },
    );
    if let Some(phase) = phase {
        facts
            .conditions
            .insert(0, Condition::ProviderRuntime(phase));
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::Binding;
    use super::Condition;
    use super::Diagnostic;
    use super::MachineKey;
    use super::MachineRun;
    use super::Phase;
    use super::ProjectScopeKey;
    use super::RecordedPhase;
    use super::RunKey;
    use super::RuntimeObservation;
    use super::RuntimePhase;
    use super::project_machine_report;
    use crate::commands::project::lifecycle::DesiredMachine;
    use std::time::SystemTime;

    fn run(phase: Phase) -> MachineRun {
        MachineRun {
            desired: DesiredMachine {
                image: "/synthetic-image".to_owned(),
                digest: String::new(),
                cpu: 1,
                memory: 512,
                exec: false,
                network: false,
                backend: "micro".to_owned(),
            },
            generation: "a".repeat(32),
            attempt_id: "b".repeat(32),
            disk_id: Some("c".repeat(32)),
            operation: Some("create".into()),
            phase,
            utm_import: None,
            launch_events: crate::metrics::LaunchEvents::default(),
        }
    }

    fn machine_key() -> MachineKey {
        MachineKey {
            scope: ProjectScopeKey("/synthetic".into()),
            machine: "worker".into(),
        }
    }

    #[test]
    fn utm_provider_state_is_separate_from_guest_readiness_and_binding() {
        use super::ProviderRuntimePhase;
        let mut registered = run(Phase::ProviderStarted);
        registered.desired.backend = "utm".to_owned();
        for (state, expected) in [
            ("utm_provider_started", Some(ProviderRuntimePhase::Started)),
            ("utm_provider_stopped", Some(ProviderRuntimePhase::Stopped)),
            (
                "utm_provider_transition",
                Some(ProviderRuntimePhase::Transition),
            ),
            ("unknown", None),
        ] {
            let report = project_machine_report(
                machine_key(),
                &registered,
                Ok(Some(RuntimeObservation {
                    state: state.into(),
                    attempt_id: Some(registered.attempt_id.clone()),
                })),
                SystemTime::UNIX_EPOCH,
                "synthetic",
            );
            let binding = Binding::Unknown("utm_no_authenticated_guest_binding".into());
            let mut conditions = vec![Condition::Binding(binding.clone())];
            if let Some(phase) = expected {
                conditions.insert(0, Condition::ProviderRuntime(phase));
            }
            assert_eq!(report.conditions, conditions);
            assert_eq!(report.binding, binding);
        }
        registered.phase = Phase::Stopped;
        let absent = project_machine_report(
            machine_key(),
            &registered,
            Ok(None),
            SystemTime::UNIX_EPOCH,
            "synthetic",
        );
        assert_eq!(
            absent.conditions,
            [Condition::Binding(Binding::Unknown(
                "utm_observation_unconfirmed".into()
            ))]
        );
    }

    #[test]
    fn running_observation_only_binds_to_the_exact_attempt() {
        let key = machine_key();
        let run = run(Phase::Ready);
        let exact = Binding::Verified(RunKey {
            machine: key.clone(),
            generation: run.generation.clone(),
            attempt: run.attempt_id.clone(),
        });
        let unknown = Binding::Unknown("binding_unconfirmed".into());
        let now = SystemTime::UNIX_EPOCH;
        for (attempt_id, expected_binding) in [
            (None, unknown.clone()),
            (Some("wrong-attempt".to_owned()), unknown),
            (Some(run.attempt_id.clone()), exact),
        ] {
            let report = project_machine_report(
                key.clone(),
                &run,
                Ok(Some(RuntimeObservation {
                    state: "running".into(),
                    attempt_id,
                })),
                now,
                "synthetic",
            );
            assert_eq!(report.key, key);
            assert_eq!(report.phase, RecordedPhase::Ready);
            assert_eq!(report.binding, expected_binding);
            assert_eq!(
                report.conditions,
                [
                    Condition::Runtime(RuntimePhase::Running),
                    Condition::Binding(expected_binding)
                ]
            );
            assert_eq!(report.diagnostics, Vec::<Diagnostic>::new());
            assert_eq!(report.disk_id, run.disk_id);
            assert_eq!(report.operation_id, run.operation);
            assert_eq!(report.freshness.source, "synthetic");
            assert_eq!(report.freshness.observed_at, now);
        }
    }

    #[test]
    fn an_absent_ready_runtime_and_explicit_probe_failure_are_distinct() {
        let key = machine_key();
        let now = SystemTime::UNIX_EPOCH;
        let absent =
            project_machine_report(key.clone(), &run(Phase::Ready), Ok(None), now, "synthetic");
        let stopped = project_machine_report(
            key.clone(),
            &run(Phase::Stopped),
            Ok(None),
            now,
            "synthetic",
        );
        let timeout = Diagnostic {
            code: "runtime_observation_deadline",
            message: "deadline".into(),
        };
        let failed = project_machine_report(
            key,
            &run(Phase::Ready),
            Err(timeout.clone()),
            now,
            "synthetic",
        );
        assert_eq!(
            absent.binding,
            Binding::Unknown("runtime_observation_absent".into())
        );
        assert_eq!(absent.diagnostics[0].code, "runtime_observation_absent");
        assert_eq!(stopped.binding, Binding::Missing);
        assert_eq!(
            stopped.conditions,
            [
                Condition::Runtime(RuntimePhase::Stopped),
                Condition::Binding(Binding::Missing)
            ]
        );
        assert_eq!(stopped.diagnostics, Vec::<Diagnostic>::new());
        assert_eq!(failed.binding, Binding::Unknown(timeout.code.into()));
        assert_eq!(failed.diagnostics, [timeout]);
    }
}
