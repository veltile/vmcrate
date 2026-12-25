//! Read-only project query port and frontend-neutral observation DTOs.
#![allow(dead_code)] // U1-B/U1-C consumers are intentionally not part of U1-A.

use std::{
    path::PathBuf,
    time::{Duration, Instant, SystemTime},
};

#[derive(Clone, Debug, Eq, Hash, PartialEq, serde::Serialize)]
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct ProjectScopeKey(pub PathBuf);

/// A static project plan shared by the CLI and dashboard. It neither
/// contacts the provider nor authorizes a later mutation.
#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct ProjectPlan {
    pub scope: ProjectScopeKey,
    pub fingerprint: String,
    pub rows: Vec<ProjectPlanRow>,
    pub profiles: Vec<&'static str>,
    pub needs_runtime: bool,
}

/// A proposed operation, not proof of a runtime state.
#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct ProjectPlanRow {
    pub machine: String,
    pub action: &'static str,
    pub profile: &'static str,
    pub runtime_evidence: bool,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, serde::Serialize)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct MachineKey {
    pub scope: ProjectScopeKey,
    pub machine: String,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, serde::Serialize)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct RunKey {
    pub machine: MachineKey,
    pub generation: String,
    pub attempt: String,
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) type VerifiedRunKey = RunKey;

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum Binding {
    Verified(RunKey),
    Missing,
    Invalid(String),
    Unknown(String),
}

#[derive(Clone, Copy, Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct ProbeBudget {
    pub deadline: Instant,
}

impl ProbeBudget {
    pub(crate) fn remaining(self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub(crate) fn require_remaining(self) -> Result<(), Diagnostic> {
        if self.remaining().is_zero() {
            return Err(Self::deadline_diagnostic());
        }
        Ok(())
    }

    pub(crate) fn deadline_diagnostic() -> Diagnostic {
        Diagnostic {
            code: "runtime_observation_deadline",
            message: "project runtime observation deadline elapsed".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum RecordedPhase {
    Prepared,
    CreatePending,
    ResumePending,
    Starting,
    Ready,
    ProviderStarted,
    Stopping,
    Stopped,
    Destroying,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum RuntimePhase {
    Running,
    Stopped,
}

/// Provider-only runtime observation, with no authenticated guest claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum ProviderRuntimePhase {
    Started,
    Stopped,
    Transition,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum Condition {
    Runtime(RuntimePhase),
    ProviderRuntime(ProviderRuntimePhase),
    AgentReady,
    Binding(Binding),
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct Diagnostic {
    pub code: &'static str,
    pub message: String,
}

#[derive(Clone, Debug, serde::Serialize)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct Freshness {
    pub observed_at: SystemTime,
    pub source: &'static str,
}

#[derive(Clone, Debug, serde::Serialize)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct MachineReport {
    pub key: MachineKey,
    pub phase: RecordedPhase,
    pub desired: Option<String>,
    pub admitted: Option<String>,
    pub conditions: Vec<Condition>,
    pub diagnostics: Vec<Diagnostic>,
    pub binding: Binding,
    pub disk_id: Option<String>,
    pub operation_id: Option<String>,
    pub freshness: Freshness,
}

#[derive(Clone, Debug, serde::Serialize)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct ProjectReport {
    pub scope: ProjectScopeKey,
    pub machines: Vec<MachineReport>,
    pub freshness: Freshness,
}

/// Runtime evidence used while assembling a project report. Compatibility
/// providers without an observed attempt can still report a runtime state.
#[derive(Clone, Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct RuntimeObservation {
    pub state: String,
    pub attempt_id: Option<String>,
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) trait ProjectRuntimeObservation: Send + Sync {
    // Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
    #[allow(clippy::too_many_arguments)]
    fn observe(
        &self,
        key: &ProjectScopeKey,
        run: &MachineKey,
        generation: &str,
        attempt_id: &str,
        budget: ProbeBudget,
    ) -> Result<Option<RuntimeObservation>, Diagnostic>;
}

#[derive(Clone, Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct GuestSampleReport {
    pub run: VerifiedRunKey,
    pub binding: Binding,
    pub diagnostics: Vec<Diagnostic>,
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) trait ProjectQueries {
    fn project_report(
        &self,
        scope_key: &ProjectScopeKey,
        budget: ProbeBudget,
    ) -> Result<ProjectReport, Diagnostic>;
    fn guest_sample(
        &self,
        exact_run: &VerifiedRunKey,
        budget: ProbeBudget,
    ) -> Result<GuestSampleReport, Diagnostic>;
}

/// Injectable monotonic clock seam for deterministic query adapters and tests.
trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant, SystemTime},
    };

    struct FakeClock(Instant);

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            self.0
        }
    }

    #[derive(Clone)]
    enum ObservationResult {
        Present(&'static str),
        Absent,
        Failed,
    }

    struct FakeObservation {
        calls: AtomicUsize,
        results: Mutex<HashMap<String, ObservationResult>>,
    }

    impl FakeObservation {
        fn new(results: impl IntoIterator<Item = (String, ObservationResult)>) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                results: Mutex::new(results.into_iter().collect()),
            }
        }
    }

    impl ProjectRuntimeObservation for FakeObservation {
        fn observe(
            &self,
            _scope: &ProjectScopeKey,
            run: &MachineKey,
            _generation: &str,
            _attempt_id: &str,
            _budget: ProbeBudget,
        ) -> Result<Option<RuntimeObservation>, Diagnostic> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let observed = self
                .results
                .lock()
                .unwrap()
                .get(&run.machine)
                .cloned()
                .unwrap_or(ObservationResult::Absent);
            match observed {
                ObservationResult::Present(state) => Ok(Some(RuntimeObservation {
                    state: state.into(),
                    attempt_id: None,
                })),
                ObservationResult::Absent => Ok(None),
                ObservationResult::Failed => Err(Diagnostic {
                    code: "failed",
                    message: "probe failed".into(),
                }),
            }
        }
    }

    /// Minimal read-only fixture implementing the port. Assertions below pin
    /// the port-level contract independently of the CLI and provider.
    struct FixtureQueries {
        scope: ProjectScopeKey,
        entries: Vec<(String, RecordedPhase, ObservationResult)>,
        observation: Arc<FakeObservation>,
        guest_calls: AtomicUsize,
    }

    impl FixtureQueries {
        fn new(entries: Vec<(String, RecordedPhase, ObservationResult)>) -> Self {
            let scope = ProjectScopeKey(PathBuf::from("/fixture/project.yml"));
            let observation = Arc::new(FakeObservation::new(
                entries
                    .iter()
                    .map(|(name, _, result)| (name.clone(), result.clone())),
            ));
            Self {
                scope,
                entries,
                observation,
                guest_calls: AtomicUsize::new(0),
            }
        }

        fn calls(&self) -> usize {
            self.observation.calls.load(Ordering::SeqCst)
        }
    }

    impl ProjectQueries for FixtureQueries {
        // Structural debt (r11-s5 inventory): fixture report sequence whose assertion order stays untouched; a behavior-preserving split needs its own reviewed brief.
        #[allow(clippy::too_many_lines)]
        #[allow(clippy::excessive_nesting)]
        fn project_report(
            &self,
            scope: &ProjectScopeKey,
            _budget: ProbeBudget,
        ) -> Result<ProjectReport, Diagnostic> {
            if scope != &self.scope {
                return Err(Diagnostic {
                    code: "scope_disagreement",
                    message: "scope mismatch".into(),
                });
            }
            let mut machines = Vec::new();
            for (name, phase, _) in &self.entries {
                let key = MachineKey {
                    scope: scope.clone(),
                    machine: name.clone(),
                };
                let observation = self
                    .observation
                    .observe(
                        scope,
                        &key,
                        "generation",
                        "attempt",
                        ProbeBudget {
                            deadline: Instant::now(),
                        },
                    )
                    .unwrap();
                let binding = match observation {
                    Some(RuntimeObservation { state, .. }) if state == "running" => {
                        Binding::Unknown("binding_unconfirmed".into())
                    }
                    Some(_) | None
                        if matches!(
                            phase,
                            RecordedPhase::Prepared
                                | RecordedPhase::Stopped
                                | RecordedPhase::Destroying
                        ) =>
                    {
                        Binding::Missing
                    }
                    Some(_) | None => Binding::Unknown("runtime_observation_absent".into()),
                };
                machines.push(MachineReport {
                    key,
                    phase: *phase,
                    desired: None,
                    admitted: None,
                    conditions: vec![Condition::Binding(binding.clone())],
                    diagnostics: Vec::new(),
                    binding,
                    disk_id: None,
                    operation_id: None,
                    freshness: Freshness {
                        observed_at: SystemTime::UNIX_EPOCH,
                        source: "fixture",
                    },
                });
            }
            Ok(ProjectReport {
                scope: scope.clone(),
                machines,
                freshness: Freshness {
                    observed_at: SystemTime::UNIX_EPOCH,
                    source: "fixture",
                },
            })
        }

        fn guest_sample(
            &self,
            exact_run: &VerifiedRunKey,
            _budget: ProbeBudget,
        ) -> Result<GuestSampleReport, Diagnostic> {
            self.guest_calls.fetch_add(1, Ordering::SeqCst);
            Ok(GuestSampleReport {
                run: exact_run.clone(),
                binding: Binding::Unknown("binding_unconfirmed".into()),
                diagnostics: vec![Diagnostic {
                    code: "binding_unconfirmed",
                    message: "no exact-current proof".into(),
                }],
            })
        }
    }

    fn budget(clock: &dyn Clock) -> ProbeBudget {
        ProbeBudget {
            deadline: clock.now() + Duration::from_secs(1),
        }
    }

    #[test]
    fn no_run_in_not_applied_phase_is_missing_with_zero_observation_records() {
        let clock = FakeClock(Instant::now());
        let fixture = FixtureQueries::new(vec![(
            "new".into(),
            RecordedPhase::Prepared,
            ObservationResult::Absent,
        )]);
        let report = fixture
            .project_report(&fixture.scope, budget(&clock))
            .unwrap();
        assert_eq!(report.machines[0].binding, Binding::Missing);
        assert_eq!(report.machines[0].phase, RecordedPhase::Prepared);
        assert_eq!(fixture.calls(), 1);
    }

    #[test]
    fn known_legacy_running_observation_does_not_forge_exact_generation_attempt_binding() {
        let clock = FakeClock(Instant::now());
        let fixture = FixtureQueries::new(vec![(
            "known".into(),
            RecordedPhase::Ready,
            ObservationResult::Present("running"),
        )]);
        let report = fixture
            .project_report(&fixture.scope, budget(&clock))
            .unwrap();
        assert_eq!(
            report.machines[0].binding,
            Binding::Unknown("binding_unconfirmed".into())
        );
        let exact = RunKey {
            machine: report.machines[0].key.clone(),
            generation: "g".into(),
            attempt: "a".into(),
        };
        assert_ne!(report.machines[0].binding, Binding::Verified(exact));
    }

    #[test]
    fn absent_active_run_is_unknown_and_freshness_is_explicit() {
        let clock = FakeClock(Instant::now());
        let fixture = FixtureQueries::new(vec![(
            "active".into(),
            RecordedPhase::Starting,
            ObservationResult::Absent,
        )]);
        let report = fixture
            .project_report(&fixture.scope, budget(&clock))
            .unwrap();
        assert_eq!(
            report.machines[0].binding,
            Binding::Unknown("runtime_observation_absent".into())
        );
        assert_eq!(report.machines[0].freshness.source, "fixture");
        assert_eq!(report.freshness.observed_at, SystemTime::UNIX_EPOCH);
    }

    #[test]
    fn scope_disagreement_fails_before_any_observation() {
        let clock = FakeClock(Instant::now());
        let fixture = FixtureQueries::new(vec![(
            "private".into(),
            RecordedPhase::Ready,
            ObservationResult::Present("running"),
        )]);
        let foreign = ProjectScopeKey(PathBuf::from("/other/project.yml"));
        assert_eq!(
            fixture
                .project_report(&foreign, budget(&clock))
                .unwrap_err()
                .code,
            "scope_disagreement"
        );
        assert_eq!(fixture.calls(), 0);
    }

    #[test]
    fn report_query_is_read_only_and_observes_once_per_machine() {
        let clock = FakeClock(Instant::now());
        let fixture = FixtureQueries::new(vec![
            (
                "one".into(),
                RecordedPhase::Ready,
                ObservationResult::Present("stopped"),
            ),
            (
                "two".into(),
                RecordedPhase::Starting,
                ObservationResult::Absent,
            ),
        ]);
        let first = fixture
            .project_report(&fixture.scope, budget(&clock))
            .unwrap();
        let second = fixture
            .project_report(&fixture.scope, budget(&clock))
            .unwrap();
        assert_eq!(first.machines.len(), 2);
        assert_eq!(second.machines.len(), 2);
        assert_eq!(fixture.calls(), 4);
        assert_eq!(fixture.guest_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn missing_and_unknown_have_separate_asserted_branches() {
        let clock = FakeClock(Instant::now());
        let fixture = FixtureQueries::new(vec![
            (
                "not-applied".into(),
                RecordedPhase::Prepared,
                ObservationResult::Absent,
            ),
            (
                "expected".into(),
                RecordedPhase::Starting,
                ObservationResult::Absent,
            ),
        ]);
        let report = fixture
            .project_report(&fixture.scope, budget(&clock))
            .unwrap();
        assert_eq!(report.machines[0].binding, Binding::Missing);
        assert_eq!(
            report.machines[1].binding,
            Binding::Unknown("runtime_observation_absent".into())
        );
        assert_ne!(report.machines[0].binding, report.machines[1].binding);
    }

    #[test]
    fn guest_sample_without_exact_current_proof_is_unknown_and_not_probed() {
        let clock = FakeClock(Instant::now());
        let fixture = FixtureQueries::new(vec![]);
        let exact = RunKey {
            machine: MachineKey {
                scope: fixture.scope.clone(),
                machine: "guest".into(),
            },
            generation: "g".into(),
            attempt: "a".into(),
        };
        let result = fixture.guest_sample(&exact, budget(&clock)).unwrap();
        assert_eq!(
            result.binding,
            Binding::Unknown("binding_unconfirmed".into())
        );
        assert_eq!(result.diagnostics[0].code, "binding_unconfirmed");
        assert_eq!(fixture.guest_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.calls(), 0);
    }

    #[test]
    fn recorded_ready_or_runtime_running_never_implies_agent_ready() {
        let clock = FakeClock(Instant::now());
        let fixture = FixtureQueries::new(vec![(
            "ready".into(),
            RecordedPhase::Ready,
            ObservationResult::Present("running"),
        )]);
        let report = fixture
            .project_report(&fixture.scope, budget(&clock))
            .unwrap();
        assert!(
            !report.machines[0]
                .conditions
                .contains(&Condition::AgentReady)
        );
    }

    #[test]
    fn missing_and_unknown_are_distinct_values() {
        assert_ne!(Binding::Missing, Binding::Unknown("unconfirmed".into()));
    }
}
