//! Read-only machine queries shared by CLI and TUI. External UTM IDs never
//! confer managed-name or lifecycle authority.

mod external_profile;

pub(crate) use external_profile::{
    Configured, CpuSetting, ExternalProfileReport, ExternalProfileSnapshot, ProfileField,
    ProfileObservation, ProfileUnchecked,
};

use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum MachineId {
    ExternalUtmUuid(UtmUuid),
    Registered(RegisteredId),
}

impl MachineId {
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::ExternalUtmUuid(uuid) => &uuid.0,
            Self::Registered(id) => &id.name,
        }
    }
}

/// A UUID from the UTM UUID parser, not a managed registry name.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(transparent)]
pub(crate) struct UtmUuid(String);

impl UtmUuid {
    pub(crate) fn from_validated_provider_uuid(uuid: String) -> Self {
        Self(uuid)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MachineObservation {
    NotChecked,
    Observed(MachineState),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MachineState {
    Running,
    Stopped,
    Starting,
    Stopping,
    Pausing,
    Paused,
    Resuming,
}

impl MachineState {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Stopping => "stopping",
            Self::Pausing => "pausing",
            Self::Paused => "paused",
            Self::Resuming => "resuming",
        }
    }
}

/// Nominal registered namespace, not a project binding or external ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RegistryScope(pub(crate) PathBuf);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RegisteredId {
    pub(crate) scope: RegistryScope,
    pub(crate) name: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum MachineScope {
    // Retains the existing per-row backend query budgets.
    Registered(RegistryScope),
    // One caller-owned process budget; no per-VM status fanout.
    ExternalUtm { deadline: Instant },
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct MachineSnapshot {
    pub(crate) id: MachineId,
    pub(crate) observation: MachineObservation,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum MachineInventory {
    Registered(RegisteredInventory),
    ExternalUtm(ExternalUtmInventory),
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ExternalUtmInventory {
    ids: Vec<MachineId>,
}

impl ExternalUtmInventory {
    pub(crate) const fn observation(&self) -> MachineObservation {
        MachineObservation::NotChecked
    }

    pub(crate) fn uuid_at(&self, index: usize) -> Option<&UtmUuid> {
        match self.ids.get(index)? {
            MachineId::ExternalUtmUuid(uuid) => Some(uuid),
            _ => None,
        }
    }

    pub(crate) fn utm_uuids(&self) -> impl ExactSizeIterator<Item = &str> {
        self.ids.iter().map(MachineId::as_str)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct RegisteredInventory {
    pub(crate) rows: Vec<RegisteredMachine>,
    pub(crate) unreadable_entries: usize,
}

impl RegisteredInventory {
    pub(crate) fn notice(&self) -> Option<String> {
        (self.unreadable_entries != 0).then(|| {
            format!(
                "incomplete inventory: {} unreadable registry entries",
                self.unreadable_entries
            )
        })
    }
}

/// A sampled guest address is not readiness or managed run authority.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct RegisteredMachine {
    pub(crate) id: MachineId,
    pub(crate) os: String,
    pub(crate) power: RegistryPower,
    pub(crate) driver: String,
    pub(crate) mode: String,
    pub(crate) guest_ip: Option<String>,
    pub(crate) mounts: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum RegistryPower {
    Observed {
        state: String,
        source: PowerSource,
    },
    ConfirmedAbsent {
        source: PowerSource,
    },
    Unavailable {
        state: String,
        source: Option<PowerSource>,
        warning: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PowerSource {
    Provider,
    RuntimeQuery,
    VerifiedRuntime,
}

/// Producer outcome independent of the hypervisor's raw display label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PowerReading {
    MatchedRow,
    ConfirmedAbsent,
    Unavailable,
}

impl RegistryPower {
    pub(crate) fn from_read(
        state: String,
        source: &str,
        warning: Option<String>,
        reading: PowerReading,
    ) -> Self {
        let source = match source {
            "provider" => Some(PowerSource::Provider),
            "runtime_query" => Some(PowerSource::RuntimeQuery),
            "verified_runtime" => Some(PowerSource::VerifiedRuntime),
            _ => None,
        };
        match (reading, source, warning) {
            (PowerReading::ConfirmedAbsent, Some(source), None) => Self::ConfirmedAbsent { source },
            (PowerReading::MatchedRow, Some(source), None)
                if matches!(
                    state.as_str(),
                    "running"
                        | "stopped"
                        | "starting"
                        | "stopping"
                        | "pausing"
                        | "paused"
                        | "resuming"
                ) =>
            {
                Self::Observed { state, source }
            }
            (reading, source, warning) => Self::Unavailable {
                state,
                source,
                warning: warning.or_else(|| {
                    (reading == PowerReading::MatchedRow)
                        .then(|| "provider did not confirm a known power state".into())
                }),
            },
        }
    }

    /// Historical table label only; not evidence or action authority.
    pub(crate) fn state(&self) -> &str {
        match self {
            Self::Observed { state, .. } | Self::Unavailable { state, .. } => state,
            Self::ConfirmedAbsent { .. } => "missing",
        }
    }

    pub(crate) fn warning(&self) -> Option<&str> {
        match self {
            Self::Unavailable { warning, .. } => warning.as_deref(),
            _ => None,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum MachineReadFault {
    Deadline,
    Unavailable(String),
    Frontend(&'static str),
}

impl std::fmt::Display for MachineReadFault {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Deadline => out.write_str("UTM observation deadline elapsed"),
            Self::Unavailable(message) => out.write_str(message),
            Self::Frontend(message) => out.write_str(message),
        }
    }
}

impl std::error::Error for MachineReadFault {}

pub(crate) const UTM_INVENTORY_BUDGET: Duration = Duration::from_secs(8);

pub(crate) trait MachineReader: Send + Sync {
    fn list_registered(
        &self,
        _scope: &RegistryScope,
    ) -> Result<RegisteredInventory, MachineReadFault> {
        Err(MachineReadFault::Unavailable(
            "registered inventory is not available from this source".into(),
        ))
    }

    /// One explicit inventory request; failure is not an empty registry.
    fn list_utm(&self, _deadline: Instant) -> Result<Vec<UtmUuid>, MachineReadFault> {
        Err(MachineReadFault::Unavailable(
            "UTM inventory is not available from this source".into(),
        ))
    }

    fn inspect_utm(
        &self,
        _uuid: &UtmUuid,
        _deadline: Instant,
    ) -> Result<MachineState, MachineReadFault> {
        Err(MachineReadFault::Unavailable(
            "UTM inspection is not available from this source".into(),
        ))
    }
    fn read_utm_profile(
        &self,
        _uuid: &UtmUuid,
        _deadline: Instant,
    ) -> Result<ExternalProfileSnapshot, MachineReadFault> {
        Err(MachineReadFault::Unavailable(
            "UTM profile is not available from this source".into(),
        ))
    }
}

impl UtmUuid {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

pub(crate) trait MachineQueries: Send + Sync {
    fn list_machines(&self, scope: MachineScope) -> Result<MachineInventory, MachineReadFault>;
    fn inspect_machine(
        &self,
        id: MachineId,
        deadline: Instant,
    ) -> Result<MachineSnapshot, MachineReadFault>;
    fn inspect_external_profile(
        &self,
        uuid: UtmUuid,
        deadline: Instant,
    ) -> Result<ExternalProfileReport, MachineReadFault>;
}

pub(crate) struct MachineService<R>(pub(crate) R);

fn require_budget(deadline: Instant) -> Result<(), MachineReadFault> {
    if deadline <= Instant::now() {
        Err(MachineReadFault::Deadline)
    } else {
        Ok(())
    }
}

impl<R: MachineReader> MachineQueries for MachineService<R> {
    fn list_machines(&self, scope: MachineScope) -> Result<MachineInventory, MachineReadFault> {
        match scope {
            MachineScope::Registered(scope) => {
                let report = self.0.list_registered(&scope)?;
                if report
                    .rows
                    .iter()
                    .any(|row| !matches!(&row.id, MachineId::Registered(id) if id.scope == scope))
                {
                    return Err(MachineReadFault::Unavailable(
                        "registered inventory returned a row from the wrong namespace".into(),
                    ));
                }
                Ok(MachineInventory::Registered(report))
            }
            MachineScope::ExternalUtm { deadline } => {
                require_budget(deadline)?;
                let ids = self.0.list_utm(deadline)?;
                require_budget(deadline)?;
                Ok(MachineInventory::ExternalUtm(ExternalUtmInventory {
                    ids: ids.into_iter().map(MachineId::ExternalUtmUuid).collect(),
                }))
            }
        }
    }

    fn inspect_machine(
        &self,
        id: MachineId,
        deadline: Instant,
    ) -> Result<MachineSnapshot, MachineReadFault> {
        require_budget(deadline)?;
        let state = match &id {
            MachineId::ExternalUtmUuid(uuid) => self.0.inspect_utm(uuid, deadline)?,
            MachineId::Registered(_) => {
                return Err(MachineReadFault::Unavailable(
                    "registered exact inspection is not part of this query".into(),
                ));
            }
        };
        require_budget(deadline)?;
        Ok(MachineSnapshot {
            id,
            observation: MachineObservation::Observed(state),
        })
    }
    fn inspect_external_profile(
        &self,
        uuid: UtmUuid,
        deadline: Instant,
    ) -> Result<ExternalProfileReport, MachineReadFault> {
        require_budget(deadline)?;
        let observed = self.0.read_utm_profile(&uuid, deadline)?;
        require_budget(deadline)?;
        if observed.uuid != uuid {
            return Err(MachineReadFault::Unavailable(
                "UTM profile did not confirm the requested UUID".into(),
            ));
        }
        let stopped = observed.state == MachineState::Stopped;
        let coherent_profile = match &observed.profile {
            ProfileObservation::Observed { .. } => stopped,
            ProfileObservation::NotChecked {
                reason: ProfileUnchecked::NotStopped,
            } => !stopped,
            ProfileObservation::NotChecked { .. } => stopped,
        };
        if !coherent_profile {
            return Err(MachineReadFault::Unavailable(
                "UTM returned an inconsistent profile observation".into(),
            ));
        }
        Ok(ExternalProfileReport::from_snapshot(observed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fake {
        calls: AtomicUsize,
        deadline: Instant,
        fail: bool,
    }

    impl MachineReader for Fake {
        fn list_utm(&self, deadline: Instant) -> Result<Vec<UtmUuid>, MachineReadFault> {
            assert_eq!(deadline, self.deadline);
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.fail {
                return Err(MachineReadFault::Unavailable("unavailable".into()));
            }
            Ok(vec![UtmUuid::from_validated_provider_uuid(
                "5D419106-2824-4FED-BFE1-24A7F7E253D8".into(),
            )])
        }
        fn inspect_utm(
            &self,
            _: &UtmUuid,
            deadline: Instant,
        ) -> Result<MachineState, MachineReadFault> {
            assert_eq!(deadline, self.deadline);
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.fail {
                Err(MachineReadFault::Unavailable("unavailable".into()))
            } else {
                Ok(MachineState::Stopped)
            }
        }
    }

    #[test]
    fn registered_partial_and_faulted_power_are_not_empty_or_absent() {
        let partial = RegisteredInventory {
            rows: Vec::new(),
            unreadable_entries: 1,
        };
        assert!(partial.rows.is_empty());
        assert_eq!(
            partial.notice().as_deref(),
            Some("incomplete inventory: 1 unreadable registry entries")
        );
        let unavailable = RegistryPower::from_read(
            "missing".into(),
            "provider",
            Some("fixture error".into()),
            PowerReading::Unavailable,
        );
        assert!(matches!(unavailable, RegistryPower::Unavailable { .. }));
        assert_eq!(unavailable.state(), "missing"); // label compatibility, not evidence
        assert_eq!(unavailable.warning(), Some("fixture error"));
        let matched =
            RegistryPower::from_read("missing".into(), "provider", None, PowerReading::MatchedRow);
        assert!(matches!(matched, RegistryPower::Unavailable { .. }));
        assert_eq!(matched.state(), unavailable.state());
        let absent = RegistryPower::from_read(
            "missing".into(),
            "provider",
            None,
            PowerReading::ConfirmedAbsent,
        );
        assert!(matches!(
            absent,
            RegistryPower::ConfirmedAbsent {
                source: PowerSource::Provider
            }
        ));
        assert_eq!(absent.state(), unavailable.state());
        assert!(matches!(
            RegistryPower::from_read(
                "missing".into(),
                "none",
                None,
                PowerReading::ConfirmedAbsent
            ),
            RegistryPower::Unavailable { .. }
        ));
    }

    #[test]
    fn same_display_identifier_cannot_cross_registered_and_external_namespaces() {
        let text = "5D419106-2824-4FED-BFE1-24A7F7E253D8";
        let registered = |scope: &str| {
            MachineId::Registered(RegisteredId {
                scope: RegistryScope(scope.into()),
                name: text.into(),
            })
        };
        let external = MachineId::ExternalUtmUuid(UtmUuid(text.into()));
        assert_eq!(registered("/registry-a").as_str(), external.as_str());
        assert_ne!(registered("/registry-a"), external);
        assert_ne!(registered("/registry-a"), registered("/registry-b"));
        let deadline = Instant::now() + UTM_INVENTORY_BUDGET;
        let service = MachineService(Fake {
            calls: AtomicUsize::new(0),
            deadline,
            fail: false,
        });
        assert!(
            service
                .inspect_machine(registered("/registry-a"), deadline)
                .is_err()
        );
        assert!(
            service
                .list_machines(MachineScope::Registered(RegistryScope(
                    "/registry-a".into()
                )))
                .is_err()
        );
        assert_eq!(service.0.calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn utm_reads_once_with_original_deadline_and_external_identity() {
        let deadline = Instant::now() + UTM_INVENTORY_BUDGET;
        let service = MachineService(Fake {
            calls: AtomicUsize::new(0),
            deadline,
            fail: false,
        });
        let report = service
            .list_machines(MachineScope::ExternalUtm { deadline })
            .unwrap();
        let MachineInventory::ExternalUtm(report) = report else {
            panic!("wrong inventory source");
        };
        assert_eq!(report.observation(), MachineObservation::NotChecked);
        let uuid = report.utm_uuids().next().unwrap();
        assert_eq!(
            report.ids[0],
            MachineId::ExternalUtmUuid(UtmUuid(uuid.into()))
        );
        assert_eq!(service.0.calls.load(Ordering::Relaxed), 1);
        let snapshot = service
            .inspect_machine(report.ids[0].clone(), deadline)
            .unwrap();
        assert_eq!(snapshot.id, report.ids[0]);
        assert_eq!(
            snapshot.observation,
            MachineObservation::Observed(MachineState::Stopped)
        );
        assert_eq!(service.0.calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn utm_does_not_probe_on_exhausted_budget_or_retry_provider_failure() {
        let deadline = Instant::now() + UTM_INVENTORY_BUDGET;
        let service = MachineService(Fake {
            calls: AtomicUsize::new(0),
            deadline,
            fail: true,
        });
        assert_eq!(
            service.list_machines(MachineScope::ExternalUtm {
                deadline: Instant::now()
            }),
            Err(MachineReadFault::Deadline)
        );
        assert_eq!(service.0.calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            service.list_machines(MachineScope::ExternalUtm { deadline }),
            Err(MachineReadFault::Unavailable("unavailable".into()))
        );
        assert_eq!(service.0.calls.load(Ordering::Relaxed), 1);
    }
}
