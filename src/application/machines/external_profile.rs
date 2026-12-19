//! Frontend-neutral profile evidence. Nothing here is a managed VM handle.

use super::{MachineState, UtmUuid};
use serde::Serialize;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ExternalProfileSnapshot {
    pub(crate) uuid: UtmUuid,
    pub(crate) state: MachineState,
    pub(crate) profile: ProfileObservation,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum ProfileObservation {
    Observed {
        cpu: ProfileField<CpuSetting>,
        memory_mib: ProfileField<u32>,
        network_interfaces: ProfileField<Configured>,
        directory_sharing: ProfileField<Configured>,
    },
    NotChecked {
        reason: ProfileUnchecked,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProfileUnchecked {
    NotStopped,
    UnsupportedVersion,
    UnsupportedBackend,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "value", rename_all = "snake_case")]
pub(crate) enum ProfileField<T> {
    Reported(T),
    NotChecked,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "setting", content = "cores", rename_all = "snake_case")]
pub(crate) enum CpuSetting {
    HostDefault,
    Explicit(u32),
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Configured {
    None,
    Configured,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ExternalProfileReport {
    schema_version: u8,
    driver: &'static str,
    scope: &'static str,
    pub(crate) uuid: UtmUuid,
    pub(crate) state: MachineState,
    pub(crate) profile: ProfileObservation,
    clipboard: &'static str,
    custody: &'static str,
}

impl ExternalProfileReport {
    pub(super) fn from_snapshot(snapshot: ExternalProfileSnapshot) -> Self {
        Self {
            schema_version: 1,
            driver: "utm",
            scope: "external",
            uuid: snapshot.uuid,
            state: snapshot.state,
            profile: snapshot.profile,
            clipboard: "not_reported",
            custody: "unverified",
        }
    }
}
