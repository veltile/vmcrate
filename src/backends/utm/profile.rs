//! An explicit UUID-scoped external profile. Not wired to user interfaces
//! yet; never a managed record, runtime metric, or security guarantee.

use super::{Observation, ObservedState, VmId, query, report_lines};
use anyhow::{Result, anyhow, bail};
use serde::Serialize;
use std::time::Instant;

const HEADER: &str = "UTM_STOPPED_PROFILE_V1";
const MAX_FRAME: usize = 256;

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ExternalProfile {
    pub(crate) scope: Scope,
    pub(crate) id: VmId,
    pub(crate) state: ObservedState,
    pub(crate) profile: Profile,
    pub(crate) clipboard: Clipboard,
    pub(crate) custody: Custody,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Scope {
    External,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum Profile {
    Observed {
        cpu: Field<Cpu>,
        memory_mib: Field<u32>,
        network_interfaces: Field<Configured>,
        directory_sharing: Field<Configured>,
    },
    NotChecked {
        reason: UncheckedReason,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UncheckedReason {
    NotStopped,
    UnsupportedVersion,
    UnsupportedBackend,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "value", rename_all = "snake_case")]
pub(crate) enum Field<T> {
    Reported(T),
    NotChecked,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "setting", content = "cores", rename_all = "snake_case")]
pub(crate) enum Cpu {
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
#[serde(rename_all = "snake_case")]
pub(crate) enum Clipboard {
    NotReported,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Custody {
    Unverified,
}

pub(crate) fn inspect_until(uuid: &VmId, deadline: Instant) -> Result<ExternalProfile> {
    parse_profile(&query(Observation::Profile(uuid), deadline)?, uuid)
}

fn parse_profile(bytes: &[u8], expected: &VmId) -> Result<ExternalProfile> {
    if bytes.len() > MAX_FRAME || !bytes.ends_with(b"\n") || bytes.contains(&b'\r') {
        bail!("UTM returned an invalid profile frame");
    }
    let mut lines = report_lines(bytes, HEADER)?;
    let id = VmId::parse(take(&mut lines)?)?;
    if &id != expected {
        bail!("UTM profile did not confirm the requested UUID");
    }
    let state = ObservedState::parse(take(&mut lines)?)?;
    let profile = match (state, take(&mut lines)?) {
        (ObservedState::Stopped, "observed") => Profile::Observed {
            cpu: optional(take(&mut lines)?, |field| {
                Ok(match decimal(field)? {
                    0 => Cpu::HostDefault,
                    cores => Cpu::Explicit(cores),
                })
            })?,
            memory_mib: optional(take(&mut lines)?, |field| {
                let value = decimal(field)?;
                if value == 0 {
                    bail!("UTM returned invalid profile memory");
                }
                Ok(value)
            })?,
            network_interfaces: optional(take(&mut lines)?, configured)?,
            directory_sharing: optional(take(&mut lines)?, configured)?,
        },
        (ObservedState::Stopped, "unsupported_version") => Profile::NotChecked {
            reason: UncheckedReason::UnsupportedVersion,
        },
        (ObservedState::Stopped, "unsupported_backend") => Profile::NotChecked {
            reason: UncheckedReason::UnsupportedBackend,
        },
        (state, "not_stopped") if state != ObservedState::Stopped => Profile::NotChecked {
            reason: UncheckedReason::NotStopped,
        },
        _ => bail!("UTM returned inconsistent profile evidence"),
    };
    if lines.next().is_some() {
        bail!("UTM returned extra profile data");
    }
    Ok(ExternalProfile {
        scope: Scope::External,
        id,
        state,
        profile,
        clipboard: Clipboard::NotReported,
        custody: Custody::Unverified,
    })
}

fn take<'a>(lines: &mut impl Iterator<Item = &'a str>) -> Result<&'a str> {
    lines
        .next()
        .ok_or_else(|| anyhow!("UTM returned an incomplete profile"))
}

fn optional<T>(field: &str, parse: impl FnOnce(&str) -> Result<T>) -> Result<Field<T>> {
    if field == "not_checked" {
        Ok(Field::NotChecked)
    } else {
        parse(field).map(Field::Reported)
    }
}

fn decimal(field: &str) -> Result<u32> {
    if field.is_empty()
        || field.starts_with('0') && field.len() != 1
        || !field.bytes().all(|b| b.is_ascii_digit())
    {
        bail!("UTM returned invalid profile numeric data");
    }
    field
        .parse()
        .map_err(|_| anyhow!("UTM profile numeric field is out of range"))
}

fn configured(field: &str) -> Result<Configured> {
    match field {
        "none" => Ok(Configured::None),
        "configured" => Ok(Configured::Configured),
        _ => bail!("UTM returned invalid profile configuration flag"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "5D419106-2824-4FED-BFE1-24A7F7E253D8";
    const OTHER: &str = "5D419106-2824-4FED-BFE1-24A7F7E253D9";

    fn parse(id: &str, state: &str, rows: &str) -> Result<ExternalProfile> {
        parse_profile(
            format!("{HEADER}\n{id}\n{state}\n{rows}").as_bytes(),
            &VmId::parse(ID).unwrap(),
        )
    }

    #[test]
    fn stopped_profile_exposes_only_typed_settings_and_external_scope() {
        let report = parse(
            &ID.to_ascii_lowercase(),
            "stopped",
            "observed\n0\n8192\nnone\nconfigured\n",
        )
        .unwrap();
        assert_eq!(report.id.as_str(), ID);
        assert_eq!(report.scope, Scope::External);
        assert_eq!(report.state, ObservedState::Stopped);
        assert_eq!(
            report.profile,
            Profile::Observed {
                cpu: Field::Reported(Cpu::HostDefault),
                memory_mib: Field::Reported(8192),
                network_interfaces: Field::Reported(Configured::None),
                directory_sharing: Field::Reported(Configured::Configured),
            }
        );
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["scope"], "external");
        assert_eq!(json["clipboard"], "not_reported");
        assert_eq!(json["custody"], "unverified");
        assert_eq!(json["profile"]["cpu"]["value"]["setting"], "host_default");
        assert_eq!(json["profile"]["network_interfaces"]["value"], "none");
        assert_eq!(json.as_object().unwrap().len(), 6);
        assert_eq!(json["profile"].as_object().unwrap().len(), 5);
    }

    #[test]
    fn unsupported_or_non_stopped_and_missing_fields_are_never_inferred() {
        for state in [
            "running", "starting", "stopping", "pausing", "paused", "resuming",
        ] {
            let checked = parse(ID, state, "not_stopped\n").unwrap();
            assert_eq!(checked.state.as_str(), state);
            assert_eq!(
                checked.profile,
                Profile::NotChecked {
                    reason: UncheckedReason::NotStopped
                }
            );
        }
        for (record, reason) in [
            ("unsupported_version\n", UncheckedReason::UnsupportedVersion),
            ("unsupported_backend\n", UncheckedReason::UnsupportedBackend),
        ] {
            assert_eq!(
                parse(ID, "stopped", record).unwrap().profile,
                Profile::NotChecked { reason }
            );
        }
        let incomplete = parse(
            ID,
            "stopped",
            "observed\n4\nnot_checked\nnot_checked\nnot_checked\n",
        )
        .unwrap();
        assert_eq!(
            incomplete.profile,
            Profile::Observed {
                cpu: Field::Reported(Cpu::Explicit(4)),
                memory_mib: Field::NotChecked,
                network_interfaces: Field::NotChecked,
                directory_sharing: Field::NotChecked,
            }
        );
    }

    #[test]
    fn rejects_wrong_uuid_unknown_or_inconsistent_state_and_unexpected_data() {
        const OBSERVED: &str = "observed\n4\n8192\nnone\nnone\n";
        assert!(parse(OTHER, "stopped", OBSERVED).is_err());
        assert!(parse(ID, "unknown", OBSERVED).is_err());
        assert!(parse(ID, "running", OBSERVED).is_err());
        assert!(parse(ID, "stopped", "not_stopped\n").is_err());
        for invalid in [
            "observed\n04\n8192\nnone\nnone\n",
            "observed\n4\n0\nnone\nnone\n",
            "observed\n4\n4294967296\nnone\nnone\n",
            "observed\n4\n8192\nmissing\nnone\n",
            "observed\n4\n8192\nnone\n/fixture/never-returned\n",
            "observed\n4\n8192\nnone\nnone",
            "observed\r\n4\n8192\nnone\nnone\n",
            "observed\n4\n8192\nnone\nnone\nextra\n",
        ] {
            assert!(parse(ID, "stopped", invalid).is_err());
        }
        assert!(parse_profile(&[b'x'; MAX_FRAME + 1], &VmId::parse(ID).unwrap()).is_err());
    }

    #[test]
    fn expired_deadline_refuses_profile_before_provider_lookup() {
        let error = inspect_until(&VmId::parse(ID).unwrap(), Instant::now()).unwrap_err();
        assert!(crate::api::is_backend_query_timeout(&error));
    }

    #[cfg(unix)]
    #[test]
    fn harmless_fixture_reply_traverses_same_supervisor_and_profile_parser() {
        let mut fixture = std::process::Command::new("/bin/echo");
        fixture.arg(format!(
            "{HEADER}\n{ID}\nstopped\nobserved\n4\n8192\nnone\nnone"
        ));
        let bytes = super::super::run_observer(
            &mut fixture,
            Instant::now() + std::time::Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(
            parse_profile(&bytes, &VmId::parse(ID).unwrap())
                .unwrap()
                .state,
            ObservedState::Stopped
        );
    }
}
