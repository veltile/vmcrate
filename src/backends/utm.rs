//! Observation-only UTM adapter. Read typed id/status properties instead
//! of parsing utmctl's unescaped names or its ID-to-name fallback.

// Private, deliberately not wired to API, CLI or TUI.
mod stopped_create;

#[cfg(target_os = "macos")]
mod macos;
pub(crate) mod profile;

use anyhow::{Result, bail};
use serde::Serialize;
use std::collections::BTreeSet;
#[cfg(any(target_os = "macos", all(test, unix)))]
use std::process::Command;
use std::time::{Duration, Instant};

const OBSERVATION_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_VMS: usize = 128;
const MAX_OUTPUT: usize = 16 * 1024;
const LIST_HEADER: &str = "UTM_UUIDS_V1";
const STATUS_HEADER: &str = "UTM_STATUS_V1";

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub(crate) struct VmId(String);

impl VmId {
    pub(crate) fn parse(text: &str) -> Result<Self> {
        if text.len() != 36
            || !text.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            })
        {
            bail!("provide an exact UTM VM UUID (8-4-4-4-12 hex digits), not a name");
        }
        Ok(Self(text.to_ascii_uppercase()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ObservedState {
    Running,
    Stopped,
    Starting,
    Stopping,
    Pausing,
    Paused,
    Resuming,
}

impl ObservedState {
    fn parse(text: &str) -> Result<Self> {
        match text {
            "running" => Ok(Self::Running),
            "stopped" => Ok(Self::Stopped),
            "starting" => Ok(Self::Starting),
            "stopping" => Ok(Self::Stopping),
            "pausing" => Ok(Self::Pausing),
            "paused" => Ok(Self::Paused),
            "resuming" => Ok(Self::Resuming),
            _ => bail!("UTM returned an unknown VM status"),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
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

pub(crate) fn list_until(deadline: Instant) -> Result<Vec<VmId>> {
    parse_list(&query(Observation::List, deadline)?)
}

pub(crate) fn status_until(uuid: &VmId, deadline: Instant) -> Result<ObservedState> {
    parse_status(&query(Observation::Status(uuid), deadline)?, uuid)
}

fn observation_deadline(now: Instant, caller: Instant) -> Result<Instant> {
    if now >= caller {
        return Err(super::BackendQueryTimeout::elapsed("UTM observation", None).into());
    }
    Ok(now
        .checked_add(OBSERVATION_TIMEOUT)
        .map_or(caller, |cap| cap.min(caller)))
}

enum Observation<'a> {
    List,
    Status(&'a VmId),
    Profile(&'a VmId),
}

fn query(observation: Observation<'_>, caller: Instant) -> Result<Vec<u8>> {
    // Preserve deadline precedence and the exact caller budget on every host.
    let deadline = observation_deadline(Instant::now(), caller)?;
    #[cfg(target_os = "macos")]
    {
        macos::launch(observation, deadline)
    }
    #[cfg(not(target_os = "macos"))]
    {
        // Keep the shared identity contract, though neither transport nor script
        // is present here.
        match observation {
            Observation::List => {}
            Observation::Status(uuid) | Observation::Profile(uuid) => {
                let _ = uuid;
            }
        }
        let _ = deadline;
        bail!("UTM observations are available only on a macOS host")
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn run_observer(command: &mut Command, deadline: Instant) -> Result<Vec<u8>> {
    let output = super::run_bounded_until(command, deadline, "UTM observation")?;
    if !output.status.success() || !output.stderr.is_empty() {
        bail!(
            "UTM observation failed; open UTM in this macOS session, allow Automation if prompted, and verify the UUID"
        );
    }
    Ok(output.stdout)
}

fn report_lines<'a>(bytes: &'a [u8], header: &str) -> Result<impl Iterator<Item = &'a str>> {
    if bytes.len() > MAX_OUTPUT {
        bail!("UTM observation is too large");
    }
    let received = std::str::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("UTM returned invalid observation bytes"))?;
    let mut lines = received.lines();
    match lines.next() {
        Some("UTM_NOT_RUNNING_V1") if lines.next().is_none() => {
            bail!("UTM is not running; open it in this macOS session before querying")
        }
        Some(value) if value == header => Ok(lines),
        _ => bail!("UTM returned an invalid observation header"),
    }
}

fn parse_list(bytes: &[u8]) -> Result<Vec<VmId>> {
    let mut ids = BTreeSet::new();
    for line in report_lines(bytes, LIST_HEADER)? {
        let id = VmId::parse(line)
            .map_err(|_| anyhow::anyhow!("UTM returned an invalid registry UUID"))?;
        if ids.len() >= MAX_VMS || !ids.insert(id) {
            bail!("UTM registry observation has too many or duplicate UUIDs");
        }
    }
    Ok(ids.into_iter().collect())
}

fn parse_status(bytes: &[u8], expected: &VmId) -> Result<ObservedState> {
    let mut lines = report_lines(bytes, STATUS_HEADER)?;
    if lines
        .next()
        .and_then(|line| VmId::parse(line).ok())
        .as_ref()
        != Some(expected)
    {
        bail!("UTM observation did not confirm the requested UUID");
    }
    let state = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("UTM observation has no VM status"))
        .and_then(ObservedState::parse)?;
    if lines.next().is_some() {
        bail!("UTM returned extra status data");
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "5D419106-2824-4FED-BFE1-24A7F7E253D8";
    const OTHER_ID: &str = "5D419106-2824-4FED-BFE1-24A7F7E253D9";

    #[test]
    fn explicit_deadline_never_increases_and_is_capped_at_eight_seconds() {
        let now = Instant::now();
        let soon = now + Duration::from_millis(100);
        assert_eq!(observation_deadline(now, soon).unwrap(), soon);
        assert_eq!(
            observation_deadline(now, now + Duration::from_secs(60)).unwrap(),
            now + Duration::from_secs(8),
        );
        assert!(crate::api::is_backend_query_timeout(
            &list_until(now).unwrap_err()
        ));
        assert!(crate::api::is_backend_query_timeout(
            &status_until(&VmId::parse(ID).unwrap(), now).unwrap_err()
        ));
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn roster_status_and_profile_refuse_off_host_without_a_launcher() {
        let uuid = VmId::parse(ID).unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        for error in [
            list_until(deadline).unwrap_err(),
            status_until(&uuid, deadline).unwrap_err(),
            profile::inspect_until(&uuid, deadline).unwrap_err(),
        ] {
            assert_eq!(
                error.to_string(),
                "UTM observations are available only on a macOS host"
            );
        }
        assert!(crate::api::is_backend_query_timeout(
            &profile::inspect_until(&uuid, Instant::now()).unwrap_err()
        ));
    }

    #[test]
    #[cfg(unix)]
    fn observer_supervisor_preserves_deadline_and_does_not_infer_timeout_from_failure() {
        // These are owned harmless fixtures, never osascript or an app query.
        let now = Instant::now();
        let mut cannot_spawn = Command::new("/dev/null");
        let expired = run_observer(&mut cannot_spawn, now).unwrap_err();
        assert!(crate::api::is_backend_query_timeout(&expired));
        // With time left, the same invalid executable must be a spawn failure,
        // not the typed timeout that the expired call returned before spawn.
        let spawn_failure =
            run_observer(&mut cannot_spawn, now + Duration::from_secs(3)).unwrap_err();
        assert!(!crate::api::is_backend_query_timeout(&spawn_failure));
        assert!(spawn_failure.to_string().contains("failed to spawn"));

        let mut delayed = Command::new("/bin/sleep");
        delayed.arg("2");
        let elapsed =
            run_observer(&mut delayed, Instant::now() + Duration::from_millis(50)).unwrap_err();
        assert!(crate::api::is_backend_query_timeout(&elapsed));

        let mut nonzero = Command::new("/bin/sh");
        nonzero.args(["-c", "printf 'timed out' >&2; exit 1"]);
        let failure =
            run_observer(&mut nonzero, Instant::now() + Duration::from_secs(3)).unwrap_err();
        assert!(!crate::api::is_backend_query_timeout(&failure));

        let mut reply = Command::new("/bin/echo");
        reply.arg(LIST_HEADER);
        let bytes = run_observer(&mut reply, Instant::now() + Duration::from_secs(3)).unwrap();
        assert!(parse_list(&bytes).unwrap().is_empty());
    }

    #[test]
    fn vm_id_requires_exact_ascii_shape_and_normalizes_case() {
        assert_eq!(VmId::parse(&ID.to_ascii_lowercase()).unwrap().as_str(), ID);
        for invalid in [
            "Windows 11",
            "--hide",
            &format!("{ID}\n"),
            &ID.replace('-', ""),
        ] {
            assert!(VmId::parse(invalid).is_err());
        }
    }

    #[test]
    fn inventory_has_explicit_empty_report_and_no_duplicate_or_name_rows() {
        assert!(parse_list(b"UTM_UUIDS_V1\n").unwrap().is_empty());
        let inventory = format!("UTM_UUIDS_V1\n{OTHER_ID}\n{}\n", ID.to_ascii_lowercase());
        assert_eq!(parse_list(inventory.as_bytes()).unwrap()[0].as_str(), ID);
        for invalid in [
            "".to_string(),
            "UTM_NOT_RUNNING_V1\n".to_string(),
            format!("UTM_UUIDS_V1\n{ID}\n{}\n", ID.to_ascii_lowercase()),
            format!("UTM_UUIDS_V1\n{ID}\tWindows 11\n"),
            format!("UTM_UUIDS_V1\n{ID}\n\n"),
        ] {
            assert!(parse_list(invalid.as_bytes()).is_err());
        }
        assert!(parse_list(&[b'x'; MAX_OUTPUT + 1]).is_err());
        let too_many = format!(
            "UTM_UUIDS_V1\n{}",
            (0..=MAX_VMS)
                .map(|index| format!("5D419106-2824-4FED-BFE1-{index:012X}\n"))
                .collect::<String>()
        );
        assert!(parse_list(too_many.as_bytes()).is_err());
    }

    #[test]
    fn status_requires_exact_identity_known_state_and_no_extra_records() {
        let requested = VmId::parse(ID).unwrap();
        let body = format!("UTM_STATUS_V1\n{}\nrunning\n", ID.to_ascii_lowercase());
        assert_eq!(
            parse_status(body.as_bytes(), &requested).unwrap(),
            ObservedState::Running
        );
        for invalid in [
            format!("UTM_STATUS_V1\n{OTHER_ID}\nstopped\n"),
            format!("UTM_STATUS_V1\n{ID}\nunknown\n"),
            format!("UTM_STATUS_V1\n{ID}\n"),
            format!("UTM_STATUS_V1\n{ID}\npaused\nextra\n"),
        ] {
            assert!(parse_status(invalid.as_bytes(), &requested).is_err());
        }
    }
}
