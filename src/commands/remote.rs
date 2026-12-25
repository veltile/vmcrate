//! `project exec` for the microVM profiles: the pinned `vmicro` binary owns
//! the guest channel.
//!
//! This module admits nothing itself (the lifecycle did, under the project
//! lock); it runs the child under one monotonic deadline and maps the
//! runtime's reserved statuses to typed failures, so a guest exit status is
//! never mistaken for a management result.

use crate::api;
use crate::application::exec::ExecResult;
#[cfg(unix)]
use crate::application::exec::reserved_failure;
use crate::application::exit::{Failure, error};
use crate::ctx::Ctx;
use anyhow::{Context as _, Result};
#[cfg(unix)]
use std::process::Stdio;
use std::time::{Duration, Instant};

#[cfg(unix)]
mod capture;
#[cfg(any(unix, test))]
mod result_frame;

/// One monotonic deadline computed at the command entry (review §10): the
/// status probe, the spawn, and the child wait all spend the SAME budget,
/// and none of them can extend it. `remaining()` is `None` once the budget
/// is spent — exhausted means stop, never wait forever.
struct Deadline(Instant);

impl Deadline {
    fn after(seconds: u64) -> Result<Self> {
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(seconds))
            .ok_or_else(|| anyhow::anyhow!("exec --timeout is out of range"))?;
        Ok(Self(deadline))
    }

    /// The unspent remainder: `None` when the budget is exhausted.
    fn remaining(&self) -> Option<Duration> {
        self.0
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
    }

    /// The typed failure for a budget spent before the guest status is known.
    fn exhausted(name: &str) -> anyhow::Error {
        error(
            Failure::Uncertain,
            format!(
                "{name}: exec exhausted --timeout; the wait for the guest command ended and its outcome is unknown"
            ),
        )
    }
}

/// Run literal argv in the guest of an admitted microVM. `owner`/`attempt`
/// are re-checked by the runtime against its own record. The engine reports
/// the result as one frame, separately from its management exit status.
// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn exec_project_named(
    ctx: &Ctx,
    name: &str,
    timeout: u64,
    command: Vec<String>,
    owner: &str,
    attempt: &str,
) -> Result<ExecResult> {
    if timeout == 0 {
        return Err(error(
            Failure::Invalid,
            "exec --timeout must be a positive number of seconds".to_owned(),
        ));
    }
    let deadline = Deadline::after(timeout)?;
    let cfg = ctx.config_for_vm(name)?;
    let probe_budget = match deadline.remaining() {
        Some(left) => left.min(api_query_timeout()?),
        None => return Err(Deadline::exhausted(name)),
    };
    if api::vm_state_checked_timeout(&cfg, name, probe_budget)?.as_deref() != Some("running") {
        return Err(error(
            Failure::Invalid,
            format!("{name}: the machine is not running"),
        ));
    }
    // The runtime binding is re-read at the authorization boundary: a status
    // answer alone does not prove that this attempt still owns the slot.
    let fields = crate::backends::micro::read_instance(&cfg, name)
        .with_context(|| format!("{name}: cannot re-read runtime binding before exec"))?;
    if fields.get("OWNER_RUN_ID").map(String::as_str) != Some(owner)
        || fields.get("ATTEMPT_ID").map(String::as_str) != Some(attempt)
    {
        return Err(error(
            Failure::Invalid,
            format!("{name}: runtime owner/attempt binding changed before exec"),
        ));
    }
    let mut cmd = crate::backends::micro::vmicro_command(&cfg)?;
    // The guest receives only what remains of the one budget after the
    // readiness probe; the host budget remains the safety net.
    let left = deadline
        .remaining()
        .ok_or_else(|| Deadline::exhausted(name))?;
    cmd.args([
        "exec",
        "--name",
        name,
        "--timeout-ms",
        &left.as_millis().to_string(),
        "--owner",
        owner,
        "--attempt",
        attempt,
        "--result-frame",
    ])
    .arg("--")
    .args(command);
    run_framed(&mut cmd, &deadline, name)
}

#[cfg(unix)]
fn run_framed(
    cmd: &mut std::process::Command,
    deadline: &Deadline,
    name: &str,
) -> Result<ExecResult> {
    // Inherited stdin preserves literal piped input. Guest stdout/stderr
    // come from the one result frame, not from engine diagnostic streams.
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn vmicro exec")?;
    let captured = capture::read(&mut child, deadline, name);
    if captured.is_err() && matches!(child.try_wait(), Ok(None)) {
        // Only our still-live child, not a guest process or a provider.
        let _ = child.kill();
        let _ = child.try_wait();
    }
    let (status, stdout) = captured?;
    if let Some(error) = reserved_failure(status) {
        return Err(error.context(format!("{name}: vmicro exec")));
    }
    result_frame::parse(&stdout).ok_or_else(|| {
        error(
            Failure::Uncertain,
            format!("{name}: invalid vmicro exec result"),
        )
    })
}

#[cfg(not(unix))]
fn run_framed(
    _cmd: &mut std::process::Command,
    _deadline: &Deadline,
    _name: &str,
) -> Result<ExecResult> {
    Err(error(
        Failure::Unsupported,
        "bounded engine exec capture is not supported on this host",
    ))
}

fn api_query_timeout() -> Result<Duration> {
    api::backend_query_timeout().map_err(|cause| {
        error(
            Failure::Invalid,
            format!("invalid backend query timeout: {cause:#}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::Deadline;
    use std::time::{Duration, Instant};

    #[test]
    fn deadline_remaining_is_none_once_spent_and_refuses_overflow() {
        let deadline = Deadline::after(60).unwrap();
        assert!(deadline.remaining().is_some());
        let spent = Deadline(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
        assert!(spent.remaining().is_none());
        assert!(Deadline::after(u64::MAX).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn subprocess_management_status_cannot_be_read_as_guest_status() {
        use std::process::Command;
        let frame =
            r"printf 'VMEX\000\000\000\001\000\310\000\000\000\002\000\000\000\001\377\000\200'";
        let deadline = Deadline::after(2).unwrap();
        let result = super::run_framed(
            Command::new("/bin/sh").args(["-c", frame]),
            &deadline,
            "fake",
        )
        .unwrap();
        assert_eq!(result.exit, crate::application::exec::GuestExit::Code(200));
        assert_eq!(result.stdout, [255, 0]);
        assert_eq!(result.stderr, [128]);

        let result = super::run_framed(
            Command::new("/bin/sh").args(["-c", &format!("{frame}; exit 126")]),
            &deadline,
            "fake",
        );
        assert!(result.is_err());
    }
}
