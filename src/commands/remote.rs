//! `project exec` for the microVM profiles: the pinned `vmicro` binary owns
//! the guest channel.
//!
//! This module admits nothing itself (the lifecycle did, under the project
//! lock); it runs the child under one monotonic deadline and maps the
//! runtime's reserved statuses to typed failures, so a guest exit status is
//! never mistaken for a management result.

use crate::api;
use crate::application::exec::{ExecResult, GuestExit, reserved_failure};
use crate::application::exit::{Failure, error};
use crate::ctx::Ctx;
use anyhow::{Context as _, Result};
use std::io::Read;
use std::process::{Child, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Output a captured exec keeps per stream. The guest stream is drained past
/// the cap (a writer is never blocked), the excess is dropped.
const CAPTURE_CAP: usize = 8 * 1024 * 1024;

/// The bounded reap window after a kill: documented cleanup only — SIGKILL
/// makes the exit immediate, this merely collects it — and never an
/// extension of the deadline's work right.
const REAP_GRACE: Duration = Duration::from_secs(5);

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
/// are re-checked by the runtime against its own record; `capture` returns
/// the streams instead of passing them through to this process.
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
    capture: bool,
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
    #[cfg(target_os = "linux")]
    let binding_matches = {
        let fields = crate::backends::micro::read_instance(&cfg, name)
            .with_context(|| format!("{name}: cannot re-read app binding before exec"))?;
        fields.get("OWNER_RUN_ID").map(String::as_str) == Some(owner)
            && fields.get("ATTEMPT_ID").map(String::as_str) == Some(attempt)
    };
    #[cfg(not(target_os = "linux"))]
    let binding_matches = {
        let path = ctx.state.dir.join("micro").join(name).join("instance.conf");
        let contents = std::fs::read_to_string(&path)
            .with_context(|| format!("{name}: cannot re-read runtime binding before exec"))?;
        let fields: std::collections::BTreeMap<_, _> = contents
            .lines()
            .filter_map(|line| line.split_once('='))
            .collect();
        fields.get("OWNER_RUN_ID") == Some(&owner) && fields.get("ATTEMPT_ID") == Some(&attempt)
    };
    if !binding_matches {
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
    ])
    .arg("--")
    .args(command);
    // Stdin stays inherited: a piped producer keeps working, and the vmicro
    // contract itself treats a terminal as no data stream, so an interactive
    // caller cannot hang it.
    let mut child = cmd
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .stderr(if capture {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .spawn()
        .context("failed to spawn vmicro exec")?;
    let captured = capture.then(|| Captured::pump(&mut child));
    let status = wait_bounded(&mut child, &deadline, name)?;
    if let Some(error) = reserved_failure(status) {
        return Err(error.context(format!("{name}: vmicro exec")));
    }
    let (stdout, stderr) = captured.map_or((Vec::new(), Vec::new()), Captured::finish);
    let exit = match (status.code(), signal(status)) {
        (Some(code), _) => GuestExit::Code(code),
        (None, Some(signal)) => GuestExit::Signal(signal),
        (None, None) => GuestExit::Code(1),
    };
    Ok(ExecResult {
        exit,
        stdout,
        stderr,
    })
}

fn api_query_timeout() -> Result<Duration> {
    api::backend_query_timeout().map_err(|cause| {
        error(
            Failure::Invalid,
            format!("invalid backend query timeout: {cause:#}"),
        )
    })
}

#[cfg(unix)]
fn signal(status: ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt as _;
    status.signal()
}

#[cfg(not(unix))]
fn signal(_status: ExitStatus) -> Option<i32> {
    None
}

/// Wait for `child` within the deadline's remainder. On expiry the child is
/// killed and reaped and the outcome is reported as uncertain: the guest
/// command may still be running, so nothing here is retried.
fn wait_bounded(child: &mut Child, deadline: &Deadline, name: &str) -> Result<ExitStatus> {
    loop {
        let status = child
            .try_wait()
            .with_context(|| format!("failed to wait for the vmicro exec of '{name}'"))?;
        if let Some(status) = status {
            return Ok(status);
        }
        // A bounded poll: the loop re-reads the deadline every pass, so
        // no waiter can outlive it by more than one tick.
        let Some(left) = deadline.remaining() else {
            let _ = child.kill();
            reap(child);
            return Err(Deadline::exhausted(name));
        };
        thread::sleep(left.min(Duration::from_millis(50)));
    }
}

// CLI console contract: this function writes the pinned stderr protocol line.
#[allow(clippy::print_stderr)]
fn reap(child: &mut Child) {
    let start = Instant::now();
    while child.try_wait().ok().flatten().is_none() {
        if start.elapsed() >= REAP_GRACE {
            eprintln!(
                "vmcrate: the vmicro exec process was killed but not reaped within {REAP_GRACE:?}"
            );
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Two drain threads, one per captured stream.
struct Captured {
    stdout: thread::JoinHandle<Vec<u8>>,
    stderr: thread::JoinHandle<Vec<u8>>,
}

impl Captured {
    fn pump(child: &mut Child) -> Self {
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        Self {
            stdout: thread::spawn(|| drain(stdout)),
            stderr: thread::spawn(|| drain(stderr)),
        }
    }

    fn finish(self) -> (Vec<u8>, Vec<u8>) {
        // A panicked drain loses that stream, never the command's status.
        let stdout = self.stdout.join().unwrap_or_default();
        let stderr = self.stderr.join().unwrap_or_default();
        (stdout, stderr)
    }
}

/// Read a stream to its end into a buffer capped at [`CAPTURE_CAP`]; bytes
/// past the cap are read and dropped so the writer never blocks.
fn drain(mut stream: Option<impl Read>) -> Vec<u8> {
    let mut kept = Vec::new();
    let Some(stream) = stream.as_mut() else {
        return kept;
    };
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) | Err(_) => return kept,
            Ok(read) => {
                let room = CAPTURE_CAP.saturating_sub(kept.len()).min(read);
                kept.extend_from_slice(&buffer[..room]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Deadline, drain};
    use std::io::Cursor;
    use std::time::{Duration, Instant};

    /// `remaining()` is the honest budget view: some while unspent, none
    /// once spent — and an absurd timeout refuses instead of overflowing.
    #[test]
    fn deadline_remaining_is_none_once_spent_and_refuses_overflow() {
        let deadline = Deadline::after(60).unwrap();
        assert!(deadline.remaining().is_some());
        let spent = Deadline(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
        assert!(spent.remaining().is_none());
        assert!(Deadline::after(u64::MAX).is_err());
    }

    /// The head of a stream is kept up to the cap; the rest is dropped, and
    /// a missing stream is an empty one.
    #[test]
    fn drain_keeps_the_head_of_the_stream() {
        assert_eq!(drain(Some(Cursor::new(vec![7u8; 4096]))).len(), 4096);
        let huge = Cursor::new(vec![7u8; super::CAPTURE_CAP + 4096]);
        assert_eq!(drain(Some(huge)).len(), super::CAPTURE_CAP);
        assert_eq!(drain(None::<Cursor<Vec<u8>>>).len(), 0);
    }
}
