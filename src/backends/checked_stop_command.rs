//! A managed Apple VZ Stop has a guest transaction and a distinct exit
//! witness. Its caller must not terminate that transaction on a timeout.
use super::{
    BOUNDED_OUTPUT_LIMIT, BackendQueryTimeout, output_size, read_bounded_output, temp_output,
};
use anyhow::{Context as _, Result, bail};
use std::fs::{self, File};
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

// Engine: 12s guest control, then 7s helper exit, plus receipt publication.
// This keeps a caller deadline without treating timeout as a stop receipt.
const STOP_COMMAND_BUDGET: Duration = Duration::from_secs(30);
const OPERATION: &str = "vmicro bound stop";

struct Capture {
    path: PathBuf,
    retain: bool,
}

impl Capture {
    fn create(kind: &str) -> Result<(Self, File)> {
        let (path, file) = temp_output(kind, OPERATION)?;
        Ok((
            Self {
                path,
                retain: false,
            },
            file,
        ))
    }

    fn check_size(&self) -> Result<()> {
        if output_size(&self.path, OPERATION)? > BOUNDED_OUTPUT_LIMIT {
            bail!("{OPERATION} output exceeded the {BOUNDED_OUTPUT_LIMIT}-byte limit");
        }
        Ok(())
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        if !self.retain {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(target_os = "macos")]
pub(super) fn run(command: &mut Command) -> Result<Output> {
    execute(command, STOP_COMMAND_BUDGET)
}

fn execute(command: &mut Command, budget: Duration) -> Result<Output> {
    let deadline = Instant::now()
        .checked_add(budget)
        .context("stop deadline overflow")?;
    let (mut stdout, stdout_file) = Capture::create("stdout")?;
    let (mut stderr, stderr_file) = Capture::create("stderr")?;
    command
        .stdin(Stdio::null())
        .stdout(stdout_file)
        .stderr(stderr_file)
        .process_group(0);
    if Instant::now() >= deadline {
        return Err(BackendQueryTimeout::elapsed(OPERATION, Some(budget)).into());
    }
    let mut child = command
        .spawn()
        .context("cannot start exact vmicro bound stop")?;
    match wait(&mut child, &stdout, &stderr, deadline, budget) {
        Ok(output) => Ok(output),
        Err(error) => {
            stdout.retain = true;
            stderr.retain = true;
            let child_id = child.id();
            // Only wait for this direct child. No process/group signal or
            // retry; if the CLI exits, the OS reaps its orphan in due course.
            let _ = thread::Builder::new()
                .name("vmicro-stop-reaper".into())
                .spawn(move || {
                    let _ = child.wait();
                });
            Err(error.context(format!(
                "Stop outcome unconfirmed; command {child_id} was not terminated; retained output: {}, {}",
                stdout.path.display(), stderr.path.display()
            )))
        }
    }
}

fn wait(
    child: &mut Child,
    stdout: &Capture,
    stderr: &Capture,
    deadline: Instant,
    budget: Duration,
) -> Result<Output> {
    let elapsed = || BackendQueryTimeout::elapsed(OPERATION, Some(budget));
    loop {
        stdout.check_size()?;
        stderr.check_size()?;
        if let Some(status) = child
            .try_wait()
            .context("cannot wait for exact vmicro bound stop")?
        {
            if Instant::now() >= deadline {
                return Err(elapsed().into());
            }
            let output = Output {
                status,
                stdout: read_bounded_output(&stdout.path, OPERATION)?,
                stderr: read_bounded_output(&stderr.path, OPERATION)?,
            };
            if Instant::now() >= deadline {
                return Err(elapsed().into());
            }
            return Ok(output);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(elapsed().into());
        }
        thread::sleep(Duration::from_millis(10).min(remaining));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_budget_includes_guest_control_exit_and_receipt_margin() {
        assert!(STOP_COMMAND_BUDGET > Duration::from_secs(12 + 7 + 5));
    }

    #[test]
    fn stop_command_reads_only_checked_completed_output() {
        let out = execute(
            Command::new("/bin/sh").args(["-c", "printf receipt; printf note >&2; exit 7"]),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(out.status.code(), Some(7));
        assert_eq!(out.stdout, b"receipt");
        assert_eq!(out.stderr, b"note");
    }

    #[test]
    fn expired_stop_command_is_hold_without_interrupting_transaction() {
        let err = execute(
            Command::new("/bin/sh").args(["-c", "sleep 0.4; printf exact-terminal"]),
            Duration::from_millis(100),
        )
        .unwrap_err();
        assert!(
            err.downcast_ref::<BackendQueryTimeout>().is_some(),
            "{err:#}"
        );
        let message = err.to_string();
        let paths = message.split_once("retained output: ").unwrap().1;
        let (stdout, stderr) = paths.split_once(", ").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while fs::read(stdout).unwrap() != b"exact-terminal" {
            assert!(
                Instant::now() < deadline,
                "direct Stop command was interrupted"
            );
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(fs::read(stderr).unwrap(), b"");
        fs::remove_file(stdout).unwrap();
        fs::remove_file(stderr).unwrap();
    }
}
