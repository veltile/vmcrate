//! `ssh` / `exec` / `keyinstall` / `ip` — everything that needs guest access.

use crate::api::{self, BackendKind};
use crate::ctx::Ctx;
use crate::i18n;
use crate::ssh::ssh_opts;
use crate::ui;
use anyhow::{Context as _, Result, bail};
use std::fs;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

/// `ssh <name>` — interactive login (exec semantics: the exit code passes through).
pub fn ssh(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ssh_named(ctx, &name)
}

/// Variant for callers that already hold the full VM name (compose).
pub fn ssh_named(ctx: &Ctx, name: &str) -> Result<i32> {
    let ip = ctx.require_running(name)?;
    let user = ctx.state.conf_value(name, "SSH_USER", "")?;
    let status = Command::new("ssh")
        .args(ssh_opts(&ctx.state, name))
        .arg(format!("{user}@{ip}"))
        .status()
        .context("failed to spawn ssh")?;
    Ok(exit_code(&status))
}

/// `exec <name> <command...>` — run a command without logging in; BatchMode (key required).
pub fn exec(ctx: &Ctx, raw_name: &str, timeout: Option<u64>, command: Vec<String>) -> Result<i32> {
    exec_named(ctx, &ctx.normalize_name(raw_name)?, timeout, command)
}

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
}

/// The bounded reap window after a kill: documented cleanup only — SIGKILL
/// makes the exit immediate, this merely collects it — and never an
/// extension of the deadline's work right.
fn reap(child: &mut std::process::Child, what: &str) {
    const REAP_GRACE: Duration = Duration::from_secs(5);
    let start = Instant::now();
    while child.try_wait().ok().flatten().is_none() {
        if start.elapsed() >= REAP_GRACE {
            ui::warn(format!(
                "{what}: the kill was sent, but the process was not reaped within {REAP_GRACE:?}"
            ));
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Wait for `child` within the deadline's remainder. On expiry the child
/// is killed and the exit code is 124 (the `timeout(1)` convention); a
/// real exit code always wins over the budget.
fn wait_bounded(
    mut child: std::process::Child,
    deadline: Option<&Deadline>,
    what: &str,
) -> Result<i32> {
    let Some(deadline) = deadline else {
        let status = child.wait().context(format!("failed to wait for {what}"))?;
        return Ok(exit_code(&status));
    };
    let Some(budget) = deadline.remaining() else {
        // The budget was spent before the wait even began: stop now.
        let _ = child.kill();
        reap(&mut child, what);
        ui::warn(format!(
            "{what} exhausted its --timeout budget and was killed"
        ));
        return Ok(124);
    };
    loop {
        match child
            .try_wait()
            .context(format!("failed to wait for {what}"))?
        {
            Some(status) => return Ok(exit_code(&status)),
            // A bounded poll: the loop re-reads the deadline every pass, so
            // no waiter can outlive it by more than one tick.
            None => match deadline.remaining() {
                Some(left) => thread::sleep(left.min(Duration::from_millis(50))),
                None => {
                    let _ = child.kill();
                    reap(&mut child, what);
                    ui::warn(format!(
                        "{what} exceeded its {budget:?} budget and was killed"
                    ));
                    return Ok(124);
                }
            },
        }
    }
}

/// The budget was spent before the command finished starting: report the
/// `timeout(1)` convention. Nothing was spawned yet, so nothing needs
/// cleaning up.
fn budget_exhausted(name: &str) -> i32 {
    ui::warn(format!(
        "exec for VM '{name}' exhausted its --timeout budget before the command finished starting; nothing was left running"
    ));
    124
}

/// Variant for callers that already hold the full VM name (compose).
pub fn exec_named(
    ctx: &Ctx,
    name: &str,
    timeout: Option<u64>,
    command: Vec<String>,
) -> Result<i32> {
    exec_named_inner(ctx, name, timeout, command, None)
}

pub(crate) fn exec_project_named(
    ctx: &Ctx,
    name: &str,
    timeout: Option<u64>,
    command: Vec<String>,
    owner: &str,
    attempt: &str,
) -> Result<i32> {
    exec_named_inner(ctx, name, timeout, command, Some((owner, attempt)))
}

fn exec_named_inner(
    ctx: &Ctx,
    name: &str,
    timeout: Option<u64>,
    command: Vec<String>,
    project_binding: Option<(&str, &str)>,
) -> Result<i32> {
    if timeout == Some(0) {
        bail!("exec --timeout must be a positive number of seconds");
    }
    // One monotonic deadline for the whole operation: the status probe,
    // the spawn, and the child wait all spend the same budget (review
    // §10). The kill-and-reap window inside `wait_bounded` is documented
    // cleanup and never extends the guest's work right.
    let deadline = timeout.map(Deadline::after).transpose()?;
    let cfg = ctx.config_for_vm(name)?;
    if api::vm_backend_kind(&cfg, name)? == BackendKind::Micro {
        let probe_budget = match deadline.as_ref() {
            Some(deadline) => {
                let Some(left) = deadline.remaining() else {
                    return Ok(budget_exhausted(name));
                };
                left.min(api::backend_query_timeout()?)
            }
            None => api::backend_query_timeout()?,
        };
        if api::vm_state_checked_timeout(&cfg, name, probe_budget)?.as_deref() != Some("running") {
            bail!("VM '{name}' is not running. Try: vmcrate start {name}");
        }
        if let Some((owner, attempt)) = project_binding {
            let path = ctx.state.dir.join("micro").join(name).join("instance.conf");
            let contents = fs::read_to_string(&path)
                .with_context(|| format!("{name}: cannot re-read runtime binding before exec"))?;
            let fields: std::collections::BTreeMap<_, _> = contents
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect();
            if fields.get("OWNER_RUN_ID") != Some(&owner)
                || fields.get("ATTEMPT_ID") != Some(&attempt)
            {
                bail!("{name}: runtime owner/attempt binding changed before exec");
            }
        }
        let mut cmd = crate::backends::micro::vmicro_command(&cfg)?;
        match deadline.as_ref() {
            // The guest receives only what remains of the one budget after
            // the readiness probe; the host budget remains the safety net.
            Some(deadline) => {
                let Some(left) = deadline.remaining() else {
                    return Ok(budget_exhausted(name));
                };
                cmd.args([
                    "exec",
                    "--name",
                    name,
                    "--timeout-ms",
                    &left.as_millis().min(u64::MAX as u128).to_string(),
                ]);
            }
            None => {
                cmd.args(["exec", "--name", name]);
            }
        }
        if let Some((owner, attempt)) = project_binding {
            cmd.args(["--owner", owner, "--attempt", attempt]);
        }
        cmd.arg("--").args(command);
        // Stdin stays inherited (legacy behavior): a piped producer keeps
        // working, and the vmicro contract itself treats a terminal as no
        // data stream, so an interactive caller cannot hang it.
        let child = cmd.spawn().context("failed to spawn vmicro exec")?;
        return wait_bounded(
            child,
            deadline.as_ref(),
            &format!("vmicro exec for VM '{name}'"),
        );
    }
    let ip = ctx.require_running(name)?;
    if deadline
        .as_ref()
        .is_some_and(|deadline| deadline.remaining().is_none())
    {
        return Ok(budget_exhausted(name));
    }
    let user = ctx.state.conf_value(name, "SSH_USER", "")?;
    // Preserve the legacy no-command behavior: OpenSSH receives an empty
    // remote command, while non-empty vectors use one POSIX-quoted command.
    let command = if command.is_empty() {
        vec![String::new()]
    } else {
        command
    };
    let remote_command = if command.len() == 1 && command[0].is_empty() {
        String::new()
    } else {
        crate::ssh::quote_remote_argv(&command)
    };
    let child = Command::new("ssh")
        .args(ssh_opts(&ctx.state, name))
        .arg("-o")
        .arg("BatchMode=yes")
        .arg(format!("{user}@{ip}"))
        .arg(remote_command)
        // Stdin stays inherited (legacy behavior); BatchMode never prompts,
        // and a piped producer into the remote command keeps working.
        .spawn()
        .context("failed to spawn ssh")?;
    let code = wait_bounded(
        child,
        deadline.as_ref(),
        &format!("ssh exec for VM '{name}'"),
    )?;
    if code == 255 {
        ui::warn(format!(
            "ssh could not run the command — install the sandbox key first: vmcrate keyinstall {name}"
        ));
    }
    Ok(code)
}

/// `keyinstall <name>` — install the public key into the guest (once, after create+up).
pub fn keyinstall(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    keyinstall_named(ctx, &ctx.normalize_name(raw_name)?)
}

/// Variant for callers that already hold the full VM name (compose).
pub fn keyinstall_named(ctx: &Ctx, name: &str) -> Result<i32> {
    let name = name.to_string();
    ctx.require_running(&name)?;
    let pub_key = ctx.state.ssh_pub_key();
    if !pub_key.is_file() {
        bail!(i18n::t("keyinstall.no_key"));
    }
    ui::info(i18n::t_params("keyinstall.starting", &[("name", &name)]));
    // the key is passed inside the command: stdin redirection through the expect
    // spawn never reached ssh
    let pubkey = fs::read_to_string(&pub_key)?.trim_end().to_string();
    let remote = format!(
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '{pubkey}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
    );
    crate::ssh::run_expect_ssh(&ctx.cfg, &ctx.state, &name, &remote).with_context(|| {
        format!(
            "keyinstall into '{name}' failed — check the guest password (vmcrate create --pass) or log in once: vmcrate ssh {name}"
        )
    })?;
    ui::info(i18n::t_params("keyinstall.done", &[("name", &name)]));
    Ok(0)
}

/// `ip <name>` — show the VM IP.
pub fn ip_cmd(ctx: &Ctx, raw_name: &str) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    let ip = api::vm_ip(&ctx.cfg, &name).unwrap_or_default();
    if ip.is_empty() {
        bail!("VM '{name}' is not running or its IP is unavailable");
    }
    println!("{ip}");
    Ok(0)
}

fn exit_code(status: &std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status
            .code()
            .or_else(|| status.signal().map(|s| 128 + s))
            .unwrap_or(1)
    }
    // Windows has no POSIX signals (the ROADMAP §8 seam): the exit code is
    // all OpenSSH ever reports there.
    #[cfg(not(unix))]
    {
        status.code().unwrap_or(1)
    }
}

#[cfg(test)]
mod tests {
    use super::Deadline;
    use std::time::{Duration, Instant};

    /// `remaining()` is the honest budget view: some while unspent, none
    /// once spent — and an absurd timeout refuses instead of overflowing.
    #[test]
    fn deadline_remaining_is_none_once_spent_and_refuses_overflow() {
        let deadline = Deadline::after(60).unwrap();
        assert!(deadline.remaining().is_some());
        let spent = Deadline(Instant::now() - Duration::from_secs(1));
        assert!(spent.remaining().is_none());
        assert!(Deadline::after(u64::MAX).is_err());
    }
}
