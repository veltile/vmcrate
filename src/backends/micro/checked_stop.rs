//! Test-only rehearsal of an exact Linux checked Stop. Public dispatch remains HOLD.

use super::{
    Config, DelegatedStatusReply, LinuxLaunchKey as Key, QUERY_TIMEOUT, SOCKET_NAME,
    app_metadata_linux, instance_dir, instance_value, linux_key_from_record, read_delegated_status,
    read_instance, require_no_legacy_metadata, spawn_spec_json, verify_linux_ready_observation,
    vmicro_command_with_digest, vmicro_digest_expectation,
};
use anyhow::{Context as _, Result, bail};
use app_metadata_linux::launch_evidence::hex;
use app_metadata_linux::launch_evidence::stop_snapshot::{
    TerminalSnapshot, check_admitted_terminal, commit_digest, terminal_snapshot,
};
use app_metadata_linux::launch_evidence::stop_status::check_stopped_status;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

#[allow(clippy::redundant_pub_crate)]
pub(crate) mod durable;

const STOP_WAIT: Duration = Duration::from_secs(65);
const OUTPUT_LIMIT: u64 = 1024 * 1024;

/// A provider implementation is not authority for the app to mutate its journal.
/// This interface is consumed by the project-locked rehearsal only.
#[allow(clippy::redundant_pub_crate)]
pub(crate) trait StopDriver {
    type Admission;
    fn preflight(&mut self, cfg: &Config, key: &Key) -> Result<Self::Admission>;
    fn already_stopped(&self, proof: &Self::Admission) -> bool;
    fn recheck(&mut self, cfg: &Config, key: &Key, proof: &Self::Admission) -> Result<()>;
    fn dispatch_and_verify(
        &mut self,
        cfg: &Config,
        key: &Key,
        proof: &Self::Admission,
    ) -> Result<()>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Revision {
    Active { pid: u32, commit_sha: String },
    Stopped { pid: u32, terminal_sha: String },
}

#[derive(Debug, PartialEq, Eq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct Admission {
    pin: OsString,
    metadata: BTreeMap<String, String>,
    revision: Revision,
}

#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct VmicroStop;

fn require_pin_value(value: Option<OsString>) -> Result<OsString> {
    let pin = value.context("checked Linux Stop requires the external vmicro SHA-256")?;
    let value = pin.to_str().unwrap_or_default();
    let digest = value.strip_prefix("sha256:").unwrap_or(value);
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("checked Linux Stop requires a valid external vmicro SHA-256");
    }
    Ok(pin)
}

fn require_pin() -> Result<OsString> {
    require_pin_value(vmicro_digest_expectation())
}

fn check_pin(pin: &OsStr) -> Result<()> {
    if vmicro_digest_expectation().as_deref() != Some(pin) {
        bail!("checked Linux Stop executable pin changed");
    }
    Ok(())
}

fn check_implementation(capability: &serde_json::Value) -> Result<()> {
    if capability["schema_version"].as_u64() != Some(1)
        || capability["managed_firecracker_lifecycle_implementation_v2"].as_bool() != Some(true)
    {
        bail!("checked Linux Stop requires a versioned lifecycle implementation");
    }
    Ok(())
}

fn require_implementation(cfg: &Config, pin: &OsStr) -> Result<()> {
    check_pin(pin)?;
    let output = super::super::run_bounded(
        vmicro_command_with_digest(cfg, Some(pin))?.arg("capabilities"),
        QUERY_TIMEOUT,
        "vmicro checked Stop capabilities",
    )?;
    if !output.status.success() {
        bail!("checked Linux Stop capability query failed");
    }
    check_implementation(&serde_json::from_slice(&output.stdout)?)?;
    check_pin(pin)
}

pub(super) struct StopSpec<'a> {
    pub(super) sha: String,
    pub(super) predecessor: Option<(&'a str, &'a str)>,
    pub(super) boot: String,
}

fn current_boot() -> Result<String> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let boot = boot.trim_end();
    if boot.len() != 36
        || !boot.bytes().enumerate().all(|(index, b)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
    {
        bail!("checked Stop host boot identity is invalid");
    }
    Ok(boot.into())
}

pub(super) fn launch_spec<'a>(
    cfg: &Config,
    key: &Key,
    record: &'a BTreeMap<String, String>,
) -> Result<StopSpec<'a>> {
    if linux_key_from_record(&key.name, record)? != *key
        || record.get("BINARY").map(String::as_str) != Some(cfg.micro_bin.as_str())
        || cfg.micro_bin.is_empty()
    {
        bail!("checked Stop held app key or configured executable differs");
    }
    let predecessor = match instance_value(record, "PROJECT_INTENT")? {
        "create"
            if key.disk == key.attempt
                && !record.contains_key("PREVIOUS_ATTEMPT_ID")
                && !record.contains_key("PREVIOUS_TERMINAL_SHA256") =>
        {
            None
        }
        "resume" => {
            let attempt = instance_value(record, "PREVIOUS_ATTEMPT_ID")?;
            let sha = instance_value(record, "PREVIOUS_TERMINAL_SHA256")?;
            if attempt == key.attempt || !hex(attempt, 32) || !hex(sha, 64) {
                bail!("checked Stop app predecessor is partial or foreign");
            }
            Some((attempt, sha))
        }
        _ => bail!("checked Stop app launch intent is partial or foreign"),
    };
    let dir = instance_dir(cfg, &key.name);
    let spec = spawn_spec_json(
        record,
        &key.name,
        &dir.join(SOCKET_NAME),
        &dir.join("overlay.img"),
    )?;
    Ok(StopSpec {
        sha: format!("{:x}", Sha256::digest(spec.as_bytes())),
        predecessor,
        boot: current_boot()?,
    })
}

fn metadata(cfg: &Config, key: &Key) -> Result<BTreeMap<String, String>> {
    key.verify()?;
    require_no_legacy_metadata(cfg, &key.name)?;
    let record = read_instance(cfg, &key.name)?;
    if linux_key_from_record(&key.name, &record)? != *key
        || record.get("BINARY").map(String::as_str) != Some(cfg.micro_bin.as_str())
    {
        bail!("checked Linux Stop app binding differs");
    }
    launch_spec(cfg, key, &record)?;
    Ok(record)
}

fn ready_revision(cfg: &Config, key: &Key, observed: &DelegatedStatusReply) -> Result<Revision> {
    if observed.json["agent"]["peer"].as_str() != Some("v2")
        || observed.json["agent"]["flush"].as_bool() != Some(true)
    {
        bail!("checked Linux Stop requires observed guest flush capability");
    }
    let expected = crate::api::StartingProjectRun {
        name: &key.name,
        owner: &key.owner,
        generation: &key.generation,
        attempt_id: &key.attempt,
        disk_id: Some(&key.disk),
        image_digest: &key.image_digest,
    };
    verify_linux_ready_observation(cfg, &expected, observed)?;
    let pid = observed.json["pid"]
        .as_u64()
        .and_then(|pid| u32::try_from(pid).ok())
        .context("checked Linux Stop missing committed process")?;
    let boot = current_boot()?;
    let commit_sha = commit_digest(cfg, key, pid, &boot)?;
    verify_linux_ready_observation(cfg, &expected, observed)?;
    if commit_digest(cfg, key, pid, &boot)? != commit_sha || current_boot()? != boot {
        bail!("checked Linux Stop commitment changed");
    }
    Ok(Revision::Active { pid, commit_sha })
}

fn stopped_revision(
    cfg: &Config,
    key: &Key,
    record: &BTreeMap<String, String>,
    pin: &OsStr,
) -> Result<Revision> {
    let spec = launch_spec(cfg, key, record)?;
    let proof = terminal_snapshot(cfg, key, &spec.sha, spec.predecessor, &spec.boot)?;
    raw_stopped_status(cfg, key, pin, proof.pid)?;
    if terminal_snapshot(cfg, key, &spec.sha, spec.predecessor, &spec.boot)? != proof
        || current_boot()? != spec.boot
    {
        bail!("checked Linux Stop terminal changed during status");
    }
    Ok(Revision::Stopped {
        pid: proof.pid,
        terminal_sha: proof.sha,
    })
}

fn inspect(cfg: &Config, key: &Key, pin: &OsStr) -> Result<Admission> {
    check_pin(pin)?;
    let before = metadata(cfg, key)?;
    let observed = read_delegated_status(cfg, &key.name, || Ok(QUERY_TIMEOUT))?;
    let revision = match observed.state.as_deref() {
        Some("running") => ready_revision(cfg, key, &observed)?,
        Some("stopped") => stopped_revision(cfg, key, &before, pin)?,
        _ => bail!("checked Linux Stop requires exact active or qualified stopped evidence"),
    };
    if metadata(cfg, key)? != before {
        bail!("checked Linux Stop app binding changed");
    }
    check_pin(pin)?;
    Ok(Admission {
        pin: pin.to_owned(),
        metadata: before,
        revision,
    })
}

fn stop_arguments(key: &Key) -> [&str; 10] {
    [
        "stop",
        "--name",
        &key.name,
        "--generation",
        &key.generation,
        "--attempt",
        &key.attempt,
        "--owner",
        &key.owner,
        "--flush-guest",
    ]
}

fn verify_stdout(output: &[u8], terminal: &TerminalSnapshot) -> Result<()> {
    if output.strip_suffix(b"\n") != Some(terminal.raw.as_slice()) {
        bail!("checked Linux Stop stdout is not the exact qualified terminal v3 plus one newline");
    }
    Ok(())
}

/// Read the pinned provider's *raw* stopped status; the shared canonical
/// validator rejects unknown/duplicate fields, noncanonical JSON, wrong
/// agent state and any exit other than success. A status query is read-only.
fn raw_stopped_status(cfg: &Config, key: &Key, pin: &OsStr, pid: u32) -> Result<()> {
    check_pin(pin)?;
    let output = super::super::run_bounded(
        vmicro_command_with_digest(cfg, Some(pin))?.args([
            "status",
            "--name",
            &key.name,
            "--read-only",
        ]),
        QUERY_TIMEOUT,
        "vmicro checked stopped status",
    )?;
    if !output.status.success() {
        bail!("checked Stop did not return a successful stopped status");
    }
    check_stopped_status(&output.stdout, key, pid)?;
    check_pin(pin)
}

fn verify_stop_reply(cfg: &Config, key: &Key, proof: &Admission, output: &[u8]) -> Result<()> {
    let Revision::Active { pid, commit_sha } = &proof.revision else {
        bail!("checked Stop requires the previously admitted active revision");
    };
    check_pin(&proof.pin)?;
    let spec = launch_spec(cfg, key, &proof.metadata)?;
    let before = terminal_snapshot(cfg, key, &spec.sha, spec.predecessor, &spec.boot)?;
    check_admitted_terminal(&before, *pid, commit_sha)?;
    verify_stdout(output, &before)?;
    raw_stopped_status(cfg, key, &proof.pin, *pid)?;
    let after = terminal_snapshot(cfg, key, &spec.sha, spec.predecessor, &spec.boot)?;
    check_admitted_terminal(&after, *pid, commit_sha)?;
    if after != before || current_boot()? != spec.boot {
        bail!("checked Linux Stop exact terminal changed after typed status");
    }
    check_pin(&proof.pin)
}

impl StopDriver for VmicroStop {
    type Admission = Admission;

    fn preflight(&mut self, cfg: &Config, key: &Key) -> Result<Admission> {
        let pin = require_pin()?;
        // Legacy/partial app metadata is refused before querying the provider.
        metadata(cfg, key)?;
        require_implementation(cfg, &pin)?;
        inspect(cfg, key, &pin)
    }

    fn already_stopped(&self, proof: &Admission) -> bool {
        matches!(proof.revision, Revision::Stopped { .. })
    }

    fn recheck(&mut self, cfg: &Config, key: &Key, proof: &Admission) -> Result<()> {
        require_implementation(cfg, &proof.pin)?;
        if inspect(cfg, key, &proof.pin)? != *proof {
            bail!("checked Linux Stop admission changed; no dispatch");
        }
        Ok(())
    }

    fn dispatch_and_verify(&mut self, cfg: &Config, key: &Key, proof: &Admission) -> Result<()> {
        if self.already_stopped(proof) {
            bail!("already-qualified Stop is never dispatched");
        }
        if metadata(cfg, key)? != proof.metadata {
            bail!("checked Linux Stop app binding changed at dispatch");
        }
        check_pin(&proof.pin)?;
        let mut command = vmicro_command_with_digest(cfg, Some(&proof.pin))?;
        command.args(stop_arguments(key));
        let output = run_direct_stop(cfg, command)?;
        verify_stop_reply(cfg, key, proof, &output)?;
        if metadata(cfg, key)? != proof.metadata {
            bail!("checked Linux Stop app binding changed after terminal");
        }
        Ok(())
    }
}

fn anonymous_capture(parent: &File) -> Result<File> {
    // SAFETY: held qualified directory and fixed relative pathname ".".
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c".".as_ptr(),
            libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("checked Stop capture unavailable");
    }
    // SAFETY: a successful openat transferred the sole newly opened fd.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn read_capture(file: &File) -> Result<Vec<u8>> {
    use std::io::{Seek as _, SeekFrom};
    let before = file.metadata()?;
    if before.len() > OUTPUT_LIMIT {
        bail!("checked Stop output exceeds bounded receipt size");
    }
    let mut reader = file.try_clone()?;
    reader.seek(SeekFrom::Start(0))?;
    let mut raw = Vec::new();
    reader.take(OUTPUT_LIMIT + 1).read_to_end(&mut raw)?;
    let after = file.metadata()?;
    if raw.len() as u64 != before.len()
        || before.len() != after.len()
        || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
    {
        bail!("checked Stop captured output changed or exceeded bounds");
    }
    Ok(raw)
}

fn await_direct_stop(
    mut observe: impl FnMut() -> std::io::Result<Option<ExitStatus>>,
    deadline: Instant,
    now: impl Fn() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            bail!("checked Stop direct child deadline elapsed; outcome uncertain");
        }
        if let Some(status) = observe()? {
            if now() >= deadline || !status.success() {
                bail!("checked Stop direct child did not complete successfully within deadline");
            }
            return Ok(());
        }
        sleep(remaining.min(Duration::from_millis(25)));
    }
}

fn reap_uncertain(mut child: Child) -> Result<()> {
    if child.try_wait().ok().flatten().is_none() {
        // Retain direct-child custody while this process lives. No signal,
        // process-group termination, retry, or provider adoption.
        let _reaper = std::thread::Builder::new()
            .name("vmicro-stop-reaper".into())
            .spawn(move || {
                let _ = child.wait();
            })
            .context("cannot install uncertain direct-child reaper; never signal or retry")?;
    }
    Ok(())
}

// Anonymous captures have bounded receipt reads and periodic size checks,
// not a hard filesystem quota. On timeout the direct child may continue
// writing until it exits. The reaper is in-process only, not persistent
// custody across an app restart; the durable phase stays Stopping.
fn run_direct_stop(cfg: &Config, mut command: Command) -> Result<Vec<u8>> {
    let root = app_metadata_linux::checked_stop_root(&cfg.state_dir)?
        .context("missing checked Stop state root")?;
    let stdout = anonymous_capture(&root)?;
    let stderr = anonymous_capture(&root)?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout.try_clone()?))
        .stderr(Stdio::from(stderr.try_clone()?))
        .process_group(0);
    let deadline = Instant::now() + STOP_WAIT;
    let mut child = command.spawn().context("checked Stop dispatch failed")?;
    if let Err(error) = await_direct_stop(
        || {
            if stdout.metadata()?.len() > OUTPUT_LIMIT || stderr.metadata()?.len() > OUTPUT_LIMIT {
                return Err(std::io::Error::other(
                    "checked Stop output exceeded bounded receipt size",
                ));
            }
            child.try_wait()
        },
        deadline,
        Instant::now,
        std::thread::sleep,
    ) {
        if let Err(reaper) = reap_uncertain(child) {
            return Err(error).context(format!("{reaper:#}"));
        }
        return Err(error);
    }
    let output = read_capture(&stdout)?;
    // Read only a bounded amount; stderr is diagnostic, never proof.
    read_capture(&stderr)?;
    if Instant::now() >= deadline {
        bail!("checked Stop receipt deadline elapsed; outcome uncertain");
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::os::unix::process::ExitStatusExt as _;

    #[test]
    fn checked_stop_accepts_implementation_without_growth_readiness() {
        assert!(require_pin_value(None).is_err());
        assert!(require_pin_value(Some("not-a-sha".into())).is_err());
        assert!(require_pin_value(Some("a".repeat(64).into())).is_ok());
        assert!(require_pin_value(Some(format!("sha256:{}", "A".repeat(64)).into())).is_ok());
        assert!(require_pin_value(Some(format!("SHA256:{}", "a".repeat(64)).into())).is_err());
        let capabilities = serde_json::json!({
            "schema_version":1,"managed_firecracker_lifecycle_implementation_v2":true,
            "managed_firecracker_lifecycle_v2":false
        });
        assert!(check_implementation(&capabilities).is_ok());
        assert!(
            check_implementation(&serde_json::json!({
                "schema_version":1,"managed_firecracker_lifecycle_v2":true
            }))
            .is_err()
        );
    }

    #[test]
    fn checked_stop_direct_child_timeout_and_nonzero_never_become_success() {
        let started = Instant::now();
        let now = Cell::new(started);
        let deadline = started + Duration::from_millis(5);
        let waits = Cell::new(0);
        assert!(
            await_direct_stop(
                || Ok(None),
                deadline,
                || now.get(),
                |delay| {
                    waits.set(waits.get() + 1);
                    now.set(now.get() + delay);
                }
            )
            .is_err()
        );
        assert_eq!(now.get(), deadline);
        assert_eq!(waits.get(), 1);
        for raw in [0, 1 << 8, libc::SIGTERM] {
            let result = await_direct_stop(
                || Ok(Some(ExitStatus::from_raw(raw))),
                deadline,
                || started,
                |_| waits.set(waits.get() + 1),
            );
            assert_eq!(result.is_ok(), raw == 0);
        }
        assert_eq!(waits.get(), 1);
    }

    #[test]
    fn checked_stop_command_uses_exact_operands_and_no_disk_or_force_flag() {
        let key = Key {
            name: "worker".into(),
            owner: format!("p{}", "a".repeat(64)),
            generation: "b".repeat(32),
            attempt: "c".repeat(32),
            disk: "d".repeat(32),
            image_digest: format!("sha256:{}", "e".repeat(64)),
        };
        assert_eq!(
            stop_arguments(&key),
            [
                "stop",
                "--name",
                "worker",
                "--generation",
                &key.generation,
                "--attempt",
                &key.attempt,
                "--owner",
                &key.owner,
                "--flush-guest"
            ]
        );
    }

    #[test]
    fn checked_stop_capture_is_anonymous_and_refuses_oversize() -> Result<()> {
        use std::io::Write as _;
        let tmp = crate::testutil::TempDir::new(&std::env::temp_dir(), "checked-stop-capture");
        let root = File::open(tmp.path())?;
        let mut file = anonymous_capture(&root)?;
        file.write_all(b"exact")?;
        assert_eq!(read_capture(&file)?, b"exact");
        assert_eq!(std::fs::read_dir(tmp.path())?.count(), 0);
        file.set_len(OUTPUT_LIMIT + 1)?;
        assert!(read_capture(&file).is_err());
        Ok(())
    }

    #[test]
    fn checked_stop_stdout_requires_exact_single_complete_terminal() {
        let raw = b"{\"schema\":\"terminal/v3\",\"nonce\":\"exact\"}".to_vec();
        let proof = TerminalSnapshot {
            raw: raw.clone(),
            sha: "f".repeat(64),
            pid: 42,
            commit_sha: "e".repeat(64),
        };
        let mut framed = raw.clone();
        framed.push(b'\n');
        assert!(verify_stdout(&framed, &proof).is_ok());
        assert!(verify_stdout(&raw, &proof).is_err());
        framed.push(b'\n');
        assert!(verify_stdout(&framed, &proof).is_err());
        assert!(
            verify_stdout(
                b"{\"schema\":\"terminal/v3\",\"nonce\":\"other\"}\n",
                &proof
            )
            .is_err()
        );
    }
}
