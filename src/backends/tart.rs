//! The tart backend: thin wrappers over the tart CLI plus VM state/mode
//! detection. This is the implementation behind `crate::api` — domain code
//! never imports this module directly.

use super::roster_table::{parse_list_state, parse_list_state_checked};
use super::{Backend, BackendKind, RunMode};
#[cfg(unix)]
use crate::application::exit::FailureContext as _;
use crate::application::exit::{self, Failure};
use crate::config::Config;
use crate::fsx::which;
use crate::platform::GuestOs;
use anyhow::{Context, Result, bail};
#[cfg(unix)]
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The singleton tart backend (stateless — the configuration carries settings).
pub(super) static TART: TartBackend = TartBackend;

/// cirruslabs tart via its CLI (macOS hosts, macOS/Linux guests).
pub(super) struct TartBackend;

impl Backend for TartBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Tart
    }

    /// `require_tart()` analogue: the binary must exist (in PATH or by explicit path).
    fn require(&self, cfg: &Config) -> Result<()> {
        if which(&cfg.tart_bin).is_none() {
            bail!("Tart not found. Install it: brew install openai/tools/tart");
        }
        Ok(())
    }

    /// `tart --version` (or "ok" when the output cannot be read) — `init` prints it.
    fn version(&self, cfg: &Config) -> String {
        Command::new(&cfg.tart_bin)
            .arg("--version")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ok".to_string())
    }

    /// `vm_exists_tart()` analogue: `tart list --quiet | grep -qx NAME`.
    fn exists(&self, cfg: &Config, name: &str) -> Result<bool> {
        Ok(self.list(cfg)?.iter().any(|n| n == name))
    }

    /// `tart list --quiet`, one name per line. A failed command is an error,
    /// never an empty registry.
    fn list(&self, cfg: &Config) -> Result<Vec<String>> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).args(["list", "--quiet"]),
            super::QUERY_TIMEOUT,
            "tart list --quiet",
        )?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("tart list --quiet failed ({}): {}", out.status, err.trim());
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// `vm_state()` analogue: the honest status from `tart list` — `tart ip` may
    /// return a stale DHCP lease after stop. 2.x format: Source Name … State (last column).
    fn state(&self, cfg: &Config, name: &str) -> Option<String> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).arg("list"),
            super::QUERY_TIMEOUT,
            "tart list",
        )
        .ok()?;
        parse_list_state(&String::from_utf8_lossy(&out.stdout), name)
    }

    fn state_checked(&self, cfg: &Config, name: &str) -> Result<Option<String>> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).arg("list"),
            super::QUERY_TIMEOUT,
            "tart list for VM status",
        )?;
        if !out.status.success() {
            bail!(
                "tart list failed while checking VM '{name}' status ({})",
                out.status
            );
        }
        parse_list_state_checked(&String::from_utf8_lossy(&out.stdout), name)
    }

    fn state_checked_timeout(
        &self,
        cfg: &Config,
        name: &str,
        timeout: Duration,
    ) -> Result<Option<String>> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).arg("list"),
            timeout,
            "tart list status query",
        )?;
        if !out.status.success() {
            bail!(
                "tart list failed while checking VM '{name}' status ({})",
                out.status
            );
        }
        parse_list_state_checked(&String::from_utf8_lossy(&out.stdout), name)
    }

    fn running(&self, cfg: &Config, name: &str) -> bool {
        self.state(cfg, name).as_deref() == Some("running")
    }

    /// The VM IP: stdout of `tart ip NAME`, or empty on any failure.
    fn ip(&self, cfg: &Config, name: &str) -> Option<String> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).args(["ip", name]),
            super::QUERY_TIMEOUT,
            "tart ip",
        )
        .ok()?;
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    /// `require_running()`: the VM must be running and have an IP; returns the IP.
    fn require_running(&self, cfg: &Config, name: &str) -> Result<String> {
        if self.state_checked(cfg, name)?.as_deref() != Some("running") {
            bail!("VM '{name}' is not running. Try: vmcrate start {name}");
        }
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).args(["ip", name]),
            super::QUERY_TIMEOUT,
            "tart ip",
        )?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("tart ip {name} failed ({}): {}", out.status, err.trim());
        }
        let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if ip.is_empty() {
            bail!("VM '{name}' is running but has no IP yet — wait a few seconds");
        }
        Ok(ip)
    }

    /// `tart pull IMAGE` with inherited stdio (progress goes to the terminal).
    fn pull(&self, cfg: &Config, image: &str) -> Result<()> {
        let status = Command::new(&cfg.tart_bin)
            .args(["pull", image])
            .status()
            .context("failed to spawn tart pull")?;
        if !status.success() {
            bail!("tart pull {image} failed ({status})");
        }
        Ok(())
    }

    /// `tart clone IMAGE NAME` with inherited stdio.
    fn clone(&self, cfg: &Config, image: &str, name: &str) -> Result<()> {
        let status = Command::new(&cfg.tart_bin)
            .args(["clone", image, name])
            .status()
            .context("failed to spawn tart clone")?;
        if !status.success() {
            bail!("tart clone {image} {name} failed ({status})");
        }
        Ok(())
    }

    /// The `tart set NAME --cpu N --memory MB` analogue (resources are persistent in tart 2.x).
    fn set_resources(&self, cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).args(["set", name, "--cpu", cpu, "--memory", memory]),
            super::MUTATE_TIMEOUT,
            "tart set",
        )?;
        if !out.status.success() {
            bail!("tart set {name} failed ({})", out.status);
        }
        Ok(())
    }

    /// `tart set NAME --disk-size GB` — the new VM disk size.
    /// tart only grows a disk; shrinking fails (handled in create).
    fn set_disk_size(&self, cfg: &Config, name: &str, disk_gb: &str) -> Result<()> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).args(["set", name, "--disk-size", disk_gb]),
            super::MUTATE_TIMEOUT,
            "tart set --disk-size",
        )?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("tart set {name} --disk-size {disk_gb}: {}", err.trim());
        }
        Ok(())
    }

    /// `tart stop NAME 2>/dev/null || true` (best effort).
    fn stop(&self, cfg: &Config, name: &str) {
        let _ = Command::new(&cfg.tart_bin)
            .args(["stop", name])
            .stderr(Stdio::null())
            .status();
    }

    fn stop_checked(&self, cfg: &Config, name: &str, timeout: Duration) -> Result<()> {
        let out = super::run_bounded(
            Command::new(&cfg.tart_bin).args(["stop", name]),
            timeout,
            "tart stop",
        )?;
        let status = out.status;
        if !status.success() {
            bail!("tart stop {name} failed ({status})");
        }
        Ok(())
    }

    /// `printf 'y\n' | tart delete NAME 2>/dev/null || true` (best effort).
    fn delete(&self, cfg: &Config, name: &str) {
        let Ok(mut child) = Command::new(&cfg.tart_bin)
            .args(["delete", name])
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(b"y\n");
        }
        let _ = child.wait();
    }

    fn delete_checked_timeout(&self, cfg: &Config, name: &str, timeout: Duration) -> Result<()> {
        let out = super::run_bounded_input(
            Command::new(&cfg.tart_bin).args(["delete", name]),
            timeout,
            "tart delete",
            Some(b"y\n"),
        )?;
        if !out.status.success() {
            bail!("tart delete {name} failed ({})", out.status);
        }
        Ok(())
    }

    /// The `nohup tart run … > log 2>&1 &` analogue: an own process group
    /// (terminal signals cannot reach it), stdout/stderr go to the log, the
    /// pid lands in the .pid file. The parent never waits, so the child is
    /// re-parented on exit — no zombies.
    //
    // Detachment is Unix-only by nature (process groups + the 0600 log
    // guarantee); non-Unix hosts fail closed instead of dropping either
    // guarantee (house pattern of `fsx::windows`).
    #[cfg(unix)]
    fn run_detached(&self, cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::process::CommandExt;
        let log = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(log_file)
            .with_context(|| format!("cannot open the log file {}", log_file.display()))?;
        let stderr = log.try_clone().context("failed to clone the log handle")?;
        let child = Command::new(&cfg.tart_bin)
            .arg("run") // detached: nohup semantics, own process group
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr))
            .process_group(0)
            .spawn()
            .with_context(|| format!("failed to spawn {} run", cfg.tart_bin))?;
        Ok(child.id())
    }

    #[cfg(not(unix))]
    fn run_detached(&self, cfg: &Config, _args: &[String], _log_file: &Path) -> Result<u32> {
        bail!(
            "detached `{}` runs require Unix process groups and 0600 log files; \
             Windows hosts are not supported yet",
            cfg.tart_bin
        )
    }

    /// `vm_run_mode()` analogue: gui | headless from the live `tart run … NAME`
    /// cmdline. More reliable than guessing from the pid file.
    // Structural debt (r11-s4c inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
    #[allow(clippy::excessive_nesting)]
    fn run_mode_from_ps(&self, ps: &[String], name: &str) -> Option<RunMode> {
        let mut found = None;
        for line in ps {
            if line.contains("tart run") && line.split_whitespace().last() == Some(name) {
                found = Some(if line.contains("--no-graphics") {
                    RunMode::Headless
                } else {
                    RunMode::Gui
                });
            }
        }
        found
    }

    /// Pure assembly of the `tart run` arguments (security checks happen
    /// before this). tart format: `--dir=NAME:HOST_PATH[:ro]`; the last argument
    /// is the VM name.
    fn build_run_args(
        &self,
        gui: bool,
        os: &str,
        rosetta: &str,
        mounts: &[crate::state::Mount],
        vm_sync_root: &Path,
    ) -> Vec<String> {
        let mut args = Vec::new();
        if !gui {
            args.push("--no-graphics".to_string()); // tart 2.x has no --headless flag
        }
        if GuestOs::parse(os) == Some(GuestOs::Linux) && rosetta == "yes" {
            // tart detects the guest type from the VM config itself (--linux is gone in 2.x)
            args.push("--rosetta".to_string());
            args.push("rosetta".to_string());
        }
        for m in mounts {
            if m.host.is_empty() {
                continue;
            }
            // sanitized: the guest receives the secret-free copy, always read-only
            let host = if m.has_flag("sanitize") {
                vm_sync_root.join(&m.alias).to_string_lossy().to_string()
            } else {
                m.host.clone()
            };
            let mut spec = format!("{}:{}", m.alias, host);
            if m.has_flag("ro") || m.has_flag("sanitize") {
                spec.push_str(":ro");
            }
            args.push(format!("--dir={spec}"));
        }
        args
    }

    /// The `tart run …` line exactly as it will be executed.
    fn describe_run(&self, cfg: &Config, args: &[String]) -> String {
        format!("{} run {}", cfg.tart_bin, args.join(" "))
    }
}

// ---------------------------------------------------------------------------
// Project driver for the `macos/arm64 full/tart` profile.
//
// Project machines never share a name with a user's own VMs, are cloned only
// from a digest-pinned OCI reference that is already in the local cache, run
// with no host directory shares, and are identified by the kernel identity of
// the `tart run` process rather than by name. Every mutation is bounded.
// ---------------------------------------------------------------------------

/// A sampled process discriminator: PID plus start time (seconds on macOS,
/// clock ticks on Linux). Not a held object or safe signal authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct ProcessIdentity {
    pub pid: u32,
    pub start_seconds: u64,
}

/// The Tart minor release this candidate was verified with. A different
/// `major.minor` is refused before any effect: the isolation flags, the
/// holder protocol and the stop semantics are not assumed to hold there.
const VERIFIED_TART_RELEASE: &str = "2.42";

/// Deadline for one readiness probe through the guest agent.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Output a single `project exec` may produce per stream.
const EXEC_OUTPUT_CAP: usize = 8 * 1024 * 1024;

/// The fixed, host-authored command that asks a systemd guest to power off.
/// It is a constant, not guest input, and runs through the guest agent.
const POWEROFF_COMMAND: &str = "nohup /usr/bin/sudo -n /bin/systemctl poweroff >/dev/null 2>&1 &";

#[cfg(target_os = "macos")]
fn probe_pid(pid: u32) -> Result<Option<ProcessIdentity>> {
    let native_pid = i32::try_from(pid).context("invalid Tart PID")?;
    if native_pid < 2 {
        bail!("invalid Tart PID");
    }
    // SAFETY: this plain C record is fully initialized before proc_pidinfo.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = i32::try_from(size_of::<libc::proc_bsdinfo>())?;
    // SAFETY: errno is thread-local; the supplied record is correctly sized.
    let written = unsafe {
        *libc::__error() = 0;
        libc::proc_pidinfo(
            native_pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast::<libc::c_void>(),
            size,
        )
    };
    if written == 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        return Ok(None);
    }
    if written != size || info.pbi_pid != pid {
        bail!("Tart process observation is unavailable or incomplete");
    }
    if info.pbi_status == libc::SZOMB {
        return Ok(None);
    }
    if !matches!(
        info.pbi_status,
        libc::SIDL | libc::SRUN | libc::SSLEEP | libc::SSTOP
    ) || info.pbi_start_tvsec == 0
    {
        bail!("Tart process state or start time is unavailable");
    }
    Ok(Some(ProcessIdentity {
        pid,
        start_seconds: info.pbi_start_tvsec,
    }))
}

#[cfg(target_os = "linux")]
fn probe_pid(pid: u32) -> Result<Option<ProcessIdentity>> {
    if pid < 2 {
        bail!("invalid Tart PID");
    }
    // Only a definite missing proc entry is absence; permission or malformed
    // content is not a terminal process observation.
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    parse_linux_stat(pid, &stat)
}

#[cfg(target_os = "linux")]
fn parse_linux_stat(pid: u32, stat: &str) -> Result<Option<ProcessIdentity>> {
    let (prefix, tail) = stat.rsplit_once(") ").context("malformed proc stat")?;
    let actual_pid: u32 = prefix
        .split_once(" (")
        .context("malformed proc stat PID")?
        .0
        .parse()?;
    if actual_pid != pid {
        bail!("proc stat PID does not match");
    }
    let mut fields = tail.split_whitespace();
    let state = fields.next().context("missing proc stat state")?;
    let start_seconds: u64 = fields
        .nth(18)
        .context("missing proc stat start time")?
        .parse()?;
    if matches!(state, "Z" | "X") {
        return Ok(None);
    }
    if !matches!(state, "R" | "S" | "D" | "T" | "t" | "I" | "W" | "P") || start_seconds == 0 {
        bail!("invalid proc stat identity");
    }
    Ok(Some(ProcessIdentity { pid, start_seconds }))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn probe_pid(_pid: u32) -> Result<Option<ProcessIdentity>> {
    bail!("Tart process observation is unavailable on this platform")
}

/// A successful sample of one running process (launch helper only).
#[cfg(unix)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn process_identity(pid: u32) -> Option<ProcessIdentity> {
    probe_pid(pid).ok().flatten()
}

/// Result of reading the recorded process discriminator. Unavailable and
/// malformed kernel observations are errors, never confirmed absence.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn observe_process(identity: ProcessIdentity) -> Result<bool> {
    Ok(probe_pid(identity.pid)? == Some(identity))
}

/// A positive live sample (never use its false result as a terminal proof).
#[cfg(unix)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn identity_alive(identity: ProcessIdentity) -> bool {
    observe_process(identity).unwrap_or(false)
}

/// The Tart registry name of a project machine. The owner prefix binds the
/// name to one manifest, so an ordinary `tart` VM can never be addressed by a
/// project command, and two projects cannot collide.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn project_vm_name(owner: &str, machine: &str) -> Result<String> {
    registry_name("veltile", owner, machine)
}

/// Only for verifying an existing owner- and generation-bound record.
#[cfg(unix)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn matches_recorded_name(owner: &str, machine: &str, recorded: &str) -> bool {
    [
        project_vm_name(owner, machine),
        registry_name("bewray", owner, machine),
    ]
    .into_iter()
    .any(|result| result.is_ok_and(|name| name == recorded))
}

fn registry_name(prefix: &str, owner: &str, machine: &str) -> Result<String> {
    crate::security::check_vm_name(machine)?;
    let short = owner
        .get(..17)
        .filter(|prefix| {
            prefix.starts_with('p')
                && prefix[1..]
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .context("project owner must be a 16-hex-digit hash")?;
    let name = format!("{prefix}-{short}-{machine}");
    if name.len() > 64 || name.contains(['/', '\\', ':']) {
        bail!("'{machine}': derived Tart name is not a safe registry name");
    }
    Ok(name)
}

/// Turn `image` + `imageDigest` into the single pinned OCI reference Tart is
/// asked to clone. A floating tag is never accepted: the reference must be
/// `repository@sha256:<64 hex>`, and an inline digest must agree with
/// `imageDigest`.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn pinned_image_reference(image: &str, digest: &str) -> Result<String> {
    let valid_digest = digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    });
    if !valid_digest {
        bail!("imageDigest must be sha256: followed by 64 lowercase hex digits");
    }
    let (repository, inline) = match image.split_once('@') {
        Some((repository, inline)) => (repository, Some(inline)),
        None => (image, None),
    };
    if let Some(inline) = inline
        && inline != digest
    {
        bail!("image carries a different digest than imageDigest");
    }
    let bare = repository
        .rsplit('/')
        .next()
        .is_some_and(|segment| !segment.contains(':'))
        && repository.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'/' | b'\x3a' | b'_' | b'-')
        })
        && repository.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit());
    if repository.is_empty() || !bare {
        bail!("image must be a repository without a tag; the tag is replaced by imageDigest");
    }
    Ok(format!("{repository}@{digest}"))
}

/// The resolved Tart executable and its version, or a refusal naming the
/// verified release. Nothing is cloned or started before this check.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn verified_tart(cfg: &Config) -> Result<(PathBuf, String)> {
    let path = which(&cfg.tart_bin)
        .map(|path| path.canonicalize().unwrap_or(path))
        .with_context(|| format!("Tart not found at '{}'", cfg.tart_bin))?;
    let out = super::run_bounded(
        Command::new(&path).arg("--version"),
        super::QUERY_TIMEOUT,
        "tart --version",
    )?;
    let version = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let release = version
        .strip_prefix("tart ")
        .unwrap_or(&version)
        .split('.')
        .take(2)
        .collect::<Vec<_>>()
        .join(".");
    if release != VERIFIED_TART_RELEASE {
        bail!(
            "Tart {version} is not a verified release of this candidate (verified: {VERIFIED_TART_RELEASE}.x)"
        );
    }
    Ok((path, version))
}

/// One row of `tart list --format json`. The text listing is not parsed:
/// it is localized (units, relative dates), which shifts every column.
#[derive(Debug, PartialEq, Eq, serde::Deserialize)]
struct ListedRow {
    #[serde(rename = "Source")]
    source: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "State")]
    state: String,
}

fn parse_list(json: &[u8]) -> Result<Vec<ListedRow>> {
    serde_json::from_slice(json).context("tart list --format json returned an unreadable answer")
}

fn list_rows(cfg: &Config) -> Result<Vec<ListedRow>> {
    let out = super::run_bounded(
        Command::new(&cfg.tart_bin).args(["list", "--format", "json"]),
        super::QUERY_TIMEOUT,
        "tart list",
    )?;
    if !out.status.success() {
        bail!("tart list failed ({})", out.status);
    }
    parse_list(&out.stdout)
}

/// Whether the pinned image is already in the local Tart cache. This
/// candidate never downloads: an absent image is an explicit `tart pull`
/// away, done by the operator, never a side effect of `apply`.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn pinned_image_cached(cfg: &Config, reference: &str) -> Result<bool> {
    Ok(list_rows(cfg)?
        .iter()
        .any(|row| row.source == "OCI" && row.name == reference))
}

/// Whether a VM with this exact name exists in the local Tart registry.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn project_vm_exists(cfg: &Config, vm_name: &str) -> Result<bool> {
    Ok(list_rows(cfg)?
        .iter()
        .any(|row| row.source == "local" && row.name == vm_name))
}

/// The provider's own view of one local VM's power state.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn project_vm_state(cfg: &Config, vm_name: &str) -> Result<Option<String>> {
    Ok(list_rows(cfg)?
        .into_iter()
        .find(|row| row.source == "local" && row.name == vm_name)
        .map(|row| row.state))
}

/// Clone the pinned reference into a fresh project VM. Refuses to touch an
/// existing name: Tart's `--overwrite` is never used.
#[cfg(unix)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn clone_project_vm(
    cfg: &Config,
    reference: &str,
    vm_name: &str,
    cpu: u32,
    memory_mib: u32,
) -> Result<()> {
    if project_vm_exists(cfg, vm_name)? {
        bail!("Tart VM '{vm_name}' already exists; refusing to overwrite it");
    }
    let out = super::run_bounded(
        Command::new(&cfg.tart_bin).args(["clone", reference, vm_name]),
        // A cached clone is an APFS copy-on-write and returns in seconds; the
        // bound only catches a clone that silently started downloading.
        Duration::from_secs(120),
        "tart clone",
    )?;
    if !out.status.success() {
        bail!(
            "tart clone {reference} {vm_name} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    TartBackend.set_resources(cfg, vm_name, &cpu.to_string(), &memory_mib.to_string())?;
    Ok(())
}

/// Start a detached child in its own process group with a private log.
/// Returns the child's kernel identity, read before anything else can reuse
/// the PID. Unix-only: process groups and 0600 logs are the guarantees.
#[cfg(unix)]
fn spawn_detached(mut command: Command, log_file: &Path) -> Result<ProcessIdentity> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::CommandExt;
    let log = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(log_file)
        .with_context(|| format!("cannot open the log file {}", log_file.display()))?;
    let stderr = log.try_clone().context("failed to clone the log handle")?;
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(stderr))
        .process_group(0)
        .spawn()
        .context("cannot start detached project process")?;
    process_identity(child.id()).with_context(|| format!("process {} exited at start", child.id()))
}

/// Launch a project VM with its only network attachment bound to a
/// discard-only socket held by a dedicated holder process. `holder_config`
/// is the private JSON file the holder reads; `runtime_path` is where it
/// publishes the Tart child's identity. Returns that identity once the
/// kernel confirms it.
#[cfg(unix)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn launch_isolated(
    exe: &Path,
    holder_config: &Path,
    runtime_path: &Path,
    log_file: &Path,
) -> Result<ProcessIdentity> {
    let exe = exe
        .canonicalize()
        .context("cannot resolve the vmcrate executable")?;
    let mut command = Command::new(&exe);
    command
        .arg(HOLDER_SUBCOMMAND)
        .arg("--config")
        .arg(holder_config);
    let holder = spawn_detached(command, log_file)
        .kind_with(Failure::Provider, || "isolated launch".to_owned())?;
    // The holder publishes within milliseconds of a successful launch; the
    // bound covers a slow first start of the Virtualization framework.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let publication = crate::isolated_network::read_published_identity(runtime_path);
        if let Ok(Some(identity)) = &publication
            && observe_process(*identity).kind_with(Failure::Uncertain, || {
                "cannot verify published Tart child".to_owned()
            })?
        {
            return Ok(*identity);
        }
        if !observe_process(holder).kind_with(Failure::Uncertain, || {
            "cannot verify Tart holder".to_owned()
        })? {
            let tail = crate::logging::read_tail(log_file, 4096).unwrap_or_default();
            if matches!(publication, Ok(None)) {
                return Err(exit::error(
                    Failure::Provider,
                    format!("isolated launch exited before publishing the VM identity: {tail}"),
                ));
            }
            // An incomplete or ended published attempt is evidence, not a
            // clean refusal. No retry or pathname replacement is authorized.
            return Err(exit::error(
                Failure::Uncertain,
                format!("isolated launch ended with retained or unverified publication: {tail}"),
            ));
        }
        if Instant::now() >= deadline {
            // The holder is still working; the VM may or may not come up.
            return Err(exit::error(
                Failure::Uncertain,
                format!(
                    "isolated launch did not publish the VM identity within 15s; the holder {} is still running and must be inspected",
                    holder.pid
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Non-Unix hosts have no process-group detachment or kernel-verified
/// identity, so an isolated launch cannot meet its guarantees there: the
/// seam fails closed instead of dropping either guarantee.
#[cfg(not(unix))]
pub(crate) fn launch_isolated(
    _exe: &Path,
    _holder_config: &Path,
    _runtime_path: &Path,
    _log_file: &Path,
) -> Result<ProcessIdentity> {
    Err(exit::error(
        Failure::Unsupported,
        "Tart machines run on macOS/arm64 hosts only",
    ))
}

/// Launch a project VM with Tart's default shared (NAT) networking. Used
/// only for a machine whose manifest explicitly allows network access.
#[cfg(unix)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn launch_shared_network(
    cfg: &Config,
    vm_name: &str,
    log_file: &Path,
) -> Result<ProcessIdentity> {
    if !cfg!(target_os = "macos") {
        bail!("Tart runs on macOS hosts only");
    }
    let mut command = Command::new(&cfg.tart_bin);
    command
        .args([
            "run",
            "--no-graphics",
            "--no-audio",
            "--no-clipboard",
            "--no-usb-accessories",
        ])
        .arg(vm_name);
    spawn_detached(command, log_file).kind_with(Failure::Provider, || "Tart launch".to_owned())
}

/// Non-Unix counterpart: no process-group detachment, no Tart — fail closed.
#[cfg(not(unix))]
pub(crate) fn launch_shared_network(
    _cfg: &Config,
    _vm_name: &str,
    _log_file: &Path,
) -> Result<ProcessIdentity> {
    Err(exit::error(
        Failure::Unsupported,
        "Tart machines run on macOS/arm64 hosts only",
    ))
}

/// Ask the guest to power itself off through the guest agent. A successful
/// command status only acknowledges submission of the asynchronous request;
/// actual completion must also be checked by the lifecycle caller.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn request_poweroff(
    transport: &crate::guest_transport::TartGuestTransport,
) -> Result<()> {
    let output = transport.exec(
        &["/bin/sh".into(), "-c".into(), POWEROFF_COMMAND.into()],
        None,
        crate::guest_transport::ExecLimits {
            timeout: PROBE_TIMEOUT,
            max_stdin_bytes: 0,
            max_stdout_bytes: 4096,
            max_stderr_bytes: 4096,
        },
    )?;
    if !output.status.success() {
        bail!("Tart guest power-off request returned {}", output.status);
    }
    Ok(())
}

/// Wait until the Tart process is gone from the kernel. `false` at the
/// deadline: the outcome is then unknown and nothing else is released.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn wait_for_exit(identity: ProcessIdentity, deadline: Instant) -> Result<bool> {
    loop {
        if !observe_process(identity)? {
            return Ok(true);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(100).min(remaining));
    }
}

/// Run fixed, host-authored argv in the guest through the Tart guest agent
/// (a vsock channel; no guest network is involved). Output is bounded.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn exec_guest(
    transport: &crate::guest_transport::TartGuestTransport,
    argv: &[std::ffi::OsString],
    timeout: Duration,
) -> Result<crate::guest_transport::ExecOutput> {
    if argv.is_empty() {
        bail!("guest command argv must not be empty");
    }
    transport.exec(
        argv,
        None,
        crate::guest_transport::ExecLimits {
            timeout,
            max_stdin_bytes: 0,
            max_stdout_bytes: EXEC_OUTPUT_CAP,
            max_stderr_bytes: EXEC_OUTPUT_CAP,
        },
    )
}

/// One Linux guest sample through the agent: the fixed procfs reader, parsed
/// by the shared metrics model. Unknown fields stay absent, never zero.
#[cfg(unix)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn guest_stats(
    transport: &crate::guest_transport::TartGuestTransport,
    machine: &str,
) -> Result<crate::metrics::GuestStats> {
    let output = exec_guest(
        transport,
        &[
            "/bin/sh".into(),
            "-c".into(),
            crate::metrics::SSH_PROCFS_COMMAND.into(),
        ],
        PROBE_TIMEOUT,
    )?;
    if !output.status.success() {
        bail!(
            "guest metrics probe exited with {}",
            output.status.code().unwrap_or(-1)
        );
    }
    crate::metrics::GuestStats::parse_ssh(&output.stdout, machine)
}

/// Non-Unix counterpart: no guest agent transport, no metrics — fail closed.
#[cfg(not(unix))]
pub(crate) fn guest_stats(
    _transport: &crate::guest_transport::TartGuestTransport,
    _machine: &str,
) -> Result<crate::metrics::GuestStats> {
    Err(exit::error(
        Failure::Unsupported,
        "Tart machines run on macOS/arm64 hosts only",
    ))
}

/// The hidden subcommand that runs the isolated-network holder process.
const HOLDER_SUBCOMMAND: &str = "__net-holder";

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_stat_identity_requires_complete_exact_kernel_fields() {
        let pid = std::process::id();
        let bytes = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        assert_eq!(
            parse_linux_stat(pid, &bytes).unwrap(),
            process_identity(pid)
        );
        assert!(parse_linux_stat(pid.saturating_add(1), &bytes).is_err());
        assert!(parse_linux_stat(pid, "not stat").is_err());
        assert!(parse_linux_stat(pid, &format!("{pid} (fake) S 0")).is_err());
    }

    /// The listing is read as JSON; a localized or truncated answer is an
    /// error, never a guessed state.
    #[test]
    fn listing_is_json_and_refuses_unreadable_answers() {
        let rows = parse_list(
            br#"[
              {"Source":"local","Name":"veltile-p0123456789abcdef-a","State":"running","Running":true,"Disk":20,"Size":5,"Accessed":"2026-12-19T10:00:00Z"},
              {"Source":"OCI","Name":"ghcr.io/cirruslabs/ubuntu@sha256:9e9d","State":"stopped","Running":false}
            ]"#,
        )
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].source, "local");
        assert_eq!(rows[0].state, "running");
        assert_eq!(rows[1].source, "OCI");
        assert!(rows[1].name.ends_with("@sha256:9e9d"));
        assert!(parse_list(b"Source Name\tDisk\tState").is_err());
        assert!(parse_list(b"[{\"Source\":\"local\"}]").is_err());
    }

    #[test]
    fn run_mode_from_ps() {
        let backend = TartBackend;
        // a real cmdline: flags before the name, the name is the last word
        let ps = vec![
            "tmux client".to_string(),
            "/Applications/tart.app/Contents/MacOS/tart run --no-graphics sandbox-dev".to_string(),
        ];
        assert_eq!(
            backend.run_mode_from_ps(&ps, "sandbox-dev"),
            Some(RunMode::Headless)
        );

        let ps_gui = vec!["/opt/homebrew/bin/tart run sandbox-dev".to_string()];
        assert_eq!(
            backend.run_mode_from_ps(&ps_gui, "sandbox-dev"),
            Some(RunMode::Gui)
        );

        // noise without a match — no mode
        assert_eq!(backend.run_mode_from_ps(&ps, "other-vm"), None);

        // the last match wins (like the awk END block)
        let ps_mixed = vec![ps[0].clone(), ps_gui[0].clone(), ps[1].clone()];
        assert_eq!(
            backend.run_mode_from_ps(&ps_mixed, "sandbox-dev"),
            Some(RunMode::Headless)
        );
    }

    fn m(host: &str, alias: &str, flags: &str) -> crate::state::Mount {
        crate::state::Mount {
            host: host.into(),
            alias: alias.into(),
            flags: flags.into(),
        }
    }

    #[test]
    fn run_args_headless_macos() {
        let args = TartBackend.build_run_args(
            false,
            "macos",
            "no",
            &[m("~/Dev/proj", "proj", ""), m("~/Dev/docs", "ref", "ro")],
            Path::new("/sync"),
        );
        assert_eq!(
            args,
            vec![
                "--no-graphics",
                "--dir=proj:~/Dev/proj",
                "--dir=ref:~/Dev/docs:ro"
            ]
        );
    }

    #[test]
    fn run_args_gui_and_linux_rosetta() {
        let args = TartBackend.build_run_args(
            true,
            "linux",
            "yes",
            &[m("/h/x", "x", "ro,force")],
            Path::new("/sync"),
        );
        // force never reaches the args — it is a policy flag, not a tart one
        assert_eq!(args, vec!["--rosetta", "rosetta", "--dir=x:/h/x:ro"]);
    }

    #[test]
    fn run_args_sanitized_mount_uses_copy_ro() {
        // vm_sync_root = $STATE_DIR/sync/<vm name>; copy = <vm_sync_root>/<alias>
        let args = TartBackend.build_run_args(
            false,
            "macos",
            "no",
            &[m("~/Dev/proj", "proj", "sanitize")],
            Path::new("/state/sync/sandbox-x"),
        );
        assert_eq!(
            args,
            vec!["--no-graphics", "--dir=proj:/state/sync/sandbox-x/proj:ro"]
        );
    }

    #[test]
    fn run_args_rosetta_is_linux_only() {
        // macos + rosetta=yes must NOT produce the tart --rosetta flag
        // (create warns about the mismatch and only stores ROSETTA=yes for
        // linux guests — this unit pins the backend side of that contract)
        let args = TartBackend.build_run_args(true, "macos", "yes", &[], Path::new("/sync"));
        assert!(args.is_empty(), "{args:?}");
    }
}

#[cfg(all(test, unix))]
#[test]
fn recorded_tart_names_are_bound_to_owner_and_machine() {
    let owner = "p0123456789abcdef";
    assert_eq!(
        project_vm_name(owner, "web").unwrap(),
        "veltile-p0123456789abcdef-web"
    );
    for prefix in ["veltile", "bewray"] {
        let recorded = format!("{prefix}-{owner}-web");
        assert!(matches_recorded_name(owner, "web", &recorded));
        assert!(!matches_recorded_name(owner, "db", &recorded));
        assert!(!matches_recorded_name(
            "p1123456789abcdef",
            "web",
            &recorded
        ));
    }
}
