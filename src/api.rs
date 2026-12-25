//! The external VM API — the only surface through which commands and domain
//! modules talk to a hypervisor backend.
//!
//! Layering follows the gogpu/wgpu principle: "If implementation CAN be
//! hidden — it MUST be hidden." Callers see backend-agnostic operations;
//! the backends themselves live under `backends/` and are selected at the
//! platform level through the configuration. The re-exports below are the
//! thin interop surface (the `BackendKind` equivalent of hal).
//!
//! The release keeps the operations the declarative `project`
//! surface needs: runtime verification, the admitted-run observation and
//! lifecycle calls over the pinned vmicro adapter, guest-metrics queries,
//! and the bounded status/IP reads shared with the SSH transport.

pub use crate::backends::BackendKind;

use crate::backends::{self, Backend};
use crate::config::Config;
use anyhow::{Context as _, Result, bail};
use std::path::Path;

/// Central project guest-operation admission result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuestPermission {
    Allowed,
    UnverifiedAttempt,
    Unsupported,
    PolicyDenied,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct NegotiatedAgent {
    pub protocol: u16,
    pub can_flush: bool,
    pub can_exec2: bool,
    pub can_stats: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum GuestOperation {
    Ready,
    Exec,
    Stats,
}

pub(crate) fn admit_guest_operation(
    current_attempt: u128,
    observed_attempt: Option<u128>,
    agent: NegotiatedAgent,
    operation: GuestOperation,
    exec_allowed: bool,
) -> GuestPermission {
    if observed_attempt != Some(current_attempt) {
        return GuestPermission::UnverifiedAttempt;
    }
    if operation == GuestOperation::Exec && !exec_allowed {
        return GuestPermission::PolicyDenied;
    }
    if agent.protocol < 2 || !agent.can_flush {
        return GuestPermission::Unsupported;
    }
    match operation {
        GuestOperation::Exec if !agent.can_exec2 => GuestPermission::Unsupported,
        GuestOperation::Stats if !agent.can_stats => GuestPermission::Unsupported,
        GuestOperation::Ready if exec_allowed && !agent.can_exec2 => GuestPermission::Unsupported,
        _ => GuestPermission::Allowed,
    }
}

/// The backend chosen by the configuration. Reserved kinds fail closed here —
/// the single admission decision lives in `backends::select`.
fn backend(cfg: &Config) -> Result<&'static dyn Backend> {
    backends::select(cfg.backend)
}

/// Resolve a VM's persisted backend, falling back to the selected default for
/// legacy state files and image names that have no VM metadata.
fn vm_backend(cfg: &Config, name: &str) -> Result<&'static dyn Backend> {
    let kind = vm_backend_kind(cfg, name)?;
    backends::select(kind)
}

/// Resolve a VM's backend kind from metadata; names that are not valid VM
/// names (for example OCI image references) use the process default.
///
/// # Errors
///
/// Returns an error when the VM metadata file cannot be read, the recorded
/// backend was removed with the microVM runtime, or the recorded `BACKEND`
/// value is unknown.
pub fn vm_backend_kind(cfg: &Config, name: &str) -> Result<BackendKind> {
    let value = if crate::security::check_vm_name(name).is_ok() {
        let path = cfg.state_dir.join(format!("{name}.conf"));
        match std::fs::read_to_string(&path) {
            Ok(src) => crate::state::parse_conf(&src).remove("BACKEND"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(error).map_err(|e| {
                    anyhow::anyhow!("cannot read VM metadata {}: {e}", path.display())
                });
            }
        }
    } else {
        None
    };
    let kind = match value.as_deref() {
        Some(value) => {
            // a conf naming a backend removed with the microVM runtime
            // (R0.4c) fails closed with the specific removal message
            if let Some(message) = BackendKind::removed_backend_error(value) {
                return Err(anyhow::anyhow!("VM '{name}': {message}"));
            }
            BackendKind::parse(value)
                .ok_or_else(|| anyhow::anyhow!("VM '{name}' has unknown BACKEND='{value}'"))?
        }
        None => cfg.backend,
    };
    Ok(kind)
}

/// The canonical vmicro image digest of a bundle directory, computed
/// host-side with the documented recipe (`docs/micro/contract.md`), streamed
/// in bounded chunks so peak memory never scales with the rootfs.
pub(crate) fn micro_bundle_digest(dir: &Path) -> Result<String> {
    use sha2::Digest as _;
    use std::io::Read as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"vmicro-image-v1");
    let mut buffer = vec![0u8; 64 * 1024];
    for name in ["vmlinux", "rootfs.ext4"] {
        let path = dir.join(name);
        let mut file = std::fs::File::open(&path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        let declared = file
            .metadata()
            .with_context(|| format!("cannot stat {}", path.display()))?
            .len();
        hasher.update(declared.to_le_bytes());
        let mut streamed = 0u64;
        loop {
            let read = file
                .read(&mut buffer)
                .with_context(|| format!("cannot read {}", path.display()))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            streamed += read as u64;
        }
        if streamed != declared {
            bail!(
                "{} changed while it was being read: declared {declared} bytes, read {streamed}",
                path.display()
            );
        }
    }
    Ok(format!("sha256:{:x}", hasher.finalize()))
}

pub(crate) fn project_slot_vacant(cfg: &Config, name: &str) -> Result<bool> {
    backends::micro::registry_slot_vacant(cfg, name)
}

pub(crate) fn require_project_purge_marker_absent(cfg: &Config, name: &str) -> Result<()> {
    backends::micro::require_project_purge_marker_absent(cfg, name)
}

pub(crate) fn require_project_create_history_absent(
    cfg: &Config,
    name: &str,
    owner: &str,
) -> Result<()> {
    backends::micro::require_project_create_history_absent(cfg, name, owner)
}

pub(crate) fn validate_project_disk(
    cfg: &Config,
    name: &str,
    owner: &str,
    digest: &str,
) -> Result<()> {
    backends::micro::validate_project_disk(cfg, name, owner, digest)
}

pub(crate) fn require_project_disk(
    cfg: &Config,
    name: &str,
    owner: &str,
    digest: &str,
    generation: &str,
) -> Result<()> {
    backends::micro::require_project_disk(cfg, name, owner, digest, generation)
}

pub(crate) fn bind_project_run(
    cfg: &Config,
    name: &str,
    owner: &str,
    generation: &str,
) -> Result<()> {
    backends::micro::set_delegation(cfg, name, owner, generation, &["project".to_owned()])
}

pub(crate) fn observe_project_run(
    cfg: &Config,
    name: &str,
    owner: &str,
    generation: &str,
    attempt_id: &str,
) -> Result<Option<String>> {
    Ok(
        observe_project_run_detail(cfg, name, owner, generation, attempt_id)?
            .map(|observation| observation.state),
    )
}

pub(crate) fn observe_project_run_detail(
    cfg: &Config,
    name: &str,
    owner: &str,
    generation: &str,
    attempt_id: &str,
) -> Result<Option<ProjectRunObservation>> {
    Ok(backends::micro::observe_project_attempt(
        cfg,
        name,
        owner,
        generation,
        attempt_id,
        std::time::Duration::from_secs(4),
    )?
    .map(|observation| ProjectRunObservation {
        state: observation.state,
        capabilities: observation.capabilities,
        attempt_id: observation.attempt_id,
    }))
}

/// Observe a project runtime without refreshing the report's shared deadline.
// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
pub(crate) fn observe_project_run_detail_until(
    cfg: &Config,
    name: &str,
    owner: &str,
    generation: &str,
    attempt_id: &str,
    deadline: std::time::Instant,
) -> Result<Option<ProjectRunObservation>> {
    Ok(backends::micro::observe_project_attempt_until(
        cfg, name, owner, generation, attempt_id, deadline,
    )?
    .map(|observation| ProjectRunObservation {
        state: observation.state,
        capabilities: observation.capabilities,
        attempt_id: observation.attempt_id,
    }))
}

/// Durable project expectations for the already-recorded Starting attempt.
/// A pending provider report is compared to these fields, never filled from them.
pub(crate) struct StartingProjectRun<'a> {
    pub name: &'a str,
    pub owner: &'a str,
    pub generation: &'a str,
    pub attempt_id: &'a str,
    pub disk_id: Option<&'a str>,
}

pub(crate) enum ProjectStartObservation {
    PendingSpawn,
    Runtime(Option<ProjectRunObservation>),
}

pub(crate) fn observe_starting_project_run(
    cfg: &Config,
    expected: &StartingProjectRun<'_>,
    deadline: std::time::Instant,
) -> Result<ProjectStartObservation> {
    backends::micro::observe_starting_project_run(cfg, expected, deadline)
}

pub(crate) struct ProjectRunObservation {
    pub state: String,
    pub capabilities: backends::micro::AgentCapabilities,
    pub attempt_id: Option<String>,
}

// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
#[cfg(not(target_os = "linux"))]
pub(crate) fn stop_project_run(
    cfg: &Config,
    name: &str,
    owner: &str,
    generation: &str,
    attempt_id: &str,
    force: bool,
) -> Result<()> {
    backends::micro::stop_bound(cfg, name, owner, generation, attempt_id, !force)
}

/// Distinguish a verified live journal from a source we cannot read.
#[derive(Debug)]
pub(crate) enum AgentLogs {
    Available(String),
    /// This backend has no guest journal surface.
    NoJournal,
    Unsupported,
    Unreachable,
    Unverified,
    Uncertain,
}

impl AgentLogs {
    pub(crate) const fn heading(&self) -> &'static str {
        match self {
            Self::Available(_) => "[agent] live (bounded event journal)",
            Self::NoJournal => "[agent] unavailable",
            Self::Unsupported => "[agent] unavailable (unsupported)",
            Self::Unreachable => "[agent] unavailable (unreachable or timed out)",
            Self::Unverified => "[agent] unavailable (current run not verified)",
            Self::Uncertain => "[agent] unavailable (read or binding unconfirmed)",
        }
    }

    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Available(text) => Some(text),
            _ => None,
        }
    }
}

/// Read the actual live agent journal from the pinned runtime.
/// The caller first requires a currently observed exact running binding.
pub(crate) fn vm_project_guest_logs(
    cfg: &Config,
    name: &str,
    binding: (&str, &str, &str),
    timeout: std::time::Duration,
) -> AgentLogs {
    match query_project_guest_logs(cfg, name, binding, timeout) {
        Ok(state) => state,
        Err(error)
            if error
                .downcast_ref::<backends::BackendQueryTimeout>()
                .is_some() =>
        {
            AgentLogs::Unreachable
        }
        Err(_) => AgentLogs::Uncertain,
    }
}

fn query_project_guest_logs(
    cfg: &Config,
    name: &str,
    binding: (&str, &str, &str),
    timeout: std::time::Duration,
) -> Result<AgentLogs> {
    let (owner, generation, attempt) = binding;
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .context("guest log budget invalid")?;
    if vm_backend_kind(cfg, name)? != BackendKind::Micro {
        return Ok(AgentLogs::NoJournal);
    }
    let mut command = backends::micro::vmicro_command(cfg)?;
    command.args([
        "guest-logs",
        "--name",
        name,
        "--owner",
        owner,
        "--generation",
        generation,
        "--attempt",
        attempt,
    ]);
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    let out = backends::run_bounded(
        &mut command,
        remaining.min(std::time::Duration::from_millis(2500)),
        "vmicro guest logs",
    )?;
    match out.status.code() {
        Some(0) => parse_live_agent_logs(&out.stdout, name, binding).map(AgentLogs::Available),
        Some(131) => Ok(AgentLogs::Unsupported),
        Some(128) => Ok(AgentLogs::Unreachable),
        _ => Ok(AgentLogs::Uncertain),
    }
}

fn parse_live_agent_logs(
    raw: &[u8],
    name: &str,
    (owner, generation, attempt): (&str, &str, &str),
) -> Result<String> {
    if raw.len() > 16 * 1024 {
        bail!("guest log document exceeds cap");
    }
    let value: serde_json::Value = serde_json::from_slice(raw)?;
    if value["schema_version"].as_u64() != Some(1)
        || value["source"].as_str() != Some("live_agent")
        || value["name"].as_str() != Some(name)
        || value["owner_run_id"].as_str() != Some(owner)
        || value["generation"].as_str() != Some(generation)
        || value["attempt_id"].as_str() != Some(attempt)
    {
        bail!("guest log binding differs");
    }
    let oldest = value["oldest"]
        .as_u64()
        .context("guest log oldest cursor missing")?;
    let next = value["next"]
        .as_u64()
        .context("guest log next cursor missing")?;
    let events = value["events"]
        .as_array()
        .context("guest log events missing")?;
    if next.checked_sub(oldest) != Some(events.len() as u64)
        || events.is_empty()
        || events.len() > 128
    {
        bail!("invalid guest log retention range");
    }
    render_agent_entries(events, oldest)
}

fn render_agent_entries(events: &[serde_json::Value], oldest: u64) -> Result<String> {
    use std::fmt::Write as _;
    let mut text = String::new();
    if oldest != 0 {
        writeln!(text, "(older events evicted: {oldest})")?;
    }
    let mut last = 0;
    for (index, event) in events.iter().enumerate() {
        let millis = event["millis"].as_u64().context("agent log time missing")?;
        let label = event["kind"].as_str().context("agent event missing")?;
        if event["sequence"].as_u64() != Some(oldest + index as u64)
            || millis < last
            || !matches!(
                label,
                "agent_initialized"
                    | "exec_replied"
                    | "exec_refused"
                    | "copy_completed"
                    | "copy_refused"
                    | "export_completed"
                    | "export_refused"
            )
        {
            bail!("invalid guest log event");
        }
        writeln!(text, "{millis}ms {label}")?;
        last = millis;
    }
    Ok(text)
}

/// Read guest-agent metrics for one bound project machine without executing
/// an arbitrary guest command.
pub(crate) fn vm_project_guest_stats(
    cfg: &Config,
    name: &str,
    owner: &str,
    attempt: &str,
) -> Result<crate::metrics::GuestStats> {
    let kind = vm_backend_kind(cfg, name)?;
    if kind != BackendKind::Micro {
        return Ok(crate::metrics::GuestStats::unsupported(name));
    }
    vm_backend(cfg, name)?.require(cfg)?;
    let mut command = backends::micro::vmicro_command(cfg)?;
    command.args(["stats", "--name", name]);
    command.args(["--owner", owner, "--attempt", attempt]);
    let out = backends::run_bounded(
        &mut command,
        backend_query_timeout()?.min(std::time::Duration::from_secs(5)),
        "vmicro stats",
    )?;
    if !out.status.success() {
        anyhow::bail!(
            "vmicro stats failed ({}); check that the configured vmicro supports guest metrics",
            out.status
        );
    }
    crate::metrics::GuestStats::parse(&out.stdout, name)
}

/// The backend binary must exist (in PATH or by explicit path).
///
/// Kept as a test helper: the adapter `require` fail-closed behaviour is
/// live (the guest-stats path calls `Backend::require`), but no production
/// caller goes through this wrapper anymore.
///
/// # Errors
///
/// Returns an error when the backend cannot be resolved or refuses the
/// configuration.
#[cfg(test)]
pub fn require_backend(cfg: &Config) -> Result<()> {
    backend(cfg)?.require(cfg)
}

/// Checked status query with a caller-owned deadline, used by the SSH
/// transport and stop lifecycle.
///
/// # Errors
///
/// Returns an error when the backend cannot be resolved or the bounded
/// status query fails.
pub fn vm_state_checked_timeout(
    cfg: &Config,
    name: &str,
    timeout: std::time::Duration,
) -> Result<Option<String>> {
    vm_backend(cfg, name)?.state_checked_timeout(cfg, name, timeout)
}

pub(crate) fn is_backend_query_timeout(error: &anyhow::Error) -> bool {
    error.is::<backends::BackendQueryTimeout>()
}

/// Bounded budget for read-only backend status queries used by preflight and
/// recovery commands.
///
/// # Errors
///
/// Returns an error when `VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS` is set to a
/// value that is not an integer from 1 to 86400 or cannot be read.
pub fn backend_query_timeout() -> Result<std::time::Duration> {
    const DEFAULT_SECONDS: u64 = 30;
    const MAX_SECONDS: u64 = 86_400;
    match std::env::var("VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS") {
        Ok(raw) => {
            let seconds = raw.parse::<u64>().map_err(|_| anyhow::anyhow!("VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS must be an integer from 1 to {MAX_SECONDS}"))?;
            if seconds == 0 || seconds > MAX_SECONDS {
                anyhow::bail!(
                    "VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS must be an integer from 1 to {MAX_SECONDS}"
                );
            }
            Ok(std::time::Duration::from_secs(seconds))
        }
        Err(std::env::VarError::NotPresent) => Ok(std::time::Duration::from_secs(DEFAULT_SECONDS)),
        Err(error) => Err(error.into()),
    }
}

/// Clone an image while optionally pinning its expected bundle digest.
// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
pub(crate) fn clone_with_digest(
    cfg: &Config,
    name: &str,
    image_src: &str,
    vcpu: &str,
    memory_mib: &str,
    expected_digest: Option<&str>,
) -> Result<()> {
    let mut selected = cfg.clone();
    selected.default_cpu = vcpu.to_string();
    selected.default_memory_mb = memory_mib.to_string();
    if selected.backend == BackendKind::Micro {
        return backends::micro::clone_with_digest(&selected, image_src, name, expected_digest);
    }
    backend(&selected)?.clone(&selected, image_src, name)
}

/// Persistent CPU/memory settings of a VM.
///
/// # Errors
///
/// Returns an error when the backend cannot be resolved or the provider
/// refuses the update.
pub fn set_resources(cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()> {
    vm_backend(cfg, name)?.set_resources(cfg, name, cpu, memory)
}

pub(crate) fn set_project_spawn_intent(cfg: &Config, name: &str, intent: &str) -> Result<()> {
    backends::micro::set_project_spawn_intent(cfg, name, intent)
}

pub(crate) fn set_project_attempt(cfg: &Config, name: &str, attempt: &str) -> Result<()> {
    backends::micro::set_project_attempt(cfg, name, attempt)
}

pub(crate) fn set_expected_disk_id(cfg: &Config, name: &str, disk_id: &str) -> Result<()> {
    backends::micro::set_expected_disk_id(cfg, name, disk_id)
}

// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
pub(crate) fn purge_project_run(
    cfg: &Config,
    name: &str,
    owner: &str,
    generation: &str,
    attempt_id: &str,
    disk_id: &str,
) -> Result<backends::micro::PurgeCompletion> {
    backends::micro::purge_bound(cfg, name, owner, generation, attempt_id, disk_id)
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn project_purge_recovery(
    cfg: &Config,
    name: &str,
    owner: &str,
    generation: &str,
    attempt_id: &str,
    disk_id: &str,
) -> Result<bool> {
    backends::micro::purge_recovery(cfg, name, owner, generation, attempt_id, disk_id)
}

#[cfg(target_os = "linux")]
pub(crate) use backends::micro::{
    LinuxRetirementKey, LinuxRetirementSnapshot, admit_linux_stop, stop_linux_project_run,
    verify_linux_stopped,
};

#[cfg(target_os = "linux")]
pub(crate) fn preview_linux_retirement(
    cfg: &Config,
    key: &LinuxRetirementKey,
    recover: bool,
) -> Result<LinuxRetirementSnapshot> {
    backends::micro::preview_linux_retirement(cfg, key, recover)
}

#[cfg(target_os = "linux")]
pub(crate) fn purge_linux_retirement(
    cfg: &Config,
    key: &LinuxRetirementKey,
    expected: &LinuxRetirementSnapshot,
) -> Result<()> {
    backends::micro::purge_linux_retirement(cfg, key, expected)
}

/// Start the VM detached (own process group, output into the log file).
/// Returns the pid.
///
/// # Errors
///
/// Returns an error when the backend cannot be resolved or the detached
/// spawn fails (for example the log file cannot be opened).
pub fn run_detached(cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
    let name = args.last().map_or("", String::as_str);
    vm_backend(cfg, name)?.run_detached(cfg, args, log_file)
}

/// Pure assembly of the backend's run arguments (security checks happen
/// before this); the last argument is the VM name.
///
/// # Errors
///
/// Returns an error when the backend binary is missing, the guest OS is
/// invalid or unsupported for the selected backend, or a requested feature
/// cannot be honored.
// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
pub fn build_run_args(
    cfg: &Config,
    gui: bool,
    os: &str,
    rosetta: &str,
    mounts: &[crate::state::Mount],
    vm_sync_root: &Path,
) -> Result<Vec<String>> {
    let backend = backend(cfg)?;
    let guest = crate::platform::validate_guest_os(os)?;
    guest_supported(cfg, guest)?;
    validate_features(cfg, gui, rosetta, mounts)?;
    Ok(backend.build_run_args(gui, os, rosetta, mounts, vm_sync_root))
}

/// Reject settings the selected backend cannot honor. The project apply path
/// calls this before mutating state; `build_run_args` repeats it as a
/// final guard at the backend boundary.
///
/// # Errors
///
/// Returns an error when the backend binary is missing or the selected
/// backend cannot honor the requested graphics, mounts, or Rosetta.
pub fn validate_features(
    cfg: &Config,
    gui: bool,
    rosetta: &str,
    mounts: &[crate::state::Mount],
) -> Result<()> {
    let kind = backend(cfg)?.kind();
    // Micro VMs are headless by contract (serial console only) and Hyper-V
    // runs its GUI through the vmconnect Enhanced Session viewer. Rosetta is
    // a macOS-guest capability none of these backends can honor.
    if gui && kind == BackendKind::Micro {
        bail!(
            "backend '{}' does not support graphics windows — the guest console is headless-only",
            cfg.backend.as_conf()
        );
    }
    // micro VMs have no shared-folder device — copy-in travels over the
    // vmicro control channel. Hyper-V admits host mounts as one-way
    // push-copy snapshots (the adapter materializes them at start).
    if kind == BackendKind::Micro && !mounts.is_empty() {
        bail!(
            "backend '{}' does not support host directory mounts",
            cfg.backend.as_conf()
        );
    }
    if matches!(kind, BackendKind::HyperV | BackendKind::Micro) && rosetta == "yes" {
        bail!(
            "backend '{}' does not support Rosetta",
            cfg.backend.as_conf()
        );
    }
    Ok(())
}

/// The guest OS policy per backend (fail closed before any state is created).
///
/// tart runs macOS and Linux guests; hyperv runs Windows and Linux guests;
/// micro VMs run Linux guests only (the vmicro guest artifacts are Linux
/// init/relay images).
///
/// # Errors
///
/// Returns an error when the backend cannot be resolved or does not support
/// the requested guest OS.
pub fn guest_supported(cfg: &Config, guest: crate::platform::GuestOs) -> Result<()> {
    use crate::platform::GuestOs;
    let kind = backend(cfg)?.kind();
    let ok = match kind {
        BackendKind::Tart => matches!(guest, GuestOs::Macos | GuestOs::Linux),
        // Hyper-V targets Windows and Linux guests (A2.2 adapter). Windows
        // guest selection stays blocked at the platform layer
        // (`platform::validate_guest_os`) until the adapter is
        // live-verified on a Windows host.
        BackendKind::HyperV => matches!(guest, GuestOs::Windows | GuestOs::Linux),
        // M1.3: the vmicro microVM path boots Linux guest artifacts only.
        BackendKind::Micro => matches!(guest, GuestOs::Linux),
        _ => false,
    };
    if !ok {
        if kind == BackendKind::HyperV {
            bail!(
                "backend '{}' runs Windows and Linux guests only — {} guests are a tart/macOS capability",
                cfg.backend.as_conf(),
                guest.as_conf()
            );
        }
        bail!(
            "backend '{}' runs Linux guests only — {} guests are a tart/macOS capability",
            cfg.backend.as_conf(),
            guest.as_conf()
        );
    }
    Ok(())
}

/// Guest OS capability check for an explicitly selected backend.
///
/// # Errors
///
/// Returns the same error as [`guest_supported`] for the explicitly selected
/// backend kind.
pub fn guest_supported_for_backend(
    cfg: &Config,
    kind: BackendKind,
    guest: crate::platform::GuestOs,
) -> Result<()> {
    let mut selected = cfg.clone();
    selected.backend = kind;
    guest_supported(&selected, guest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::BackendKind;
    use std::path::PathBuf;

    /// A full Config without touching the environment. The api layer never
    /// touches the state dir, so an empty path is fine here.
    fn test_cfg(backend: BackendKind) -> Config {
        Config {
            tart_bin: "tart".into(),
            micro_bin: "vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend,
            locale: crate::i18n::Locale::default(),
            default_cpu: "4".into(),
            default_memory_mb: "4096".into(),
            state_dir: PathBuf::new(),
        }
    }

    #[test]
    fn reserved_backend_fails_closed_in_every_result_op() {
        let cfg = test_cfg(BackendKind::Avf);
        let expect = |err: anyhow::Error| {
            let msg = err.to_string();
            assert!(msg.contains("not supported yet"), "{msg}");
        };
        expect(require_backend(&cfg).unwrap_err());
        expect(set_resources(&cfg, "vm", "2", "2048").unwrap_err());
        expect(run_detached(&cfg, &["vm".to_string()], Path::new("/unused.log")).unwrap_err());
        expect(build_run_args(&cfg, false, "macos", "no", &[], Path::new("/sync")).unwrap_err());
    }

    #[test]
    fn vm_backend_uses_metadata_and_falls_back_for_legacy_state() {
        let dir = std::env::temp_dir().join(format!("vmcrate-api-backend-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = test_cfg(BackendKind::Tart);
        cfg.state_dir = dir.clone();
        assert_eq!(
            vm_backend(&cfg, "legacy").unwrap().kind(),
            BackendKind::Tart
        );
        std::fs::write(dir.join("micro-vm.conf"), "BACKEND=micro\n").unwrap();
        assert_eq!(
            vm_backend(&cfg, "micro-vm").unwrap().kind(),
            BackendKind::Micro
        );
        std::fs::write(dir.join("bad-vm.conf"), "BACKEND=unknown\n").unwrap();
        assert!(vm_backend(&cfg, "bad-vm").is_err());
        std::fs::create_dir(dir.join("unreadable-vm.conf")).unwrap();
        assert!(vm_backend(&cfg, "unreadable-vm").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// R0.4c: the microVM kinds are gone — a stale per-VM conf naming a
    /// removed backend fails closed at parse time with the specific removal
    /// message (pointing at the vmicro project) instead of a generic
    /// unknown-backend error, and no admission gate can reach it anymore.
    /// The same holds for the removed `vetu` name — unknown, never parsed.
    #[test]
    fn stale_removed_backend_conf_fails_closed_naming_the_removal() {
        let dir = std::env::temp_dir().join(format!("vmcrate-api-removed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = test_cfg(BackendKind::Tart);
        cfg.state_dir = dir.clone();
        std::fs::write(dir.join("gone-ovmm.conf"), "BACKEND=openvmm\n").unwrap();
        std::fs::write(dir.join("gone-micro.conf"), "BACKEND=microvm\n").unwrap();
        for (name, backend) in [("gone-ovmm", "openvmm"), ("gone-micro", "microvm")] {
            let err = vm_backend_kind(&cfg, name).unwrap_err().to_string();
            assert!(
                err.contains(&format!("backend '{backend}' was removed")),
                "{err}"
            );
            assert!(err.contains("vmicro project"), "{err}");
        }
        std::fs::write(dir.join("gone-vetu.conf"), "BACKEND=vetu\n").unwrap();
        let err = vm_backend_kind(&cfg, "gone-vetu").unwrap_err().to_string();
        assert!(err.contains("unknown BACKEND='vetu'"), "{err}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    // ---- HyperV: capability contract (A2.2 adapter, A2.3 push mounts) ------

    /// The Hyper-V adapter landed (A2.2) and host mounts landed as push-copy
    /// (A2.3): Windows/Linux guests, GUI through the vmconnect Enhanced
    /// Session viewer, `host_mounts = limited` (one-way Copy-VMFile snapshot
    /// at start — the gate admits them, the adapter materializes them), no
    /// Rosetta.
    #[test]
    fn hyperv_capabilities_mounts_limited_and_rosetta_rejected() {
        use crate::platform::GuestOs;
        let cfg = test_cfg(BackendKind::HyperV);
        // guests: Windows and Linux yes, macOS no
        assert!(guest_supported_for_backend(&cfg, BackendKind::HyperV, GuestOs::Linux).is_ok());
        assert!(guest_supported_for_backend(&cfg, BackendKind::HyperV, GuestOs::Windows).is_ok());
        let err = guest_supported_for_backend(&cfg, BackendKind::HyperV, GuestOs::Macos)
            .unwrap_err()
            .to_string();
        assert!(err.contains("runs Windows and Linux guests only"), "{err}");
        // GUI rides the vmconnect viewer now
        let mut hyperv = cfg;
        hyperv.backend = BackendKind::HyperV;
        assert!(validate_features(&hyperv, true, "no", &[]).is_ok());
        // mounts admitted (A2.3 push-copy): headless and GUI, plain and
        // sanitized — the materialization contract lives in the adapter
        let mount = crate::state::Mount {
            host: "/tmp/project".into(),
            alias: "project".into(),
            flags: String::new(),
        };
        let sanitized = crate::state::Mount {
            host: "/tmp/project".into(),
            alias: "project".into(),
            flags: "sanitize".into(),
        };
        assert!(validate_features(&hyperv, false, "no", &[mount]).is_ok());
        assert!(validate_features(&hyperv, true, "no", &[sanitized]).is_ok());
        // Rosetta stays rejected
        let err = validate_features(&hyperv, false, "yes", &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not support Rosetta"), "{err}");
    }

    // ---- Micro: capability contract (M1.3 vmicro adapter) ------------------

    /// The micro backend runs Linux guests only and refuses GUI, host
    /// mounts and Rosetta — headless, mount-less, NIC-less by contract
    /// (`docs/micro/contract.md`).
    #[test]
    fn micro_capabilities_linux_only_headless_and_mount_less() {
        use crate::platform::GuestOs;
        let cfg = test_cfg(BackendKind::Micro);
        // guests: Linux yes, macOS no
        assert!(guest_supported_for_backend(&cfg, BackendKind::Micro, GuestOs::Linux).is_ok());
        let err = guest_supported_for_backend(&cfg, BackendKind::Micro, GuestOs::Macos)
            .unwrap_err()
            .to_string();
        assert!(err.contains("runs Linux guests only"), "{err}");
        // headless only
        let err = validate_features(&cfg, true, "no", &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not support graphics windows"), "{err}");
        // no host directory mounts
        let mount = crate::state::Mount {
            host: "/tmp/project".into(),
            alias: "project".into(),
            flags: String::new(),
        };
        let err = validate_features(&cfg, false, "no", &[mount])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("does not support host directory mounts"),
            "{err}"
        );
        // no Rosetta
        let err = validate_features(&cfg, false, "yes", &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not support Rosetta"), "{err}");
    }

    /// Without the pinned vmicro binary the micro backend fails closed at
    /// `require`.
    #[test]
    fn micro_require_fails_closed_without_the_pinned_binary() {
        let mut cfg = test_cfg(BackendKind::Micro);
        cfg.micro_bin = "/missing-vmcrate-test/vmicro".into();
        let err = require_backend(&cfg).unwrap_err().to_string();
        assert!(err.contains("vmicro binary not found"), "{err}");
        assert!(err.contains("MICRO_BIN"), "{err}");
    }

    /// Off Windows the adapter itself fails closed at `require` — the stub
    /// carries this on production Unix builds; on test builds the real
    /// adapter compiles instead and refuses because no `powershell.exe`
    /// exists on this host. Either way nothing may proceed.
    #[cfg(not(windows))]
    #[test]
    fn hyperv_require_fails_closed_off_windows() {
        let cfg = test_cfg(BackendKind::HyperV);
        let err = require_backend(&cfg).unwrap_err().to_string();
        assert!(
            err.contains("hyperv") || err.contains("PowerShell"),
            "{err}"
        );
        assert!(
            err.contains("Windows") || err.to_lowercase().contains("powershell"),
            "{err}"
        );
    }
}

#[cfg(test)]
mod live_agent_log_tests {
    #[test]
    fn renders_only_bound_typed_agent_events() {
        let mut value = serde_json::json!({
            "schema_version":1,"name":"vm","owner_run_id":"scope","generation":"a",
            "attempt_id":"b","source":"live_agent","oldest":2,"next":3,
            "events":[{"sequence":2,"millis":42,"kind":"exec_replied"}]
        });
        let binding = ("scope", "a", "b");
        assert_eq!(
            super::parse_live_agent_logs(&value.to_string().into_bytes(), "vm", binding)
                .ok()
                .as_deref(),
            Some("(older events evicted: 2)\n42ms exec_replied\n")
        );
        assert!(
            super::parse_live_agent_logs(
                &value.to_string().into_bytes(),
                "vm",
                ("scope", "a", "other")
            )
            .is_err()
        );
        value["events"][0]["kind"] = "unexpected secret".into();
        assert!(
            super::parse_live_agent_logs(&value.to_string().into_bytes(), "vm", binding).is_err()
        );
    }
}
