//! The external VM API — the only surface through which commands and domain
//! modules talk to a hypervisor backend.
//!
//! Layering follows the gogpu/wgpu principle: "If implementation CAN be
//! hidden — it MUST be hidden." Callers see backend-agnostic operations;
//! the backends themselves live under `backends/` and are selected at the
//! platform level through the configuration. The re-exports below are the
//! thin interop surface (the `BackendKind`/`RunMode` equivalents of hal).

pub use crate::backends::{BackendKind, RunMode};

use crate::backends::{self, Backend};
use crate::config::Config;
use anyhow::{Context as _, Result, bail};
use std::path::Path;

use crate::application::machines::{
    Configured, CpuSetting, ExternalProfileReport, ExternalProfileSnapshot, ExternalUtmInventory,
    MachineId, MachineInventory, MachineQueries, MachineReadFault, MachineReader, MachineScope,
    MachineService, MachineSnapshot, MachineState, PowerReading, ProfileField, ProfileObservation,
    ProfileUnchecked, RegisteredInventory, RegistryScope, UtmUuid,
};

struct UtmMachineReader;

fn map_utm_read_fault(error: &anyhow::Error) -> MachineReadFault {
    if is_backend_query_timeout(error) {
        MachineReadFault::Deadline
    } else {
        MachineReadFault::Unavailable(format!("{error:#}"))
    }
}

impl MachineReader for UtmMachineReader {
    fn list_utm(
        &self,
        deadline: std::time::Instant,
    ) -> std::result::Result<Vec<UtmUuid>, MachineReadFault> {
        if deadline <= std::time::Instant::now() {
            return Err(MachineReadFault::Deadline);
        }
        backends::utm::list_until(deadline)
            .map(|ids| {
                ids.into_iter()
                    .map(|uuid| UtmUuid::from_validated_provider_uuid(uuid.as_str().to_owned()))
                    .collect()
            })
            .map_err(|error| map_utm_read_fault(&error))
    }

    fn inspect_utm(
        &self,
        uuid: &UtmUuid,
        deadline: std::time::Instant,
    ) -> std::result::Result<MachineState, MachineReadFault> {
        if deadline <= std::time::Instant::now() {
            return Err(MachineReadFault::Deadline);
        }
        let provider_id = backends::utm::VmId::parse(uuid.as_str())
            .map_err(|error| map_utm_read_fault(&error))?;
        let state = backends::utm::status_until(&provider_id, deadline)
            .map_err(|error| map_utm_read_fault(&error))?;
        utm_machine_state(state)
    }

    fn read_utm_profile(
        &self,
        uuid: &UtmUuid,
        deadline: std::time::Instant,
    ) -> std::result::Result<ExternalProfileSnapshot, MachineReadFault> {
        use backends::utm::profile as adapter;
        let id = backends::utm::VmId::parse(uuid.as_str())
            .map_err(|error| map_utm_profile_fault(&error))?;
        let adapter::ExternalProfile {
            id,
            state,
            profile,
            scope: adapter::Scope::External,
            clipboard: adapter::Clipboard::NotReported,
            custody: adapter::Custody::Unverified,
        } = adapter::inspect_until(&id, deadline).map_err(|error| map_utm_profile_fault(&error))?;
        let profile = match profile {
            adapter::Profile::Observed {
                cpu,
                memory_mib,
                network_interfaces,
                directory_sharing,
            } => ProfileObservation::Observed {
                cpu: profile_field(cpu, |cpu| match cpu {
                    adapter::Cpu::HostDefault => CpuSetting::HostDefault,
                    adapter::Cpu::Explicit(cores) => CpuSetting::Explicit(cores),
                }),
                memory_mib: profile_field(memory_mib, std::convert::identity),
                network_interfaces: profile_field(network_interfaces, profile_configured),
                directory_sharing: profile_field(directory_sharing, profile_configured),
            },
            adapter::Profile::NotChecked { reason } => ProfileObservation::NotChecked {
                reason: match reason {
                    adapter::UncheckedReason::NotStopped => ProfileUnchecked::NotStopped,
                    adapter::UncheckedReason::UnsupportedVersion => {
                        ProfileUnchecked::UnsupportedVersion
                    }
                    adapter::UncheckedReason::UnsupportedBackend => {
                        ProfileUnchecked::UnsupportedBackend
                    }
                },
            },
        };
        Ok(ExternalProfileSnapshot {
            uuid: UtmUuid::from_validated_provider_uuid(id.as_str().to_owned()),
            state: utm_machine_state(state)?,
            profile,
        })
    }
}

fn map_utm_profile_fault(error: &anyhow::Error) -> MachineReadFault {
    if is_backend_query_timeout(error) {
        MachineReadFault::Deadline
    } else {
        MachineReadFault::Unavailable(
            concat!(
                "UTM profile unavailable; open UTM in this macOS session ",
                "and check Automation permission and the UUID"
            )
            .into(),
        )
    }
}

#[cfg(test)]
#[test]
fn utm_profile_arbitrary_backend_error_is_sanitized_not_a_deadline() {
    let error = map_utm_profile_fault(&anyhow::anyhow!("timed out: /fixture/private-profile"));
    assert!(matches!(&error, MachineReadFault::Unavailable(_)));
    assert!(!error.to_string().contains("/fixture/"));
}

fn utm_machine_state(
    state: backends::utm::ObservedState,
) -> std::result::Result<MachineState, MachineReadFault> {
    match state.as_str() {
        "running" => Ok(MachineState::Running),
        "stopped" => Ok(MachineState::Stopped),
        "starting" => Ok(MachineState::Starting),
        "stopping" => Ok(MachineState::Stopping),
        "pausing" => Ok(MachineState::Pausing),
        "paused" => Ok(MachineState::Paused),
        "resuming" => Ok(MachineState::Resuming),
        _ => Err(MachineReadFault::Unavailable(
            "UTM returned an unknown VM status".into(),
        )),
    }
}

fn profile_field<T, V>(
    field: backends::utm::profile::Field<T>,
    map: impl FnOnce(T) -> V,
) -> ProfileField<V> {
    match field {
        backends::utm::profile::Field::Reported(value) => ProfileField::Reported(map(value)),
        backends::utm::profile::Field::NotChecked => ProfileField::NotChecked,
    }
}

fn profile_configured(value: backends::utm::profile::Configured) -> Configured {
    match value {
        backends::utm::profile::Configured::None => Configured::None,
        backends::utm::profile::Configured::Configured => Configured::Configured,
    }
}

struct RegisteredMachineReader<'a>(&'a crate::ctx::Ctx);

impl MachineReader for RegisteredMachineReader<'_> {
    fn list_registered(
        &self,
        scope: &RegistryScope,
    ) -> std::result::Result<RegisteredInventory, MachineReadFault> {
        crate::registered_inventory::collect(self.0, scope)
            .map_err(|error| MachineReadFault::Unavailable(format!("{error:#}")))
    }
}

/// Read the current registration namespace through the same query service as UTM.
pub(crate) fn registered_machine_inventory(ctx: &crate::ctx::Ctx) -> Result<RegisteredInventory> {
    let scope = RegistryScope(ctx.state.dir.clone());
    match MachineService(RegisteredMachineReader(ctx))
        .list_machines(MachineScope::Registered(scope))?
    {
        MachineInventory::Registered(report) => Ok(report),
        MachineInventory::ExternalUtm(_) => bail!("registered inventory returned the wrong source"),
    }
}

/// Read the UUIDs visible to UTM without adopting any machine or querying state.
pub(crate) fn discover_utm_machines(
    deadline: std::time::Instant,
) -> std::result::Result<ExternalUtmInventory, MachineReadFault> {
    match MachineService(UtmMachineReader).list_machines(MachineScope::ExternalUtm { deadline })? {
        MachineInventory::ExternalUtm(report) => Ok(report),
        MachineInventory::Registered(_) => Err(MachineReadFault::Unavailable(
            "UTM inventory returned the wrong source".into(),
        )),
    }
}

/// Inspect one exact UTM UUID through the read-only machine service.
pub(crate) fn inspect_utm_machine(
    uuid: &str,
    deadline: std::time::Instant,
) -> Result<MachineSnapshot> {
    let uuid = backends::utm::VmId::parse(uuid)?;
    let id = MachineId::ExternalUtmUuid(UtmUuid::from_validated_provider_uuid(
        uuid.as_str().to_owned(),
    ));
    Ok(MachineService(UtmMachineReader).inspect_machine(id, deadline)?)
}

/// Inspect one external UUID's sanitized provider profile using one absolute deadline.
pub(crate) fn inspect_utm_profile(
    raw_uuid: &str,
    deadline: std::time::Instant,
) -> Result<ExternalProfileReport> {
    let uuid = backends::utm::VmId::parse(raw_uuid)?;
    let uuid = UtmUuid::from_validated_provider_uuid(uuid.as_str().to_owned());
    Ok(inspect_utm_profile_id(uuid, deadline)?)
}

pub(crate) fn inspect_utm_profile_id(
    uuid: UtmUuid,
    deadline: std::time::Instant,
) -> std::result::Result<ExternalProfileReport, MachineReadFault> {
    MachineService(UtmMachineReader).inspect_external_profile(uuid, deadline)
}

pub(crate) use crate::utm_plan::{CreatePlan as UtmCreatePlan, CreateRequest as UtmCreateRequest};

/// Validate UTM creation intent without reading media or contacting UTM.
pub(crate) fn plan_utm_create(request: UtmCreateRequest) -> Result<UtmCreatePlan> {
    crate::utm_plan::plan_create(request)
}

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

pub(crate) fn verify_project_runtime(cfg: &Config) -> Result<()> {
    // Only VZ is admitted in this beta. Its helper has no network NIC,
    // exposes the agent over vsock, and supports generation-bound stop.
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        bail!("native project apply beta currently requires Apple Silicon macOS");
    }
    require_backend(cfg)?;
    backends::micro::require_project_capabilities(cfg)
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
) -> Result<()> {
    backends::micro::require_project_disk(cfg, name, owner, digest)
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

/// Read guest metrics without executing an arbitrary guest command.
pub fn vm_guest_stats(cfg: &Config, name: &str) -> Result<crate::metrics::GuestStats> {
    query_guest_stats(cfg, name, None)
}

pub(crate) fn vm_project_guest_stats(
    cfg: &Config,
    name: &str,
    owner: &str,
    attempt: &str,
) -> Result<crate::metrics::GuestStats> {
    query_guest_stats(cfg, name, Some((owner, attempt)))
}

fn query_guest_stats(
    cfg: &Config,
    name: &str,
    binding: Option<(&str, &str)>,
) -> Result<crate::metrics::GuestStats> {
    let kind = vm_backend_kind(cfg, name)?;
    if kind != BackendKind::Micro {
        return Ok(crate::metrics::GuestStats::unsupported(name));
    }
    vm_backend(cfg, name)?.require(cfg)?;
    let mut command = backends::micro::vmicro_command(cfg)?;
    command.args(["stats", "--name", name]);
    if let Some((owner, attempt)) = binding {
        command.args(["--owner", owner, "--attempt", attempt]);
    }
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

/// Read Linux procfs once through explicitly requested, pinned guest SSH.
pub fn vm_guest_stats_via_ssh(
    cfg: &Config,
    state: &crate::state::State,
    name: &str,
) -> Result<crate::metrics::GuestStats> {
    use std::process::Command;
    crate::security::check_vm_name(name)?;
    let metadata = state.read_conf(name)?;
    if metadata.contains_key("RUN_ID") || metadata.contains_key("RUN_NETWORK_POLICY") {
        bail!("SSH guest stats are not permitted for managed or isolated sessions");
    }
    let driver = vm_backend_kind(cfg, name)?;
    if metadata.get("BACKEND").map(String::as_str) != Some(driver.as_conf())
        || metadata.get("MODE").map(String::as_str) != Some("full")
        || metadata.get("OS").map(String::as_str) != Some("linux")
        || !matches!(
            driver,
            BackendKind::Tart | BackendKind::Vetu | BackendKind::HyperV
        )
    {
        bail!("SSH guest stats require recorded full VM mode, Linux OS and a supported driver");
    }
    let user = metadata
        .get("SSH_USER")
        .filter(|user| {
            user.as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
                && user.len() <= 64
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
        .ok_or_else(|| anyhow::anyhow!("SSH guest stats require a safe recorded guest login"))?;
    let address = require_running(cfg, name)?;
    let mut options = crate::ssh::ssh_opts(state, name);
    for option in &mut options {
        if option == "StrictHostKeyChecking=accept-new" {
            *option = "StrictHostKeyChecking=yes".to_owned();
        }
    }
    let out = backends::run_bounded(
        Command::new("ssh").args(options).args([
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "VerifyHostKeyDNS=no",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "ConnectTimeout=4",
            "-l",
            user,
            "--",
            &address,
            crate::metrics::SSH_PROCFS_COMMAND,
        ]),
        std::time::Duration::from_secs(5),
        "SSH guest stats",
    )?;
    if !out.status.success() {
        bail!(
            "SSH guest stats failed ({}); an existing pinned host key and guest SSH key access are required",
            out.status
        );
    }
    crate::metrics::GuestStats::parse_ssh(&out.stdout, name)
}

/// The backend binary must exist (in PATH or by explicit path).
pub fn require_backend(cfg: &Config) -> Result<()> {
    backend(cfg)?.require(cfg)
}

/// Probe adapters available on this host without changing the configured
/// default. `init` uses this to show valid setup choices on first install.
/// The gate layers two honest checks per kind: the structural host/arch
/// matrix and the adapter's binary-level `require` probe. Setup hints
/// advertise canonical spellings only.
pub fn available_backends(cfg: &Config) -> Vec<BackendKind> {
    [
        BackendKind::Tart,
        BackendKind::Vetu,
        // The Hyper-V kind is enumerated so it surfaces here automatically:
        // the Windows-only host gate hides it everywhere else, and the
        // adapter's `require` probe hides it on Windows hosts without the
        // Hyper-V feature / `Get-VM` cmdlet.
        BackendKind::HyperV,
        // M1.3: the vmicro adapter joins the enumeration the same way —
        // vmicro is cross-platform (every host passes the structural gate)
        // and availability is decided by the adapter's `require` probe:
        // hosts without the pinned `vmicro` binary hide the kind.
        BackendKind::Micro,
    ]
    .into_iter()
    .filter(|kind| {
        let mut selected = cfg.clone();
        selected.backend = *kind;
        backend_host_supported_for_kind(cfg, *kind).is_ok()
            && backends::select(*kind)
                .and_then(|adapter| adapter.require(&selected))
                .is_ok()
    })
    .collect()
}

/// Validate a backend against the current host OS and CPU architecture before
/// any project or VM mutation.
pub fn backend_host_supported_for_kind(_cfg: &Config, kind: BackendKind) -> Result<()> {
    match kind {
        BackendKind::Tart => match crate::platform::detect_host() {
            crate::platform::HostOs::Macos | crate::platform::HostOs::Linux => Ok(()),
            _ => bail!("backend 'tart' is not supported on this host"),
        },
        BackendKind::Vetu if crate::platform::detect_host() == crate::platform::HostOs::Linux => {
            Ok(())
        }
        BackendKind::Vetu => bail!("backend 'vetu' requires a Linux host"),
        BackendKind::Avf | BackendKind::Qemu => backends::select(kind).map(|_| ()),
        BackendKind::HyperV => match (crate::platform::detect_host(), std::env::consts::ARCH) {
            // Hyper-V: Windows hosts only (x86_64/aarch64). This gate checks
            // the host matrix only — probing the Hyper-V feature and
            // `Get-VM` is the adapter's `require`, which lands with the
            // adapter; until then `backends::select` fails closed for the
            // kind on every host.
            (crate::platform::HostOs::Windows, "x86_64" | "aarch64") => Ok(()),
            _ => bail!(
                "backend 'hyperv' runs on Windows x86_64/aarch64 hosts only; this host is unsupported"
            ),
        },
        // M1.3: the vmicro adapter is cross-platform (the pinned vmicro
        // binary targets macOS/Linux/Windows itself), so all three hosts are
        // structurally allowed and availability is decided by the adapter's
        // binary-level `require` probe (`MICRO_BIN` / `VMCRATE_MICRO_BIN`).
        BackendKind::Micro => Ok(()),
    }
}

/// The backend version string (`init` prints it).
pub fn version(cfg: &Config) -> String {
    backend(cfg)
        .map(|b| b.version(cfg))
        .unwrap_or_else(|_| "unavailable".to_string())
}

/// Verify that restarting a microVM can safely observe its later absence.
pub fn require_micro_restart_compatible(cfg: &Config, name: &str) -> Result<()> {
    backends::micro::require_restart_compatible(cfg, name)
}

/// All VM names known to the backend.
pub fn list_quiet(cfg: &Config) -> Result<Vec<String>> {
    // Validate the selected default before enumerating every installed adapter.
    backend(cfg)?;
    if cfg.backend == BackendKind::Vetu {
        // An explicit unsupported default must not discover other providers.
        backend_host_supported_for_kind(cfg, cfg.backend)?;
    }
    let mut names = Vec::new();
    for kind in [
        BackendKind::Tart,
        BackendKind::Vetu,
        // A2.6: the Hyper-V registry joins the enumeration. On a Windows
        // host with the feature enabled, `require` passes and the per-VM
        // registry (`$STATE_DIR/hyperv/<vm>/vm.conf`) is listed like the
        // other adapters; everywhere else `require` fails closed and the
        // kind is skipped — no foreign or off-host names leak into the
        // combined listing.
        BackendKind::HyperV,
        // M1.3: the micro registry (`$STATE_DIR/micro/<vm>/instance.conf`)
        // joins the enumeration under the same rule — hosts without the
        // pinned vmicro binary fail `require` and are skipped.
        BackendKind::Micro,
    ] {
        let b = backends::select(kind)?;
        if b.require(cfg).is_ok() {
            names.extend(b.list(cfg)?);
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// The VM exists in the backend's registry.
pub fn vm_exists(cfg: &Config, name: &str) -> Result<bool> {
    vm_backend(cfg, name)?.exists(cfg, name)
}

/// The honest status from `list` — `ip` may return a stale DHCP lease after
/// stop, the list state does not.
pub fn vm_state(cfg: &Config, name: &str) -> Option<String> {
    vm_backend(cfg, name).ok()?.state(cfg, name)
}

/// Checked status query for lifecycle operations. Unlike `vm_state`, backend
/// command failures remain visible to the caller.
pub fn vm_state_checked(cfg: &Config, name: &str) -> Result<Option<String>> {
    vm_backend(cfg, name)?.state_checked(cfg, name)
}

/// Only the explicit read-only probe is allowed; never fall back to a
/// legacy status command that can initialize state or append a log.
pub(crate) fn plan_micro_status(
    cfg: &Config,
    name: &str,
    conf: &std::collections::BTreeMap<String, String>,
) -> Result<backends::micro::PlanStatus> {
    crate::security::check_vm_name(name)?;
    let timeout = backend_query_timeout()?.min(std::time::Duration::from_secs(5));
    backends::micro::plan_status(cfg, name, conf, timeout)
}

/// One observation snapshot shared by every read surface (`ps`, `info`,
/// the TUI): the bounded state probe with its source label, the sampled
/// IP, and the degradation reason. `source` says where `state` came from —
/// `verified_runtime` (the micro record matched the local registry; carries
/// `incarnation_unix`), `runtime_query` (checked status probe),
/// `provider` (full-VM driver probe), or `none` with a `warning`. An
/// ordinary observation never gains verified authority.
pub struct VmObservation {
    /// The bounded probe result: `running`, `stopped`, `missing` (proven
    /// absent — never treated as deletable), or `unknown`.
    pub state: String,
    /// Where `state` was learned: `verified_runtime`, `runtime_query`,
    /// `provider`, or `none` (with `warning` set).
    pub source: &'static str,
    /// The guest IP, sampled only while the state reads `running`.
    pub ip: Option<String>,
    /// The degradation reason when the read did not fully succeed.
    pub warning: Option<String>,
    /// The micro runtime incarnation captured with a verified observation.
    pub incarnation_unix: Option<u64>,
}

/// The one observation path for every read surface. The FULL effective
/// per-VM config decides the backend — a micro VM under a Tart-default
/// process config takes the micro verified path instead of being refused
/// by a kind check (review §11). One bounded query per invocation; a
/// degraded read keeps its reason instead of passing for an absent VM.
pub fn observe_vm(cfg: &Config, state: &crate::state::State, name: &str) -> VmObservation {
    observe_vm_with_power(cfg, state, name).0
}

pub(crate) fn observe_vm_with_power(
    cfg: &Config,
    state: &crate::state::State,
    name: &str,
) -> (VmObservation, PowerReading) {
    let budget = backend_query_timeout()
        .map(|budget| budget.min(std::time::Duration::from_secs(5)))
        .unwrap_or_else(|error| {
            // An unreadable timeout configuration is an observation
            // failure, not an absent VM.
            let _ = error;
            std::time::Duration::from_secs(5)
        });
    let runtime_source = if cfg.backend == BackendKind::Micro {
        "runtime_query"
    } else {
        "provider"
    };
    if cfg.backend == BackendKind::Micro
        && let Ok(conf) = state.read_conf(name)
        && let Ok(status) = plan_micro_status(cfg, name, &conf)
    {
        let state = status.state.to_string();
        let ip = if state == "running" {
            vm_ip(cfg, name)
        } else {
            None
        };
        return (
            VmObservation {
                state,
                source: "verified_runtime",
                ip,
                warning: None,
                incarnation_unix: status.incarnation.map(|(_, created_unix)| created_unix),
            },
            PowerReading::MatchedRow,
        );
    }
    // The verified path's specific refusal (a delegated instance, an
    // unmatched marker, a non-micro backend) is a real observation too:
    // degrade to the checked probe instead of failing the report.
    match vm_state_checked_timeout(cfg, name, budget) {
        Ok(Some(state)) => (
            VmObservation {
                ip: if state == "running" {
                    vm_ip(cfg, name)
                } else {
                    None
                },
                state,
                source: runtime_source,
                warning: None,
                incarnation_unix: None,
            },
            PowerReading::MatchedRow,
        ),
        Ok(None) => (
            VmObservation {
                state: "missing".to_string(),
                source: runtime_source,
                ip: None,
                warning: None,
                incarnation_unix: None,
            },
            PowerReading::ConfirmedAbsent,
        ),
        Err(error) => (
            VmObservation {
                state: "unknown".to_string(),
                source: "none",
                ip: None,
                warning: Some(format!("{error:#}")),
                incarnation_unix: None,
            },
            PowerReading::Unavailable,
        ),
    }
}

/// Checked status query with a caller-owned deadline, used by stop lifecycle.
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

/// The VM is running (in our shared state vocabulary).
pub fn vm_running(cfg: &Config, name: &str) -> bool {
    vm_backend(cfg, name)
        .map(|b| b.running(cfg, name))
        .unwrap_or(false)
}

/// The VM IP, or None while unknown/unavailable.
pub fn vm_ip(cfg: &Config, name: &str) -> Option<String> {
    let raw = vm_backend(cfg, name).ok()?.ip(cfg, name)?;
    let address: std::net::IpAddr = raw.trim().parse().ok()?;
    Some(address.to_string())
}

/// The VM must be running and have an IP; returns the IP.
pub fn require_running(cfg: &Config, name: &str) -> Result<String> {
    let raw = vm_backend(cfg, name)?.require_running(cfg, name)?;
    let address: std::net::IpAddr = raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("backend returned an invalid IP address"))?;
    Ok(address.to_string())
}

/// Download a base image into the local cache.
pub fn pull(cfg: &Config, image: &str) -> Result<()> {
    backend(cfg)?.pull(cfg, image)
}

/// Download an image using an explicitly selected backend. Compose uses this
/// when services in one project target different runtimes.
pub fn pull_for_backend(cfg: &Config, kind: BackendKind, image: &str) -> Result<()> {
    let mut selected = cfg.clone();
    selected.backend = kind;
    backend(&selected)?.pull(&selected, image)
}

/// Clone a base image into a new VM.
pub fn clone(cfg: &Config, image: &str, name: &str) -> Result<()> {
    clone_with_digest(
        cfg,
        name,
        image,
        cfg.default_cpu.as_str(),
        cfg.default_memory_mb.as_str(),
        None,
    )
}

/// Clone an image while optionally pinning its expected bundle digest.
pub fn clone_with_digest(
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

pub(crate) fn prepare_micro_start(cfg: &Config, name: &str) -> Result<()> {
    backends::micro::prepare_standalone_start(cfg, name)
}

pub(crate) fn purge_project_run(
    cfg: &Config,
    name: &str,
    owner: &str,
    generation: &str,
    attempt_id: &str,
    disk_id: &str,
) -> Result<()> {
    backends::micro::purge_bound(cfg, name, owner, generation, attempt_id, disk_id)
}

/// The new VM disk size (the backend may only grow a disk).
pub fn set_disk_size(cfg: &Config, name: &str, disk_gb: &str) -> Result<()> {
    vm_backend(cfg, name)?.set_disk_size(cfg, name, disk_gb)
}

/// Best-effort stop (quiet — errors are not command failures).
pub fn stop_quiet(cfg: &Config, name: &str) {
    if let Ok(b) = vm_backend(cfg, name) {
        b.stop(cfg, name);
    }
}

/// Stop a VM and preserve backend command errors for lifecycle callers.
pub fn stop_checked(cfg: &Config, name: &str, timeout: std::time::Duration) -> Result<()> {
    vm_backend(cfg, name)?.stop_checked(cfg, name, timeout)
}

/// Delete a VM and preserve backend command failures for lifecycle callers.
pub fn delete_checked_timeout(
    cfg: &Config,
    name: &str,
    timeout: std::time::Duration,
) -> Result<()> {
    vm_backend(cfg, name)?.delete_checked_timeout(cfg, name, timeout)
}

/// Best-effort delete of the VM in the backend's registry.
pub fn delete_quiet(cfg: &Config, name: &str) {
    if let Ok(b) = vm_backend(cfg, name) {
        b.delete(cfg, name);
    }
}

/// Start the VM detached (own process group, output into the log file).
/// Returns the pid.
pub fn run_detached(cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
    let name = args.last().map(String::as_str).unwrap_or_default();
    vm_backend(cfg, name)?.run_detached(cfg, args, log_file)
}

/// Pure assembly of the backend's run arguments (security checks happen
/// before this); the last argument is the VM name.
pub fn build_run_args(
    cfg: &Config,
    gui: bool,
    os: &str,
    rosetta: &str,
    mounts: &[crate::state::Mount],
    vm_sync_root: &Path,
) -> Result<Vec<String>> {
    let backend = backend(cfg)?;
    if cfg.backend == BackendKind::Vetu {
        backend_host_supported_for_kind(cfg, cfg.backend)?;
    }
    let guest = crate::platform::validate_guest_os(os)?;
    guest_supported(cfg, guest)?;
    validate_features(cfg, gui, rosetta, mounts)?;
    Ok(backend.build_run_args(gui, os, rosetta, mounts, vm_sync_root))
}

/// Reject settings the selected backend cannot honor. Commands call this
/// before mutating state or creating a VM; `build_run_args` repeats it as a
/// final guard at the backend boundary.
pub fn validate_features(
    cfg: &Config,
    gui: bool,
    rosetta: &str,
    mounts: &[crate::state::Mount],
) -> Result<()> {
    let kind = backend(cfg)?.kind();
    // Hyper-V runs its GUI through the vmconnect Enhanced Session viewer
    // (A2.2); vetu stays headless-only, and micro VMs are headless by
    // contract (serial console only). Rosetta is a macOS-guest capability
    // none of these backends can honor.
    if gui && matches!(kind, BackendKind::Vetu | BackendKind::Micro) {
        bail!(
            "backend '{}' does not support graphics windows — the guest console is headless-only",
            cfg.backend.as_conf()
        );
    }
    // A2.3: Hyper-V host mounts are admitted — capability label
    // `host_mounts = limited` (push-copy): the adapter encodes `--push-mount`
    // markers at `build_run_args` and materializes each one at start through
    // `Enable-VMIntegrationService` + `Copy-VMFile`. That is a one-way
    // host→guest snapshot: no virtiofs, no live sync, `ro` not enforceable on
    // the guest copy, and guest→host sync-back is not implemented — the
    // adapter exposes no pull path, so anything expecting files to flow back
    // fails closed by construction. vetu has no mount materialization and
    // stays rejected; micro VMs have no shared-folder device either —
    // copy-in travels over the vmicro control channel.
    if matches!(kind, BackendKind::Vetu | BackendKind::Micro) && !mounts.is_empty() {
        bail!(
            "backend '{}' does not support host directory mounts",
            cfg.backend.as_conf()
        );
    }
    if matches!(
        kind,
        BackendKind::Vetu | BackendKind::HyperV | BackendKind::Micro
    ) && rosetta == "yes"
    {
        bail!(
            "backend '{}' does not support Rosetta",
            cfg.backend.as_conf()
        );
    }
    Ok(())
}

/// Capability check for a command targeting an explicit backend instead of
/// the process default (for example, a per-service Compose backend).
pub fn validate_features_for_backend(
    cfg: &Config,
    kind: BackendKind,
    gui: bool,
    rosetta: &str,
    mounts: &[crate::state::Mount],
) -> Result<()> {
    let mut selected = cfg.clone();
    selected.backend = kind;
    validate_features(&selected, gui, rosetta, mounts)
}

/// vmcrate's managed peer-IP networking currently relies on Tart guests being
/// reachable on the shared NAT network. Vetu's default networking is local to
/// the host; vmcrate does not configure bridges or guest routing for it.
pub fn require_peer_network(cfg: &Config) -> Result<()> {
    let kind = backend(cfg)?.kind();
    if kind == BackendKind::Vetu {
        bail!(
            "managed guest-to-guest networking is not available with vetu's default network; configure guest networking outside vmcrate or use Tart"
        );
    }
    if kind == BackendKind::HyperV {
        bail!(
            "managed guest-to-guest networking is not available with hyperv's default network; configure guest networking outside vmcrate or use Tart"
        );
    }
    // M1.3: micro VMs are NIC-less by contract — the vmicro serial control
    // channel is the only guest path, so there is nothing to link.
    if kind == BackendKind::Micro {
        bail!(
            "managed guest-to-guest networking is not available with micro VMs: they are NIC-less by contract (the vmicro serial control channel is the only guest path)"
        );
    }
    Ok(())
}

/// Peer-network capability check for an explicitly selected backend.
pub fn require_peer_network_for_backend(cfg: &Config, kind: BackendKind) -> Result<()> {
    let mut selected = cfg.clone();
    selected.backend = kind;
    require_peer_network(&selected)
}

/// Validate managed networking against a VM's persisted backend.
pub fn require_vm_peer_network(cfg: &Config, name: &str) -> Result<()> {
    let kind = vm_backend(cfg, name)?.kind();
    if kind == BackendKind::Vetu {
        bail!(
            "managed guest-to-guest networking is unavailable with vetu's default host-local network"
        );
    }
    if kind == BackendKind::HyperV {
        bail!(
            "managed guest-to-guest networking is unavailable with hyperv's default host-local network"
        );
    }
    if kind == BackendKind::Micro {
        bail!(
            "managed guest-to-guest networking is unavailable with micro VMs: they are NIC-less by contract"
        );
    }
    Ok(())
}

/// The guest OS policy per backend (fail closed before any state is created).
/// tart runs macOS and Linux guests; vetu (Linux hosts) runs Linux guests
/// only — Cloud Hypervisor cannot run macOS; hyperv runs Windows and Linux
/// guests; micro VMs run Linux guests only (the vmicro guest artifacts are
/// Linux init/relay images).
pub fn guest_supported(cfg: &Config, guest: crate::platform::GuestOs) -> Result<()> {
    use crate::platform::GuestOs;
    let kind = backend(cfg)?.kind();
    let ok = match kind {
        BackendKind::Tart => matches!(guest, GuestOs::Macos | GuestOs::Linux),
        BackendKind::Vetu => matches!(guest, GuestOs::Linux),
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
pub fn guest_supported_for_backend(
    cfg: &Config,
    kind: BackendKind,
    guest: crate::platform::GuestOs,
) -> Result<()> {
    let mut selected = cfg.clone();
    selected.backend = kind;
    guest_supported(&selected, guest)
}

/// The human-readable command line about to be started (`up` echoes it).
pub fn describe_run(cfg: &Config, args: &[String]) -> String {
    backend(cfg)
        .map(|b| b.describe_run(cfg, args))
        .unwrap_or_else(|_| "<backend unavailable>".to_string())
}

/// vm_run_mode() analogue: gui | headless | not running (None). Best effort —
/// an unavailable backend simply reports "no mode".
pub fn detect_run_mode(
    cfg: &Config,
    state: Option<&str>,
    ps: &[String],
    name: &str,
) -> Option<RunMode> {
    if state != Some("running") {
        return None;
    }
    vm_backend(cfg, name).ok()?.run_mode_from_ps(ps, name)
}

/// Lines of `ps` — the host probe run-mode detection consumes. The argument
/// style comes from the platform layer (BSD vs procps).
pub fn ps_lines() -> Vec<String> {
    std::process::Command::new("ps")
        .args(crate::platform::ps_cmd_args())
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::BackendKind;
    use crate::config::SecretPolicy;
    use std::path::PathBuf;

    /// A full Config without touching the environment. The api layer never
    /// touches the state dir, so an empty path is fine here.
    fn test_cfg(backend: BackendKind) -> Config {
        Config {
            tart_bin: "tart".into(),
            vetu_bin: "vetu".into(),
            micro_bin: "vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend,
            locale: crate::i18n::Locale::default(),
            vm_name_prefix: "sandbox-".into(),
            image_macos: String::new(),
            image_linux: String::new(),
            default_os: "macos".into(),
            default_ssh_user: String::new(),
            default_ssh_password: String::new(),
            default_cpu: "4".into(),
            default_memory_mb: "4096".into(),
            default_disk_gb: "60".into(),
            allowed_mount_roots_raw: String::new(),
            allowed_mount_roots: vec![],
            ip_wait_seconds: 180,
            secret_patterns: vec![],
            secret_policy: SecretPolicy::Deny,
            secret_scan_depth: 4,
            ssh_config_sync: false,
            state_dir: PathBuf::new(),
            oauth_raw: std::collections::BTreeMap::new(),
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
        expect(list_quiet(&cfg).unwrap_err());
        expect(vm_exists(&cfg, "vm").unwrap_err());
        expect(require_running(&cfg, "vm").unwrap_err());
        expect(pull(&cfg, "img").unwrap_err());
        expect(clone(&cfg, "img", "vm").unwrap_err());
        expect(set_resources(&cfg, "vm", "2", "2048").unwrap_err());
        expect(set_disk_size(&cfg, "vm", "40").unwrap_err());
        expect(run_detached(&cfg, &["vm".to_string()], Path::new("/unused.log")).unwrap_err());
        expect(build_run_args(&cfg, false, "macos", "no", &[], Path::new("/sync")).unwrap_err());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn off_host_vetu_checked_operations_fail_without_fallback() {
        let cfg = test_cfg(BackendKind::Vetu);
        for error in [
            require_backend(&cfg).unwrap_err(),
            vm_exists(&cfg, "vm").unwrap_err(),
            vm_state_checked(&cfg, "vm").unwrap_err(),
            vm_state_checked_timeout(&cfg, "vm", std::time::Duration::ZERO).unwrap_err(),
            require_running(&cfg, "vm").unwrap_err(),
            run_detached(&cfg, &[], Path::new("/unused.log")).unwrap_err(),
        ] {
            assert_eq!(error.to_string(), "backend 'vetu' requires a Linux host");
        }
        assert_eq!(
            list_quiet(&cfg).unwrap_err().to_string(),
            "backend 'vetu' requires a Linux host",
        );
        assert_eq!(vm_state(&cfg, "vm").as_deref(), Some("unknown"));
    }

    #[cfg(unix)]
    #[test]
    fn list_quiet_skips_unavailable_adapters_and_returns_tart_vms() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            crate::testutil::TempDir::new(Path::new(&std::env::temp_dir()), "api-list-backends");
        let tart = dir.path().join("tart");
        std::fs::write(&tart, "#!/bin/sh\nprintf 'vm-one\\nvm-two\\n'\n").unwrap();
        std::fs::set_permissions(&tart, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg = test_cfg(BackendKind::Tart);
        cfg.tart_bin = tart.to_string_lossy().into_owned();
        cfg.vetu_bin = dir
            .path()
            .join("missing-vetu")
            .to_string_lossy()
            .into_owned();
        // keep the micro adapter out of the enumeration deterministically
        cfg.micro_bin = dir
            .path()
            .join("missing-vmicro")
            .to_string_lossy()
            .into_owned();

        assert_eq!(list_quiet(&cfg).unwrap(), ["vm-one", "vm-two"]);
    }

    /// A2.6: the Hyper-V per-VM registry (`$STATE_DIR/hyperv/<vm>/vm.conf`)
    /// joins the `list_quiet` enumeration once the adapter's `require` probe
    /// passes — here the probe binary comes from the `HYPERV_POWERSHELL`
    /// config key (the A2.6 seam), the registry is a fake, and the names are
    /// merged (sorted, deduped) with the tart adapter's. Registry dirs
    /// without a `vm.conf` marker are not instances and never appear. With
    /// the config key pointing at a missing binary, `require` fails closed
    /// and the Hyper-V names must not leak into the listing.
    #[cfg(unix)]
    #[test]
    fn list_quiet_enumerates_the_hyperv_registry_through_the_config_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            crate::testutil::TempDir::new(Path::new(&std::env::temp_dir()), "api-list-hyperv");
        let tart = dir.path().join("tart");
        std::fs::write(&tart, "#!/bin/sh\nprintf 'vm-one\\nvm-two\\n'\n").unwrap();
        std::fs::set_permissions(&tart, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A real PowerShell would exit 0 on the availability probe; the fake
        // only has to be an executable that succeeds — `list` itself is the
        // pure per-VM registry scan (no subprocess).
        let powershell = dir.path().join("hyperv-powershell");
        std::fs::write(&powershell, "#!/bin/sh\nprintf 'ok\\n'\n").unwrap();
        std::fs::set_permissions(&powershell, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut cfg = test_cfg(BackendKind::Tart);
        cfg.tart_bin = tart.to_string_lossy().into_owned();
        cfg.vetu_bin = dir
            .path()
            .join("missing-vetu")
            .to_string_lossy()
            .into_owned();
        // keep the micro adapter out of the enumeration deterministically
        cfg.micro_bin = dir
            .path()
            .join("missing-vmicro")
            .to_string_lossy()
            .into_owned();
        cfg.hyperv_powershell = powershell.to_string_lossy().into_owned();
        cfg.state_dir = dir.path().join("state");

        // the fake registry: two real instances, one marker-less dir, one
        // stray file (neither of the latter is an instance)
        let registry = cfg.state_dir.join("hyperv");
        std::fs::create_dir_all(registry.join("sandbox-hv")).unwrap();
        std::fs::write(registry.join("sandbox-hv/vm.conf"), "BACKEND=hyperv\n").unwrap();
        std::fs::create_dir_all(registry.join("half-baked")).unwrap();
        std::fs::write(registry.join("stray-file"), "not an instance").unwrap();

        assert_eq!(
            list_quiet(&cfg).unwrap(),
            ["sandbox-hv", "vm-one", "vm-two"]
        );

        // fail-closed: an unavailable Hyper-V adapter (the config key points
        // at a missing binary) hides its registry from the combined listing
        cfg.hyperv_powershell = dir
            .path()
            .join("missing-powershell")
            .to_string_lossy()
            .into_owned();
        assert_eq!(list_quiet(&cfg).unwrap(), ["vm-one", "vm-two"]);
    }

    /// available_backends enumerates every kind as a candidate but the
    /// Windows-only host gate keeps the Hyper-V kind hidden off Windows —
    /// it must not surface as an available backend on this host.
    #[cfg(unix)]
    #[test]
    fn available_backends_hides_fail_closed_kinds() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::testutil::TempDir::new(
            Path::new(&std::env::temp_dir()),
            "api-available-backends",
        );
        let tart = dir.path().join("tart");
        std::fs::write(&tart, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&tart, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg = test_cfg(BackendKind::Tart);
        cfg.tart_bin = tart.to_string_lossy().into_owned();
        cfg.vetu_bin = dir
            .path()
            .join("missing-vetu")
            .to_string_lossy()
            .into_owned();
        // keep the micro adapter out deterministically (no pinned vmicro)
        cfg.micro_bin = dir
            .path()
            .join("missing-vmicro")
            .to_string_lossy()
            .into_owned();
        let available = available_backends(&cfg);
        assert!(available.contains(&BackendKind::Tart));
        assert!(!available.contains(&BackendKind::HyperV));
        assert!(!available.contains(&BackendKind::Micro));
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
        std::fs::write(dir.join("linux-vm.conf"), "BACKEND=vetu\n").unwrap();
        assert_eq!(
            vm_backend(&cfg, "linux-vm").unwrap().kind(),
            BackendKind::Vetu
        );
        std::fs::write(dir.join("bad-vm.conf"), "BACKEND=unknown\n").unwrap();
        assert!(vm_backend(&cfg, "bad-vm").is_err());
        std::fs::create_dir(dir.join("unreadable-vm.conf")).unwrap();
        assert!(vm_backend(&cfg, "unreadable-vm").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn best_effort_ops_degrade_quietly_for_a_reserved_backend() {
        let cfg = test_cfg(BackendKind::Avf);
        assert_eq!(vm_state(&cfg, "vm"), None);
        assert!(!vm_running(&cfg, "vm"));
        assert_eq!(vm_ip(&cfg, "vm"), None);
        assert_eq!(version(&cfg), "unavailable");
        let ps = vec!["/opt/homebrew/bin/tart run sandbox-dev".to_string()];
        assert_eq!(
            detect_run_mode(&cfg, Some("running"), &ps, "sandbox-dev"),
            None
        );
        // no-ops: must not panic and must not spawn anything
        stop_quiet(&cfg, "vm");
        delete_quiet(&cfg, "vm");
    }

    #[test]
    fn detect_run_mode_needs_a_running_state() {
        let cfg = test_cfg(BackendKind::Tart);
        let ps = vec!["/opt/homebrew/bin/tart run sandbox-dev".to_string()];
        // the guard fires before the backend is consulted — no tart process starts
        assert_eq!(
            detect_run_mode(&cfg, Some("stopped"), &ps, "sandbox-dev"),
            None
        );
        assert_eq!(detect_run_mode(&cfg, None, &ps, "sandbox-dev"), None);
    }

    #[test]
    fn describe_run_formats_the_backend_command_line() {
        let cfg = test_cfg(BackendKind::Tart);
        let args = vec!["--no-graphics".to_string(), "sandbox-dev".to_string()];
        assert_eq!(
            describe_run(&cfg, &args),
            "tart run --no-graphics sandbox-dev"
        );
        // a reserved backend degrades instead of panicking
        assert_eq!(
            describe_run(&test_cfg(BackendKind::Qemu), &args),
            "<backend unavailable>"
        );
    }

    #[test]
    fn vetu_capabilities_fail_before_run_or_peer_networking() {
        let cfg = test_cfg(BackendKind::Vetu);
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
        let err = validate_features(&cfg, false, "yes", &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not support Rosetta"), "{err}");
        let err = require_peer_network(&cfg).unwrap_err().to_string();
        assert!(err.contains("not available with vetu"), "{err}");
    }

    /// R0.4c: the microVM kinds are gone — a stale per-VM conf naming a
    /// removed backend fails closed at parse time with the specific removal
    /// message (pointing at the vmicro project) instead of a generic
    /// unknown-backend error, and no admission gate can reach it anymore.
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
            // the fail-closed read must also refuse every result operation
            assert!(vm_exists(&cfg, name).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    // ---- host-gate for HyperV: Windows x86_64/aarch64 only -------------------

    #[cfg(all(
        target_os = "windows",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn hyperv_host_supported_on_windows_x86_64_and_aarch64() {
        let cfg = test_cfg(BackendKind::HyperV);
        assert!(backend_host_supported_for_kind(&cfg, BackendKind::HyperV).is_ok());
    }

    #[cfg(not(all(
        target_os = "windows",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    #[test]
    fn hyperv_host_gate_unsupported_off_windows() {
        let cfg = test_cfg(BackendKind::HyperV);
        let err = backend_host_supported_for_kind(&cfg, BackendKind::HyperV)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unsupported"), "{err}");
        assert!(err.contains("Windows"), "{err}");
    }

    // ---- HyperV: capability contract (A2.2 adapter, A2.3 push mounts) ------

    /// The Hyper-V adapter landed (A2.2) and host mounts landed as push-copy
    /// (A2.3): Windows/Linux guests, GUI through the vmconnect Enhanced
    /// Session viewer, `host_mounts = limited` (one-way Copy-VMFile snapshot
    /// at start — the gate admits them, the adapter materializes them), no
    /// Rosetta, no managed peer networking.
    #[test]
    fn hyperv_capabilities_mounts_limited_rosetta_and_peer_rejected() {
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
        assert!(validate_features_for_backend(&cfg, BackendKind::HyperV, true, "no", &[]).is_ok());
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
        assert!(
            validate_features_for_backend(&cfg, BackendKind::HyperV, false, "no", &[mount]).is_ok()
        );
        assert!(
            validate_features_for_backend(&cfg, BackendKind::HyperV, true, "no", &[sanitized])
                .is_ok()
        );
        // Rosetta stays rejected
        let err = validate_features_for_backend(&cfg, BackendKind::HyperV, false, "yes", &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not support Rosetta"), "{err}");
        // managed guest-to-guest networking stays rejected
        let err = require_peer_network_for_backend(&cfg, BackendKind::HyperV)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not available with hyperv"), "{err}");
    }

    // ---- Micro: capability contract (M1.3 vmicro adapter) ------------------

    /// The micro backend runs Linux guests only and refuses GUI, host
    /// mounts, Rosetta and managed peer networking — headless, mount-less,
    /// NIC-less by contract (`docs/micro/contract.md`).
    #[test]
    fn micro_capabilities_linux_only_headless_and_nic_less() {
        use crate::platform::GuestOs;
        let cfg = test_cfg(BackendKind::Micro);
        // guests: Linux yes, macOS no
        assert!(guest_supported_for_backend(&cfg, BackendKind::Micro, GuestOs::Linux).is_ok());
        let err = guest_supported_for_backend(&cfg, BackendKind::Micro, GuestOs::Macos)
            .unwrap_err()
            .to_string();
        assert!(err.contains("runs Linux guests only"), "{err}");
        // headless only
        let err = validate_features_for_backend(&cfg, BackendKind::Micro, true, "no", &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not support graphics windows"), "{err}");
        // no host directory mounts
        let mount = crate::state::Mount {
            host: "/tmp/project".into(),
            alias: "project".into(),
            flags: String::new(),
        };
        let err = validate_features_for_backend(&cfg, BackendKind::Micro, false, "no", &[mount])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("does not support host directory mounts"),
            "{err}"
        );
        // no Rosetta
        let err = validate_features_for_backend(&cfg, BackendKind::Micro, false, "yes", &[])
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not support Rosetta"), "{err}");
        // no managed guest-to-guest networking (NIC-less)
        let err = require_peer_network_for_backend(&cfg, BackendKind::Micro)
            .unwrap_err()
            .to_string();
        assert!(err.contains("NIC-less"), "{err}");
        // the structural host gate allows every host — availability is the
        // adapter's require probe
        assert!(backend_host_supported_for_kind(&cfg, BackendKind::Micro).is_ok());
    }

    /// Without the pinned vmicro binary the micro backend fails closed at
    /// `require` and hides from `available_backends`/`list_quiet`.
    #[test]
    fn micro_require_fails_closed_without_the_pinned_binary() {
        let mut cfg = test_cfg(BackendKind::Micro);
        cfg.micro_bin = "/missing-vmcrate-test/vmicro".into();
        let err = require_backend(&cfg).unwrap_err().to_string();
        assert!(err.contains("vmicro binary not found"), "{err}");
        assert!(err.contains("MICRO_BIN"), "{err}");
        assert!(!available_backends(&cfg).contains(&BackendKind::Micro));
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
        // best-effort queries degrade without panicking (test builds carry
        // the real adapter: version falls back to "ok" like tart/vetu; the
        // production stub reports "unavailable")
        assert_eq!(vm_state(&cfg, "vm"), None);
        assert!(!vm_running(&cfg, "vm"));
        assert_eq!(vm_ip(&cfg, "vm"), None);
        assert_eq!(version(&cfg), "ok");
    }
}
