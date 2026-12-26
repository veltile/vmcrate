//! The micro backend: a thin adapter over the pinned external `vmicro`
//! binary (ADR-0001 external-pinned-binary house pattern). Implementation
//! behind `crate::api` — domain code never imports this module directly.
//!
//! Status: `implemented (shim-tested)`. Every operation is covered by the
//! shim suite in this module and in `tests/cli.rs` (a fake `vmicro` that
//! logs argv and models the contract surface with per-VM state files plus
//! `FAKE_MICRO_*` failure modes). No live vmicro run is exercised by CI —
//! live runs follow the vmicro project's own milestones.
//!
//! Contract (see the vmicro project README):
//! - `vmicro spawn` takes the JSON spawn spec on **stdin**
//!   (image, cpu, `memory_mb`, vsock endpoint) — never argv, so
//!   parameters do not appear in process listings;
//! - `vmicro status --name <vm>` prints a JSON record (`schema_version`,
//!   `name`, `state`, `pid`, `image`, agent capabilities, optional
//!   `generation`);
//! - `vmicro stop --name <vm>` is idempotent (stop on a stopped VM
//!   succeeds) and publishes a stop receipt;
//! - exit codes `0..=125` are guest command codes (exec); `126..=130` are
//!   reserved transport/tool errors and are mapped to named error strings;
//! - `vmicro --version` is a self-report, never proof of authenticity;
//!   `VMCRATE_MICRO_SHA256` independently pins the file before invocation.
//!
//! vmicro owns the disks and the image management: `clone` only records the
//! image reference in the registry (no copy-on-write at adapter level) and
//! `pull` accepts local paths only — remote/OCI references fail closed with
//! the vmicro-owned message. Headless and NIC-less by contract: `ip` always
//! returns `None` and `require_running` fails with the explicit
//! control-channel error (the same contract the removed openvmm backend
//! carried); exec/files/secrets travel over the vmicro serial control
//! channel, never SSH.
//!
//! Per-VM layout: on Linux the app owns only
//! `$STATE_DIR/micro-meta/<vm>/instance.conf` and vmicro owns
//! `$STATE_DIR/micro/<vm>/instance.json` and runtime files. Legacy mixed
//! metadata is refused, never migrated, adopted or deleted. Other hosts
//! retain their existing registry layout. The control socket lives under
//! the engine runtime namespace; liveness comes from vmicro status.
//!
//! cfg posture: the `vmicro` binary itself is cross-platform, so the adapter
//! compiles on every host and allows all three hosts structurally —
//! availability is decided per host by `require` (binary presence). Only the
//! detached spawn leans on Unix process groups; on
//! non-Unix hosts `run_detached` is the fail-closed stub (the vetu seam
//! pattern) until a vmicro release pins a Windows detachment story.

use super::{Backend, BackendKind, QUERY_TIMEOUT, RunMode};
use crate::config::Config;
use crate::fsx::which;
use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
#[cfg(unix)]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// The singleton micro backend (stateless — the configuration carries settings).
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) static MICRO: MicroBackend = MicroBackend;

/// The vmicro adapter: shells out to the pinned external `vmicro` binary.
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct MicroBackend;

// Checked Linux Stop is unqualified and is compiled only in test fixtures.
// The public Stop path remains fail-closed until separate activation.
#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::redundant_pub_crate)]
pub(crate) mod checked_stop;

#[cfg(target_os = "linux")]
mod app_metadata_linux;

#[cfg(target_os = "linux")]
use app_metadata_linux::launch_evidence;
#[cfg(target_os = "linux")]
pub(crate) use app_metadata_linux::launch_evidence::Key as LinuxLaunchKey;

fn clone_record(
    cfg: &Config,
    image: &str,
    name: &str,
    expected_digest: Option<&str>,
) -> Result<()> {
    validate_instance_name(name)?;
    if registry_exists(cfg, name)? {
        bail!("micro instance '{name}' already exists");
    }
    let path = Path::new(image);
    if !path.is_file() && !path.is_dir() && (image.contains('/') || image.contains('\\')) {
        bail!(
            "'{image}' looks like a path but does not exist — pass an existing local \
                 image path (image fetches are managed by vmicro)"
        );
    }
    if path.is_dir() {
        for required in ["vmlinux", "rootfs.ext4"] {
            if !path.join(required).is_file() {
                bail!(
                    "micro image directory '{}' is missing required file '{required}'",
                    path.display()
                );
            }
        }
    }
    // resources are validated here so a bad config fails at clone time,
    // not on the first start
    cpu_count(&cfg.default_cpu)?;
    memory_mib(&cfg.default_memory_mb)?;
    #[cfg(target_os = "linux")]
    if !registry_slot_vacant(cfg, name)? {
        bail!("Linux micro slot is occupied; refusing adoption");
    }
    let mut inst = BTreeMap::new();
    inst.insert("IMAGE".to_string(), image.to_string());
    if let Some(digest) = expected_digest {
        inst.insert("IMAGE_DIGEST".to_string(), digest.to_string());
    }
    inst.insert("BINARY".to_string(), cfg.micro_bin.clone());
    inst.insert("CPU".to_string(), cfg.default_cpu.trim().to_string());
    inst.insert(
        "MEMORY_MB".to_string(),
        cfg.default_memory_mb.trim().to_string(),
    );
    write_instance(cfg, name, &inst, true)
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn clone_with_digest(
    cfg: &Config,
    image: &str,
    name: &str,
    expected_digest: Option<&str>,
) -> Result<()> {
    clone_record(cfg, image, name, expected_digest)
}

/// Engine runtime root under the vmcrate state dir. The Linux app
/// never creates, writes or removes metadata under this namespace.
const REGISTRY_ROOT: &str = "micro";
/// App-side private registry marker; Linux stores it in micro-meta.
const INSTANCE_FILE: &str = "instance.conf";
/// The per-VM control socket vmcrate passes as the spawn spec's
/// `vsock_socket`, so it lands inside the per-VM dir vmcrate already
/// manages: `<root>/<vm>/rpc.sock` (`run_detached` builds the path).
#[cfg(unix)]
const SOCKET_NAME: &str = "rpc.sock";

/// Reserved vmicro exit codes must stay in sync with the runtime contract
/// and the shims.
const EXIT_PROTOCOL: i32 = 126;
const EXIT_DIAL: i32 = 127;
const EXIT_DEADLINE: i32 = 128;
const EXIT_UNKNOWN_INSTANCE: i32 = 129;
const EXIT_CANCELLED: i32 = 130;

/// How long `run_detached` watches a freshly spawned `vmicro spawn` for an
/// early exit before trusting the detach (a broken binary or a rejected
/// spec dies within milliseconds; a healthy boot outlives the window).
#[cfg(all(unix, not(target_os = "linux")))]
const SPAWN_EXIT_PATIENCE: Duration = Duration::from_secs(2);
/// Poll interval of the early-exit watch.
#[cfg(unix)]
const SPAWN_POLL: Duration = Duration::from_millis(50);

/// `$STATE_DIR/micro` — the shared vmcrate/vmicro per-VM root.
fn instance_root(cfg: &Config) -> PathBuf {
    cfg.state_dir.join(REGISTRY_ROOT)
}

/// Engine instance directory for runtime evidence, disk and control socket.
fn instance_dir(cfg: &Config, name: &str) -> PathBuf {
    instance_root(cfg).join(name)
}

#[cfg(any(test, not(target_os = "linux")))]
fn app_instance_root(cfg: &Config) -> PathBuf {
    if cfg!(target_os = "linux") {
        cfg.state_dir.join("micro-meta")
    } else {
        instance_root(cfg)
    }
}

#[cfg(any(test, not(target_os = "linux")))]
fn app_instance_dir(cfg: &Config, name: &str) -> PathBuf {
    app_instance_root(cfg).join(name)
}

#[cfg(any(test, not(target_os = "linux")))]
fn app_instance_path(cfg: &Config, name: &str) -> PathBuf {
    app_instance_dir(cfg, name).join(INSTANCE_FILE)
}

fn write_instance(
    cfg: &Config,
    name: &str,
    record: &BTreeMap<String, String>,
    create: bool,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let canonical = conf_text(record);
        if record
            .values()
            .any(|value| value.contains(['\n', '\r', '\0']))
            || crate::state::parse_conf(&canonical) != *record
        {
            bail!("Linux app metadata contains a non-canonical value");
        }
        app_metadata_linux::write(cfg, name, &canonical, create)
    }
    #[cfg(not(target_os = "linux"))]
    {
        if create {
            private_dir(&app_instance_dir(cfg, name))?;
        }
        let path = app_instance_path(cfg, name);
        crate::fsx::write_atomic(&path, &conf_text(record), 0o600)
            .with_context(|| format!("cannot write {}", path.display()))
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn require_no_legacy_metadata(cfg: &Config, name: &str) -> Result<()> {
    app_metadata_linux::require_no_legacy(cfg, name)
}

const VMICRO_DIGEST_ENV: &str = "VMCRATE_MICRO_SHA256";

// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
fn resolve_vmicro(cfg: &Config, expected: Option<&OsStr>) -> Result<PathBuf> {
    // The expectation must come from a trusted release manifest or local
    // administrator, never from output of the candidate executable.
    let expected = expected
        .map(|value| {
            let value = value.to_str().unwrap_or_default();
            let hex = value.strip_prefix("sha256:").unwrap_or(value);
            if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                bail!("{VMICRO_DIGEST_ENV} must contain an expected SHA-256 (64 hex digits)");
            }
            Ok(hex)
        })
        .transpose()?;

    let configured = Path::new(&cfg.micro_bin);
    let resolved = if configured.is_absolute() || configured.components().count() > 1 {
        configured.is_file().then(|| configured.to_path_buf())
    } else {
        which(&cfg.micro_bin)
    };
    #[cfg(windows)]
    let resolved = resolved.or_else(|| {
        if configured.extension().is_some() {
            return None;
        }
        let with_ext = configured.with_extension("exe");
        if configured.is_absolute() || configured.components().count() > 1 {
            with_ext.is_file().then_some(with_ext)
        } else {
            which(&with_ext.to_string_lossy())
        }
    });
    let resolved = resolved.ok_or_else(|| {
        anyhow!(
            "vmicro binary not found ('{}'); install it or set MICRO_BIN (env: VMCRATE_MICRO_BIN)",
            cfg.micro_bin
        )
    })?;
    // Execute this canonical path, not a name that would be looked up again
    // on PATH. Verification and exec remain separate syscalls; don't trust a
    // directory another actor can replace or write after this check.
    let path = resolved
        .canonicalize()
        .with_context(|| format!("cannot resolve vmicro path {}", resolved.display()))?;
    if !path.is_file() {
        bail!(
            "vmicro executable is not a regular file: {}",
            path.display()
        );
    }
    if let Some(expected) = expected {
        let mut file = fs::File::open(&path)
            .with_context(|| format!("cannot read vmicro executable {}", path.display()))?;
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 16 * 1024];
        loop {
            let count = file
                .read(&mut buffer)
                .context("cannot hash vmicro executable")?;
            if count == 0 {
                break;
            }
            hash.update(&buffer[..count]);
        }
        if !format!("{:x}", hash.finalize()).eq_ignore_ascii_case(expected) {
            bail!("vmicro SHA-256 mismatch for {}", path.display());
        }
    }
    Ok(path)
}

fn vmicro_digest_expectation() -> Option<OsString> {
    std::env::var_os(VMICRO_DIGEST_ENV)
}

/// Build every vmicro command from the locally resolved executable.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn vmicro_command(cfg: &Config) -> Result<Command> {
    vmicro_command_with_digest(cfg, vmicro_digest_expectation().as_deref())
}

fn vmicro_command_with_digest(cfg: &Config, expected: Option<&OsStr>) -> Result<Command> {
    let mut command = Command::new(resolve_vmicro(cfg, expected)?);
    command.env("VMICRO_STATE_DIR", instance_root(cfg));
    Ok(command)
}

/// A VM name must be one safe path component: it becomes the registry
/// directory name under `$STATE_DIR/micro`.
fn validate_instance_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        bail!("VM name '{name}' is not a safe micro instance name");
    }
    Ok(())
}

/// All names with an `instance.conf` registry marker, sorted. A missing
/// registry root is an empty registry (nothing was created yet); anything
/// else fails closed.
#[cfg(target_os = "linux")]
fn registry_names(cfg: &Config) -> Result<Vec<String>> {
    app_metadata_linux::names(cfg)
}

#[cfg(not(target_os = "linux"))]
fn registry_names(cfg: &Config) -> Result<Vec<String>> {
    let entries = match fs::read_dir(instance_root(cfg)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => {
            return Err(anyhow::Error::new(error).context(format!(
                "cannot enumerate the micro instance registry in {}",
                instance_root(cfg).display()
            )));
        }
    };
    let mut names = Vec::new();
    for entry in entries {
        let path = entry.map_err(anyhow::Error::from)?.path();
        if path.join(INSTANCE_FILE).is_file()
            && let Some(name) = path.file_name()
        {
            names.push(name.to_string_lossy().to_string());
        }
    }
    names.sort();
    Ok(names)
}

fn registry_exists(cfg: &Config, name: &str) -> Result<bool> {
    validate_instance_name(name)?;
    #[cfg(target_os = "linux")]
    {
        app_metadata_linux::exists(cfg, name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(app_instance_path(cfg, name).is_file())
    }
}

/// An incomplete registry entry is not evidence that a name is free.
/// A non-directory or symlink is never a usable registered instance.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn registry_slot_vacant(cfg: &Config, name: &str) -> Result<bool> {
    validate_instance_name(name)?;
    #[cfg(target_os = "linux")]
    {
        app_metadata_linux::vacant(cfg, name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        runtime_slot_vacant(cfg, name)
    }
}

#[cfg(not(target_os = "linux"))]
fn runtime_slot_vacant(cfg: &Config, name: &str) -> Result<bool> {
    for path in [instance_root(cfg), instance_dir(cfg, name)] {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => bail!("invalid micro registry directory"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(false)
}

/// A read-only project admission veto, not an authorization to start. Rust
/// vmicro and the VZ helper own the marker and enforce their own lifecycle lock.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn require_project_purge_marker_absent(cfg: &Config, name: &str) -> Result<()> {
    crate::security::check_vm_name(name)?;
    #[cfg(target_os = "linux")]
    require_no_legacy_metadata(cfg, name)?;
    let root = instance_root(cfg);
    let locks = root.join("locks");
    for path in [&root, &locks] {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                bail!("'{name}': evidence_unavailable: runtime purge namespace is not a directory")
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "'{name}': evidence_unavailable: cannot inspect runtime purge namespace"
                    )
                });
            }
        }
    }
    match fs::symlink_metadata(locks.join(format!("{name}.purge-pending"))) {
        Ok(_) => {
            bail!("'{name}': purge_pending: runtime purge must be reconciled before plan or apply")
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| {
            format!("'{name}': evidence_unavailable: cannot inspect runtime purge marker")
        }),
    }
}

/// What the runtime's local history says about a fresh create for a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum CreateHistory {
    /// No artifact for this name exists in the history namespaces.
    Clear,
    /// The runtime kept a receipt for this name. Only a read-only runtime
    /// observation can tell a verified retirement by this owner from foreign
    /// history, so a static reader must stop here and say so.
    NeedsRuntimeEvidence,
}

/// Inspect the runtime's history namespace for a name. Read-only snapshot;
/// an unusable namespace is an error, never an empty history.
// Structural debt (r11-s4c inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn inspect_project_create_history(cfg: &Config, name: &str) -> Result<CreateHistory> {
    crate::security::check_vm_name(name)?;
    let root = instance_root(cfg);
    let flat = format!("{name}.json");
    let mut retained_receipts = false;
    for (namespace, entries) in [
        ("receipts", &[name, flat.as_str()][..]),
        ("reservations", &[flat.as_str()][..]),
    ] {
        let parent = root.join(namespace);
        match fs::symlink_metadata(&parent) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => bail!("'{name}': evidence_unavailable: {namespace} is not a directory"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("'{name}': evidence_unavailable: cannot inspect {namespace}")
                });
            }
        }
        for entry in entries {
            match fs::symlink_metadata(parent.join(entry)) {
                Ok(_) if namespace == "receipts" => retained_receipts = true,
                Ok(_) => bail!(
                    "'{name}': retained_history: runtime {namespace} artifacts must be preserved; refusing fresh create"
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("'{name}': evidence_unavailable: cannot inspect {namespace} entry")
                    });
                }
            }
        }
    }
    Ok(if retained_receipts {
        CreateHistory::NeedsRuntimeEvidence
    } else {
        CreateHistory::Clear
    })
}

/// Refuse a fresh project create if the runtime's history namespace already
/// contains an artifact for the name that is not the verified retirement of
/// this very owner. Read-only; never authority to replace the runtime's own
/// create checks.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn require_project_create_history_absent(
    cfg: &Config,
    name: &str,
    owner: &str,
) -> Result<()> {
    if inspect_project_create_history(cfg, name)? == CreateHistory::Clear {
        return Ok(());
    }
    let observed = read_delegated_status(cfg, name, || Ok(QUERY_TIMEOUT)).with_context(|| {
        format!("'{name}': retained_history: cannot inspect retirement evidence")
    })?;
    let retired = observed.json.get("retired");
    let valid_hex = |key: &str, width: usize| {
        retired
            .and_then(|value| value.get(key))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|value| {
                value.len() == width
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
    };
    if observed.exit_code != Some(EXIT_UNKNOWN_INSTANCE)
        || observed.state.as_deref() != Some("absent")
        || observed.json.get("pending_spawn").is_some()
        || !retired.is_some_and(|record| {
            record["schema_version"].as_u64() == Some(1)
                && record["name"].as_str() == Some(name)
                && record["owner_run_id"].as_str() == Some(owner)
        })
        || !valid_hex("generation", 32)
        || !valid_hex("attempt_id", 32)
        || !valid_hex("disk_id", 32)
    {
        bail!(
            "'{name}': retained_history: runtime receipts artifacts must be preserved; refusing fresh create"
        );
    }
    Ok(())
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn validate_project_disk(
    cfg: &Config,
    name: &str,
    owner: &str,
    digest: &str,
) -> Result<()> {
    if registry_slot_vacant(cfg, name)? {
        return Ok(());
    }
    #[cfg(not(target_os = "linux"))]
    if !fs::symlink_metadata(app_instance_path(cfg, name))?.is_file() {
        bail!("project instance metadata is not a regular file");
    }
    let record = read_instance(cfg, name)?;
    if record.get("OWNER_RUN_ID").map(String::as_str) != Some(owner)
        || record.get("IMAGE_DIGEST").map(String::as_str) != Some(digest)
    {
        bail!("disk ownership is unconfirmed for '{name}'");
    }
    Ok(())
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn set_project_spawn_intent(cfg: &Config, name: &str, intent: &str) -> Result<()> {
    if !matches!(intent, "create" | "resume") {
        bail!("invalid project spawn intent");
    }
    let mut inst = read_instance(cfg, name)?;
    inst.insert("PROJECT_INTENT".into(), intent.into());
    if intent == "create" {
        inst.remove("EXPECTED_DISK_ID");
        if cfg!(target_os = "linux") {
            inst.remove("PREVIOUS_ATTEMPT_ID");
            inst.remove("PREVIOUS_TERMINAL_SHA256");
        }
    }
    write_instance(cfg, name, &inst, false)
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn set_project_attempt(cfg: &Config, name: &str, attempt: &str) -> Result<()> {
    let mut inst = read_instance(cfg, name)?;
    inst.insert("ATTEMPT_ID".into(), attempt.into());
    write_instance(cfg, name, &inst, false)
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn set_expected_disk_id(cfg: &Config, name: &str, disk_id: &str) -> Result<()> {
    let mut inst = read_instance(cfg, name)?;
    inst.insert("EXPECTED_DISK_ID".into(), disk_id.into());
    write_instance(cfg, name, &inst, false)
}

// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn purge_bound(
    cfg: &Config,
    name: &str,
    owner: &str,
    generation: &str,
    attempt_id: &str,
    disk_id: &str,
) -> Result<()> {
    validate_instance_name(name)?;
    #[cfg(target_os = "linux")]
    require_no_legacy_metadata(cfg, name)?;
    if cfg!(target_os = "linux") {
        bail!("Linux app/provider retirement is on HOLD; preserving both namespaces");
    }
    if !registry_slot_vacant(cfg, name)? {
        let record = read_instance(cfg, name)?;
        let meta: serde_json::Value = serde_json::from_str(
            record
                .get("DELEGATION")
                .context("missing project binding")?,
        )?;
        if meta.get("owner_run_id").and_then(serde_json::Value::as_str) != Some(owner)
            || meta.get("generation").and_then(serde_json::Value::as_str) != Some(generation)
        {
            bail!("refusing purge of foreign project binding '{name}'");
        }
    }
    let out = super::run_bounded(
        vmicro_command(cfg)?.args([
            "purge",
            "--name",
            name,
            "--generation",
            generation,
            "--attempt",
            attempt_id,
            "--owner",
            owner,
            "--disk-id",
            disk_id,
        ]),
        Duration::from_secs(30),
        "vmicro purge",
    )?;
    if !out.status.success() {
        bail!("{}", micro_exit_error("vmicro purge", &out));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn require_project_disk(
    cfg: &Config,
    name: &str,
    owner: &str,
    digest: &str,
    generation: &str,
) -> Result<()> {
    if registry_slot_vacant(cfg, name)? {
        bail!("DiskMissing: registry slot instance.conf is missing for '{name}'");
    }
    validate_project_disk(cfg, name, owner, digest)?;
    require_retained_project_disk(
        &instance_root(cfg),
        name,
        generation,
        cfg!(target_os = "linux"),
    )
}

/// Firecracker retains a workspace per generation outside its transient jail.
/// VZ retains an overlay in the instance directory. Neither is recreated on
/// resume. The project separately compares disk.json to its recorded disk ID,
/// and vmicro repeats the provider-specific checks before attaching the disk.
#[cfg(any(test, not(target_os = "linux")))]
fn require_retained_project_disk(
    root: &Path,
    name: &str,
    generation: &str,
    firecracker: bool,
) -> Result<()> {
    validate_instance_name(name)?;
    let (path, filename) = if firecracker {
        if generation.len() != 32
            || !generation
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            bail!("DiskMissing: invalid workspace generation for '{name}'");
        }
        let filename = format!("workspace-{name}-{generation}.ext4");
        (root.join(&filename), filename)
    } else {
        (
            root.join(name).join("overlay.img"),
            "overlay.img".to_owned(),
        )
    };
    let metadata = fs::symlink_metadata(&path)
        .with_context(|| format!("DiskMissing: {filename} missing for '{name}'"))?;
    if !metadata.is_file() || metadata.len() == 0 {
        bail!("DiskMissing: {filename} is not a non-empty regular file for '{name}'");
    }
    Ok(())
}

/// Read the instance metadata (0600 `instance.conf`, written by `clone` /
/// `run_detached` / `set_resources`).
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn read_instance(cfg: &Config, name: &str) -> Result<BTreeMap<String, String>> {
    validate_instance_name(name)?;
    #[cfg(target_os = "linux")]
    {
        let src = app_metadata_linux::read(cfg, name)?;
        let fields = crate::state::parse_conf(&src);
        if conf_text(&fields) != src {
            bail!("Linux app metadata is not a canonical record; state preserved");
        }
        Ok(fields)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let path = app_instance_path(cfg, name);
        let src = fs::read_to_string(&path).with_context(|| {
            format!(
                "VM '{name}' is not a micro instance (missing {}); clone it first",
                path.display()
            )
        })?;
        Ok(crate::state::parse_conf(&src))
    }
}

#[cfg(unix)]
fn instance_value<'a>(inst: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str> {
    inst.get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow!("micro instance metadata is missing {key}"))
}

/// Serialize instance metadata as KEY=value lines (sorted by key, matching
/// `State::write_conf`).
fn conf_text(kv: &BTreeMap<String, String>) -> String {
    let mut s = String::new();
    for (k, v) in kv {
        s.push_str(k);
        s.push('=');
        s.push_str(v);
        s.push('\n');
    }
    s
}

/// A private per-VM dir (0700 on Unix — the registry marker and the control
/// socket live here; the Windows state layer itself fails closed through
/// `fsx::windows`, so the plain mode-less creation there never runs in
/// production until that seam lands).
#[cfg(any(test, not(target_os = "linux")))]
fn private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .with_context(|| format!("cannot create the private dir {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
            .with_context(|| format!("cannot create the private dir {}", path.display()))?;
    }
    Ok(())
}

/// Map a finished vmicro invocation to an error string: the reserved
/// transport/tool exit codes (126..=130) get their named contract meanings,
/// everything else fails closed with the raw status + stderr.
fn micro_exit_error(operation: &str, status: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&status.stderr);
    let detail = stderr.trim();
    let meaning = match status.status.code() {
        Some(EXIT_PROTOCOL) => Some((EXIT_PROTOCOL, "frame/protocol violation")),
        Some(EXIT_DIAL) => Some((EXIT_DIAL, "dial/connect failure")),
        Some(EXIT_DEADLINE) => Some((EXIT_DEADLINE, "deadline timeout")),
        Some(EXIT_UNKNOWN_INSTANCE) => Some((EXIT_UNKNOWN_INSTANCE, "unknown instance")),
        Some(EXIT_CANCELLED) => Some((EXIT_CANCELLED, "cancelled")),
        _ => None,
    };
    match meaning {
        Some((code, meaning)) => format!(
            "{operation} failed ({code}: {meaning}): {detail} \
             (vmicro contract exit code {code}, see https://github.com/veltile/vmicro#command-contract)"
        ),
        None => format!("{operation} failed ({}): {detail}", status.status),
    }
}

/// Parse the JSON record printed by `vmicro status`. The vmicro state value
/// maps directly into vmcrate's lifecycle vocabulary; other fields are
/// validated for the real record shape but are not consumed.
fn parse_status(out: &str, name: &str) -> Result<Option<String>> {
    let invalid = || anyhow!("unrecognized vmicro status for VM '{name}': {out}");
    let value: serde_json::Value = serde_json::from_str(out).map_err(|_| invalid())?;
    let record = value.as_object().ok_or_else(invalid)?;
    if record.get("name").and_then(serde_json::Value::as_str) != Some(name)
        || !record
            .get("pid")
            .is_some_and(|pid| pid.is_number() || pid.is_null())
        || !record
            .get("image")
            .is_some_and(|image| image.is_string() || image.is_null())
    {
        return Err(invalid());
    }
    let state = record
        .get("state")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(invalid)?;
    match state {
        "running" | "stopped" | "unknown" => Ok(Some(state.to_string())),
        "agent_unreachable" | "process_unknown"
            if record
                .get("schema_version")
                .and_then(serde_json::Value::as_u64)
                == Some(2) =>
        {
            Ok(Some(state.to_string()))
        }
        "absent"
            if record
                .get("schema_version")
                .and_then(serde_json::Value::as_u64)
                == Some(2)
                && record.get("pid").is_some_and(serde_json::Value::is_null)
                && record.get("image").is_some_and(serde_json::Value::is_null) =>
        {
            Ok(Some("absent".to_string()))
        }
        _ => Err(invalid()),
    }
}

fn parse_generation(out: &str, name: &str) -> Result<Option<String>> {
    let value: serde_json::Value = serde_json::from_str(out)
        .map_err(|_| anyhow!("unrecognized vmicro status for VM '{name}': {out}"))?;
    if value.get("name").and_then(serde_json::Value::as_str) != Some(name) {
        bail!("unrecognized vmicro status for VM '{name}': {out}");
    }
    let generation = value
        .get("generation")
        .and_then(serde_json::Value::as_str)
        .filter(|generation| {
            !generation.is_empty()
                && generation.len() <= 64
                && generation.bytes().all(|byte| byte.is_ascii_hexdigit())
        });
    Ok(generation.map(str::to_string))
}

/// Positive vCPU count for the spawn spec.
fn cpu_count(cpu: &str) -> Result<u32> {
    let parsed: u32 = cpu
        .trim()
        .parse()
        .map_err(|_| anyhow!("cpu '{cpu}': expected a positive integer (vCPU count)"))?;
    if parsed == 0 {
        bail!("cpu must be positive");
    }
    Ok(parsed)
}

/// MiB amount for the spawn spec.
fn memory_mib(memory: &str) -> Result<u64> {
    let mib: u64 = memory
        .trim()
        .parse()
        .map_err(|_| anyhow!("memory '{memory}': expected a positive integer (MiB)"))?;
    if mib == 0 {
        bail!("memory must be positive");
    }
    Ok(mib)
}

/// The JSON spawn spec (contract: JSON on stdin, never argv). Carries the
/// recorded image reference, the persisted resources and the per-VM control
/// socket endpoint (inside this VM's registry dir, so the socket follows the
/// layout vmcrate already manages). Delegated spawns additionally carry the
/// flat `owner_run_id` ownership binding.
#[cfg(unix)]
fn spawn_spec_json(
    inst: &BTreeMap<String, String>,
    name: &str,
    socket: &Path,
    overlay: &Path,
) -> Result<String> {
    let image = instance_value(inst, "IMAGE")?;
    let cpu: u32 = cpu_count(instance_value(inst, "CPU")?)?;
    let memory_mb = memory_mib(instance_value(inst, "MEMORY_MB")?)?;
    let mut spec = serde_json::json!({
        "name": name,
        "image": image,
        "cpu": cpu,
        "memory_mb": memory_mb,
        "vsock_socket": socket.to_string_lossy(),
        "vsock_port_id": 1024,
        "overlay": overlay.to_string_lossy(),
    });
    if let Some(intent) = inst.get("PROJECT_INTENT") {
        spec["intent"] = serde_json::Value::String(intent.clone());
    }
    if let Some(attempt) = inst.get("ATTEMPT_ID") {
        spec["attempt_id"] = serde_json::Value::String(attempt.clone());
    }
    if let Some(disk_id) = inst.get("EXPECTED_DISK_ID") {
        spec["disk_id"] = serde_json::Value::String(disk_id.clone());
    }
    if inst
        .get("PROJECT_INTENT")
        .is_some_and(|intent| intent == "resume")
        && inst.get("EXPECTED_DISK_ID").is_none_or(String::is_empty)
    {
        bail!("micro resume requires a verified disk_id; disk.json must be readable before start");
    }
    if let Some(digest) = inst.get("IMAGE_DIGEST") {
        spec["image_digest"] = serde_json::Value::String(digest.clone());
    }
    if let Some(delegation) = inst.get("DELEGATION") {
        let meta: DelegationMeta =
            serde_json::from_str(delegation).context("invalid delegation metadata")?;
        // vmicro validates the owner with its own instance-name rules; mirror
        // them so an incompatible owner fails here with a precise message,
        // not as a cryptic runtime rejection at spawn time.
        let owner = meta.owner_run_id.as_str();
        let runtime_safe = !owner.is_empty()
            && owner.len() <= 128
            && owner
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            && owner != "."
            && owner != "..";
        if !runtime_safe {
            bail!("delegation owner_run_id '{owner}' is not a valid runtime instance name");
        }
        if meta.cmd.is_empty() {
            bail!("delegation metadata must carry the delegated command");
        }
        // The spawn contract carries ownership flat so vmicro binds it into
        // its runtime record. The command itself stays host-side audit
        // metadata: the current vmicro spawn contract has no command field,
        // and emitting one it would silently drop is not an option.
        spec["owner_run_id"] = serde_json::Value::String(meta.owner_run_id);
        spec["generation"] = serde_json::Value::String(meta.generation.clone());
        // Delegated leases use their immutable generation as the attempt
        // identity; send both contract fields so status and teardown can
        // prove the same launch attempt explicitly.
        spec["attempt_id"] = serde_json::Value::String(
            inst.get("ATTEMPT_ID")
                .cloned()
                .unwrap_or_else(|| meta.generation.clone()),
        );
    }
    Ok(spec.to_string())
}

#[cfg(target_os = "linux")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn validate_linux_project_name(name: &str) -> Result<()> {
    launch_evidence::managed_name(name)
}

#[cfg(target_os = "linux")]
fn linux_key_from_record(name: &str, record: &BTreeMap<String, String>) -> Result<LinuxLaunchKey> {
    let meta: DelegationMeta = serde_json::from_str(instance_value(record, "DELEGATION")?)?;
    let key = LinuxLaunchKey {
        name: name.to_owned(),
        owner: instance_value(record, "OWNER_RUN_ID")?.to_owned(),
        generation: meta.generation,
        attempt: instance_value(record, "ATTEMPT_ID")?.to_owned(),
        disk: instance_value(record, "EXPECTED_DISK_ID")?.to_owned(),
        image_digest: instance_value(record, "IMAGE_DIGEST")?.to_owned(),
    };
    key.verify()?;
    if key.owner != meta.owner_run_id || meta.cmd != ["project"] || record.contains_key("PID") {
        bail!("invalid managed Linux launch binding; preserving metadata");
    }
    Ok(key)
}

#[cfg(target_os = "linux")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn require_linux_fresh_engine(cfg: &Config, key: &LinuxLaunchKey) -> Result<()> {
    launch_evidence::fresh(cfg, key)
}

#[cfg(target_os = "linux")]
fn verify_stopped_status(cfg: &Config, key: &LinuxLaunchKey, pid: u32) -> Result<()> {
    let observed = read_delegated_status(cfg, &key.name, || Ok(QUERY_TIMEOUT))?;
    if observed.json["disk_id"].as_str() != Some(key.disk.as_str())
        || observed.json["pid"].as_u64() != Some(u64::from(pid))
    {
        bail!("Linux stopped observation is not the qualified prior disk/process");
    }
    let runtime = bind_delegated_runtime(
        &key.name,
        &key.owner,
        &key.generation,
        &key.attempt,
        observed,
    )?
    .context("Linux Resume requires an exact retained stopped attempt")?;
    if runtime.state != "stopped" || runtime.attempt_id.as_deref() != Some(key.attempt.as_str()) {
        bail!("Linux Resume requires exact stopped status, not inferred absence");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_terminal_observation(cfg: &Config, key: &LinuxLaunchKey) -> Result<String> {
    let proof = launch_evidence::terminal(cfg, key)?;
    verify_stopped_status(cfg, key, proof.1)?;
    if launch_evidence::terminal(cfg, key)? != proof {
        bail!("Linux prior terminal changed while observing retained status");
    }
    Ok(proof.0)
}

#[cfg(target_os = "linux")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn verify_linux_resume(cfg: &Config, key: &LinuxLaunchKey) -> Result<String> {
    // Required capability and external pin are independently rechecked.
    require_project_capabilities(cfg)?;
    let before = read_instance(cfg, &key.name)?;
    let actual = linux_key_from_record(&key.name, &before)?;
    if actual.owner != key.owner
        || actual.generation != key.generation
        || actual.attempt != key.attempt
        || actual.disk != key.disk
        || actual.image_digest != key.image_digest
    {
        bail!("Linux retained app binding differs from the prior attempt");
    }
    let terminal = verify_terminal_observation(cfg, key)?;
    if read_instance(cfg, &key.name)? != before {
        bail!("Linux retained app marker changed while verifying the prior terminal");
    }
    Ok(terminal)
}

#[cfg(target_os = "linux")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn set_linux_resume_predecessor(
    cfg: &Config,
    name: &str,
    prior_attempt: &str,
    terminal: &str,
) -> Result<()> {
    if !launch_evidence::hex(prior_attempt, 32) || !launch_evidence::hex(terminal, 64) {
        bail!("invalid prior Linux attempt or terminal digest");
    }
    let mut record = read_instance(cfg, name)?;
    if record.get("ATTEMPT_ID").map(String::as_str) != Some(prior_attempt) {
        bail!("Linux app predecessor changed; preserving state");
    }
    record.insert("PREVIOUS_ATTEMPT_ID".into(), prior_attempt.into());
    record.insert("PREVIOUS_TERMINAL_SHA256".into(), terminal.into());
    write_instance(cfg, name, &record, false)
}

#[cfg(target_os = "linux")]
fn validate_linux_launch_record(
    cfg: &Config,
    name: &str,
    record: &BTreeMap<String, String>,
) -> Result<()> {
    let intent = instance_value(record, "PROJECT_INTENT")
        .context("Linux generic spawn is on HOLD; exact managed launch required")?;
    let key = linux_key_from_record(name, record)?;
    if record.get("BINARY").map(String::as_str) != Some(cfg.micro_bin.as_str()) {
        bail!("Linux launch record names a different configured runtime");
    }
    require_project_capabilities(cfg)?;
    match intent {
        "create"
            if key.disk == key.attempt
                && !record.contains_key("PREVIOUS_ATTEMPT_ID")
                && !record.contains_key("PREVIOUS_TERMINAL_SHA256") =>
        {
            launch_evidence::fresh(cfg, &key)?;
        }
        "resume" => {
            let previous = instance_value(record, "PREVIOUS_ATTEMPT_ID")?;
            let digest = instance_value(record, "PREVIOUS_TERMINAL_SHA256")?;
            if previous == key.attempt
                || !launch_evidence::hex(previous, 32)
                || !launch_evidence::hex(digest, 64)
            {
                bail!("Linux Resume requires a fresh attempt and the exact prior terminal");
            }
            let mut prior = key;
            previous.clone_into(&mut prior.attempt);
            if verify_terminal_observation(cfg, &prior)? != digest {
                bail!("Linux Resume prior qualified terminal changed");
            }
        }
        _ => bail!("invalid managed Linux launch intent; preserving metadata"),
    }
    Ok(())
}

/// Host-side delegation metadata as written by [`set_delegation`]. Unknown
/// keys are a metadata corruption, not an optional extension.
#[cfg(unix)]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DelegationMeta {
    owner_run_id: String,
    generation: String,
    cmd: Vec<String>,
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn set_delegation(
    cfg: &Config,
    name: &str,
    owner_run_id: &str,
    generation: &str,
    cmd: &[String],
) -> Result<()> {
    let mut inst = read_instance(cfg, name)?;
    let data =
        serde_json::json!({"owner_run_id": owner_run_id, "generation": generation, "cmd": cmd});
    inst.insert("OWNER_RUN_ID".into(), owner_run_id.into());
    inst.insert("DELEGATION".into(), data.to_string());
    write_instance(cfg, name, &inst, false)
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn require_project_capabilities(cfg: &Config) -> Result<()> {
    let expected = vmicro_digest_expectation();
    if cfg!(target_os = "linux") && expected.is_none() {
        bail!("{VMICRO_DIGEST_ENV} is required for managed Linux Firecracker growth");
    }
    // The external pin is checked before executing the capability query.
    // This is a necessary admission gate, not executable identity attestation:
    // the canonical path and its ancestors must remain trusted between
    // hashing and execution (see resolve_vmicro).
    let output = super::run_bounded(
        vmicro_command_with_digest(cfg, expected.as_deref())?.arg("capabilities"),
        QUERY_TIMEOUT,
        "vmicro capabilities",
    )?;
    if !output.status.success() {
        bail!("vmicro/provider does not advertise generation-bound delegation");
    }
    let capability: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    if cfg!(target_os = "linux") {
        for field in [
            "managed_firecracker_lifecycle_implementation_v2",
            "managed_firecracker_lifecycle_v2",
        ] {
            if capability.get(field).and_then(serde_json::Value::as_bool) != Some(true) {
                bail!(
                    "configured vmicro does not advertise {field}=true; managed Linux Firecracker growth refused"
                );
            }
        }
    }
    if capability
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        != Some(1)
        || capability
            .get("delegated_spawn")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
    {
        bail!("vmicro/provider does not advertise generation-bound delegation");
    }
    if capability
        .get("project_flush")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
    {
        bail!("configured vmicro does not advertise the native project disk-flush contract");
    }
    let helpers = capability
        .get("helpers")
        .and_then(serde_json::Value::as_object);
    for field in ["process_identity", "disk_id", "intent"] {
        if helpers
            .and_then(|h| h.get(field))
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        {
            bail!(
                "configured vmicro helper lacks required '{field}' capability; install the ownership-bound vmicro helper before using projects"
            );
        }
    }
    Ok(())
}

/// Observe the exact provider lease binding for the recorded attempt. An
/// unrelated provider, incarnation, or attempt is an error, not a stopped
/// instance; a status record without an attempt binding is refused (the
/// deliberate dead marker below is the only exception).
// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn observe_project_attempt(
    cfg: &Config,
    name: &str,
    owner: &str,
    generation: &str,
    attempt_id: &str,
    timeout: Duration,
) -> Result<Option<DelegatedObservation>> {
    let observed = read_delegated_status(cfg, name, || Ok(timeout))?;
    bind_delegated_runtime(name, owner, generation, attempt_id, observed)
}

// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn observe_project_attempt_until(
    cfg: &Config,
    name: &str,
    owner: &str,
    generation: &str,
    attempt_id: &str,
    deadline: std::time::Instant,
) -> Result<Option<DelegatedObservation>> {
    let remaining = || {
        let timeout = deadline.saturating_duration_since(std::time::Instant::now());
        if timeout.is_zero() {
            return Err(
                super::BackendQueryTimeout("vmicro lease status deadline elapsed".into()).into(),
            );
        }
        Ok(timeout)
    };
    let observed = read_delegated_status(cfg, name, remaining)?;
    bind_delegated_runtime(name, owner, generation, attempt_id, observed)
}

struct DelegatedStatusReply {
    exit_code: Option<i32>,
    success: bool,
    state: Option<String>,
    generation: Option<String>,
    json: serde_json::Value,
}

fn read_delegated_status(
    cfg: &Config,
    name: &str,
    remaining: impl FnOnce() -> Result<Duration>,
) -> Result<DelegatedStatusReply> {
    #[cfg(target_os = "linux")]
    require_no_legacy_metadata(cfg, name)?;
    if crate::api::vm_backend_kind(cfg, name)? != BackendKind::Micro {
        bail!("delegation backend binding mismatch for '{name}'");
    }
    let mut command = vmicro_command(cfg)?;
    let out = super::run_bounded(
        command.args(["status", "--name", name, "--read-only"]),
        remaining()?,
        "vmicro lease status",
    )?;
    let text = String::from_utf8_lossy(&out.stdout);
    let state = parse_status(&text, name)?;
    let value: serde_json::Value = serde_json::from_str(&text)?;
    if value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        != Some(2)
    {
        bail!("vmicro status schema v2 is required for lease '{name}'");
    }
    Ok(DelegatedStatusReply {
        exit_code: out.status.code(),
        success: out.status.success(),
        state,
        generation: parse_generation(&text, name)?,
        json: value,
    })
}

/// Bind one observed status record to the recorded attempt. Every observation
/// carries the attempt recorded in the project journal: a record without an
/// `attempt_id` is a pre-attempt (legacy) record and is refused, never
/// accepted — except the provider's deliberate dead marker (a `stopped` state
/// with no live-process evidence), which exists only so the exact bound stop
/// can validate its terminal receipt and finish cleanup.
fn bind_delegated_runtime(
    name: &str,
    owner: &str,
    generation: &str,
    attempt_id: &str,
    observed: DelegatedStatusReply,
) -> Result<Option<DelegatedObservation>> {
    let value = observed.json;
    if value.get("pending_spawn").is_some() {
        bail!("pending spawn is not runtime or absence evidence for lease '{name}'");
    }
    if observed.exit_code == Some(EXIT_UNKNOWN_INSTANCE)
        && observed.state.as_deref() == Some("absent")
    {
        if ["owner_run_id", "generation", "attempt_id", "disk_id"]
            .iter()
            .any(|key| value.get(key).is_some_and(|field| !field.is_null()))
        {
            bail!("runtime absence is inconsistent for project machine '{name}'");
        }
        return Ok(None);
    }
    if !observed.success
        || observed.generation.as_deref() != Some(generation)
        || value
            .get("owner_run_id")
            .and_then(serde_json::Value::as_str)
            != Some(owner)
    {
        bail!("runtime owner or generation binding is unconfirmed for lease '{name}'");
    }
    let observed_attempt = value.get("attempt_id").and_then(serde_json::Value::as_str);
    match observed_attempt {
        Some(attempt) if attempt != attempt_id => {
            bail!(
                "runtime attempt binding is unconfirmed for lease '{name}' (expected {attempt_id}, observed {attempt})"
            )
        }
        Some(_) => {}
        // The provider deliberately omits live-process evidence for a dead
        // marker. Preserve the stopped state so the exact bound stop can
        // validate its terminal receipt and finish cleanup. It cannot be
        // used for readiness or resume.
        None if observed.state.as_deref() == Some("stopped") => {}
        None => bail!("runtime status has no attempt binding for project machine '{name}'"),
    }
    let agent = value.get("agent");
    let capabilities = agent.map_or_else(Default::default, |agent| AgentCapabilities {
        peer_v2: agent.get("peer").and_then(serde_json::Value::as_str) == Some("v2"),
        exec2: agent.get("exec2").and_then(serde_json::Value::as_bool) == Some(true),
        flush: agent.get("flush").and_then(serde_json::Value::as_bool) == Some(true),
    });
    Ok(observed.state.map(|state| DelegatedObservation {
        state,
        capabilities,
        attempt_id: observed_attempt.map(str::to_owned),
    }))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingSpawn<'a> {
    schema_version: u8,
    name: &'a str,
    owner_run_id: &'a str,
    generation: &'a str,
    attempt_id: &'a str,
    disk_id: Option<&'a str>,
}

fn exact_pending_spawn(
    observed: &DelegatedStatusReply,
    expected: &crate::api::StartingProjectRun<'_>,
) -> Result<bool> {
    use serde::Deserialize as _;
    let Some(value) = observed.json.get("pending_spawn") else {
        return Ok(false);
    };
    let pending = PendingSpawn::deserialize(value)
        .with_context(|| format!("{}: invalid pending spawn evidence", expected.name))?;
    if observed.exit_code != Some(0)
        || observed.state.as_deref() != Some("process_unknown")
        || !observed
            .json
            .get("pid")
            .is_some_and(serde_json::Value::is_null)
        || !observed
            .json
            .get("image")
            .is_some_and(serde_json::Value::is_null)
        || ["owner_run_id", "generation", "attempt_id", "disk_id"]
            .iter()
            .any(|key| observed.json.get(key).is_some())
        || pending.schema_version != 1
        || pending.name != expected.name
        || pending.owner_run_id != expected.owner
        || pending.generation != expected.generation
        || pending.attempt_id != expected.attempt_id
        || pending.disk_id.is_some_and(|disk| {
            disk.len() != 32 || !disk.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        || expected
            .disk_id
            .is_some_and(|disk| pending.disk_id != Some(disk))
    {
        bail!(
            "{}: pending spawn binding does not match the recorded Starting attempt",
            expected.name
        );
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
fn verify_linux_ready_observation(
    cfg: &Config,
    expected: &crate::api::StartingProjectRun<'_>,
    observed: &DelegatedStatusReply,
) -> Result<()> {
    let (key, pid) = linux_ready_tuple(expected, observed)?;
    let record = read_instance(cfg, expected.name)?;
    if linux_key_from_record(expected.name, &record)? != key
        || record.get("BINARY").map(String::as_str) != Some(cfg.micro_bin.as_str())
    {
        bail!("Linux app metadata does not match the recorded launch tuple");
    }
    let dir = instance_dir(cfg, expected.name);
    let spec = spawn_spec_json(
        &record,
        expected.name,
        &dir.join(SOCKET_NAME),
        &dir.join("overlay.img"),
    )?;
    let predecessor = match instance_value(&record, "PROJECT_INTENT")? {
        "create"
            if !record.contains_key("PREVIOUS_ATTEMPT_ID")
                && !record.contains_key("PREVIOUS_TERMINAL_SHA256") =>
        {
            None
        }
        "resume" => Some((
            instance_value(&record, "PREVIOUS_ATTEMPT_ID")?,
            instance_value(&record, "PREVIOUS_TERMINAL_SHA256")?,
        )),
        _ => bail!("Linux readiness is missing the exact launch intent"),
    };
    launch_evidence::active(
        cfg,
        &key,
        pid,
        &format!("{:x}", Sha256::digest(spec.as_bytes())),
        predecessor,
    )?;
    if read_instance(cfg, expected.name)? != record {
        bail!("Linux app launch metadata changed during readiness observation");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_ready_tuple(
    expected: &crate::api::StartingProjectRun<'_>,
    observed: &DelegatedStatusReply,
) -> Result<(LinuxLaunchKey, u32)> {
    let key = LinuxLaunchKey {
        name: expected.name.into(),
        owner: expected.owner.into(),
        generation: expected.generation.into(),
        attempt: expected.attempt_id.into(),
        disk: expected
            .disk_id
            .context("Linux readiness requires the recorded disk")?
            .into(),
        image_digest: expected.image_digest.into(),
    };
    key.verify()?;
    if !observed.success
        || observed.json["owner_run_id"].as_str() != Some(expected.owner)
        || observed.json["generation"].as_str() != Some(expected.generation)
        || observed.json["attempt_id"].as_str() != Some(expected.attempt_id)
        || observed.json["disk_id"].as_str() != Some(key.disk.as_str())
    {
        bail!("Linux live status does not match the recorded launch tuple");
    }
    let pid = observed.json["pid"]
        .as_u64()
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|&pid| pid >= 2)
        .context("Linux live status lacks a valid committed process")?;
    Ok((key, pid))
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn observe_starting_project_run(
    cfg: &Config,
    expected: &crate::api::StartingProjectRun<'_>,
    deadline: std::time::Instant,
) -> Result<crate::api::ProjectStartObservation> {
    use crate::api::{ProjectRunObservation, ProjectStartObservation};
    #[cfg(target_os = "linux")]
    if vmicro_digest_expectation().is_none() {
        bail!("Linux readiness requires the exact externally pinned vmicro");
    }
    let observed = read_delegated_status(cfg, expected.name, || {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(super::BackendQueryTimeout("project start deadline elapsed".into()).into());
        }
        Ok(remaining.min(Duration::from_secs(4)))
    })?;
    if exact_pending_spawn(&observed, expected)? {
        return Ok(ProjectStartObservation::PendingSpawn);
    }
    #[cfg(target_os = "linux")]
    if observed.state.as_deref() == Some("running") {
        verify_linux_ready_observation(cfg, expected, &observed)?;
    }
    Ok(ProjectStartObservation::Runtime(
        bind_delegated_runtime(
            expected.name,
            expected.owner,
            expected.generation,
            expected.attempt_id,
            observed,
        )?
        .map(|runtime| ProjectRunObservation {
            state: runtime.state,
            capabilities: runtime.capabilities,
            attempt_id: runtime.attempt_id,
        }),
    ))
}

#[derive(Clone, Copy, Default)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct AgentCapabilities {
    pub peer_v2: bool,
    pub exec2: bool,
    pub flush: bool,
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) struct DelegatedObservation {
    pub state: String,
    pub capabilities: AgentCapabilities,
    pub attempt_id: Option<String>,
}

impl std::ops::Deref for DelegatedObservation {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.state
    }
}

// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn stop_bound(
    cfg: &Config,
    name: &str,
    owner: &str,
    generation: &str,
    attempt_id: &str,
    flush_guest: bool,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    require_no_legacy_metadata(cfg, name)?;
    if cfg!(target_os = "linux") {
        if !flush_guest {
            bail!("Linux --force Stop is refused; no guest flush proof");
        }
        bail!("Linux checked Stop transaction is on HOLD; qualified v3 retained state required");
    }
    match observe_project_attempt(cfg, name, owner, generation, attempt_id, QUERY_TIMEOUT)?
        .as_deref()
    {
        None | Some("running" | "stopped" | "agent_unreachable") => {}
        other => bail!("runtime state is unconfirmed for lease '{name}': {other:?}"),
    }
    let mut command = vmicro_command(cfg)?;
    command.args([
        "stop",
        "--name",
        name,
        "--generation",
        generation,
        "--attempt",
        attempt_id,
        "--owner",
        owner,
    ]);
    if flush_guest {
        command.arg("--flush-guest");
    }
    let out = super::run_bounded(&mut command, Duration::from_secs(12), "vmicro bound stop")?;
    if !out.status.success() {
        bail!("{}", micro_exit_error("vmicro lease stop", &out));
    }
    // A stop receipt that carries no attempt_id never confirms anything —
    // not even when the recorded attempt happens to equal the generation.
    // The teardown may have happened; the outcome stays unconfirmed. The
    // "legacy stop receipt" wording is a cross-repository string contract
    // with vmicro (`legacy stop receipt acknowledged by generation only for
    // …`, `legacy stop receipt unreadable` in crates/vmicro/src/main.rs,
    // `legacy stop receipt is missing` in purge_guard.rs); the shim that
    // feeds this guard in tests emits the real sentence verbatim.
    if String::from_utf8_lossy(&out.stderr).contains("legacy stop receipt") {
        bail!("micro stop: legacy stop receipt cannot confirm project attempt '{attempt_id}'");
    }
    if observe_project_attempt(cfg, name, owner, generation, attempt_id, QUERY_TIMEOUT)?.is_some() {
        bail!("runtime did not confirm absence for lease '{name}'");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
const LINUX_SPAWN_INPUT_LIMIT: usize = 64 * 1024;
#[cfg(target_os = "linux")]
const LINUX_SUPERVISOR_WAIT: Duration = Duration::from_secs(130);

#[cfg(target_os = "linux")]
fn write_linux_supervisor_input(
    mut input: std::process::ChildStdin,
    mut bytes: &[u8],
    deadline: std::time::Instant,
) -> Result<()> {
    use std::os::fd::AsRawFd as _;
    if bytes.len() > LINUX_SPAWN_INPUT_LIMIT {
        bail!("Linux supervisor input exceeds 64 KiB");
    }
    let fd = input.as_raw_fd();
    // SAFETY: this is the owned pipe to our direct supervisor child.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: only this held writer's file status flags are changed.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    while !bytes.is_empty() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            bail!("Linux supervisor input timed out; preserving uncertain state");
        }
        match input.write(bytes) {
            Ok(0) => bail!("Linux supervisor input closed before completion"),
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(remaining.min(SPAWN_POLL));
            }
            Err(error) => return Err(error).context("Linux supervisor input failed"),
        }
    }
    // Drop closes stdin and signals the complete JSON request.
    Ok(())
}

#[cfg(target_os = "linux")]
fn wait_linux_supervisor(
    mut observe: impl FnMut() -> std::io::Result<Option<std::process::ExitStatus>>,
    deadline: std::time::Instant,
    now: impl Fn() -> std::time::Instant,
    mut sleep: impl FnMut(Duration),
) -> Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            bail!("managed Linux supervisor handoff timed out; preserving uncertain state");
        }
        match observe()? {
            Some(status) if status.success() => return Ok(()),
            Some(status) => {
                bail!("managed Linux supervisor refused launch: {status}; preserving state")
            }
            None => sleep(remaining.min(SPAWN_POLL)),
        }
    }
}

#[cfg(target_os = "linux")]
fn managed_linux_supervisor(
    mut child: std::process::Child,
    input: &[u8],
    deadline: std::time::Instant,
) -> Result<u32> {
    // This is the transient launcher PID, not VMM identity. The exact
    // committed status and disk are verified by the project readiness path.
    let pid = child.id();
    let result = (|| {
        let stdin = child
            .stdin
            .take()
            .context("missing Linux supervisor input pipe")?;
        write_linux_supervisor_input(stdin, input, deadline)?;
        wait_linux_supervisor(
            || child.try_wait(),
            deadline,
            std::time::Instant::now,
            std::thread::sleep,
        )
    })();
    if result.is_err() && child.try_wait().ok().flatten().is_none() {
        // An uncertain child is not killed, adopted, or retried. Reap this
        // exact direct child if it later exits while a dashboard stays open.
        let _ = std::thread::Builder::new()
            .name("vmicro-supervisor-reaper".into())
            .spawn(move || {
                let _ = child.wait();
            });
    }
    result.map(|()| pid)
}

impl Backend for MicroBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Micro
    }

    /// Check runtime presence and verify bytes if an expected digest was configured.
    fn require(&self, cfg: &Config) -> Result<()> {
        resolve_vmicro(cfg, vmicro_digest_expectation().as_deref())?;
        Ok(())
    }

    /// The program's reported version is informational, not an integrity proof.
    fn version(&self, cfg: &Config) -> String {
        let Ok(mut command) = vmicro_command(cfg) else {
            return "unavailable (runtime check failed)".to_string();
        };
        super::run_bounded(command.arg("--version"), QUERY_TIMEOUT, "vmicro version")
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .filter(|report| !report.is_empty())
            .map_or_else(
                || "unavailable (version query failed)".to_string(),
                |report| format!("{report} (self-reported)"),
            )
    }

    /// The vmcrate-managed registry: one name per instance dir. VMs vmicro
    /// runs outside this registry never leak into the listing.
    fn list(&self, cfg: &Config) -> Result<Vec<String>> {
        registry_names(cfg)
    }

    fn exists(&self, cfg: &Config, name: &str) -> Result<bool> {
        registry_exists(cfg, name)
    }

    /// Honest status from the registry + `vmicro status` (best effort).
    fn state(&self, cfg: &Config, name: &str) -> Option<String> {
        self.state_checked(cfg, name).ok().flatten()
    }

    fn state_checked(&self, cfg: &Config, name: &str) -> Result<Option<String>> {
        self.state_checked_timeout(cfg, name, QUERY_TIMEOUT)
    }

    // Structural debt (r11-s4c inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
    #[allow(clippy::excessive_nesting)]
    fn state_checked_timeout(
        &self,
        cfg: &Config,
        name: &str,
        timeout: Duration,
    ) -> Result<Option<String>> {
        if !registry_exists(cfg, name)? {
            return Ok(None);
        }
        let out = super::run_bounded(
            vmicro_command(cfg)?.args(["status", "--name", name]),
            timeout,
            "vmicro status",
        )?;
        if !out.status.success() {
            // Legacy 129 also means an unresponsive guest. Only an
            // explicit v2 absence can be interpreted as never spawned.
            if out.status.code() == Some(EXIT_UNKNOWN_INSTANCE) {
                let status = parse_status(&String::from_utf8_lossy(&out.stdout), name);
                let state = if status.ok().flatten().as_deref() == Some("absent") {
                    "stopped"
                } else {
                    "unknown"
                };
                return Ok(Some(state.to_string()));
            }
            bail!(
                "{}",
                micro_exit_error(&format!("vmicro status for VM '{name}'"), &out)
            );
        }
        let status = parse_status(&String::from_utf8_lossy(&out.stdout), name)?;
        if status.as_deref() == Some("absent") {
            bail!("vmicro returned an absent status without the absent exit code");
        }
        Ok(status)
    }

    fn running(&self, cfg: &Config, name: &str) -> bool {
        self.state(cfg, name).as_deref() == Some("running")
    }

    /// Headless and NIC-less by contract: the micro backend is
    /// control-channel transport only. The Option-shaped half of the
    /// contract; the explicit error lives in [`require_running`].
    fn ip(&self, _cfg: &Config, _name: &str) -> Option<String> {
        None
    }

    fn require_running(&self, cfg: &Config, name: &str) -> Result<String> {
        if self.state_checked(cfg, name)?.as_deref() != Some("running") {
            bail!("VM '{name}' is not running. Try: vmcrate start {name}");
        }
        bail!(
            "micro backend uses control-channel transport only (no guest IP): \
             exec/files/secrets travel over the vmicro serial control channel, not SSH/IP"
        )
    }

    /// vmicro owns image management: a local path needs no download (it is
    /// already the input vmicro consumes); remote/OCI references fail closed
    /// — downloading them is vmicro's job, not this adapter's.
    fn pull(&self, _cfg: &Config, image: &str) -> Result<()> {
        let path = Path::new(image);
        if path.is_file() || path.is_dir() {
            return Ok(());
        }
        bail!(
            "image fetches are managed by vmicro: pass a local image path (an existing file \
             or directory); '{image}' is not one and the micro adapter downloads nothing"
        )
    }

    fn clone(&self, cfg: &Config, image: &str, name: &str) -> Result<()> {
        clone_record(cfg, image, name, None)
    }

    /// Persist CPU/memory for the next spawn (the spec is rebuilt from the
    /// instance metadata on every start) — the vmicro surface has no live
    /// resource mutation.
    fn set_resources(&self, cfg: &Config, name: &str, cpu: &str, memory: &str) -> Result<()> {
        let cpu = cpu_count(cpu)?;
        let memory_mb = memory_mib(memory)?;
        let mut inst = read_instance(cfg, name)?;
        inst.insert("CPU".to_string(), cpu.to_string());
        inst.insert("MEMORY_MB".to_string(), memory_mb.to_string());
        write_instance(cfg, name, &inst, false)
    }

    /// vmicro owns the disk layer: there is no adapter-level disk to resize.
    /// `create` surfaces this as a warning (the honest state: the recorded
    /// `DISK_GB` wish is vmicro's business at spawn time).
    fn set_disk_size(&self, _cfg: &Config, name: &str, _disk_gb: &str) -> Result<()> {
        bail!(
            "disk resizing is not available for micro instance '{name}': vmicro owns the \
             disk layer (create the instance and let vmicro materialize the disk)"
        )
    }

    /// Best-effort stop obeys the same safety checks as the checked path.
    fn stop(&self, cfg: &Config, name: &str) {
        let _ = self.stop_checked(cfg, name, QUERY_TIMEOUT);
    }

    /// Stop only an instance whose runtime state can be observed.
    fn stop_checked(&self, cfg: &Config, name: &str, timeout: Duration) -> Result<()> {
        #[cfg(target_os = "linux")]
        require_no_legacy_metadata(cfg, name)?;
        if cfg!(target_os = "linux") {
            bail!("Linux generic stop is on HOLD; exact owned project Stop is required");
        }
        let started = std::time::Instant::now();
        let state = self.state_checked_timeout(cfg, name, timeout.min(QUERY_TIMEOUT))?;
        match state.as_deref() {
            None => return Ok(()),
            Some("running" | "stopped") => {}
            other => bail!("cannot stop VM '{name}': runtime state is uncertain ({other:?})"),
        }
        let status = super::run_bounded(
            vmicro_command(cfg)?.args(["status", "--name", name]),
            timeout.saturating_sub(started.elapsed()).min(QUERY_TIMEOUT),
            "vmicro status",
        )?;
        let status_text = String::from_utf8_lossy(&status.stdout);
        if status.status.code() == Some(EXIT_UNKNOWN_INSTANCE)
            && parse_status(&status_text, name)?.as_deref() == Some("absent")
        {
            return Ok(());
        }
        if !status.status.success() {
            bail!(
                "{}",
                micro_exit_error(&format!("vmicro status for VM '{name}'"), &status)
            );
        }
        // This is the observation supplying the generation for the stop.
        // Do not carry the first probe's state across a degraded follow-up.
        let current = parse_status(&status_text, name)?;
        if !matches!(current.as_deref(), Some("running" | "stopped")) {
            bail!(
                "cannot stop VM '{name}': fresh runtime state is uncertain ({current:?}); metadata and pid are retained for reconciliation"
            );
        }
        let generation = parse_generation(&status_text, name)?
            .ok_or_else(|| anyhow!("cannot stop VM '{name}': runtime generation is missing or unreadable; metadata and pid are retained for reconciliation"))?;
        let remaining = timeout.saturating_sub(started.elapsed());
        let mut command = vmicro_command(cfg)?;
        command.args(["stop", "--name", name, "--generation", &generation]);
        if let Ok(inst) = read_instance(cfg, name)
            && let Some(attempt) = inst.get("ATTEMPT_ID")
        {
            command.args(["--attempt", attempt]);
        }
        let out = super::run_bounded(&mut command, remaining, "vmicro stop")?;
        // A status-protocol absence can be idempotent above. The same
        // numeric exit from the stop verb does not prove absence or release.
        if !out.status.success() {
            bail!(
                "{}",
                micro_exit_error(&format!("vmicro stop for VM '{name}'"), &out)
            );
        }
        Ok(())
    }

    /// Never remove the registry after an unconfirmed stop.
    fn delete(&self, cfg: &Config, name: &str) {
        let _ = self.delete_checked_timeout(cfg, name, QUERY_TIMEOUT);
    }

    fn delete_checked_timeout(&self, cfg: &Config, name: &str, timeout: Duration) -> Result<()> {
        validate_instance_name(name)?;
        #[cfg(target_os = "linux")]
        require_no_legacy_metadata(cfg, name)?;
        if cfg!(target_os = "linux") {
            bail!("Linux app/provider retirement is on HOLD; preserving both namespaces");
        }
        self.stop_checked(cfg, name, timeout)?;
        let dir = instance_dir(cfg, name);
        fs::remove_dir_all(&dir)
            .with_context(|| format!("cannot remove the micro instance dir {}", dir.display()))?;
        if dir.exists() {
            bail!(
                "the micro instance dir {} still exists after delete",
                dir.display()
            );
        }
        Ok(())
    }

    /// Detached start: `vmicro spawn` with the JSON spec on
    /// stdin, own process group (terminal signals cannot reach it),
    /// stdout/stderr into the log file. The parent never waits on a healthy
    /// child on macOS, while an early exit fails its start. Managed Linux
    /// waits for the direct supervisor handoff within one bounded deadline;
    /// the returned launcher PID is never evidence of guest readiness.
    //
    // Detachment relies on Unix process groups; non-Unix hosts fail closed
    // instead of running unattached-to-any-group children (house pattern of
    // the vetu adapter) until a vmicro release pins a Windows detachment
    // story.
    // Structural debt (r11-s4c inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief / long orchestration function; a behavior-preserving split needs its own reviewed brief.
    #[allow(clippy::excessive_nesting)]
    #[allow(clippy::too_many_lines)]
    #[cfg(unix)]
    fn run_detached(&self, cfg: &Config, args: &[String], log_file: &Path) -> Result<u32> {
        use std::os::unix::process::CommandExt;
        let name = args
            .last()
            .map(String::as_str)
            .ok_or_else(|| anyhow!("run args must end with the VM name"))?;
        validate_instance_name(name)?;
        if !registry_exists(cfg, name)? {
            bail!("VM '{name}' is not a micro instance (missing {INSTANCE_FILE}); clone it first");
        }
        #[cfg(target_os = "linux")]
        refuse_generic_linux_spawn()?;
        #[cfg(not(target_os = "linux"))]
        match self.state_checked(cfg, name)?.as_deref() {
            Some("stopped") => {}
            Some("running") => bail!("VM '{name}' is already running"),
            other => bail!("cannot start VM '{name}': runtime state is uncertain ({other:?})"),
        }
        let inst = read_instance(cfg, name)?;
        #[cfg(target_os = "linux")]
        validate_linux_launch_record(cfg, name, &inst)?;
        let dir = instance_dir(cfg, name);
        let socket = dir.join(SOCKET_NAME);
        let overlay = dir.join("overlay.img");
        let spec = spawn_spec_json(&inst, name, &socket, &overlay)?;
        #[cfg(target_os = "linux")]
        if spec.len() > LINUX_SPAWN_INPUT_LIMIT {
            bail!("Linux managed spawn specification exceeds 64 KiB; no dispatch");
        }
        let log = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(log_file)
            .with_context(|| format!("cannot open the log file {}", log_file.display()))?;
        let stderr = log.try_clone().context("failed to clone the log handle")?;
        #[cfg(target_os = "linux")]
        let deadline = std::time::Instant::now() + LINUX_SUPERVISOR_WAIT;
        let child = vmicro_command(cfg)?
            .arg("spawn")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::from(log))
            .stderr(std::process::Stdio::from(stderr))
            .process_group(0)
            .spawn()
            .with_context(|| format!("failed to spawn {} spawn", cfg.micro_bin))?;
        #[cfg(target_os = "linux")]
        {
            managed_linux_supervisor(child, spec.as_bytes(), deadline)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut child = child;
            // the spec travels on stdin (never argv) — write, then drop so the
            // child sees EOF; a small spec never blocks on the pipe buffer
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(spec.as_bytes())
                    .context("failed to write the vmicro spawn spec")?;
            }
            let pid = child.id();
            // early-exit watch: a broken spawn dies within milliseconds
            let deadline = std::time::Instant::now() + SPAWN_EXIT_PATIENCE;
            while std::time::Instant::now() < deadline {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if !status.success() {
                            let tail = fs::read_to_string(log_file).unwrap_or_default();
                            let tail: String = tail
                                .lines()
                                .rev()
                                .take(5)
                                .collect::<Vec<_>>()
                                .into_iter()
                                .rev()
                                .collect::<Vec<_>>()
                                .join("\n");
                            bail!(
                                "{} spawn for VM '{name}' exited early ({}): {}",
                                cfg.micro_bin,
                                status,
                                tail.trim()
                            );
                        }
                        // exited 0 within the window: spawn reported success and
                        // vmicro owns the VM now — liveness is `vmicro status`
                        break;
                    }
                    Ok(None) => std::thread::sleep(SPAWN_POLL),
                    Err(error) => return Err(anyhow!("cannot wait for vmicro spawn: {error}")),
                }
            }
            // deliberately drop the still-running child handle: the CLI parent
            // exits right after the spawn and the child (own process group)
            // re-parents on exit — no zombie, same contract as the vetu path.
            // The recorded PID is bookkeeping only; liveness is `vmicro status`.
            let mut inst = inst;
            inst.insert("PID".to_string(), pid.to_string());
            inst.insert("BINARY".to_string(), cfg.micro_bin.clone());
            write_instance(cfg, name, &inst, false)?;
            Ok(pid)
        }
    }

    #[cfg(not(unix))]
    fn run_detached(&self, cfg: &Config, _args: &[String], _log_file: &Path) -> Result<u32> {
        bail!(
            "detached `{}` spawns require Unix process groups; \
             Windows hosts are not supported yet",
            cfg.micro_bin
        )
    }

    /// `vmicro spawn` cmdline probe. A microVM has no graphics windows —
    /// the only possible mode is headless.
    fn run_mode_from_ps(&self, ps: &[String], _name: &str) -> Option<RunMode> {
        ps.iter()
            .any(|line| line.contains("vmicro spawn"))
            .then_some(RunMode::Headless)
    }

    /// Pure assembly of the run arguments: the name only. The JSON spawn
    /// spec is assembled inside `run_detached` from the instance metadata
    /// (image, resources, socket endpoint). Graphics/mounts/Rosetta are
    /// refused by the api capability policy before this is called.
    fn build_run_args(
        &self,
        _gui: bool,
        _os: &str,
        _rosetta: &str,
        _mounts: &[crate::state::Mount],
        _vm_sync_root: &Path,
    ) -> Vec<String> {
        Vec::new()
    }

    /// The `vmicro spawn …` line exactly as it will be executed (`up`
    /// echoes it).
    fn describe_run(&self, cfg: &Config, args: &[String]) -> String {
        let name = args.last().map_or("", String::as_str);
        format!(
            "{} spawn (JSON spawn spec on stdin; VM name: {name})",
            cfg.micro_bin
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_project_disk_uses_the_firecracker_generation_without_touching_data() {
        let state = crate::testutil::TempDir::new(&std::env::temp_dir(), "retained-disk");
        let root = state.path();
        let generation = "0123456789abcdef0123456789abcdef";
        let previous = "fedcba9876543210fedcba9876543210";
        let disk = root.join(format!("workspace-demo-{generation}.ext4"));
        let other = root.join(format!("workspace-demo-{previous}.ext4"));
        fs::create_dir(root.join("demo")).unwrap();
        fs::write(root.join("demo/overlay.img"), b"not a Firecracker disk").unwrap();
        fs::write(&other, b"another generation").unwrap();
        assert!(require_retained_project_disk(root, "demo", generation, true).is_err());
        assert!(!disk.exists());
        fs::write(&disk, b"").unwrap();
        assert!(require_retained_project_disk(root, "demo", generation, true).is_err());
        fs::write(&disk, b"guest data").unwrap();
        require_retained_project_disk(root, "demo", generation, true).unwrap();
        assert_eq!(fs::read(&disk).unwrap(), b"guest data");
        assert_eq!(fs::read(&other).unwrap(), b"another generation");
        assert!(require_retained_project_disk(root, "demo", "../demo", true).is_err());

        #[cfg(unix)]
        {
            fs::remove_file(&disk).unwrap();
            std::os::unix::fs::symlink(&other, &disk).unwrap();
            assert!(require_retained_project_disk(root, "demo", generation, true).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_linux_binding_rejects_partial_foreign_or_zero_identity() {
        let owner = format!("p{}", "a".repeat(64));
        let generation = "b".repeat(32);
        let attempt = "c".repeat(32);
        let record = BTreeMap::from([
            ("OWNER_RUN_ID".into(), owner.clone()),
            ("ATTEMPT_ID".into(), attempt.clone()),
            ("EXPECTED_DISK_ID".into(), attempt),
            ("IMAGE_DIGEST".into(), format!("sha256:{}", "d".repeat(64))),
            (
                "DELEGATION".into(),
                serde_json::json!({"owner_run_id":owner,"generation":generation,"cmd":["project"]})
                    .to_string(),
            ),
        ]);
        assert!(linux_key_from_record("worker", &record).is_ok());
        for field in record.keys() {
            let mut missing = record.clone();
            missing.remove(field);
            assert!(
                linux_key_from_record("worker", &missing).is_err(),
                "{field}"
            );
        }
        for (field, value) in [
            ("OWNER_RUN_ID", format!("p{}", "f".repeat(64))),
            ("ATTEMPT_ID", "0".repeat(32)),
            ("EXPECTED_DISK_ID", "0".repeat(32)),
            ("PID", "42".into()),
            (
                "DELEGATION",
                serde_json::json!({"owner_run_id":owner,"generation":generation,"cmd":["remote"]})
                    .to_string(),
            ),
        ] {
            let mut corrupt = record.clone();
            corrupt.insert(field.into(), value);
            assert!(
                linux_key_from_record("worker", &corrupt).is_err(),
                "{field}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_linux_supervisor_requires_real_success_exit_within_one_budget() {
        use std::cell::Cell;
        use std::os::unix::process::ExitStatusExt as _;
        use std::time::Instant;
        let started = Instant::now();
        let now = Cell::new(started);
        let count = Cell::new(0);
        let deadline = started + Duration::from_millis(25);
        let result = wait_linux_supervisor(
            || {
                count.set(count.get() + 1);
                Ok(None)
            },
            deadline,
            || now.get(),
            |delay| now.set(now.get() + delay),
        );
        assert!(result.unwrap_err().to_string().contains("timed out"));
        assert_eq!(now.get(), deadline);
        assert!(count.get() > 0);
        for code in [0, 7 << 8] {
            let sleep_count = Cell::new(0);
            let result = wait_linux_supervisor(
                || Ok(Some(std::process::ExitStatus::from_raw(code))),
                deadline,
                || started,
                |_| sleep_count.set(sleep_count.get() + 1),
            );
            assert_eq!(sleep_count.get(), 0);
            assert_eq!(result.is_ok(), code == 0);
        }
    }

    #[test]
    fn a_pending_spawn_wait_needs_the_exact_starting_tuple() {
        let expected = crate::api::StartingProjectRun {
            name: "worker",
            owner: "project",
            generation: "abcd",
            attempt_id: "0123456789abcdef0123456789abcdef",
            disk_id: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            #[cfg(target_os = "linux")]
            image_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        };
        let exact = serde_json::json!({
            "name": "worker", "state": "process_unknown", "pid": null, "image": null,
            "pending_spawn": {"schema_version": 1, "name": "worker", "owner_run_id": "project",
                "generation": "abcd", "attempt_id": "0123456789abcdef0123456789abcdef",
                "disk_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
        });
        let reply = |json| DelegatedStatusReply {
            exit_code: Some(0),
            success: true,
            state: Some("process_unknown".into()),
            generation: None,
            json,
        };
        assert!(exact_pending_spawn(&reply(exact.clone()), &expected).unwrap());
        for (field, value) in [
            ("name", serde_json::json!("another-machine")),
            ("owner_run_id", serde_json::json!("another-project")),
            ("generation", serde_json::json!("9999")),
            (
                "attempt_id",
                serde_json::json!("99999999999999999999999999999999"),
            ),
            ("disk_id", serde_json::Value::Null),
            (
                "disk_id",
                serde_json::json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            ),
        ] {
            let mut mismatch = exact.clone();
            mismatch["pending_spawn"][field] = value;
            assert!(exact_pending_spawn(&reply(mismatch), &expected).is_err());
        }
        let mut unknown = exact.clone();
        unknown.as_object_mut().unwrap().remove("pending_spawn");
        assert!(!exact_pending_spawn(&reply(unknown), &expected).unwrap());
        let mut contradictory = reply(exact);
        contradictory.state = Some("absent".into());
        contradictory.exit_code = Some(129);
        assert!(exact_pending_spawn(&contradictory, &expected).is_err());
    }

    #[test]
    fn instance_name_validation_rejects_path_components() {
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
            assert!(
                validate_instance_name(bad).is_err(),
                "'{bad}' must be rejected"
            );
        }
        for good in ["sandbox-dev", "vm_1", "x.y"] {
            assert!(
                validate_instance_name(good).is_ok(),
                "'{good}' must be accepted"
            );
        }
    }

    /// vmicro's status JSON shape maps its three supported states directly;
    /// malformed records and unrecognized states fail closed with the
    /// original JSON included in the error.
    #[test]
    // Structural debt (r11-s5 inventory): long parser-fixture table; a behavior-preserving split needs its own reviewed brief.
    #[allow(clippy::too_many_lines)]
    fn status_parser_maps_actual_json_records() {
        let record = |state: &str| {
            format!(
                r#"{{"image":"/Users/example/overlay.img","name":"sandbox-beta-micro3","pid":43308,"state":"{state}"}}"#
            )
        };
        assert_eq!(
            parse_status(&record("running"), "sandbox-beta-micro3")
                .unwrap()
                .as_deref(),
            Some("running")
        );
        assert_eq!(
            parse_status(&record("stopped"), "sandbox-beta-micro3")
                .unwrap()
                .as_deref(),
            Some("stopped")
        );
        assert_eq!(
            parse_status(&record("unknown"), "sandbox-beta-micro3")
                .unwrap()
                .as_deref(),
            Some("unknown")
        );
        assert_eq!(
            parse_status(
                r#"{"image":null,"name":"vm","pid":null,"state":"stopped"}"#,
                "vm"
            )
            .unwrap()
            .as_deref(),
            Some("stopped")
        );
        assert_eq!(
            parse_status(
                r#"{"image":"/resolved/overlay.img","name":"vm","pid":null,"state":"running"}"#,
                "vm"
            )
            .unwrap()
            .as_deref(),
            Some("running")
        );
        assert!(parse_status(&record("running"), "other").is_err());
        assert_eq!(
            parse_status(
                r#"{"schema_version":2,"image":"test","name":"vm","pid":43308,"state":"agent_unreachable"}"#,
                "vm",
            )
            .unwrap()
            .as_deref(),
            Some("agent_unreachable")
        );
        let bad = r#"{"image":"/Users/example/overlay.img","name":"sandbox-beta-micro3","pid":43308,"state":"booting"}"#;
        let err = parse_status(bad, "sandbox-beta-micro3")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("unrecognized vmicro status for VM 'sandbox-beta-micro3'"),
            "{err}"
        );
        assert!(err.contains(bad), "{err}");
        for bad in [
            "",
            "[]",
            r#"{"name":"vm","state":"running"}"#,
            r#"{"name":"vm","pid":"43308","image":null,"state":"running"}"#,
        ] {
            let err = parse_status(bad, "vm").unwrap_err().to_string();
            assert!(
                err.contains(bad),
                "raw JSON/output missing from error: {err}"
            );
        }
    }

    /// The spawn spec carries the contract fields (JSON on stdin, never
    /// argv): name, image, resources, vsock endpoint, and overlay.
    #[cfg(unix)]
    #[test]
    fn spawn_spec_carries_the_contract_fields() {
        let mut inst = BTreeMap::new();
        inst.insert("IMAGE".to_string(), "/images/base.img".to_string());
        inst.insert("CPU".to_string(), "2".to_string());
        inst.insert("MEMORY_MB".to_string(), "1024".to_string());
        let spec = spawn_spec_json(
            &inst,
            "sandbox-dev",
            Path::new("/s/micro/sandbox-dev/rpc.sock"),
            Path::new("/s/micro/sandbox-dev/overlay.img"),
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&spec).unwrap();
        assert_eq!(value["name"], "sandbox-dev");
        assert_eq!(value["image"], "/images/base.img");
        assert_eq!(value["cpu"], 2);
        assert_eq!(value["memory_mb"], 1024);
        assert_eq!(value["vsock_socket"], "/s/micro/sandbox-dev/rpc.sock");
        assert_eq!(value["vsock_port_id"], 1024);
        assert_eq!(value["overlay"], "/s/micro/sandbox-dev/overlay.img");
        assert!(value.get("socket").is_none());
        assert!(value.get("kernel").is_none());
        assert!(value.get("rootfs").is_none());
        // numeric resources must be JSON numbers, not strings
        assert!(value["cpu"].is_number() && value["memory_mb"].is_number());
    }

    #[cfg(unix)]
    #[test]
    fn spawn_spec_fails_closed_on_bad_metadata() {
        let mut inst = BTreeMap::new();
        inst.insert("IMAGE".to_string(), "img".to_string());
        inst.insert("CPU".to_string(), "0".to_string());
        inst.insert("MEMORY_MB".to_string(), "1024".to_string());
        let err = spawn_spec_json(&inst, "vm", Path::new("/sock"), Path::new("/overlay"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("cpu must be positive"), "{err}");
        inst.insert("CPU".to_string(), "2".to_string());
        inst.insert("MEMORY_MB".to_string(), "big".to_string());
        let err = spawn_spec_json(&inst, "vm", Path::new("/sock"), Path::new("/overlay"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("expected a positive integer (MiB)"), "{err}");
        // missing IMAGE key
        inst.remove("IMAGE");
        inst.insert("MEMORY_MB".to_string(), "1024".to_string());
        let err = spawn_spec_json(&inst, "vm", Path::new("/sock"), Path::new("/overlay"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("missing IMAGE"), "{err}");
    }

    /// Delegation metadata travels flat (`owner_run_id`) so the runtime can
    /// bind ownership into its record; the command never crosses the wire.
    #[cfg(unix)]
    #[test]
    fn spawn_spec_carries_delegation_flat_without_host_only_fields() {
        let mut inst = BTreeMap::new();
        inst.insert("IMAGE".to_string(), "img".to_string());
        inst.insert("CPU".to_string(), "2".to_string());
        inst.insert("MEMORY_MB".to_string(), "512".to_string());
        inst.insert(
            "DELEGATION".to_string(),
            serde_json::json!({"owner_run_id": "run-owner-1", "generation":"aabbccdd", "cmd": ["echo", "delegated"]})
                .to_string(),
        );
        let spec = spawn_spec_json(
            &inst,
            "micro-idem-1",
            Path::new("/s/micro/micro-idem-1/rpc.sock"),
            Path::new("/s/micro/micro-idem-1/overlay.img"),
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&spec).unwrap();
        assert_eq!(value["owner_run_id"], "run-owner-1");
        assert_eq!(value["generation"], "aabbccdd");
        assert_eq!(value["attempt_id"], value["generation"]);
        // The nested legacy form and the host-only command must never leak
        // onto the wire: unknown fields are silently dropped by the runtime.
        assert!(value.get("delegation").is_none(), "{value}");
        assert!(value.get("cmd").is_none(), "{value}");
        assert!(value.get("forwards").is_none(), "{value}");
    }

    #[cfg(unix)]
    #[test]
    fn spawn_spec_rejects_incompatible_delegation_metadata() {
        let mut inst = BTreeMap::new();
        inst.insert("IMAGE".to_string(), "img".to_string());
        inst.insert("CPU".to_string(), "2".to_string());
        inst.insert("MEMORY_MB".to_string(), "512".to_string());
        let delegated = |meta: serde_json::Value| {
            let mut inst = inst.clone();
            inst.insert("DELEGATION".to_string(), meta.to_string());
            spawn_spec_json(&inst, "vm", Path::new("/sock"), Path::new("/overlay"))
                .map(|_| ())
                .map_err(|error| error.to_string())
        };
        // unknown metadata key: corruption, not an extension
        let err = delegated(serde_json::json!({
            "owner_run_id": "run-owner-1",
            "cmd": ["echo"],
            "forwards": [{"port": 8080}]
        }))
        .unwrap_err();
        assert!(err.contains("invalid delegation metadata"), "{err}");
        // missing command
        let err = delegated(
            serde_json::json!({"owner_run_id": "run-owner-1", "generation":"aabbccdd", "cmd": []}),
        )
        .unwrap_err();
        assert!(err.contains("must carry the delegated command"), "{err}");
        // owner must satisfy the instance-name rules the runtime applies
        let err = delegated(serde_json::json!({"owner_run_id": "bad owner!", "generation":"aabbccdd", "cmd": ["echo"]}))
            .unwrap_err();
        assert!(err.contains("not a valid runtime instance name"), "{err}");
    }

    /// The reserved vmicro exit codes map to their named contract meanings.
    // spawns the POSIX shim; windows runners have sh.exe but the shim's POSIX internals block
    #[cfg(unix)]
    #[test]
    fn exit_code_mapping_names_the_contract_errors() {
        let failure = |code: i32| {
            let mut cmd = Command::new("sh");
            cmd.arg("-c")
                .arg(format!("echo bad-thing-happened >&2; exit {code}"));
            let out =
                super::super::run_bounded(&mut cmd, Duration::from_secs(10), "probe").unwrap();
            assert_eq!(out.status.code(), Some(code));
            micro_exit_error("vmicro status for VM 'vm'", &out)
        };
        let err = failure(EXIT_PROTOCOL);
        assert!(err.contains("protocol violation"), "{err}");
        assert!(
            err.contains("https://github.com/veltile/vmicro#command-contract"),
            "{err}"
        );
        assert!(err.contains("bad-thing-happened"), "{err}");
        let err = failure(EXIT_DIAL);
        assert!(err.contains("dial/connect failure"), "{err}");
        let err = failure(EXIT_DEADLINE);
        assert!(err.contains("deadline timeout"), "{err}");
        let err = failure(EXIT_UNKNOWN_INSTANCE);
        assert!(err.contains("unknown instance"), "{err}");
        let err = failure(EXIT_CANCELLED);
        assert!(err.contains("cancelled"), "{err}");
        // unmapped codes carry the raw status and the stderr detail
        let err = failure(3);
        assert!(err.contains("exit status: 3"), "{err}");
        assert!(err.contains("bad-thing-happened"), "{err}");
    }

    #[test]
    fn resource_values_are_validated_before_any_spawn() {
        assert_eq!(cpu_count(" 4 ").unwrap(), 4);
        assert!(cpu_count("0").is_err());
        assert!(cpu_count("x").is_err());
        assert!(cpu_count("4.5").is_err());
        assert_eq!(memory_mib("1024").unwrap(), 1024);
        assert!(memory_mib("0").is_err());
        assert!(memory_mib("-5").is_err());
    }

    #[test]
    fn run_mode_is_always_headless() {
        let backend = MicroBackend;
        // The name is supplied inside stdin JSON, so process listings only show spawn.
        let ps = vec![
            "tmux client".to_string(),
            "/opt/bin/vmicro spawn".to_string(),
        ];
        assert_eq!(
            backend.run_mode_from_ps(&ps, "sandbox-dev"),
            Some(RunMode::Headless)
        );
        assert_eq!(
            backend.run_mode_from_ps(&ps, "other-vm"),
            Some(RunMode::Headless)
        );
    }

    #[test]
    fn run_args_carry_only_the_name() {
        // the spec is assembled inside run_detached; graphics/mounts/rosetta
        // are refused in the api capability policy — the run args are the
        // bare name
        let m = crate::state::Mount {
            host: "/h".into(),
            alias: "a".into(),
            flags: "ro".into(),
        };
        let args = MicroBackend.build_run_args(true, "linux", "yes", &[m], Path::new("/sync"));
        assert!(args.is_empty(), "{args:?}");
    }

    fn test_cfg() -> Config {
        Config {
            tart_bin: "tart".into(),
            micro_bin: "vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Micro,
            locale: crate::i18n::Locale::default(),
            default_cpu: "2".into(),
            default_memory_mb: "1024".into(),
            state_dir: PathBuf::new(),
        }
    }

    #[test]
    fn describe_run_names_the_real_spawn_line() {
        let cfg = test_cfg();
        assert_eq!(
            MicroBackend.describe_run(&cfg, &["sandbox-dev".to_string()]),
            "vmicro spawn (JSON spawn spec on stdin; VM name: sandbox-dev)"
        );
    }

    #[test]
    fn kind_is_micro() {
        assert_eq!(MicroBackend.kind(), BackendKind::Micro);
    }
}

/// The vmicro shim suite: a fake `vmicro` that logs every invocation (argv,
/// one line per call, plus the spawn spec it received on stdin) and models
/// the contract surface with per-VM state files and **file-based** failure
/// modes (`<fake>/mode-exit`, `mode-spawn-exit`, `mode-status-exit`,
/// `mode-stop-exit` holding an exit code). File modes instead of `FAKE_*`
/// env vars: these tests run in the shared lib test process, and file modes
/// need no process-global env serialization (the hyperv shim tests pay for
/// that with the `ENV_LOCK` machinery). Unix-only (the fake is a bash
/// script); on Windows CI only the pure parser tests above run.
#[cfg(all(test, unix))]
mod shim_tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::os::unix::fs::PermissionsExt;

    fn tmpdir(tag: &str) -> TempDir {
        TempDir::new(&std::env::temp_dir(), tag)
    }

    /// A Config with a fresh state dir and the shim as the pinned binary.
    fn new_cfg(dir: &TempDir) -> Config {
        let mut cfg = Config {
            tart_bin: "tart".into(),
            micro_bin: String::new(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Micro,
            locale: crate::i18n::Locale::default(),
            default_cpu: "2".into(),
            default_memory_mb: "1024".into(),
            state_dir: dir.path().join("state"),
        };
        cfg.micro_bin = shim_path(dir).to_string_lossy().into_owned();
        cfg
    }

    fn shim_path(dir: &TempDir) -> PathBuf {
        dir.path().join("vmicro")
    }

    /// The fake vmicro: logs argv into `<fake>/vmicro-calls.log`, keeps the
    /// VM state in `<fake>/state.<name>` files, dumps the spawn stdin spec
    /// into `<fake>/spawn-spec.json`, and honors the file-based failure
    /// modes described in the module header. An unknown verb exits 2 (the
    /// placeholder exit code of the unimplemented contract verbs).
    #[allow(clippy::unwrap_used)]
    // fixture helper: unwrap mirrors the #[test]-body allowance
    // Structural debt (r11-s5 inventory): the shim script assembly stays one unit; a behavior-preserving split needs its own reviewed brief.
    #[allow(clippy::too_many_lines)]
    fn write_shim(dir: &TempDir) -> PathBuf {
        let fake = dir.path().join("fake");
        fs::create_dir_all(&fake).unwrap();
        let fake_display = fake.to_string_lossy();
        let shim = format!(
            r#"#!/bin/bash
FAKE="{fake_display}"
LOG="$FAKE/vmicro-calls.log"
printf '%s\n' "$*" >> "$LOG"
printf '%s\n' "$VMICRO_STATE_DIR" >> "$FAKE/state-dirs.log"
cmd="$1"; shift
name=""; prev=""
for a in "$@"; do
  if [ "$prev" = "--name" ]; then name="$a"; fi
  prev="$a"
done
if [ -f "$FAKE/mode-exit" ]; then
  echo "fake vmicro failure" >&2
  exit "$(cat "$FAKE/mode-exit")"
fi
case "$cmd" in
  --version|-V) echo "vmicro 0.1.0-fake sha256-0123abcd"; exit 0 ;;
  spawn)
    spec=$(cat)
    printf '%s\n' "$spec" > "$FAKE/spawn-spec.json"
    name=$(printf '%s' "$spec" | sed -n 's/.*"name":"\([^"]*\)".*/\1/p')
    if [ -f "$FAKE/mode-spawn-exit" ]; then
      echo "fake vmicro spawn failure" >&2
      exit "$(cat "$FAKE/mode-spawn-exit")"
    fi
    echo running > "$FAKE/state.$name"
    exit 0 ;;
  status)
    if [ -f "$FAKE/mode-status-exit" ]; then
      echo "fake vmicro status failure" >&2
      exit "$(cat "$FAKE/mode-status-exit")"
    fi
    if [ -f "$FAKE/state.$name" ]; then
      state=$(cat "$FAKE/state.$name")
      if [ -f "$FAKE/mode-status-followup" ]; then
        if [ -f "$FAKE/status-sampled.$name" ]; then
          state=$(cat "$FAKE/mode-status-followup")
          if [ "$state" = "confirmed_absent" ]; then
            printf '{{"schema_version":2,"name":"%s","state":"absent","pid":null,"image":null}}\n' "$name"
            exit 129
          fi
          printf '{{"schema_version":2,"image":"%s/overlay.img","name":"%s","pid":43308,"state":"%s","generation":"aabbccdd"}}\n' "$FAKE" "$name" "$state"
          exit 0
        fi
        touch "$FAKE/status-sampled.$name"
      fi
      if [ -f "$FAKE/mode-no-generation" ]; then
        printf '{{"image":"%s/overlay.img","name":"%s","pid":43308,"state":"%s"}}\n' "$FAKE" "$name" "$state"
        exit 0
      fi
      printf '{{"image":"%s/overlay.img","name":"%s","pid":43308,"state":"%s","generation":"aabbccdd"}}\n' "$FAKE" "$name" "$state"
      exit 0
    fi
    printf '{{"schema_version":2,"name":"%s","state":"absent","pid":null,"image":null}}\n' "$name"
    exit 129 ;;
  stop)
    if [ -f "$FAKE/mode-stop-exit" ]; then
      echo "fake vmicro stop failure" >&2
      exit "$(cat "$FAKE/mode-stop-exit")"
    fi
    rm -f "$FAKE/state.$name"
    exit 0 ;;
esac
echo "fake vmicro: unknown verb: $cmd" >&2
exit 2
"#
        );
        let bin = shim_path(dir);
        fs::write(&bin, shim).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    fn fake_dir(dir: &TempDir) -> PathBuf {
        dir.path().join("fake")
    }

    fn calls_log(dir: &TempDir) -> String {
        fs::read_to_string(fake_dir(dir).join("vmicro-calls.log")).unwrap_or_default()
    }

    #[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
    fn set_mode(dir: &TempDir, mode: &str, code: &str) {
        fs::write(fake_dir(dir).join(mode), code).unwrap();
    }

    fn clear_mode(dir: &TempDir, mode: &str) {
        let _ = fs::remove_file(fake_dir(dir).join(mode));
    }

    #[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
    fn spawn_spec(dir: &TempDir) -> serde_json::Value {
        let raw = fs::read_to_string(fake_dir(dir).join("spawn-spec.json")).unwrap();
        serde_json::from_str(&raw).unwrap()
    }

    #[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
    fn local_image(dir: &TempDir) -> PathBuf {
        let image = dir.path().join("base.img");
        fs::create_dir_all(&image).unwrap();
        fs::write(image.join("vmlinux"), b"KERNEL").unwrap();
        fs::write(image.join("rootfs.ext4"), b"ROOTFS").unwrap();
        image
    }

    #[test]
    fn require_probes_the_pinned_binary_and_version_passes_through() {
        let dir = tmpdir("micro-require");
        write_shim(&dir);
        let mut cfg = new_cfg(&dir);
        let backend = &MICRO;

        // a missing binary fails closed with the config-key pointer
        cfg.micro_bin = dir
            .path()
            .join("no-such-vmicro")
            .to_string_lossy()
            .into_owned();
        let err = backend.require(&cfg).unwrap_err().to_string();
        assert!(err.contains("vmicro binary not found"), "{err}");
        assert!(err.contains("MICRO_BIN"), "{err}");
        assert!(err.contains("VMCRATE_MICRO_BIN"), "{err}");

        // the shim passes the probe; version is a passthrough
        cfg.micro_bin = shim_path(&dir).to_string_lossy().into_owned();
        backend.require(&cfg).unwrap();
        assert_eq!(
            backend.version(&cfg),
            "vmicro 0.1.0-fake sha256-0123abcd (self-reported)"
        );
    }

    #[test]
    fn executable_resolver_checks_trusted_digest_and_canonical_path() {
        use std::os::unix::fs::symlink;
        let dir = tmpdir("micro-digest");
        write_shim(&dir);
        let mut cfg = new_cfg(&dir);
        let executable = shim_path(&dir);
        let alias = dir.path().join("vmicro-link");
        symlink(&executable, &alias).unwrap();
        cfg.micro_bin = alias.to_string_lossy().into_owned();
        let digest = format!(
            "sha256:{:X}",
            Sha256::digest(fs::read(&executable).unwrap())
        );
        assert_eq!(
            resolve_vmicro(&cfg, Some(OsStr::new(&digest))).unwrap(),
            executable.canonicalize().unwrap()
        );
        assert!(resolve_vmicro(&cfg, Some(OsStr::new(""))).is_err());
        assert!(resolve_vmicro(&cfg, Some(OsStr::new("sha256:bogus"))).is_err());
        fs::write(&executable, b"modified candidate").unwrap();
        let err = resolve_vmicro(&cfg, Some(OsStr::new(&digest))).unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"));
        assert!(resolve_vmicro(&cfg, None).is_ok());
        fs::remove_file(&executable).unwrap();
        assert!(resolve_vmicro(&cfg, Some(OsStr::new(&digest))).is_err());
    }

    #[test]
    // Structural debt (r11-s5 inventory): complex fixture orchestration; extraction deferred to a dedicated brief.
    #[allow(clippy::cognitive_complexity)]
    fn clone_records_the_image_reference_and_the_registry_sees_it() {
        let dir = tmpdir("micro-clone");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);

        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-a")
            .unwrap();

        // the registry marker records the layout (no CoW: no disk copies)
        let inst = read_instance(&cfg, "vm-a").unwrap();
        assert_eq!(inst["IMAGE"], image.to_string_lossy());
        assert_eq!(inst["CPU"], "2");
        assert_eq!(inst["MEMORY_MB"], "1024");
        assert_eq!(inst["BINARY"], cfg.micro_bin);
        assert!(!inst.contains_key("PID"));

        // the registry sees the VM; vmicro reports it stopped via the shim
        assert_eq!(backend.list(&cfg).unwrap(), ["vm-a"]);
        assert!(backend.exists(&cfg, "vm-a").unwrap());
        assert!(!backend.exists(&cfg, "vm-b").unwrap());
        assert_eq!(
            backend.state_checked(&cfg, "vm-a").unwrap().as_deref(),
            Some("stopped")
        );
        // registry-less VMs are absent without a vmicro invocation
        assert_eq!(backend.state_checked(&cfg, "vm-b").unwrap(), None);
        assert!(
            !calls_log(&dir).contains("status --name vm-b"),
            "the registry gate must not query vmicro for ghosts: {}",
            calls_log(&dir)
        );

        // cloning over an existing name fails closed
        let err = backend
            .clone(&cfg, image.to_str().unwrap(), "vm-a")
            .unwrap_err()
            .to_string();
        assert!(err.contains("already exists"), "{err}");

        // unsafe names never reach the registry
        for bad in ["../escape", "a/b", ""] {
            let err = backend
                .clone(&cfg, image.to_str().unwrap(), bad)
                .unwrap_err()
                .to_string();
            assert!(err.contains("not a safe micro instance name"), "{err}");
        }

        // a path-shaped reference that does not exist fails closed
        let err = backend
            .clone(&cfg, "/no/such/image.img", "vm-x")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("looks like a path but does not exist"),
            "{err}"
        );
        assert!(!backend.exists(&cfg, "vm-x").unwrap());

        let incomplete = dir.path().join("incomplete-image");
        fs::create_dir_all(&incomplete).unwrap();
        fs::write(incomplete.join("vmlinux"), b"KERNEL").unwrap();
        let err = backend
            .clone(&cfg, incomplete.to_str().unwrap(), "vm-incomplete")
            .unwrap_err()
            .to_string();
        assert!(err.contains("rootfs.ext4"), "{err}");
        assert!(!backend.exists(&cfg, "vm-incomplete").unwrap());
    }

    #[test]
    fn clone_with_digest_records_and_forwards_image_digest() {
        let dir = tmpdir("micro-clone-digest");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let image = local_image(&dir);
        crate::api::clone_with_digest(
            &cfg,
            "vm-digest",
            image.to_str().unwrap(),
            "2",
            "1024",
            Some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        )
        .unwrap();
        let conf = fs::read_to_string(app_instance_path(&cfg, "vm-digest")).unwrap();
        assert!(conf.contains("IMAGE_DIGEST=sha256:aaaaaaaa"));
        let mut inst = read_instance(&cfg, "vm-digest").unwrap();
        let spec = spawn_spec_json(
            &inst,
            "vm-digest",
            Path::new("/sock"),
            Path::new("/overlay"),
        )
        .unwrap();
        assert!(
            serde_json::from_str::<serde_json::Value>(&spec)
                .unwrap()
                .get("image_digest")
                .is_some()
        );
        inst.remove("IMAGE_DIGEST");
        let spec = serde_json::from_str::<serde_json::Value>(
            &spawn_spec_json(
                &inst,
                "vm-digest",
                Path::new("/sock"),
                Path::new("/overlay"),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(spec.get("image_digest").is_none());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn stop_refuses_record_without_generation_and_retains_metadata() {
        let dir = tmpdir("micro-stop-no-generation");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-no-gen")
            .unwrap();
        fs::write(fake_dir(&dir).join("state.vm-no-gen"), "running").unwrap();
        let metadata = app_instance_path(&cfg, "vm-no-gen");
        // Make the shim emit a valid status record without generation.
        fs::write(fake_dir(&dir).join("mode-no-generation"), "1").unwrap();
        let err = backend
            .stop_checked(&cfg, "vm-no-gen", Duration::from_secs(5))
            .unwrap_err()
            .to_string();
        assert!(err.contains("metadata and pid are retained"), "{err}");
        assert!(metadata.exists());
        assert!(
            !calls_log(&dir)
                .lines()
                .any(|line| line.starts_with("stop "))
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn stop_refuses_degraded_followup_even_with_a_valid_generation() {
        for followup in ["agent_unreachable", "process_unknown", "unknown", "absent"] {
            let dir = tmpdir("micro-stop-followup");
            write_shim(&dir);
            let cfg = new_cfg(&dir);
            let image = local_image(&dir);
            let name = "vm-followup";
            MICRO.clone(&cfg, image.to_str().unwrap(), name).unwrap();
            set_mode(&dir, "state.vm-followup", "running");
            set_mode(&dir, "mode-status-followup", followup);
            let metadata = app_instance_path(&cfg, name);
            let saved = fs::read(&metadata).unwrap();
            let result = MICRO.stop_checked(&cfg, name, Duration::from_secs(5));
            let calls = calls_log(&dir);
            assert!(result.is_err(), "followup {followup}: {calls}");
            assert_eq!(fs::read(&metadata).unwrap(), saved);
            assert_eq!(
                fs::read_to_string(fake_dir(&dir).join("state.vm-followup")).unwrap(),
                "running"
            );
            assert_eq!(
                calls
                    .lines()
                    .filter(|line| line.starts_with("status "))
                    .count(),
                2
            );
            assert!(
                !calls.lines().any(|line| line.starts_with("stop ")),
                "{calls}"
            );
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn stop_accepts_typed_absence_on_followup_without_dispatching() {
        let dir = tmpdir("micro-stop-typed-absence");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let image = local_image(&dir);
        let name = "vm-absent";
        MICRO.clone(&cfg, image.to_str().unwrap(), name).unwrap();
        set_mode(&dir, "state.vm-absent", "running");
        set_mode(&dir, "mode-status-followup", "confirmed_absent");
        MICRO
            .stop_checked(&cfg, name, Duration::from_secs(5))
            .unwrap();
        let calls = calls_log(&dir);
        assert_eq!(
            calls
                .lines()
                .filter(|line| line.starts_with("status "))
                .count(),
            2
        );
        assert!(
            !calls.lines().any(|line| line.starts_with("stop ")),
            "{calls}"
        );
        assert!(app_instance_path(&cfg, name).is_file());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn stop_refuses_bare_unknown_exit_after_recorded_stopped_state() {
        let dir = tmpdir("micro-stop-ambiguous");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let image = local_image(&dir);
        let name = "vm-ambiguous";
        MICRO.clone(&cfg, image.to_str().unwrap(), name).unwrap();
        set_mode(&dir, "state.vm-ambiguous", "stopped");
        set_mode(&dir, "mode-stop-exit", "129");
        let slot = instance_dir(&cfg, name);
        let meta = app_instance_path(&cfg, name);
        let before = fs::read(&meta).unwrap();
        fs::create_dir_all(&slot).unwrap();
        let overlay = slot.join("overlay.img");
        fs::write(&overlay, b"owned synthetic overlay").unwrap();
        let error = MICRO
            .stop_checked(&cfg, name, Duration::from_secs(5))
            .unwrap_err()
            .to_string();
        assert!(error.contains("129: unknown instance"), "{error}");
        assert_eq!(fs::read(&meta).unwrap(), before);
        assert_eq!(fs::read(&overlay).unwrap(), b"owned synthetic overlay");
        assert_eq!(
            calls_log(&dir)
                .lines()
                .filter(|line| line.starts_with("stop "))
                .count(),
            1
        );
    }

    #[test]
    fn pull_takes_local_paths_and_refuses_remote_refs() {
        let dir = tmpdir("micro-pull");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);

        // a local file needs no download
        backend.pull(&cfg, image.to_str().unwrap()).unwrap();
        // a local directory likewise
        backend.pull(&cfg, dir.path().to_str().unwrap()).unwrap();

        // remote/OCI references are vmicro's business — fail closed
        for remote in ["ghcr.io/x/img:latest", "https://example.com/img"] {
            let err = backend.pull(&cfg, remote).unwrap_err().to_string();
            assert!(err.contains("managed by vmicro"), "{remote}: {err}");
            assert!(err.contains("pass a local image path"), "{remote}: {err}");
        }
    }

    #[test]
    // Structural debt (r11-s5 inventory): long lifecycle sequence whose assertion order stays untouched; a behavior-preserving split needs its own reviewed brief.
    #[allow(clippy::too_many_lines)]
    #[allow(clippy::cognitive_complexity)]
    fn spawn_lifecycle_runs_the_pinned_argv_with_the_json_stdin_spec() {
        let dir = tmpdir("micro-spawn");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        let name = "vm-live";

        backend.clone(&cfg, image.to_str().unwrap(), name).unwrap();
        backend.set_resources(&cfg, name, "3", "2048").unwrap();

        // run args carry only the name; the spec is assembled inside
        let args = vec![name.to_string()];
        if cfg!(target_os = "linux") {
            let before = calls_log(&dir);
            let error = backend
                .run_detached(&cfg, &args, &dir.path().join("vm-live.log"))
                .unwrap_err();
            assert!(error.to_string().contains("generic spawn is on HOLD"));
            assert!(!dir.path().join("vm-live.log").exists());
            assert_eq!(calls_log(&dir), before);
            return;
        }
        let pid = backend
            .run_detached(&cfg, &args, &dir.path().join("vm-live.log"))
            .unwrap();
        assert!(pid > 0);

        // the shim received the pinned argv and the JSON spec on stdin
        let log = calls_log(&dir);
        assert!(log.lines().any(|line| line == "spawn"), "{log}");
        assert!(
            !log.lines()
                .find(|line| line.starts_with("spawn"))
                .unwrap()
                .contains("--name"),
            "spawn argv must contain no flags: {log}"
        );
        let expected_state_dir = instance_root(&cfg).to_string_lossy().into_owned();
        let state_dirs = fs::read_to_string(fake_dir(&dir).join("state-dirs.log")).unwrap();
        assert!(state_dirs.lines().all(|line| line == expected_state_dir));
        let spec = spawn_spec(&dir);
        assert_eq!(spec["name"], name);
        assert_eq!(spec["image"], image.to_string_lossy().into_owned());
        assert_eq!(spec["cpu"], 3);
        assert_eq!(spec["memory_mb"], 2048);
        assert_eq!(
            spec["vsock_socket"],
            instance_dir(&cfg, name)
                .join(SOCKET_NAME)
                .to_string_lossy()
                .into_owned()
        );
        assert_eq!(spec["vsock_port_id"], 1024);
        assert_eq!(
            spec["overlay"],
            instance_dir(&cfg, name)
                .join("overlay.img")
                .to_string_lossy()
                .into_owned()
        );
        assert!(spec.get("socket").is_none());
        assert!(spec.get("kernel").is_none());
        assert!(spec.get("rootfs").is_none());

        // the registry recorded the pid and the binary actually used
        let inst = read_instance(&cfg, name).unwrap();
        assert_eq!(inst["PID"], pid.to_string());
        assert_eq!(inst["BINARY"], cfg.micro_bin);

        // the shim flipped the state: running, then stop returns to stopped
        assert_eq!(
            backend.state_checked(&cfg, name).unwrap().as_deref(),
            Some("running")
        );
        assert!(backend.running(&cfg, name));
        backend
            .stop_checked(&cfg, name, Duration::from_secs(5))
            .unwrap();
        assert!(
            calls_log(&dir)
                .lines()
                .any(|line| line == "stop --name vm-live --generation aabbccdd")
        );
        assert_eq!(
            backend.state_checked(&cfg, name).unwrap().as_deref(),
            Some("stopped")
        );
        assert!(calls_log(&dir).contains(&format!("stop --name {name}")));
    }

    #[test]
    fn spawn_fails_closed_on_ghosts_duplicates_and_early_exits() {
        let dir = tmpdir("micro-spawn-fail");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        let name = "vm-guard";

        // a ghost name (no registry marker) never spawns
        let err = backend
            .run_detached(&cfg, &[name.to_string()], &dir.path().join("g.log"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a micro instance"), "{err}");
        assert!(!calls_log(&dir).contains("spawn"));

        backend.clone(&cfg, image.to_str().unwrap(), name).unwrap();

        if cfg!(target_os = "linux") {
            let before = calls_log(&dir);
            let error = backend
                .run_detached(&cfg, &[name.into()], &dir.path().join("f.log"))
                .unwrap_err();
            assert!(error.to_string().contains("generic spawn is on HOLD"));
            assert!(!dir.path().join("f.log").exists());
            assert_eq!(calls_log(&dir), before);
            return;
        }
        // a spawn that exits nonzero within the patience window fails the
        // start closed (the shim writes the state only on success)
        set_mode(&dir, "mode-spawn-exit", "3");
        let err = backend
            .run_detached(&cfg, &[name.to_string()], &dir.path().join("f.log"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("exited early"), "{err}");
        clear_mode(&dir, "mode-spawn-exit");
        // the failed spawn never reached vmicro's state: status answers 129
        // (unknown instance), which our registry marker maps to "stopped" —
        // definitively not running, so the user can start over or `rm`
        assert_eq!(
            backend.state_checked(&cfg, name).unwrap().as_deref(),
            Some("stopped")
        );

        // a healthy spawn, then a duplicate start fails closed
        backend
            .run_detached(&cfg, &[name.to_string()], &dir.path().join("ok.log"))
            .unwrap();
        let err = backend
            .run_detached(&cfg, &[name.to_string()], &dir.path().join("dup.log"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("already running"), "{err}");
    }

    /// The reserved exit codes surface as their named contract errors in the
    /// checked paths (126 protocol, 128 deadline, 129 unknown instance).
    #[test]
    fn checked_paths_map_the_reserved_exit_codes() {
        let dir = tmpdir("micro-codes");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-c")
            .unwrap();

        // 126: protocol violation, surfaced through the checked status query
        set_mode(&dir, "mode-status-exit", "126");
        let err = backend.state_checked(&cfg, "vm-c").unwrap_err().to_string();
        assert!(err.contains("protocol violation"), "{err}");
        // 128: deadline timeout
        set_mode(&dir, "mode-status-exit", "128");
        let err = backend.state_checked(&cfg, "vm-c").unwrap_err().to_string();
        assert!(err.contains("deadline timeout"), "{err}");
        // best-effort paths collapse the failure into None, never a guess
        assert_eq!(backend.state(&cfg, "vm-c"), None);
        assert!(!backend.running(&cfg, "vm-c"));
        clear_mode(&dir, "mode-status-exit");

        // Legacy 129 without an explicit v2 absence must not authorize spawn.
        set_mode(&dir, "mode-status-exit", "129");
        assert_eq!(
            backend.state_checked(&cfg, "vm-c").unwrap().as_deref(),
            Some("unknown")
        );
        let err = backend
            .run_detached(&cfg, &["vm-c".to_owned()], &dir.path().join("unknown.log"))
            .unwrap_err();
        let reason = if cfg!(target_os = "linux") {
            "generic spawn is on HOLD"
        } else {
            "runtime state is uncertain"
        };
        assert!(err.to_string().contains(reason));
        assert!(!dir.path().join("unknown.log").exists());
        backend.delete(&cfg, "vm-c");
        assert!(backend.exists(&cfg, "vm-c").unwrap());
        clear_mode(&dir, "mode-status-exit");

        // Explicit v2 absence: our registry knows the VM but vmicro holds no
        // state for it — that reads as "never spawned / released",
        // i.e. stopped (the contract-grounded not-running answer)
        assert_eq!(
            backend.state_checked(&cfg, "vm-c").unwrap().as_deref(),
            Some("stopped")
        );

        assert_checked_stop_exit_contract(&dir, &cfg, backend).unwrap();
    }

    fn assert_checked_stop_exit_contract(
        dir: &TempDir,
        cfg: &Config,
        backend: &MicroBackend,
    ) -> Result<()> {
        if cfg!(target_os = "linux") {
            let before = calls_log(dir);
            let refused = backend.stop_checked(cfg, "vm-c", Duration::from_secs(5));
            assert!(
                refused.is_err_and(|error| error.to_string().contains("generic stop is on HOLD"))
            );
            assert_eq!(calls_log(dir), before);
            return Ok(());
        }
        // Status explicitly confirms absence; an idempotent stop has no
        // provider stop call to confuse with the same numeric exit.
        let calls_before = calls_log(dir)
            .lines()
            .filter(|line| line.starts_with("stop "))
            .count();
        backend.stop_checked(cfg, "vm-c", Duration::from_secs(5))?;
        assert_eq!(
            calls_log(dir)
                .lines()
                .filter(|line| line.starts_with("stop "))
                .count(),
            calls_before
        );
        // A stop-command failure is not an absence observation.
        fs::write(fake_dir(dir).join("state.vm-c"), "stopped")?;
        set_mode(dir, "mode-stop-exit", "126");
        let err = backend
            .stop_checked(cfg, "vm-c", Duration::from_secs(5))
            .err()
            .context("expected a protocol refusal")?
            .to_string();
        assert!(err.contains("protocol violation"), "{err}");
        clear_mode(dir, "mode-stop-exit");
        Ok(())
    }

    #[test]
    fn resources_persist_for_the_next_spawn_and_disk_refuses() {
        let dir = tmpdir("micro-set");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-r")
            .unwrap();

        backend.set_resources(&cfg, "vm-r", "6", "8192").unwrap();
        let inst = read_instance(&cfg, "vm-r").unwrap();
        assert_eq!(inst["CPU"], "6");
        assert_eq!(inst["MEMORY_MB"], "8192");

        // bad values fail closed without touching the marker
        for (cpu, mem) in [("0", "1024"), ("x", "1024"), ("2", "0"), ("2", "-5")] {
            let err = backend
                .set_resources(&cfg, "vm-r", cpu, mem)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("positive"),
                "{cpu}/{mem} must be refused: {err}"
            );
        }
        let inst = read_instance(&cfg, "vm-r").unwrap();
        assert_eq!(inst["CPU"], "6");

        // A ghost has no held application slot; no state or provider effect.
        let calls_before = calls_log(&dir);
        let err = backend
            .set_resources(&cfg, "ghost", "2", "1024")
            .unwrap_err()
            .to_string();
        if cfg!(target_os = "linux") {
            assert!(err.contains("Linux app metadata slot is missing"), "{err}");
        } else {
            assert!(err.contains("not a micro instance"), "{err}");
        }
        assert!(!app_instance_dir(&cfg, "ghost").exists());
        assert_eq!(calls_log(&dir), calls_before);

        // vmicro owns the disk layer: resizing refuses
        let err = backend
            .set_disk_size(&cfg, "vm-r", "60")
            .unwrap_err()
            .to_string();
        assert!(err.contains("vmicro owns the disk layer"), "{err}");
    }

    /// The control-channel contract: no guest IP ever; exec/files/secrets
    /// travel over the vmicro serial channel, not SSH.
    #[test]
    fn ip_and_require_running_expose_the_control_channel_contract() {
        let dir = tmpdir("micro-ip");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-n")
            .unwrap();

        // stopped → the ordinary not-running error
        let err = backend
            .require_running(&cfg, "vm-n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("is not running"), "{err}");
        assert_eq!(backend.ip(&cfg, "vm-n"), None);

        // running → the explicit control-channel error (no guest IP, ever)
        fs::write(fake_dir(&dir).join("state.vm-n"), "running\n").unwrap();
        assert_eq!(backend.ip(&cfg, "vm-n"), None);
        let err = backend
            .require_running(&cfg, "vm-n")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("control-channel transport only (no guest IP)"),
            "{err}"
        );
        assert!(err.contains("vmicro serial control channel"), "{err}");
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn delete_stops_and_removes_the_instance_dir() {
        let dir = tmpdir("micro-delete");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-d")
            .unwrap();
        fs::write(fake_dir(&dir).join("state.vm-d"), "running").unwrap();
        // a stray file in the instance dir dies with the delete too
        fs::write(instance_dir(&cfg, "vm-d").join("note.txt"), "x").unwrap();

        backend
            .delete_checked_timeout(&cfg, "vm-d", Duration::from_secs(5))
            .unwrap();
        assert!(!instance_dir(&cfg, "vm-d").exists());
        assert_eq!(backend.list(&cfg).unwrap(), Vec::<String>::new());
        assert!(calls_log(&dir).contains("stop --name vm-d"));

        // best-effort delete on a ghost is a quiet no-op
        backend.delete(&cfg, "ghost");
        backend
            .delete_checked_timeout(&cfg, "../escape", Duration::from_secs(5))
            .unwrap_err();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_mixed_metadata_and_unqualified_retirement_never_call_the_provider() {
        let dir = tmpdir("micro-linux-hold");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let image = local_image(&dir);
        let name = "vm-hold";
        MICRO.clone(&cfg, image.to_str().unwrap(), name).unwrap();
        let app = app_instance_path(&cfg, name);
        let before = fs::read(&app).unwrap();
        let engine = instance_dir(&cfg, name);
        assert!(!engine.exists());
        fs::create_dir_all(&engine).unwrap();
        let sentinel = engine.join("engine-evidence");
        fs::write(&sentinel, b"retained").unwrap();
        let calls_before = calls_log(&dir);
        assert_linux_unqualified_teardown_held(&cfg, name);
        let legacy = engine.join(INSTANCE_FILE);
        fs::write(&legacy, b"foreign sentinel").unwrap();
        assert!(registry_slot_vacant(&cfg, name).is_err());
        assert!(read_instance(&cfg, name).is_err());
        assert!(set_project_spawn_intent(&cfg, name, "resume").is_err());
        assert!(MICRO.state_checked(&cfg, name).is_err());
        assert!(stop_bound(&cfg, name, "owner", "generation", "attempt", true).is_err());
        assert!(
            MICRO
                .delete_checked_timeout(&cfg, name, Duration::from_secs(1))
                .is_err()
        );
        assert!(purge_bound(&cfg, name, "owner", "generation", "attempt", "disk").is_err());
        assert_eq!(fs::read(&app).unwrap(), before);
        assert_eq!(fs::read(&legacy).unwrap(), b"foreign sentinel");
        assert_eq!(fs::read(&sentinel).unwrap(), b"retained");
        assert_eq!(calls_log(&dir), calls_before);
    }

    #[cfg(target_os = "linux")]
    fn assert_linux_unqualified_teardown_held(cfg: &Config, name: &str) {
        let generic_stop = MICRO.stop_checked(cfg, name, Duration::from_secs(1));
        assert!(
            generic_stop.is_err_and(|error| error.to_string().contains("generic stop is on HOLD"))
        );
        let purge = purge_bound(cfg, name, "owner", "generation", "attempt", "disk");
        assert!(purge.is_err_and(|error| error.to_string().contains("retirement is on HOLD")));
        let delete = MICRO.delete_checked_timeout(cfg, name, Duration::from_secs(1));
        assert!(delete.is_err_and(|error| error.to_string().contains("retirement is on HOLD")));
    }

    // The old generic-Stop cases remain executable on non-Linux hosts.
    // On Linux each equivalent fixture now proves refusal before the
    // shim can report (or act upon) an unqualified observation.
    #[cfg(target_os = "linux")]
    fn assert_linux_generic_stop_held(state: &str, modes: &[(&str, &str)]) -> Result<()> {
        let dir = tmpdir("micro-linux-stop-fixture");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let image = local_image(&dir);
        let name = "vm-stop-held";
        MICRO.clone(&cfg, &image.to_string_lossy(), name)?;
        let fake_state = fake_dir(&dir).join(format!("state.{name}"));
        fs::write(&fake_state, state)?;
        for &(mode, value) in modes {
            set_mode(&dir, mode, value);
        }
        let app = app_instance_path(&cfg, name);
        let before = fs::read(&app)?;
        let engine = instance_dir(&cfg, name);
        fs::create_dir_all(&engine)?;
        let disk = engine.join("provider-evidence");
        fs::write(&disk, b"retained")?;
        let calls = calls_log(&dir);
        let refusal = MICRO.stop_checked(&cfg, name, Duration::from_secs(5));
        assert!(refusal.is_err_and(|error| error.to_string().contains("generic stop is on HOLD")));
        assert_eq!(fs::read(&app)?, before);
        assert_eq!(fs::read(&disk)?, b"retained");
        assert_eq!(fs::read_to_string(&fake_state)?, state);
        assert_eq!(calls_log(&dir), calls);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_generic_stop_refuses_record_without_generation() {
        assert_linux_generic_stop_held("running", &[("mode-no-generation", "1")]).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_generic_stop_refuses_degraded_followup_before_observation() {
        for followup in ["agent_unreachable", "process_unknown", "unknown", "absent"] {
            assert_linux_generic_stop_held("running", &[("mode-status-followup", followup)])
                .unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_generic_stop_cannot_accept_typed_absence_as_retirement() {
        assert_linux_generic_stop_held("running", &[("mode-status-followup", "confirmed_absent")])
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_generic_stop_refuses_bare_unknown_after_stopped_state() {
        assert_linux_generic_stop_held("stopped", &[("mode-stop-exit", "129")]).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_delete_running_vm_preserves_both_namespaces_without_provider() {
        let dir = tmpdir("micro-linux-delete");
        write_shim(&dir);
        let cfg = new_cfg(&dir);
        let image = local_image(&dir);
        let name = "vm-d";
        MICRO.clone(&cfg, &image.to_string_lossy(), name).unwrap();
        set_mode(&dir, "state.vm-d", "running");
        let app = app_instance_path(&cfg, name);
        let before = fs::read(&app).unwrap();
        let engine = instance_dir(&cfg, name);
        fs::create_dir_all(&engine).unwrap();
        let disk = engine.join("provider-evidence");
        fs::write(&disk, b"retained").unwrap();
        let calls = calls_log(&dir);
        let refusal = MICRO.delete_checked_timeout(&cfg, name, Duration::from_secs(5));
        assert!(refusal.is_err_and(|error| error.to_string().contains("retirement is on HOLD")));
        MICRO.delete(&cfg, name);
        assert_eq!(fs::read(&app).unwrap(), before);
        assert_eq!(fs::read(&disk).unwrap(), b"retained");
        assert_eq!(calls_log(&dir), calls);
    }

    /// The `state_checked` deadline is honored (a stalled vmicro cannot
    /// outlive the caller's budget).
    #[test]
    fn state_checked_timeout_bounds_a_stalled_status() {
        let dir = tmpdir("micro-timeout");
        let fake = dir.path().join("fake");
        fs::create_dir_all(&fake).unwrap();
        let fake_display = fake.to_string_lossy();
        // a shim that stalls on status longer than any budget we pass
        let shim = format!(
            r#"#!/bin/bash
FAKE="{fake_display}"
cmd="$1"
case "$cmd" in
  status) sleep 30 ;;
  --version) echo "vmicro 0.1.0-fake"; exit 0 ;;
esac
exit 0
"#
        );
        let bin = shim_path(&dir);
        fs::write(&bin, shim).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = new_cfg(&dir);
        let backend = &MICRO;
        let image = local_image(&dir);
        backend
            .clone(&cfg, image.to_str().unwrap(), "vm-t")
            .unwrap();

        let err = backend
            .state_checked_timeout(&cfg, "vm-t", Duration::from_secs(1))
            .unwrap_err()
            .to_string();
        assert!(err.contains("timed out"), "{err}");
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) mod host_command;

#[cfg(target_os = "linux")]
fn refuse_generic_linux_spawn() -> Result<()> {
    bail!("Linux generic spawn is on HOLD; use the authenticated V3 project command")
}
