//! Tart branch of the project lifecycle — the `macos/arm64 full/tart`
//! profile. Everything here addresses a machine through its vmcrate-owned
//! record (`<state>/full/<machine>/instance.conf`), the Tart registry name
//! derived from the project owner, and the kernel identity of the `tart run`
//! process. Nothing is addressed by a bare machine name, nothing is killed by
//! name, and a stopped phase is recorded only after the provider and the
//! kernel both agree.

use super::*;
use crate::application::exit::{Failure, FailureContext as _, fail};
use crate::backends::tart::{self, ProcessIdentity};
use crate::guest_transport::TartGuestTransport;
#[cfg(unix)]
use crate::isolated_network::HolderConfig;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const RECORD_FILE: &str = "instance.conf";
/// Runtime artifacts of the Unix-only launch machinery (holder config,
/// published child identity); the names move with that seam.
#[cfg(unix)]
const RUNTIME_FILE: &str = "runtime.json";
#[cfg(unix)]
const HOLDER_FILE: &str = "holder.conf";
const TART_LOG: &str = "tart.log";
pub(super) const FORCE_UNSUPPORTED: &str = "Tart Stop cannot safely force a process by PID";

/// Readiness budget with a dead wire. The guest's `network-online` wait times
/// out after two minutes before its agent starts; measured 122–129 s live.
const READY_ISOLATED: Duration = Duration::from_secs(180);
/// Readiness budget with shared networking: the guest is online at once.
const READY_SHARED: Duration = Duration::from_secs(90);
/// A systemd guest powers off in about 30 s; a hung one uses the whole budget.
const STOP_GRACEFUL: Duration = Duration::from_secs(150);
/// How long the provider may take to list a stopped VM as stopped.
const SETTLE: Duration = Duration::from_secs(15);

pub(super) fn is_tart(run: &MachineRun) -> bool {
    run.desired.backend == "tart"
}

/// Whether an admitted machine is implemented by the Tart profile.
pub(super) fn is_tart_backend(machine: &DesiredMachine) -> bool {
    machine.backend == "tart"
}

fn slot(scope: &ProjectScope, name: &str) -> PathBuf {
    scope.ctx.state.dir.join("full").join(name)
}

#[cfg(unix)]
fn conf_text(fields: &BTreeMap<String, String>) -> String {
    let mut text = String::new();
    for (key, value) in fields {
        text.push_str(key);
        text.push('=');
        text.push_str(value);
        text.push('\n');
    }
    text
}

/// The machine slot and its `full` parent: real directories only, created
/// 0700. A symlink or any other file kind at either level is refused, so a
/// record can never be planted outside the project state through a link.
#[cfg(unix)]
fn prepare_slot(scope: &ProjectScope, name: &str) -> Result<()> {
    for path in [scope.ctx.state.dir.join("full"), slot(scope, name)] {
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => bail!(
                "'{name}': {} must be a real directory, not a link or a file",
                path.display()
            ),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                use std::os::unix::fs::DirBuilderExt as _;
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&path)
                    .with_context(|| format!("cannot create {}", path.display()))?;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn write_record(scope: &ProjectScope, name: &str, fields: &BTreeMap<String, String>) -> Result<()> {
    let dir = slot(scope, name);
    prepare_slot(scope, name)?;
    crate::fsx::write_atomic(&dir.join(RECORD_FILE), &conf_text(fields), 0o600)
        .with_context(|| format!("cannot write the record of '{name}'"))
}

#[cfg(unix)]
fn read_record(scope: &ProjectScope, name: &str) -> Result<Option<BTreeMap<String, String>>> {
    for path in [scope.ctx.state.dir.join("full"), slot(scope, name)] {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => bail!("'{name}': Tart record directory must not be a link or file"),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
    }
    let path = slot(scope, name).join(RECORD_FILE);
    crate::state::read_vm_metadata(&path)?
        .map(|text| parse_record(name, &text))
        .transpose()
}

/// Unlike the general config parser, a possibly truncated or duplicate-key
/// ownership record is never a valid authority.
#[cfg(unix)]
fn parse_record(name: &str, text: &str) -> Result<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line
            .split_once('=')
            .with_context(|| format!("'{name}': malformed Tart record"))?;
        if key.is_empty() || fields.insert(key.to_owned(), value.to_owned()).is_some() {
            bail!("'{name}': malformed or duplicate Tart record key");
        }
    }
    Ok(fields)
}

#[cfg(unix)]
fn read_runtime(path: &Path) -> Result<Option<ProcessIdentity>> {
    crate::isolated_network::read_published_identity(path)
}

#[cfg(unix)]
fn recorded_identity(fields: &BTreeMap<String, String>) -> Result<Option<ProcessIdentity>> {
    match (fields.get("PID"), fields.get("PROC_START")) {
        (None, None) => Ok(None),
        (Some(pid), Some(start)) => {
            let pid: u32 = pid.parse().context("malformed Tart record PID")?;
            let start_seconds: u64 = start.parse().context("malformed Tart record start time")?;
            if pid < 2 || start_seconds == 0 {
                bail!("invalid Tart record process identity");
            }
            Ok(Some(ProcessIdentity { pid, start_seconds }))
        }
        _ => bail!("incomplete Tart record process identity"),
    }
}

/// A missing publication is only harmless if no committed process exists
/// or the recorded process has already ended. An unreadable publication is
/// never represented as absence. Neither a publication nor a PID alone
/// establishes authority over a running attempt.
#[cfg(unix)]
fn reconcile_publication(
    recorded: Option<ProcessIdentity>,
    published: Option<ProcessIdentity>,
    is_alive: impl FnOnce(ProcessIdentity) -> Result<bool>,
) -> Result<Option<ProcessIdentity>> {
    match (recorded, published) {
        (Some(recorded), Some(published)) if recorded == published => {
            Ok(is_alive(recorded)?.then_some(recorded))
        }
        (Some(recorded), None) => {
            if is_alive(recorded)? {
                bail!("Tart runtime publication is absent while its recorded process remains live");
            }
            Ok(None)
        }
        (None, None) => Ok(None),
        _ => bail!("Tart runtime publication does not match the exact recorded attempt"),
    }
}

#[cfg(unix)]
fn verify_record_spec(
    fields: &BTreeMap<String, String>,
    owner: &str,
    name: &str,
    run: &MachineRun,
) -> Result<()> {
    let field = |key: &str| fields.get(key).map(String::as_str);
    if field("OWNER_RUN_ID") != Some(owner)
        || field("GENERATION") != Some(run.generation.as_str())
        || field("ATTEMPT_ID") != Some(run.attempt_id.as_str())
        || field("BACKEND") != Some("tart")
        || field("IMAGE") != Some(run.desired.image.as_str())
        || field("IMAGE_DIGEST") != Some(run.desired.digest.as_str())
        || field("CPU").and_then(|value| value.parse().ok()) != Some(run.desired.cpu)
        || field("MEMORY_MB").and_then(|value| value.parse().ok()) != Some(run.desired.memory)
        || field("NETWORK") != Some(if run.desired.network { "allow" } else { "deny" })
    {
        bail!(
            "'{name}': the Tart record is bound to another attempt, owner, generation or specification; refusing to touch it"
        );
    }
    Ok(())
}

/// The record plus the identity it last published, already checked against
/// the project binding. `identity` is `None` when nothing was published; it is
/// NOT a liveness statement — callers ask the kernel through
/// [`tart::identity_alive`].
struct Held {
    fields: BTreeMap<String, String>,
    identity: Option<ProcessIdentity>,
    vm_name: String,
}

/// The runtime identity a record points at is published by the Unix-only
/// holder machinery; without it no Tart lifecycle step is verifiable, so on
/// other hosts every step that reads a record fails closed before any
/// effect (same seam as `src/backends/tart.rs`).
#[cfg(not(unix))]
fn held(_scope: &ProjectScope, _name: &str, _run: &MachineRun) -> Result<Option<Held>> {
    Err(exit::error(
        Failure::Unsupported,
        "Tart machines run on macOS/arm64 hosts only",
    ))
}

#[cfg(unix)]
fn held(scope: &ProjectScope, name: &str, run: &MachineRun) -> Result<Option<Held>> {
    let Some(fields) = read_record(scope, name)? else {
        if read_runtime(&slot(scope, name).join(RUNTIME_FILE))?.is_some() {
            bail!("'{name}': Tart runtime publication exists without its exact record");
        }
        return Ok(None);
    };
    verify_record_spec(&fields, &scope.owner, name, run)?;
    let vm_name = fields
        .get("TART_NAME")
        .filter(|value| tart::matches_recorded_name(&scope.owner, name, value))
        .cloned()
        .with_context(|| format!("'{name}': Tart record does not name this project's VM"))?;
    let recorded = recorded_identity(&fields)?;
    if run.phase == Phase::Ready && recorded.is_none() {
        bail!("'{name}': a Ready Tart attempt has no recorded process identity");
    }
    let published = read_runtime(&slot(scope, name).join(RUNTIME_FILE))?;
    let identity = reconcile_publication(recorded, published, tart::observe_process)?;
    Ok(Some(Held {
        fields,
        identity,
        vm_name,
    }))
}

fn alive(held: &Held) -> Result<Option<ProcessIdentity>> {
    match held.identity {
        Some(identity) if tart::observe_process(identity)? => Ok(Some(identity)),
        _ => Ok(None),
    }
}

/// Re-read the same local record and publication across the named Tart
/// transport boundary. This is a stale-attempt fence, not an authenticated
/// guest channel or a held provider/disk lease; such capabilities remain
/// separate from this local-owner driver.
fn same_live_attempt(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
    previous: &Held,
) -> Result<bool> {
    let current = held(scope, name, run)?
        .with_context(|| format!("{name}: the Tart attempt record disappeared"))?;
    if previous.fields != current.fields || previous.vm_name != current.vm_name {
        bail!("{name}: the Tart attempt record changed");
    }
    Ok(previous.identity.is_some() && alive(&current)? == previous.identity)
}

fn require_same_live(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
    previous: &Held,
) -> Result<()> {
    if !same_live_attempt(scope, name, run, previous).kind_with(Failure::Uncertain, || {
        format!("{name}: cannot verify the same live Tart attempt")
    })? {
        return fail(
            Failure::Uncertain,
            format!("{name}: the exact Tart attempt is no longer live"),
        );
    }
    Ok(())
}

fn cfg_tart(scope: &ProjectScope) -> Result<PathBuf> {
    tart::verified_tart(&scope.ctx.cfg).map(|(path, _)| path)
}

/// Observe one Tart machine: `running` while the recorded `tart run` process
/// is alive, `stopped` once the provider lists it stopped, `unlisted` when
/// the recorded process is gone and the provider no longer lists the VM at
/// all — kernel and provider agree nothing is there, the case of a VM
/// removed outside vmcrate — and `None` when the project owns no record for
/// it. A disagreement between the kernel and the provider is an error, never
/// a guess.
pub(super) fn observe(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
) -> Result<Option<&'static str>> {
    Ok(observe_stop_target(scope, name, run)?.0)
}

pub(super) fn observe_stop_target(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
) -> Result<(Option<&'static str>, Option<ProcessIdentity>)> {
    let Some(held) = held(scope, name, run)? else {
        return Ok((None, None));
    };
    // The exact recorded local process is still observed. This does not
    // establish a durable provider disk lease or authenticate the named
    // guest transport.
    if let Some(identity) = alive(&held)? {
        return Ok((Some("running"), Some(identity)));
    }
    let listed = tart::project_vm_state(&scope.ctx.cfg, &held.vm_name)?;
    match listed.as_deref() {
        Some("running") => bail!(
            "{name}: Tart lists '{}' as running but the recorded process is gone; refusing to guess — inspect `tart list`",
            held.vm_name
        ),
        Some("stopped") => Ok((Some("stopped"), None)),
        Some(other) => {
            bail!(
                "{name}: Tart reports an unrecognised state '{other}' for '{}'",
                held.vm_name
            )
        }
        None => Ok((Some("unlisted"), None)),
    }
}

/// Provider identity retained by a one-shot dashboard Apply. This is not a
/// transferable claim of ownership or authorization to act on a Tart name.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct ApplyProof {
    vm_name: String,
    identity: ProcessIdentity,
}

#[cfg(not(unix))]
pub(super) fn apply_proof(
    _scope: &ProjectScope,
    _name: &str,
    _run: &MachineRun,
) -> Result<ApplyProof> {
    fail(
        Failure::Unsupported,
        "Tart Apply is unavailable on this host",
    )
}

#[cfg(unix)]
pub(super) fn apply_proof(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
) -> Result<ApplyProof> {
    let held = held(scope, name, run)?.with_context(|| format!("{name}: no owned Tart record"))?;
    let identity = alive(&held)?
        .with_context(|| format!("{name}: the exact Tart attempt is no longer live"))?;
    if run.phase != Phase::Ready {
        return Err(invalid(format!(
            "{name}: the exact Tart attempt is no longer live"
        )));
    }
    Ok(ApplyProof {
        vm_name: held.vm_name,
        identity,
    })
}

fn transport(scope: &ProjectScope, vm_name: &str) -> Result<TartGuestTransport> {
    TartGuestTransport::new(cfg_tart(scope)?, vm_name)
}

/// Admission for a fresh create, before any effect: the derived name must be
/// free, and the pinned image must already be in the local cache (apply never
/// downloads).
pub(super) fn admit_create(
    scope: &ProjectScope,
    name: &str,
    spec: &DesiredMachine,
) -> Result<String> {
    for path in [scope.ctx.state.dir.join("full"), slot(scope, name)] {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => bail!("'{name}': Tart slot must not be a link or file"),
            Err(error) if error.kind() == ErrorKind::NotFound => break,
            Err(error) => return Err(error.into()),
        }
        if path == slot(scope, name) && fs::read_dir(&path)?.next().is_some() {
            bail!("'{name}': Tart slot is not empty; refusing to replace its records");
        }
    }
    let vm_name = tart::project_vm_name(&scope.owner, name)?;
    cfg_tart(scope)?;
    if tart::project_vm_exists(&scope.ctx.cfg, &vm_name)? {
        return fail(
            Failure::Invalid,
            format!(
                "'{name}': a Tart VM named '{vm_name}' exists without a project record; refusing adoption"
            ),
        );
    }
    if !tart::pinned_image_cached(&scope.ctx.cfg, &spec.image)? {
        return fail(
            Failure::Invalid,
            format!(
                "'{name}': the pinned image is not in the local Tart cache; run `tart pull {}` yourself — apply never downloads",
                spec.image
            ),
        );
    }
    Ok(vm_name)
}

/// Clone the pinned image into the project VM and write the record that
/// proves ownership. The slot exists before the provider is called, so a
/// completed clone always has somewhere to record its ownership; a clone
/// that fails may leave an empty slot, which every later command treats
/// like the uncreated machine it is. A failure after the clone leaves a VM
/// without a record, which later runs refuse to adopt; the message says how
/// to recover.
#[cfg(not(unix))]
pub(super) fn create(_scope: &ProjectScope, _name: &str, _run: &MachineRun) -> Result<()> {
    fail(
        Failure::Unsupported,
        "Tart machines run on macOS/arm64 hosts only",
    )
}

#[cfg(unix)]
pub(super) fn create(scope: &ProjectScope, name: &str, run: &MachineRun) -> Result<()> {
    let vm_name = admit_create(scope, name, &run.desired)?;
    prepare_slot(scope, name)?;
    tart::clone_project_vm(
        &scope.ctx.cfg,
        &run.desired.image,
        &vm_name,
        run.desired.cpu,
        run.desired.memory,
    )
    .kind_with(Failure::Provider, || format!("{name}: tart clone"))?;
    let fields = BTreeMap::from([
        ("BACKEND".to_owned(), "tart".to_owned()),
        ("TART_NAME".to_owned(), vm_name.clone()),
        ("OWNER_RUN_ID".to_owned(), scope.owner.clone()),
        ("IMAGE".to_owned(), run.desired.image.clone()),
        ("IMAGE_DIGEST".to_owned(), run.desired.digest.clone()),
        ("CPU".to_owned(), run.desired.cpu.to_string()),
        ("MEMORY_MB".to_owned(), run.desired.memory.to_string()),
        (
            "NETWORK".to_owned(),
            if run.desired.network { "allow" } else { "deny" }.to_owned(),
        ),
        ("GENERATION".to_owned(), run.generation.clone()),
        ("ATTEMPT_ID".to_owned(), run.attempt_id.clone()),
    ]);
    crate::isolated_network::write_new_private_record(
        &slot(scope, name).join(RECORD_FILE),
        &conf_text(&fields),
    ).with_context(|| {
        format!(
            "{name}: the VM was cloned but its record could not be written; inspect '{vm_name}' in Tart manually; retained ownership is uncertain"
        )
    })
}

/// Start the VM and record who is running it. With `network: deny` the only
/// network attachment is a discard-only socket held by a dedicated holder
/// process; the launch is refused when that holder cannot publish the child's
/// identity. With an explicit `network: allow` the VM gets Tart's shared NAT.
///
/// The holder protocol, process groups and kernel identities are Unix-only,
/// so other hosts fail closed before touching any state or provider.
#[cfg(not(unix))]
pub(super) fn launch(_scope: &ProjectScope, _name: &str, _run: &MachineRun) -> Result<()> {
    Err(exit::error(
        Failure::Unsupported,
        "Tart machines run on macOS/arm64 hosts only",
    ))
}

// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[cfg(unix)]
pub(super) fn launch(scope: &ProjectScope, name: &str, run: &MachineRun) -> Result<()> {
    let held = held(scope, name, run)?
        .with_context(|| format!("{name}: no Tart record; the machine was never created"))?;
    let dir = slot(scope, name);
    let runtime_path = dir.join(RUNTIME_FILE);
    // This path starts only a freshly cloned attempt. An existing runtime
    // publication (even a dead one) is not disposable launch scratch.
    if recorded_identity(&held.fields)?.is_some() || read_runtime(&runtime_path)?.is_some() {
        bail!("{name}: a previous Tart runtime publication exists; refusing launch");
    }
    let tart_bin = cfg_tart(scope)?;
    let holder_log = scope.ctx.state.log_file(name);
    let identity = if run.desired.network {
        tart::launch_shared_network(&scope.ctx.cfg, &held.vm_name, &holder_log)?
    } else {
        let tart_log = dir.join(TART_LOG);
        let _ = fs::remove_file(&tart_log);
        let config = HolderConfig {
            tart_bin,
            vm_name: held.vm_name.clone(),
            log_path: tart_log.clone(),
            home: Some(crate::platform::home_dir()),
            runtime_path: runtime_path.clone(),
        };
        let config_path = dir.join(HOLDER_FILE);
        crate::fsx::write_bytes_atomic(&config_path, &serde_json::to_vec(&config)?, 0o600)?;
        let exe = std::env::current_exe().context("cannot locate the vmcrate executable")?;
        match tart::launch_isolated(&exe, &config_path, &runtime_path, &holder_log) {
            Ok(identity) => identity,
            Err(error) => {
                // The provider's own refusal is in its log: report the
                // launch failure with the provider's words. Only context is
                // added, so the launch's typed kind survives.
                let tail = crate::logging::read_tail(&tart_log, 4096).unwrap_or_default();
                let tail = tail.trim();
                return Err(if tail.is_empty() {
                    error
                } else {
                    error.context(tail.to_owned())
                });
            }
        }
    };
    if !tart::identity_alive(identity) {
        return fail(
            Failure::Uncertain,
            format!("{name}: the Tart process exited immediately after launch; inspect its log"),
        );
    }
    let published = read_runtime(&runtime_path).kind_with(Failure::Uncertain, || {
        format!("{name}: cannot verify the Tart runtime publication after launch")
    })?;
    if run.desired.network {
        if published.is_some() {
            return fail(
                Failure::Uncertain,
                format!("{name}: unexpected Tart runtime publication after launch"),
            );
        }
        crate::isolated_network::publish_identity(&runtime_path, &identity)
            .kind_with(Failure::Uncertain, || {
                format!("{name}: cannot publish the launched Tart identity")
            })?;
    } else if published != Some(identity) {
        return fail(
            Failure::Uncertain,
            format!("{name}: the holder published an unexpected identity for the running VM"),
        );
    }
    if read_record(scope, name)?.as_ref() != Some(&held.fields)
        || read_runtime(&runtime_path)? != Some(identity)
    {
        return fail(
            Failure::Uncertain,
            format!("{name}: Tart ownership changed before recording launch"),
        );
    }
    let mut fields = held.fields;
    fields.insert("ATTEMPT_ID".to_owned(), run.attempt_id.clone());
    fields.insert("PID".to_owned(), identity.pid.to_string());
    fields.insert("PROC_START".to_owned(), identity.start_seconds.to_string());
    fields.insert(
        "NETWORK".to_owned(),
        if run.desired.network { "allow" } else { "deny" }.to_owned(),
    );
    write_record(scope, name, &fields).kind_with(Failure::Uncertain, || {
        format!(
            "{name}: the VM is running (pid {}) but its identity could not be recorded",
            identity.pid
        )
    })
}

/// Poll only the already-launched attempt through the guest agent until it
/// answers. A budget that runs out leaves the machine `Starting`: the VM may
/// well be running, so the outcome is uncertain, never a failure to start.
pub(super) fn wait_ready(scope: &ProjectScope, name: &str, run: &MachineRun) -> Result<()> {
    let held = held(scope, name, run)?
        .with_context(|| format!("{name}: no Tart record while waiting for readiness"))?;
    let transport = transport(scope, &held.vm_name)?;
    let deadline = Instant::now()
        + if run.desired.network {
            READY_SHARED
        } else {
            READY_ISOLATED
        };
    loop {
        let current_live = same_live_attempt(scope, name, run, &held)
            .kind_with(Failure::Uncertain, || {
                format!("{name}: cannot verify the same live Tart attempt")
            })?;
        let Some(identity) = alive(&held)?.filter(|_| current_live) else {
            return fail(
                Failure::Uncertain,
                format!(
                    "{name}: the Tart process exited before the guest agent answered; inspect its log"
                ),
            );
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return fail(
                Failure::Uncertain,
                format!(
                    "{name}: guest agent did not answer within the readiness budget (pid {}); state remains Starting",
                    identity.pid
                ),
            );
        }
        let probe = Duration::from_secs(10).min(remaining);
        if tart::exec_guest(&transport, &[OsString::from("/usr/bin/true")], probe)
            .is_ok_and(|output| output.status.success())
        {
            return require_same_live(scope, name, run, &held);
        }
        std::thread::sleep(Duration::from_secs(1).min(remaining));
    }
}

fn listed_stopped(scope: &ProjectScope, vm_name: &str) -> Result<bool> {
    let deadline = Instant::now() + SETTLE;
    loop {
        if tart::project_vm_state(&scope.ctx.cfg, vm_name)?.as_deref() == Some("stopped") {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Stop exactly the recorded process. The default asks the guest to power off
/// through its agent and waits for a clean exit. Force is unsupported: a
/// sampled PID/start time is not a held signal target. `Stopped` is returned
/// only after the kernel no longer has the process and Tart lists the VM as stopped.
pub(super) fn stop(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
    force: bool,
    expected_identity: Option<ProcessIdentity>,
) -> Result<()> {
    if force {
        return fail(Failure::Unsupported, FORCE_UNSUPPORTED);
    }
    let Some(held) = held(scope, name, run)? else {
        if expected_identity.is_some() {
            return Err(stale_stop_preview());
        }
        return Ok(());
    };
    let observed_identity = alive(&held)?;
    if expected_identity.is_some() && observed_identity != expected_identity {
        return Err(stale_stop_preview());
    }
    let Some(identity) = observed_identity else {
        return if listed_stopped(scope, &held.vm_name)? {
            Ok(())
        } else {
            fail(
                Failure::Uncertain,
                format!(
                    "{name}: the recorded process is gone but Tart does not list '{}' as stopped",
                    held.vm_name
                ),
            )
        };
    };
    let transport = transport(scope, &held.vm_name)?;
    require_same_live(scope, name, run, &held)?;
    tart::request_poweroff(&transport).kind_with(Failure::Provider, || {
        format!("{name}: the guest agent did not accept the power-off request")
    })?;
    let budget = STOP_GRACEFUL;
    if !tart::wait_for_exit(identity, Instant::now() + budget)
        .kind_with(Failure::Uncertain, || {
            format!("{name}: cannot confirm Tart process exit")
        })?
    {
        return fail(
            Failure::Uncertain,
            format!(
                "{name}: the Tart process (pid {}) did not exit within {budget:?}; state remains Stopping",
                identity.pid
            ),
        );
    }
    if same_live_attempt(scope, name, run, &held).kind_with(Failure::Uncertain, || {
        format!("{name}: cannot confirm the ended Tart attempt")
    })? || !listed_stopped(scope, &held.vm_name)?
    {
        return fail(
            Failure::Uncertain,
            format!(
                "{name}: the process exited but Tart does not list '{}' as stopped",
                held.vm_name
            ),
        );
    }
    Ok(())
}

/// Run literal argv in the guest through the Tart guest agent. Output is
/// returned, bounded, exactly once; the guest's own exit status is data.
pub(super) fn exec(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
    argv: Vec<String>,
    timeout: Duration,
) -> Result<ExecResult> {
    let held =
        held(scope, name, run)?.with_context(|| format!("{name}: no Tart record for exec"))?;
    let Some(identity) = alive(&held)? else {
        return fail(
            Failure::Invalid,
            format!("{name}: the machine is not running (no live Tart process)"),
        );
    };
    let transport = transport(scope, &held.vm_name)?;
    let argv: Vec<OsString> = argv.into_iter().map(OsString::from).collect();
    require_same_live(scope, name, run, &held)?;
    let output = match tart::exec_guest(&transport, &argv, timeout) {
        Ok(output) => output,
        Err(error) if exit::is_deadline(&error) => {
            // The host stopped waiting; the guest command may still run.
            return fail(
                Failure::Uncertain,
                format!(
                    "{name}: guest command exceeded --timeout {timeout:?}; the wait ended, the guest process may still be running"
                ),
            );
        }
        Err(error) => {
            return Err(error).kind_with(Failure::Provider, || {
                format!("{name}: guest command (pid {})", identity.pid)
            });
        }
    };
    require_same_live(scope, name, run, &held)?;
    let Some(code) = output.status.code() else {
        return fail(
            Failure::Uncertain,
            format!("{name}: Tart exec transport exited without a guest status"),
        );
    };
    let exit = GuestExit::Code(code);
    Ok(ExecResult {
        exit,
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

/// One Linux guest sample through the agent; unknown fields stay absent.
pub(super) fn stats(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
) -> Result<crate::metrics::GuestStats> {
    let held =
        held(scope, name, run)?.with_context(|| format!("{name}: no Tart record for stats"))?;
    if alive(&held)?.is_none() {
        bail!("{name}: the machine is not running (no live Tart process)");
    }
    let transport = transport(scope, &held.vm_name)?;
    require_same_live(scope, name, run, &held)?;
    let sample = tart::guest_stats(&transport, name)?;
    require_same_live(scope, name, run, &held)?;
    Ok(sample)
}

/// The combined outcome of the machine's two log sources (the `tart run`
/// stream and the project log): nothing has logged yet, or the tail text.
/// A missing file is the "not logged yet" verdict only when BOTH sources
/// are missing; any other read failure propagates.
pub(super) enum LogTail {
    NoneYet,
    Text(String),
}

/// The provider stream only: what `tart run` printed for the last attempt
/// plus the machine's project log, decided exactly like the micro source —
/// both sources missing is "not logged yet", any other read failure is an
/// error naming the failing path, otherwise the same concatenation as
/// always (32 KiB per source).
pub(super) fn log_tail(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
    budget: LogsBudget,
) -> Result<LogTail> {
    // Reading the log requires the record only to prove the machine is ours.
    held(scope, name, run)?.with_context(|| format!("{name}: no Tart record for logs"))?;
    let mut text = String::new();
    let mut missing = 0;
    let sources = [
        slot(scope, name).join(TART_LOG),
        scope.ctx.state.log_file(name),
    ];
    for path in &sources {
        logs_deadline(budget)?;
        match crate::logging::read_provider_tail(path, 32 * 1024) {
            Ok(tail) => text.push_str(&tail),
            Err(error) if is_not_found(&error) => missing += 1,
            Err(error) => return Err(error.context(path.display().to_string())),
        }
    }
    Ok(if missing == 2 {
        LogTail::NoneYet
    } else {
        LogTail::Text(text)
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn exact_process_publication_is_required_even_for_a_live_pid() {
        let live = tart::process_identity(std::process::id()).unwrap();
        let mut mismatch = live;
        mismatch.start_seconds = live.start_seconds.saturating_add(1);
        assert_eq!(
            reconcile_publication(Some(live), Some(live), tart::observe_process).unwrap(),
            Some(live)
        );
        assert!(reconcile_publication(Some(live), Some(mismatch), tart::observe_process).is_err());
        assert!(reconcile_publication(None, Some(live), tart::observe_process).is_err());
        assert!(reconcile_publication(Some(live), None, tart::observe_process).is_err());
        assert_eq!(
            reconcile_publication(Some(mismatch), None, tart::observe_process).unwrap(),
            None
        );
        assert_eq!(
            reconcile_publication(None, None, tart::observe_process).unwrap(),
            None
        );
        for publication in [Some(live), None] {
            assert!(
                reconcile_publication(Some(live), publication, |_| {
                    bail!("kernel sample unavailable")
                })
                .is_err()
            );
        }
    }

    #[test]
    fn publication_malformed_and_nonregular_are_not_absence() {
        use std::os::unix::fs::symlink;
        let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "tart-proof");
        let path = dir.join("runtime.json");
        assert!(read_runtime(&path).unwrap().is_none());
        fs::write(&path, b"{").unwrap();
        assert!(read_runtime(&path).is_err());
        let exact = tart::process_identity(std::process::id()).unwrap();
        fs::write(&path, serde_json::to_vec(&exact).unwrap()).unwrap();
        assert_eq!(read_runtime(&path).unwrap(), Some(exact));
        let foreign = dir.join("linked.json");
        symlink(&path, &foreign).unwrap();
        assert!(read_runtime(&foreign).is_err());
        fs::remove_file(&foreign).unwrap();
        fs::hard_link(&path, &foreign).unwrap();
        assert!(read_runtime(&path).is_err());
        assert!(read_runtime(dir.path()).is_err());
    }

    #[test]
    fn new_runtime_publication_never_replaces_existing_record() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "tart-publish");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("runtime.json");
        let identity = tart::process_identity(std::process::id()).unwrap();
        crate::isolated_network::publish_identity(&path, &identity).unwrap();
        let expected = fs::read(&path).unwrap();
        assert!(crate::isolated_network::publish_identity(&path, &identity).is_err());
        assert_eq!(fs::read(&path).unwrap(), expected);
        let link = dir.join("foreign.json");
        symlink(&path, &link).unwrap();
        assert!(crate::isolated_network::publish_identity(&link, &identity).is_err());
        assert_eq!(fs::read(&path).unwrap(), expected);
    }

    #[test]
    fn partial_or_duplicate_tart_ownership_record_is_not_authority() {
        assert!(parse_record("web", "PID=42\nPID=43\n").is_err());
        assert!(parse_record("web", "PID=42\ntruncated\n").is_err());
        assert!(recorded_identity(&parse_record("web", "PID=42\n").unwrap()).is_err());
        assert!(
            recorded_identity(&parse_record("web", "PID=1\nPROC_START=10\n").unwrap()).is_err()
        );
        assert!(
            recorded_identity(&parse_record("web", "PID=42\nPROC_START=0\n").unwrap()).is_err()
        );
        assert_eq!(
            recorded_identity(&parse_record("web", "PID=42\nPROC_START=10\n").unwrap()).unwrap(),
            Some(ProcessIdentity {
                pid: 42,
                start_seconds: 10
            })
        );
    }
}
