//! Test-only durable Stop admission journal; no dispatch, phase write or cleanup.
//! Future caller must hold the exact project operation lock from admission
//! through checked provider observation and verify the pinned binary itself.

use super::super::{
    MARKER, MAX_BYTES, PENDING, Slot, directory, entry_exists, make_directory, open_at, open_root,
    private,
};
use super::{
    Commit, Key, LIMIT, LaunchIntent, Record, Terminal, active, check_launch, check_predecessor,
    hash, hex, read_lock, same_inode, terminal,
};
use crate::config::Config;
use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Write as _;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd as _;

const JOURNAL: &CStr = c"micro-meta-operations";
const LIMIT_RECORD: u64 = 16 * 1024;
const SCHEMA: &str = "veltile.dev/app-checked-stop-intent/v1";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::backends::micro) struct Prior {
    pub(in crate::backends::micro) attempt: String,
    pub(in crate::backends::micro) terminal_sha256: String,
}

/// Construct from the checked driver's shared held-marker launch-spec parser
/// and its typed active observation. The journal independently re-derives
/// the same spec, predecessor, boot, key and configured binary.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::backends::micro) struct Expected {
    pub(in crate::backends::micro) key: Key,
    pub(in crate::backends::micro) operation_id: String,
    /// The original externally supplied engine pin, without normalizing it.
    pub(in crate::backends::micro) engine_pin: String,
    pub(in crate::backends::micro) boot_id: String,
    pub(in crate::backends::micro) pid: u32,
    pub(in crate::backends::micro) commit_sha256: String,
    pub(in crate::backends::micro) spec_sha256: String,
    pub(in crate::backends::micro) previous: Option<Prior>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: String,
    name: String,
    owner: String,
    generation: String,
    attempt: String,
    disk: String,
    image_digest: String,
    operation_id: String,
    engine_pin: String,
    engine_sha256: String,
    boot_id: String,
    pid: u32,
    commit_sha256: String,
    spec_sha256: String,
    previous: Option<Prior>,
    app_marker_sha256: String,
    custody: Custody,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    device: u64,
    inode: u64,
    mount: u64,
    birth_seconds: i64,
    birth_nanos: u32,
}

/// Commit receipt persisted independently in the project operation state.
/// Recovery must receive that prior receipt, never reconstruct it by opening
/// the current journal name.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::backends::micro) struct AdmissionSeal {
    raw_sha256: String,
    intent: Identity,
}

impl AdmissionSeal {
    pub(in crate::backends::micro) fn receipt_sha256(&self) -> &str {
        &self.raw_sha256
    }

    fn verify(&self, held: &Record) -> Result<()> {
        if !hex(&self.raw_sha256, 64)
            || hash(&held.raw) != self.raw_sha256
            || read_identity(&held.file)? != self.intent
        {
            bail!("durable Stop admission differs from independently persisted seal");
        }
        Ok(())
    }
}

pub(super) fn read_identity(file: &File) -> Result<Identity> {
    const FLAGS: u32 = libc::STATX_BASIC_STATS | libc::STATX_BTIME | libc::STATX_MNT_ID;
    let mut stat = MaybeUninit::<libc::statx>::uninit();
    // SAFETY: live held fd, empty static name, writable statx output.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            FLAGS,
            stat.as_mut_ptr(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: statx reported successful initialization.
    let stat = unsafe { stat.assume_init() };
    if stat.stx_mask & FLAGS != FLAGS
        || stat.stx_ino == 0
        || stat.stx_mnt_id == 0
        || stat.stx_btime.tv_nsec >= 1_000_000_000
        || (stat.stx_btime.tv_sec == 0 && stat.stx_btime.tv_nsec == 0)
    {
        bail!("durable Stop scope lacks inode, mount or birth identity");
    }
    Ok(Identity {
        device: libc::makedev(stat.stx_dev_major, stat.stx_dev_minor),
        inode: stat.stx_ino,
        mount: stat.stx_mnt_id,
        birth_seconds: stat.stx_btime.tv_sec,
        birth_nanos: stat.stx_btime.tv_nsec,
    })
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Custody {
    root: Identity,
    app: Identity,
    slot: Identity,
    marker: Identity,
    journal: Identity,
}

impl Custody {
    fn read(scope: &AppScope<'_>, journal: &File) -> Result<Self> {
        Ok(Self {
            root: read_identity(&scope.slot.root)?,
            app: read_identity(&scope.slot.app)?,
            slot: read_identity(&scope.slot.dir)?,
            marker: read_identity(&scope.marker.file)?,
            journal: read_identity(journal)?,
        })
    }
}

fn current_boot() -> Result<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let boot = raw.strip_suffix('\n').context("invalid boot ID framing")?;
    if boot.len() != 36
        || !boot.bytes().enumerate().all(|(i, byte)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
        || !boot.bytes().any(|b| b.is_ascii_hexdigit() && b != b'0')
    {
        bail!("invalid Linux boot ID");
    }
    Ok(boot.into())
}

fn pinned_sha(raw: &str) -> Result<String> {
    let digest = raw
        .strip_prefix("sha256:")
        .unwrap_or(raw)
        .to_ascii_lowercase();
    if !hex(&digest, 64) {
        bail!("invalid or zero externally pinned engine SHA-256");
    }
    Ok(digest)
}

impl Expected {
    fn validate(&self) -> Result<()> {
        self.key.verify()?;
        pinned_sha(&self.engine_pin)?;
        if !hex(&self.operation_id, 32)
            || self.boot_id != current_boot()?
            || self.pid < 2
            || !hex(&self.commit_sha256, 64)
            || !hex(&self.spec_sha256, 64)
        {
            bail!("invalid or stale durable Stop admission tuple");
        }
        match &self.previous {
            None if self.key.disk == self.key.attempt => Ok(()),
            Some(prior)
                if self.key.disk != self.key.attempt
                    && prior.attempt != self.key.attempt
                    && hex(&prior.attempt, 32)
                    && hex(&prior.terminal_sha256, 64) =>
            {
                Ok(())
            }
            _ => bail!("invalid durable Stop predecessor"),
        }
    }

    fn leaf(&self) -> Result<CString> {
        Ok(CString::new(format!(
            "{}.{}.{}.stop-intent.json",
            self.key.name, self.key.generation, self.key.attempt,
        ))?)
    }

    fn predecessor(&self) -> Option<(&str, &str)> {
        self.previous
            .as_ref()
            .map(|p| (p.attempt.as_str(), p.terminal_sha256.as_str()))
    }

    fn record(&self, scope: &AppScope<'_>, journal: &File) -> Result<Intent> {
        let k = &self.key;
        Ok(Intent {
            schema: SCHEMA.into(),
            name: k.name.clone(),
            owner: k.owner.clone(),
            generation: k.generation.clone(),
            attempt: k.attempt.clone(),
            disk: k.disk.clone(),
            image_digest: k.image_digest.clone(),
            operation_id: self.operation_id.clone(),
            engine_pin: self.engine_pin.clone(),
            engine_sha256: pinned_sha(&self.engine_pin)?,
            boot_id: self.boot_id.clone(),
            pid: self.pid,
            commit_sha256: self.commit_sha256.clone(),
            spec_sha256: self.spec_sha256.clone(),
            previous: self.previous.clone(),
            app_marker_sha256: hash(&scope.marker.raw),
            custody: Custody::read(scope, journal)?,
        })
    }
}

struct AppScope<'a> {
    cfg: &'a Config,
    slot: Slot<'a>,
    marker: Record,
}

impl<'a> AppScope<'a> {
    fn open(cfg: &'a Config, expected: &Expected) -> Result<Self> {
        let slot =
            Slot::open(cfg, &expected.key.name, false)?.context("missing active app slot")?;
        let marker = Record::open(&slot.dir, MARKER, MAX_BYTES)?;
        let scope = Self { cfg, slot, marker };
        scope.revalidate(expected)?;
        Ok(scope)
    }

    fn revalidate(&self, expected: &Expected) -> Result<()> {
        self.slot.revalidate()?;
        if entry_exists(&self.slot.dir, PENDING)? {
            bail!("pending app metadata; Stop admission is uncertain");
        }
        self.marker.revalidate(&self.slot.dir, MARKER, MAX_BYTES)?;
        let text = std::str::from_utf8(&self.marker.raw)?;
        let fields = crate::state::parse_conf(text);
        if super::super::super::conf_text(&fields) != text
            || super::super::super::linux_key_from_record(&expected.key.name, &fields)?
                != expected.key
        {
            bail!("foreign app metadata for durable Stop admission");
        }
        let spec =
            super::super::super::checked_stop::launch_spec(self.cfg, &expected.key, &fields)?;
        if spec.sha != expected.spec_sha256
            || spec.predecessor != expected.predecessor()
            || spec.boot != expected.boot_id
        {
            bail!("durable Stop held marker spec, predecessor or boot differs");
        }
        Ok(())
    }
}

fn check_active(cfg: &Config, scope: &AppScope<'_>, expected: &Expected) -> Result<()> {
    let k = &expected.key;
    same_inode(
        &scope.slot.root,
        &open_root(&cfg.state_dir)?.context("durable Stop state root disappeared")?,
    )?;
    active(
        cfg,
        k,
        expected.pid,
        &expected.spec_sha256,
        expected.predecessor(),
    )?;
    let (engine, locks) = read_lock(&scope.slot.root)?;
    let leaf = CString::new(format!("{}.{}.firecracker-commit.json", k.name, k.attempt))?;
    let commit_record = Record::open(&locks, &leaf, LIMIT)?;
    let commit: Commit = serde_json::from_slice(&commit_record.raw)?;
    if hash(&commit_record.raw) != expected.commit_sha256
        || commit.boot != expected.boot_id
        || commit.provider.pid != expected.pid
    {
        bail!("durable Stop admission differs from exact held active commitment");
    }
    active(
        cfg,
        k,
        expected.pid,
        &expected.spec_sha256,
        expected.predecessor(),
    )?;
    commit_record.revalidate(&locks, &leaf, LIMIT)?;
    let (now_engine, now_locks) = read_lock(&scope.slot.root)?;
    same_inode(&engine, &now_engine)?;
    same_inode(&locks, &now_locks)?;
    scope.revalidate(expected)
}

struct Held<'a> {
    scope: AppScope<'a>,
    journal: File,
    leaf: CString,
    intent: Record,
    expected: Expected,
}

impl<'a> Held<'a> {
    fn open(scope: AppScope<'a>, journal: File, expected: &Expected) -> Result<Self> {
        let leaf = expected.leaf()?;
        let intent = Record::open(&journal, &leaf, LIMIT_RECORD)?;
        let held = Self {
            scope,
            journal,
            leaf,
            intent,
            expected: expected.clone(),
        };
        held.revalidate()?;
        Ok(held)
    }

    fn revalidate(&self) -> Result<()> {
        self.expected.validate()?;
        self.scope.revalidate(&self.expected)?;
        same_inode(
            &self.journal,
            &directory(&self.scope.slot.root, JOURNAL)?
                .context("durable Stop journal disappeared")?,
        )?;
        self.intent
            .revalidate(&self.journal, &self.leaf, LIMIT_RECORD)?;
        let expected = self.expected.record(&self.scope, &self.journal)?;
        let actual: Intent = serde_json::from_slice(&self.intent.raw)?;
        if actual != expected || serde_json::to_vec(&actual)? != self.intent.raw {
            bail!("durable Stop intent is partial, noncanonical, stale or foreign");
        }
        Ok(())
    }

    fn verify_seal(&self, seal: &AdmissionSeal) -> Result<()> {
        self.revalidate()?;
        seal.verify(&self.intent)?;
        self.revalidate()
    }
}

/// Fresh exclusively-created admission. This is not a provider permit.
/// No clone, re-open-as-fresh or automatic resend is provided.
pub(in crate::backends::micro) struct Fresh<'a> {
    held: Held<'a>,
    seal: AdmissionSeal,
}

impl Fresh<'_> {
    /// Seal obtained from the original exclusively-created descriptor only
    /// after successful file and directory sync; persist this in the
    /// project operation state before dispatch.
    pub(in crate::backends::micro) const fn admission_seal(&self) -> &AdmissionSeal {
        &self.seal
    }

    /// Revalidate current immutable launch, app custody and independently
    /// persisted admission before a future caller's own checked dispatch.
    /// Caller also rechecks binary pin, phase and raw provider status.
    pub(in crate::backends::micro) fn revalidate(
        &self,
        cfg: &Config,
        persisted: &AdmissionSeal,
    ) -> Result<()> {
        if persisted != &self.seal {
            bail!("fresh durable Stop does not match persisted admission");
        }
        self.held.verify_seal(persisted)?;
        check_active(cfg, &self.held.scope, &self.held.expected)?;
        self.held.verify_seal(persisted)
    }
}

/// Read-only whole-project preflight fence. An occupied or aliased
/// journal entry is HOLD before any sibling's phase write.
pub(in crate::backends::micro) fn require_vacant(cfg: &Config, key: &Key) -> Result<()> {
    key.verify()?;
    let root = open_root(&cfg.state_dir)?.context("missing qualified Stop root")?;
    if let Some(journal) = directory(&root, JOURNAL)? {
        let leaf = CString::new(format!(
            "{}.{}.{}.stop-intent.json",
            key.name, key.generation, key.attempt
        ))?;
        if entry_exists(&journal, &leaf)? {
            bail!("occupied durable Stop intent; no new admission");
        }
        same_inode(
            &journal,
            &directory(&root, JOURNAL)?.context("Stop journal disappeared")?,
        )?;
    }
    same_inode(
        &root,
        &open_root(&cfg.state_dir)?.context("Stop root disappeared")?,
    )
}

/// Exclusive admission under a held project operation lock. Any failure
/// after `O_EXCL` keeps the occupied leaf, including interrupted writes or
/// sync failures. Existing leaves always HOLD: never resume a dispatch.
pub(in crate::backends::micro) fn prepare<'a>(
    cfg: &'a Config,
    expected: &Expected,
) -> Result<Fresh<'a>> {
    expected.validate()?;
    let scope = AppScope::open(cfg, expected)?;
    check_active(cfg, &scope, expected)?;
    let journal = make_directory(&scope.slot.root, JOURNAL, false)?;
    scope.slot.root.sync_all()?;
    scope.revalidate(expected)?;
    same_inode(
        &journal,
        &directory(&scope.slot.root, JOURNAL)?.context("durable journal disappeared")?,
    )?;
    let raw = serde_json::to_vec(&expected.record(&scope, &journal)?)?;
    if raw.len() as u64 > LIMIT_RECORD {
        bail!("durable Stop intent exceeds bound");
    }
    let leaf = expected.leaf()?;
    let mut file = open_at(
        &journal,
        &leaf,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
        0o600,
    )?;
    private(&file, false)?;
    file.write_all(&raw)?;
    file.sync_all()?;
    journal.sync_all()?;
    let seal = AdmissionSeal {
        raw_sha256: hash(&raw),
        intent: read_identity(&file)?,
    };
    let held = Held::open(scope, journal, expected)?;
    same_inode(&file, &held.intent.file)?;
    if held.intent.raw != raw {
        bail!("durable Stop intent changed after sync; preserving uncertainty");
    }
    let fresh = Fresh { held, seal };
    fresh.revalidate(cfg, fresh.admission_seal())?;
    Ok(fresh)
}

/// Read-only crash recovery evidence. An occupied but incomplete or
/// foreign record is HOLD; a valid intent without the exact held v3 is
/// also HOLD. This API never re-creates admission or dispatches Stop.
/// The caller must invoke it around its bounded pinned raw status query,
/// using the independently persisted same seal and comparing both results.
pub(in crate::backends::micro) fn recover_terminal(
    cfg: &Config,
    expected: &Expected,
    persisted: &AdmissionSeal,
) -> Result<String> {
    expected.validate()?;
    let scope = AppScope::open(cfg, expected)?;
    let journal =
        directory(&scope.slot.root, JOURNAL)?.context("durable Stop intent is missing")?;
    let held = Held::open(scope, journal, expected)?;
    held.verify_seal(persisted)?;
    let key = &expected.key;
    let observed = terminal(cfg, key)?;
    let proof = Terminal::open(&held.scope.slot.root, key)?;
    let intent: LaunchIntent = serde_json::from_slice(&proof.records[0].1.raw)?;
    let commit: Commit = serde_json::from_slice(&proof.records[1].1.raw)?;
    check_launch(key, &intent, &commit, &proof.records[0].1.raw)?;
    check_predecessor(
        &held.scope.slot.root,
        key,
        &intent,
        &commit,
        expected.predecessor(),
    )?;
    if observed != (proof.sha.clone(), expected.pid)
        || proof.pid != expected.pid
        || hash(&proof.records[1].1.raw) != expected.commit_sha256
        || commit.boot != expected.boot_id
        || commit.binding.spec_sha256 != expected.spec_sha256
    {
        bail!("held v3 proof does not match durable Stop admission");
    }
    proof.revalidate(&held.scope.slot.root, key)?;
    held.verify_seal(persisted)?;
    if terminal(cfg, key)? != observed {
        bail!("terminal changed during read-only crash recovery");
    }
    held.verify_seal(persisted)?;
    // Returned hash alone cannot advance the registry; pinned raw typed
    // stopped status and full app operation custody are still required.
    Ok(proof.sha)
}

#[cfg(test)]
mod tests;
