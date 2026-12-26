//! Read-only exact Linux launch and qualified terminal evidence. No provider or app retirement effects.

use super::{ENGINE, directory, entry_exists, marker, no_acl, open_at, open_root, same_inode};
use crate::config::Config;
use anyhow::{Context as _, Result, bail};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;

#[cfg(test)]
pub(in crate::backends::micro) mod stop_snapshot;
#[cfg(test)]
pub(in crate::backends::micro) mod stop_status;

const LIMIT: u64 = 1024 * 1024;
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(test, serde(deny_unknown_fields))]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct Key {
    pub(crate) name: String,
    pub(crate) owner: String,
    pub(crate) generation: String,
    pub(crate) attempt: String,
    pub(crate) disk: String,
    pub(crate) image_digest: String,
}

impl Key {
    pub(crate) fn verify(&self) -> Result<()> {
        managed_name(&self.name)?;
        if !self.owner.strip_prefix('p').is_some_and(|id| hex(id, 64))
            || !self
                .image_digest
                .strip_prefix("sha256:")
                .is_some_and(|id| hex(id, 64))
            || ![&self.generation, &self.attempt, &self.disk]
                .iter()
                .all(|id| hex(id, 32))
        {
            bail!("exact Linux owner, generation, attempt, image and disk are required");
        }
        Ok(())
    }
}

pub(in crate::backends::micro) fn managed_name(name: &str) -> Result<()> {
    crate::security::check_vm_name(name)?;
    if name.len() > 40
        || matches!(
            name,
            "locks"
                | "receipts"
                | "images"
                | "reservations"
                | "terminals"
                | "vz-stop"
                | "firecracker"
                | "vmicro.log"
        )
        || name.starts_with("workspace-")
    {
        bail!("invalid managed Linux instance name");
    }
    Ok(())
}

pub(in crate::backends::micro) fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value.bytes().any(|b| b != b'0')
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(in crate::backends::micro) fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Debug)]
struct Record {
    file: File,
    raw: Vec<u8>,
}

impl Record {
    fn open(parent: &File, leaf: &CStr, max: u64) -> Result<Self> {
        let file = marker(parent, leaf)?;
        let before = file.metadata()?;
        let mut raw = Vec::new();
        (&file).take(max + 1).read_to_end(&mut raw)?;
        let after = file.metadata()?;
        if raw.is_empty()
            || raw.len() as u64 > max
            || raw.len() as u64 != before.len()
            || before.len() != after.len()
            || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
        {
            bail!("immutable Linux evidence changed or exceeded bounds");
        }
        same_inode(&file, &marker(parent, leaf)?)?;
        Ok(Self { file, raw })
    }

    fn revalidate(&self, parent: &File, leaf: &CStr, max: u64) -> Result<()> {
        let now = Self::open(parent, leaf, max)?;
        same_inode(&self.file, &now.file)?;
        if self.raw != now.raw {
            bail!("immutable Linux evidence changed");
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Provider {
    pid: u32,
    birth: u64,
    pidfs_device: u64,
    pidfs_inode: u64,
}
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    name: String,
    generation: String,
    attempt: String,
    owner: String,
    disk: String,
    image_digest: String,
    spec_sha256: String,
}
impl Binding {
    fn binds(&self, k: &Key) -> bool {
        self.name == k.name
            && self.generation == k.generation
            && self.attempt == k.attempt
            && self.owner == k.owner
            && self.disk == k.disk
            && self.image_digest == k.image_digest
            && self
                .image_digest
                .strip_prefix("sha256:")
                .is_some_and(|s| hex(s, 64))
            && hex(&self.spec_sha256, 64)
    }
}
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct StorageIdentity {
    device: u64,
    inode: u64,
    mount: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    schema: String,
    binding: Binding,
    boot: String,
    cid: u32,
    provider: Provider,
    intent_sha256: String,
    marker_sha256: String,
    manifest_sha256: String,
    backing: StorageIdentity,
    jail: StorageIdentity,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchIntent {
    schema: String,
    binding: Binding,
    boot: String,
    cid: u32,
    ordinal: u32,
    shutdown_nonce: String,
    previous: Option<PreviousAttempt>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviousAttempt {
    attempt: String,
    commit_sha256: String,
    terminal_sha256: String,
    backing: StorageIdentity,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StopRecord {
    schema: String,
    name: String,
    generation: String,
    attempt: String,
    owner: String,
    disk: String,
    provider: Provider,
    launch_commit_sha256: String,
    flush: String,
    request_id: [u8; 16],
    guest_budget_ms: u32,
    stop_intent_sha256: Option<String>,
    guest_ack_sha256: Option<String>,
    child_wait_sha256: Option<String>,
    evidence: Option<String>,
}
impl StopRecord {
    fn binds(&self, k: &Key, c: &Commit, commit_sha: &str) -> bool {
        self.name == k.name
            && self.generation == k.generation
            && self.attempt == k.attempt
            && self.owner == k.owner
            && self.disk == k.disk
            && self.provider == c.provider
            && self.launch_commit_sha256 == commit_sha
            && self.request_id.iter().any(|b| *b != 0)
            && self.guest_budget_ms == 8000
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildWaitRecord {
    schema: String,
    name: String,
    generation: String,
    attempt: String,
    owner: String,
    disk: String,
    boot: String,
    launch_commit_sha256: String,
    provider: Provider,
    wait: WaitExit,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitExit {
    kind: String,
    status: u32,
}

fn read_lock(root: &File) -> Result<(File, File)> {
    let engine = directory(root, ENGINE)?.context("missing private engine root")?;
    let locks = directory(&engine, c"locks")?.context("missing immutable engine lock records")?;
    Ok((engine, locks))
}

#[derive(Debug)]
struct Terminal {
    engine: File,
    locks: File,
    records: Vec<(CString, Record)>,
    sha: String,
    pid: u32,
}

impl Terminal {
    fn open(root: &File, k: &Key) -> Result<Self> {
        let (engine, locks) = read_lock(root)?;
        let leaves = [
            "firecracker-intent.json",
            "firecracker-commit.json",
            "firecracker-stop-intent.json",
            "firecracker-terminal.json",
            "firecracker-child-wait.json",
            "firecracker-qualified-terminal.json",
        ];
        let records = leaves
            .iter()
            .map(|suffix| {
                let leaf = CString::new(format!("{}.{}.{}", k.name, k.attempt, suffix))?;
                let r = Record::open(&locks, &leaf, LIMIT)?;
                Ok((leaf, r))
            })
            .collect::<Result<Vec<_>>>()?;
        check_terminal(k, &records)?;
        let sha = hash(&records[5].1.raw);
        let commit: Commit = serde_json::from_slice(&records[1].1.raw)?;
        let pid = commit.provider.pid;
        let terminal = Self {
            engine,
            locks,
            records,
            sha,
            pid,
        };
        terminal.revalidate(root, k)?;
        Ok(terminal)
    }
    fn revalidate(&self, root: &File, k: &Key) -> Result<()> {
        let (engine, locks) = read_lock(root)?;
        same_inode(&self.engine, &engine)?;
        same_inode(&self.locks, &locks)?;
        for (leaf, record) in &self.records {
            record.revalidate(&self.locks, leaf, LIMIT)?;
        }
        check_terminal(k, &self.records)
    }
}

pub(in crate::backends::micro) fn ack_hash(
    k: &Key,
    nonce: &str,
    request: [u8; 16],
) -> Result<String> {
    let id = |s: &str| -> Result<[u8; 16]> {
        if !hex(s, 32) {
            bail!("invalid shutdown attempt/nonce");
        }
        Ok(u128::from_str_radix(s, 16)?.to_be_bytes())
    };
    let mut bytes = vec![b'Q', 1];
    bytes.extend(id(&k.attempt)?);
    bytes.extend(id(nonce)?);
    bytes.extend(request);
    Ok(hash(&bytes))
}

fn check_launch(
    k: &Key,
    launch: &LaunchIntent,
    commit: &Commit,
    intent_bytes: &[u8],
) -> Result<()> {
    if launch.schema != "veltile.dev/firecracker-launch-intent/v1"
        || !launch.binding.binds(k)
        || launch.ordinal > 31
        || (launch.ordinal == 0) != launch.previous.is_none()
        || (launch.ordinal == 0 && k.disk != k.attempt)
        || launch.binding != commit.binding
        || commit.schema != "veltile.dev/firecracker-launch-commit/v1"
        || !commit.binding.binds(k)
        || launch.boot != commit.boot
        || launch.cid != commit.cid
        || commit.cid < 3
        || commit.provider.pid < 2
        || commit.provider.birth == 0
        || commit.provider.pidfs_inode == 0
        || commit.intent_sha256 != hash(intent_bytes)
        || !hex(&commit.marker_sha256, 64)
        || !hex(&commit.manifest_sha256, 64)
        || commit.backing.inode == 0
        || commit.backing.mount == 0
        || commit.jail.inode == 0
        || commit.jail.mount == 0
        || !hex(&launch.shutdown_nonce, 32)
    {
        bail!("exact Linux launch identity is unverified");
    }
    Ok(())
}

fn check_terminal(k: &Key, records: &[(CString, Record)]) -> Result<()> {
    let raw = |i: usize| records[i].1.raw.as_slice();
    let launch: LaunchIntent = serde_json::from_slice(raw(0))?;
    let commit: Commit = serde_json::from_slice(raw(1))?;
    let intent: StopRecord = serde_json::from_slice(raw(2))?;
    let observation: StopRecord = serde_json::from_slice(raw(3))?;
    let wait: ChildWaitRecord = serde_json::from_slice(raw(4))?;
    let terminal: StopRecord = serde_json::from_slice(raw(5))?;
    let commit_sha = hash(raw(1));
    check_launch(k, &launch, &commit, raw(0))?;
    if !intent.binds(k, &commit, &commit_sha)
        || intent.schema != "veltile.dev/firecracker-stop-intent/v2"
        || intent.flush != "requested"
        || intent.child_wait_sha256.is_some()
        || intent.stop_intent_sha256.is_some()
        || intent.guest_ack_sha256.is_some()
        || intent.evidence.is_some()
    {
        bail!("Stop intent identity unverified");
    }
    let ack = ack_hash(k, &launch.shutdown_nonce, intent.request_id)?;
    let stop_digest = hash(raw(2));
    for record in [&observation, &terminal] {
        if !record.binds(k, &commit, &commit_sha)
            || record.flush != "confirmed"
            || record.request_id != intent.request_id
            || record.stop_intent_sha256.as_deref() != Some(stop_digest.as_str())
            || record.guest_ack_sha256.as_deref() != Some(ack.as_str())
        {
            bail!("qualified Stop ACK does not bind exact intent");
        }
    }
    if observation.schema != "veltile.dev/firecracker-terminal/v2"
        || observation.evidence.as_deref() != Some("guest-quiesce-sync-ack-plus-held-pidfd-exit")
        || observation.child_wait_sha256.is_some()
        || terminal.schema != "veltile.dev/firecracker-terminal/v3"
        || terminal.evidence.as_deref()
            != Some("guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero")
        || terminal.child_wait_sha256.as_deref() != Some(hash(raw(4)).as_str())
    {
        bail!("qualified terminal v3 is required");
    }
    validate_wait(&wait, k, &commit, &commit_sha)
}

fn validate_wait(wait: &ChildWaitRecord, k: &Key, commit: &Commit, commit_sha: &str) -> Result<()> {
    if wait.schema != "veltile.dev/firecracker-child-wait/v1"
        || wait.name != k.name
        || wait.owner != k.owner
        || wait.generation != k.generation
        || wait.attempt != k.attempt
        || wait.disk != k.disk
        || wait.boot != commit.boot
        || wait.provider != commit.provider
        || wait.launch_commit_sha256 != commit_sha
        || wait.wait.kind != "exited"
        || wait.wait.status != 0
    {
        bail!("real parent child-wait proof is missing or mismatched");
    }
    Ok(())
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct DiskIdentity {
    disk_id: String,
    digest: String,
}

fn owned_disk_record(slot: &File) -> Result<(File, DiskIdentity)> {
    let file = open_at(slot, c"disk.json", libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    let before = file.metadata()?;
    // SAFETY: geteuid reads the current effective credential.
    let uid = unsafe { libc::geteuid() };
    if !before.is_file()
        || before.uid() != uid
        || before.nlink() != 1
        || before.mode() & 0o7022 != 0
    {
        bail!("Linux disk identity custody is unverified");
    }
    no_acl(&file, c"system.posix_acl_access")?;
    let mut raw = Vec::new();
    (&file).take(4097).read_to_end(&mut raw)?;
    let after = file.metadata()?;
    if raw.is_empty()
        || raw.len() > 4096
        || raw.len() as u64 != before.len()
        || before.len() != after.len()
        || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
    {
        bail!("Linux disk identity changed or exceeded bounds");
    }
    let document = serde_json::from_slice(&raw)?;
    same_inode(
        &file,
        &open_at(slot, c"disk.json", libc::O_RDONLY | libc::O_NONBLOCK, 0)?,
    )?;
    Ok((file, document))
}

pub(in crate::backends::micro) fn mount_id(file: &File) -> Result<u64> {
    use std::os::fd::AsRawFd as _;
    let mut value = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // SAFETY: held descriptor, empty name, and writable statx output; no pathname traversal.
    let rc = unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            value.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful statx initialized the structure.
    let value = unsafe { value.assume_init() };
    if value.stx_mask & libc::STATX_MNT_ID == 0 || value.stx_mnt_id == 0 {
        bail!("Linux workspace mount identity is unverified");
    }
    Ok(value.stx_mnt_id)
}

/// The engine creates instance and attempt directories using the caller's
/// normal umask. They are not app-owned metadata; 0755 is valid under the
/// private engine root. Mutability, ownership and mount custody still hold.
fn validate_provider_directory(parent: &File, slot: &File, expected_uid: u32) -> Result<()> {
    let info = slot.metadata()?;
    if !info.is_dir()
        || info.uid() != expected_uid
        || info.mode() & 0o7022 != 0
        || mount_id(slot)? != mount_id(parent)?
    {
        bail!("Linux engine directory custody is unverified");
    }
    no_acl(slot, c"system.posix_acl_access")?;
    no_acl(slot, c"system.posix_acl_default")?;
    Ok(())
}

fn provider_directory(parent: &File, name: &CStr) -> Result<File> {
    let slot = open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    // SAFETY: geteuid reads the current effective credential.
    validate_provider_directory(parent, &slot, unsafe { libc::geteuid() })?;
    Ok(slot)
}

fn verify_disk(engine: &File, key: &Key, backing: &StorageIdentity) -> Result<()> {
    let name = CString::new(key.name.as_str())?;
    let slot = provider_directory(engine, &name).context("missing or unverified engine slot")?;
    let (record, identity) = owned_disk_record(&slot)?;
    if identity.disk_id != key.disk || identity.digest != key.image_digest {
        bail!("Linux workspace identity does not match the exact launch");
    }
    let leaf = CString::new(format!("workspace-{}-{}.ext4", key.name, key.generation))?;
    // A jailer may own the workspace and deny app read access. The proof
    // opens only a held metadata descriptor, never guest disk contents.
    let workspace = open_at(engine, &leaf, libc::O_PATH, 0)?;
    let data = workspace.metadata()?;
    if !data.is_file()
        || data.len() == 0
        || data.dev() != backing.device
        || data.ino() != backing.inode
        || mount_id(&workspace)? != backing.mount
    {
        bail!("Linux workspace inode does not match the launch commitment");
    }
    let (again, now) = owned_disk_record(&slot)?;
    same_inode(&record, &again)?;
    if now != identity {
        bail!("Linux disk identity changed");
    }
    same_inode(
        &slot,
        &provider_directory(engine, &name).context("engine slot disappeared")?,
    )?;
    same_inode(&workspace, &open_at(engine, &leaf, libc::O_PATH, 0)?)
}

fn refuse_retirement(root: &File, key: &Key) -> Result<()> {
    let (_, locks) = read_lock(root)?;
    let purge = CString::new(format!("{}.{}.firecracker-purge", key.name, key.generation))?;
    let marker = CString::new(format!("{}.purge-pending", key.name))?;
    if entry_exists(&locks, &purge)? || entry_exists(&locks, &marker)? {
        bail!("Linux provider retirement is pending; refusing launch evidence");
    }
    Ok(())
}

/// Prior stopped evidence may be read even after app attempt metadata has been
/// staged for a successor. The caller separately binds exact stopped status.
pub(in crate::backends::micro) fn terminal(cfg: &Config, key: &Key) -> Result<(String, u32)> {
    key.verify()?;
    let root = open_root(&cfg.state_dir)?.context("missing private project state")?;
    super::legacy_absent(&root, &CString::new(key.name.as_str())?)?;
    refuse_retirement(&root, key)?;
    let terminal = Terminal::open(&root, key)?;
    let commit: Commit = serde_json::from_slice(&terminal.records[1].1.raw)?;
    verify_disk(&terminal.engine, key, &commit.backing)?;
    terminal.revalidate(&root, key)?;
    refuse_retirement(&root, key)?;
    same_inode(
        &root,
        &open_root(&cfg.state_dir)?.context("project state disappeared")?,
    )?;
    Ok((terminal.sha, terminal.pid))
}

/// Exact current provider commitment and held workspace evidence are required
/// before app Ready; a same-name status or old PID is never enough.
pub(in crate::backends::micro) fn active(
    cfg: &Config,
    key: &Key,
    status_pid: u32,
    spec_sha: &str,
    predecessor: Option<(&str, &str)>,
) -> Result<()> {
    key.verify()?;
    let root = open_root(&cfg.state_dir)?.context("missing private project state")?;
    super::legacy_absent(&root, &CString::new(key.name.as_str())?)?;
    refuse_retirement(&root, key)?;
    let (engine, locks) = read_lock(&root)?;
    let intent_leaf = CString::new(format!(
        "{}.{}.firecracker-intent.json",
        key.name, key.attempt
    ))?;
    let commit_leaf = CString::new(format!(
        "{}.{}.firecracker-commit.json",
        key.name, key.attempt
    ))?;
    let intent = Record::open(&locks, &intent_leaf, LIMIT)?;
    let committed = Record::open(&locks, &commit_leaf, LIMIT)?;
    let launch: LaunchIntent = serde_json::from_slice(&intent.raw)?;
    let commit: Commit = serde_json::from_slice(&committed.raw)?;
    check_launch(key, &launch, &commit, &intent.raw)?;
    check_predecessor(&root, key, &launch, &commit, predecessor)?;
    if status_pid != commit.provider.pid || commit.binding.spec_sha256 != spec_sha {
        bail!("Linux Ready observation is not the committed launch process/spec");
    }
    require_no_stop(&locks, key)?;
    verify_disk(&engine, key, &commit.backing)?;
    intent.revalidate(&locks, &intent_leaf, LIMIT)?;
    committed.revalidate(&locks, &commit_leaf, LIMIT)?;
    require_no_stop(&locks, key)?;
    let (now_engine, now_locks) = read_lock(&root)?;
    same_inode(&engine, &now_engine)?;
    same_inode(&locks, &now_locks)?;
    refuse_retirement(&root, key)?;
    same_inode(
        &root,
        &open_root(&cfg.state_dir)?.context("project state disappeared")?,
    )
}

fn check_predecessor(
    root: &File,
    key: &Key,
    launch: &LaunchIntent,
    commit: &Commit,
    predecessor: Option<(&str, &str)>,
) -> Result<()> {
    match (predecessor, launch.previous.as_ref()) {
        (None, None) if launch.ordinal == 0 => {}
        (Some((attempt, digest)), Some(previous))
            if attempt != key.attempt
                && hex(attempt, 32)
                && hex(digest, 64)
                && previous.attempt == attempt
                && previous.terminal_sha256 == digest
                && hex(&previous.commit_sha256, 64) =>
        {
            let mut prior = key.clone();
            prior.attempt = attempt.into();
            let retained = Terminal::open(root, &prior)?;
            let prior_commit: Commit = serde_json::from_slice(&retained.records[1].1.raw)?;
            let prior_launch: LaunchIntent = serde_json::from_slice(&retained.records[0].1.raw)?;
            if prior_launch.ordinal.checked_add(1) != Some(launch.ordinal)
                || prior_launch.boot != launch.boot
                || retained.sha != digest
                || previous.commit_sha256 != hash(&retained.records[1].1.raw)
                || previous.backing != prior_commit.backing
                || previous.backing != commit.backing
            {
                bail!("Linux retained prior launch/terminal/backing changed before Ready");
            }
            retained.revalidate(root, &prior)?;
        }
        _ => bail!("Linux launch predecessor is not the exact recorded qualified terminal"),
    }
    Ok(())
}

fn require_no_stop(locks: &File, key: &Key) -> Result<()> {
    for suffix in [
        "firecracker-stop-intent.json",
        "firecracker-terminal.json",
        "firecracker-child-wait.json",
        "firecracker-qualified-terminal.json",
    ] {
        let leaf = CString::new(format!("{}.{}.{}", key.name, key.attempt, suffix))?;
        if entry_exists(locks, &leaf)? {
            bail!("Linux launch already has Stop evidence; refusing Ready");
        }
    }
    Ok(())
}

/// A Create must not adopt a previous engine directory, workspace, or
/// lifecycle record. Only the engine itself can authorize retired reuse.
pub(in crate::backends::micro) fn fresh(cfg: &Config, key: &Key) -> Result<()> {
    key.verify()?;
    if key.disk != key.attempt {
        bail!("Linux Create requires disk equal to its exact attempt");
    }
    let Some(root) = open_root(&cfg.state_dir)? else {
        return Ok(());
    };
    let name = CString::new(key.name.as_str())?;
    if !super::runtime_slot_vacant(&root, &name)? {
        bail!("Linux Create engine slot is occupied");
    }
    if let Some(engine) = directory(&root, ENGINE)? {
        check_fresh_engine(&engine, key)?;
        same_inode(
            &engine,
            &directory(&root, ENGINE)?.context("engine root disappeared")?,
        )?;
        check_fresh_engine(&engine, key)?;
    }
    same_inode(
        &root,
        &open_root(&cfg.state_dir)?.context("project state disappeared")?,
    )
}

fn check_fresh_engine(engine: &File, key: &Key) -> Result<()> {
    refuse_legacy_history(engine, &key.name)?;
    // Reject any workspace for this exact machine, including a foreign generation.
    let root_path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(engine));
    same_inode(engine, &File::open(&root_path)?)?;
    for entry in std::fs::read_dir(root_path)? {
        let name = entry?.file_name();
        let name = name.to_str().context("non-UTF8 engine entry")?;
        if let Some((machine, _)) = name
            .strip_prefix("workspace-")
            .and_then(|n| n.strip_suffix(".ext4"))
            .and_then(|n| n.rsplit_once('-'))
            && machine == key.name
        {
            bail!("retained Linux workspace prevents Create");
        }
    }
    if let Some(locks) = directory(engine, c"locks")? {
        let path = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&locks));
        same_inode(&locks, &File::open(&path)?)?;
        for entry in std::fs::read_dir(path)? {
            let name = entry?.file_name();
            if own_history_leaf(
                &key.name,
                name.to_str().context("non-UTF8 engine lock entry")?,
            ) {
                bail!("retained or ambiguous Linux launch history prevents Create");
            }
        }
        same_inode(
            &locks,
            &directory(engine, c"locks")?.context("engine locks disappeared")?,
        )?;
    }
    Ok(())
}

fn refuse_legacy_history(engine: &File, name: &str) -> Result<()> {
    let exact = CString::new(name)?;
    let flat = CString::new(format!("{name}.json"))?;
    for namespace in [c"receipts", c"terminals", c"vz-stop", c"reservations"] {
        if let Some(held) = directory(engine, namespace)? {
            if entry_exists(&held, &exact)? || entry_exists(&held, &flat)? {
                bail!("retained Linux legacy history prevents Create");
            }
            same_inode(
                &held,
                &directory(engine, namespace)?.context("history namespace disappeared")?,
            )?;
        }
    }
    Ok(())
}

fn own_history_leaf(machine: &str, leaf: &str) -> bool {
    if leaf == machine {
        return true;
    }
    let Some(rest) = leaf.strip_prefix(&format!("{machine}.")) else {
        return false;
    };
    if matches!(rest, "lifecycle" | "purge-pending") || !rest.contains('.') {
        return true;
    }
    for suffix in [
        ".firecracker-intent.json",
        ".firecracker-commit.json",
        ".firecracker-stop-intent.json",
        ".firecracker-terminal.json",
        ".firecracker-child-wait.json",
        ".firecracker-qualified-terminal.json",
        ".firecracker-purge",
        ".firecracker-generation.json",
        ".firecracker-cid-release.json",
    ] {
        if let Some(operand) = rest.strip_suffix(suffix) {
            // Recognized artifact with no embedded dot belongs to this name,
            // even if malformed. An embedded dot belongs to a sibling name.
            return !operand.contains('.');
        }
    }
    // Do not silently accept unknown artifacts attached to an exact ID.
    rest.split_once('.')
        .is_some_and(|(operand, _)| hex(operand, 32))
}

#[cfg(test)]
pub(in crate::backends::micro) mod durable_admission;
#[cfg(test)]
pub(in crate::backends::micro) mod project_stop_row;

#[cfg(test)]
mod retirement;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use serde_json::{Value, json};
    use std::fs::{self, OpenOptions};
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::path::Path;

    fn private_dir(path: &Path) -> Result<()> {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    fn private_file(path: &Path, raw: &[u8]) -> Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(raw)?;
        Ok(())
    }

    fn fixture() -> (TempDir, Config, Key) {
        let tmp = TempDir::new(&std::env::temp_dir(), "micro-launch-proof");
        let cfg = Config {
            tart_bin: String::new(),
            micro_bin: String::new(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: crate::backends::BackendKind::Micro,
            locale: crate::i18n::Locale::default(),
            default_cpu: "1".into(),
            default_memory_mb: "512".into(),
            state_dir: tmp.join("state"),
        };
        let key = Key {
            name: "worker".into(),
            owner: format!("p{}", "a".repeat(64)),
            generation: "b".repeat(32),
            attempt: "c".repeat(32),
            disk: "c".repeat(32),
            image_digest: format!("sha256:{}", "d".repeat(64)),
        };
        (tmp, cfg, key)
    }

    fn write_record(locks: &Path, key: &Key, suffix: &str, value: &Value) -> Result<String> {
        let raw = serde_json::to_vec(value)?;
        private_file(
            &locks.join(format!("{}.{}.{}", key.name, key.attempt, suffix)),
            &raw,
        )?;
        Ok(hash(&raw))
    }

    struct LaunchFixture {
        locks: std::path::PathBuf,
        spec: String,
        boot: &'static str,
        nonce: String,
        provider: Value,
        commit_sha: String,
        backing: Value,
    }

    fn publish_launch(cfg: &Config, key: &Key) -> Result<LaunchFixture> {
        assert!(fresh(cfg, key).is_ok());
        let engine = cfg.state_dir.join("micro");
        let locks = engine.join("locks");
        let slot = engine.join(&key.name);
        for path in [&cfg.state_dir, &engine, &locks, &slot] {
            private_dir(path)?;
        }
        // Real engine slot and attempt directories follow umask 022.
        fs::set_permissions(&slot, fs::Permissions::from_mode(0o755))?;
        let attempts = slot.join("attempts");
        private_dir(&attempts)?;
        fs::set_permissions(&attempts, fs::Permissions::from_mode(0o755))?;
        assert!(fresh(cfg, key).is_err());
        let spec = "d".repeat(64);
        let binding = json!({"name":key.name,"owner":key.owner,"generation":key.generation,
            "attempt":key.attempt,"disk":key.disk,"image_digest":key.image_digest,"spec_sha256":spec});
        let boot = "11111111-1111-1111-1111-111111111111";
        let nonce = "e".repeat(32);
        let launch_sha = write_record(
            &locks,
            key,
            "firecracker-intent.json",
            &json!({
                "schema":"veltile.dev/firecracker-launch-intent/v1","binding":binding,"boot":boot,
                "cid":3,"ordinal":0,"shutdown_nonce":nonce,"previous":null
            }),
        )?;
        assert!(active(cfg, key, 42, &spec, None).is_err());
        let backing = fixture_workspace(&engine, &slot, key)?;
        let provider = json!({"pid":42,"birth":17,"pidfs_device":11,"pidfs_inode":12});
        let commit_sha = write_record(
            &locks,
            key,
            "firecracker-commit.json",
            &json!({
                "schema":"veltile.dev/firecracker-launch-commit/v1","binding":binding,"boot":boot,
                "cid":3,"provider":provider,"intent_sha256":launch_sha,
                "marker_sha256":"f".repeat(64),"manifest_sha256":"1".repeat(64),"backing":backing,"jail":backing
            }),
        )?;
        Ok(LaunchFixture {
            locks,
            spec,
            boot,
            nonce,
            provider,
            commit_sha,
            backing,
        })
    }

    fn fixture_workspace(engine: &Path, slot: &Path, key: &Key) -> Result<Value> {
        let workspace_path = engine.join(format!("workspace-{}-{}.ext4", key.name, key.generation));
        private_file(&workspace_path, b"workspace")?;
        // Nonroot CI must prove it need not read jail-owned disk bytes.
        fs::set_permissions(&workspace_path, fs::Permissions::from_mode(0o000))?;
        // SAFETY: geteuid reads current credentials only.
        if unsafe { libc::geteuid() } != 0 {
            assert!(File::open(&workspace_path).is_err());
        }
        let held_engine = File::open(engine)?;
        let leaf = CString::new(
            workspace_path
                .file_name()
                .context("missing fixture workspace name")?
                .as_encoded_bytes(),
        )?;
        let workspace = open_at(&held_engine, &leaf, libc::O_PATH, 0)?;
        let meta = workspace.metadata()?;
        private_file(
            &slot.join("disk.json"),
            &serde_json::to_vec(&json!({"disk_id":key.disk,"digest":key.image_digest}))?,
        )?;
        Ok(json!({"device":meta.dev(),"inode":meta.ino(),"mount":mount_id(&workspace)?}))
    }

    fn assert_active_refusals(cfg: &Config, key: &Key, spec: &str) -> Result<()> {
        active(cfg, key, 42, spec, None)?;
        assert!(active(cfg, key, 43, spec, None).is_err());
        assert!(active(cfg, key, 42, &"f".repeat(64), None).is_err());
        let mut foreign = key.clone();
        foreign.owner = format!("p{}", "f".repeat(64));
        assert!(active(cfg, &foreign, 42, spec, None).is_err());
        let mut foreign = key.clone();
        foreign.disk = "f".repeat(32);
        assert!(active(cfg, &foreign, 42, spec, None).is_err());
        Ok(())
    }

    fn publish_qualified_stop(cfg: &Config, key: &Key, fixture: &LaunchFixture) -> Result<String> {
        let LaunchFixture {
            locks,
            spec,
            boot,
            nonce,
            provider,
            commit_sha,
            ..
        } = fixture;
        let request_id = [1_u8; 16];
        let mut stop = json!({"schema":"veltile.dev/firecracker-stop-intent/v2","name":key.name,
            "owner":key.owner,"generation":key.generation,"attempt":key.attempt,"disk":key.disk,
            "provider":provider,"launch_commit_sha256":commit_sha,"flush":"requested","request_id":request_id,
            "guest_budget_ms":8000,"stop_intent_sha256":null,"guest_ack_sha256":null,"child_wait_sha256":null,"evidence":null});
        let stop_sha = write_record(locks, key, "firecracker-stop-intent.json", &stop)?;
        assert!(active(cfg, key, 42, spec, None).is_err());
        assert!(terminal(cfg, key).is_err());
        stop["schema"] = json!("veltile.dev/firecracker-terminal/v2");
        stop["flush"] = json!("confirmed");
        stop["stop_intent_sha256"] = json!(stop_sha);
        stop["guest_ack_sha256"] = json!(ack_hash(key, nonce, request_id)?);
        stop["evidence"] = json!("guest-quiesce-sync-ack-plus-held-pidfd-exit");
        write_record(locks, key, "firecracker-terminal.json", &stop)?;
        let wait_sha = write_record(
            locks,
            key,
            "firecracker-child-wait.json",
            &json!({
                "schema":"veltile.dev/firecracker-child-wait/v1","name":key.name,"owner":key.owner,
                "generation":key.generation,"attempt":key.attempt,"disk":key.disk,"boot":boot,
                "launch_commit_sha256":commit_sha,"provider":provider,"wait":{"kind":"exited","status":0}
            }),
        )?;
        assert!(terminal(cfg, key).is_err());
        stop["schema"] = json!("veltile.dev/firecracker-terminal/v3");
        stop["evidence"] = json!("guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero");
        stop["child_wait_sha256"] = json!(wait_sha);
        let terminal_sha = write_record(locks, key, "firecracker-qualified-terminal.json", &stop)?;
        assert_eq!(terminal(cfg, key)?, (terminal_sha.clone(), 42));
        Ok(terminal_sha)
    }

    fn assert_corrupt_wait_refused(cfg: &Config, key: &Key, locks: &Path) -> Result<()> {
        let wrong = locks.join(format!(
            "{}.{}.firecracker-child-wait.json",
            key.name, key.attempt
        ));
        fs::write(wrong, b"{}")?;
        assert!(terminal(cfg, key).is_err());
        Ok(())
    }

    #[test]
    fn exact_held_launch_refuses_other_owner_disk_process_partial_commit_and_stop() -> Result<()> {
        let (_tmp, cfg, key) = fixture();
        let launch = publish_launch(&cfg, &key)?;
        assert_active_refusals(&cfg, &key, &launch.spec)?;
        publish_qualified_stop(&cfg, &key, &launch)?;
        assert_corrupt_wait_refused(&cfg, &key, &launch.locks)
    }

    #[test]
    fn provider_directory_accepts_owned_0755_and_refuses_mutable_foreign_or_linked() {
        let (_tmp, cfg, key) = fixture();
        let launch = publish_launch(&cfg, &key).unwrap();
        let engine_path = cfg.state_dir.join("micro");
        let engine = File::open(&engine_path).unwrap();
        let leaf = CString::new(key.name.as_str()).unwrap();
        let slot_path = engine_path.join(&key.name);
        let slot = provider_directory(&engine, &leaf).unwrap();
        // SAFETY: geteuid reads current credentials only. A different
        // expected owner is a deterministic nonroot foreign-owner fixture.
        let foreign_uid = unsafe { libc::geteuid() } ^ 1;
        assert!(validate_provider_directory(&engine, &slot, foreign_uid).is_err());
        let attempts = provider_directory(&slot, c"attempts").unwrap();
        assert_eq!(attempts.metadata().unwrap().mode() & 0o777, 0o755);
        active(&cfg, &key, 42, &launch.spec, None).unwrap();
        for mode in [0o775, 0o1755, 0o2755, 0o4755] {
            fs::set_permissions(&slot_path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(fs::metadata(&slot_path).unwrap().mode() & 0o7777, mode);
            assert!(provider_directory(&engine, &leaf).is_err(), "{mode:o}");
            assert!(active(&cfg, &key, 42, &launch.spec, None).is_err());
        }
        fs::set_permissions(&slot_path, fs::Permissions::from_mode(0o755)).unwrap();
        let displaced = engine_path.join("displaced");
        fs::rename(&slot_path, &displaced).unwrap();
        std::os::unix::fs::symlink(&displaced, &slot_path).unwrap();
        assert!(provider_directory(&engine, &leaf).is_err());
        assert!(active(&cfg, &key, 42, &launch.spec, None).is_err());
        fs::remove_file(&slot_path).unwrap();
        fs::rename(displaced, slot_path).unwrap();
        active(&cfg, &key, 42, &launch.spec, None).unwrap();
    }
    fn publish_successor(
        prior: &Key,
        launch: &LaunchFixture,
        terminal_sha: &str,
        mutate: impl FnOnce(&mut Value),
    ) -> Result<Key> {
        let mut next = prior.clone();
        next.attempt = "1".repeat(32);
        let binding = json!({"name":next.name,"owner":next.owner,"generation":next.generation,
            "attempt":next.attempt,"disk":next.disk,"image_digest":next.image_digest,
            "spec_sha256":launch.spec});
        let mut intent = json!({
            "schema":"veltile.dev/firecracker-launch-intent/v1","binding":binding,
            "boot":launch.boot,"cid":4,"ordinal":1,"shutdown_nonce":"2".repeat(32),
            "previous":{"attempt":prior.attempt,"commit_sha256":launch.commit_sha,
                "terminal_sha256":terminal_sha,"backing":launch.backing}
        });
        mutate(&mut intent);
        let intent_sha = write_record(&launch.locks, &next, "firecracker-intent.json", &intent)?;
        write_record(
            &launch.locks,
            &next,
            "firecracker-commit.json",
            &json!({
                "schema":"veltile.dev/firecracker-launch-commit/v1","binding":binding,
                "boot":intent["boot"],"cid":4,"provider":{"pid":43,"birth":19,"pidfs_device":11,"pidfs_inode":13},
                "intent_sha256":intent_sha,"marker_sha256":"a".repeat(64),"manifest_sha256":"b".repeat(64),
                "backing":launch.backing,"jail":launch.backing
            }),
        )?;
        Ok(next)
    }

    #[test]
    fn resume_requires_exact_prior_terminal_commit_disk_and_sequential_same_boot_attempt()
    -> Result<()> {
        for case in [
            "valid", "commit", "terminal", "backing", "attempt", "ordinal", "boot",
        ] {
            let (_tmp, cfg, prior) = fixture();
            let first = publish_launch(&cfg, &prior)?;
            let terminal_sha = publish_qualified_stop(&cfg, &prior, &first)?;
            let next = publish_successor(&prior, &first, &terminal_sha, |intent| match case {
                "commit" => intent["previous"]["commit_sha256"] = json!("6".repeat(64)),
                "terminal" => intent["previous"]["terminal_sha256"] = json!("6".repeat(64)),
                "backing" => intent["previous"]["backing"]["inode"] = json!(0),
                "attempt" => intent["previous"]["attempt"] = json!("7".repeat(32)),
                "ordinal" => intent["ordinal"] = json!(2),
                "boot" => intent["boot"] = json!("22222222-2222-2222-2222-222222222222"),
                _ => {}
            })?;
            assert_ne!(next.attempt, prior.attempt);
            assert_eq!(next.disk, prior.disk);
            let proof = active(
                &cfg,
                &next,
                43,
                &first.spec,
                Some((&prior.attempt, &terminal_sha)),
            );
            assert_eq!(proof.is_ok(), case == "valid", "{case}: {proof:?}");
            assert!(
                active(
                    &cfg,
                    &next,
                    43,
                    &first.spec,
                    Some((&next.attempt, &terminal_sha))
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn managed_names_and_exact_sibling_history_are_fail_closed_without_effects() -> Result<()> {
        let (_tmp, cfg, mut key) = fixture();
        for refused in [
            "locks",
            "receipts",
            "images",
            "reservations",
            "terminals",
            "vz-stop",
            "firecracker",
            "vmicro.log",
            "workspace-test",
            &"x".repeat(41),
        ] {
            key.name = refused.into();
            assert!(key.verify().is_err(), "{refused}");
            assert!(fresh(&cfg, &key).is_err());
            assert!(!cfg.state_dir.exists());
        }
        key.name = "db".into();
        let engine = cfg.state_dir.join("micro");
        let locks = engine.join("locks");
        for path in [&cfg.state_dir, &engine, &locks] {
            private_dir(path)?;
        }
        let sibling = "db.replica";
        private_file(
            &locks.join(format!("{sibling}.{}.firecracker-intent.json", key.attempt)),
            b"retained sibling",
        )?;
        private_file(&locks.join(format!("{sibling}.lifecycle")), b"sibling lock")?;
        private_file(
            &engine.join(format!("workspace-db-replica-{}.ext4", key.generation)),
            b"sibling workspace",
        )?;
        assert!(fresh(&cfg, &key).is_ok());
        private_file(&locks.join("db"), b"ambiguous exact lock leaf")?;
        assert!(fresh(&cfg, &key).is_err());
        assert!(!engine.join("db").exists());
        fs::remove_file(locks.join("db"))?;
        assert!(fresh(&cfg, &key).is_ok());
        let terminals = engine.join("terminals");
        private_dir(&terminals)?;
        private_file(&terminals.join("db.json"), b"exact legacy terminal")?;
        assert!(fresh(&cfg, &key).is_err());
        fs::remove_file(terminals.join("db.json"))?;
        assert!(fresh(&cfg, &key).is_ok());
        private_file(
            &locks.join("db.bad.firecracker-intent.json"),
            b"malformed exact history",
        )?;
        assert!(fresh(&cfg, &key).is_err());
        assert!(!engine.join("db").exists());
        Ok(())
    }
    #[test]
    fn checked_stop_snapshot_requires_exact_held_v3_and_launch_specification() -> Result<()> {
        let (_tmp, cfg, key) = fixture();
        let launch = publish_launch(&cfg, &key)?;
        assert!(
            stop_snapshot::terminal_snapshot(&cfg, &key, &launch.spec, None, launch.boot).is_err()
        );
        let sha = publish_qualified_stop(&cfg, &key, &launch)?;
        let snapshot =
            stop_snapshot::terminal_snapshot(&cfg, &key, &launch.spec, None, launch.boot)?;
        assert_eq!(snapshot.sha, sha);
        assert_eq!(hash(&snapshot.raw), sha);
        assert_eq!(snapshot.pid, 42);
        assert!(
            stop_snapshot::terminal_snapshot(&cfg, &key, &"f".repeat(64), None, launch.boot)
                .is_err()
        );
        assert!(
            stop_snapshot::terminal_snapshot(
                &cfg,
                &key,
                &launch.spec,
                None,
                "22222222-2222-2222-2222-222222222222"
            )
            .is_err()
        );
        let mut tamper: Value = serde_json::from_slice(&snapshot.raw)?;
        tamper["guest_ack_sha256"] = json!("f".repeat(64));
        let path = launch.locks.join(format!(
            "{}.{}.firecracker-qualified-terminal.json",
            key.name, key.attempt
        ));
        fs::write(path, serde_json::to_vec(&tamper)?)?;
        assert!(
            stop_snapshot::terminal_snapshot(&cfg, &key, &launch.spec, None, launch.boot).is_err()
        );
        Ok(())
    }
    #[test]
    fn checked_stop_replaced_same_tuple_spec_boot_commit_is_not_admitted() -> Result<()> {
        let (_tmp, cfg, key) = fixture();
        let mut launch = publish_launch(&cfg, &key)?;
        let admitted_commit = launch.commit_sha.clone();
        let path = launch.locks.join(format!(
            "{}.{}.firecracker-commit.json",
            key.name, key.attempt
        ));
        let mut replacement: Value = serde_json::from_slice(&fs::read(&path)?)?;
        replacement["marker_sha256"] = json!("9".repeat(64));
        let raw = serde_json::to_vec(&replacement)?;
        fs::write(path, &raw)?;
        launch.commit_sha = hash(&raw);
        // A fully internally valid successor receipt for the same app tuple,
        // specification, boot and PID cannot substitute for the admitted commit.
        publish_qualified_stop(&cfg, &key, &launch)?;
        let snapshot =
            stop_snapshot::terminal_snapshot(&cfg, &key, &launch.spec, None, launch.boot)?;
        assert_eq!(snapshot.commit_sha, launch.commit_sha);
        assert_ne!(snapshot.commit_sha, admitted_commit);
        assert!(stop_snapshot::check_admitted_terminal(&snapshot, 42, &admitted_commit).is_err());
        assert!(stop_snapshot::check_admitted_terminal(&snapshot, 43, &launch.commit_sha).is_err());
        stop_snapshot::check_admitted_terminal(&snapshot, 42, &launch.commit_sha)
    }
}
