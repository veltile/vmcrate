//! Linux app retirement is separate from engine-owned Purge. A completed
//! engine transaction is required before the held app marker is archived.

use super::{
    APP, ENGINE, MARKER, PENDING, Slot, directory, entry_exists, legacy_absent, make_directory,
    marker, open_root, same_inode,
};
use crate::config::Config;
use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;

mod evidence;

const ARCHIVED: &CStr = c"micro-meta-retired";
const ATTESTATION: &CStr = c"retirement.json";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Key {
    pub(crate) name: String,
    pub(crate) owner: String,
    pub(crate) generation: String,
    pub(crate) attempt: String,
    pub(crate) disk: String,
    pub(crate) image_digest: String,
}

impl Key {
    fn verify(&self) -> Result<()> {
        crate::security::check_vm_name(&self.name)?;
        if !self.owner.strip_prefix('p').is_some_and(|id| hex(id, 64))
            || !self
                .image_digest
                .strip_prefix("sha256:")
                .is_some_and(|id| hex(id, 64))
            || ![&self.generation, &self.attempt, &self.disk]
                .iter()
                .all(|id| hex(id, 32))
        {
            bail!("retirement requires exact owner, generation, attempt and disk");
        }
        Ok(())
    }

    fn archive_leaf(&self) -> Result<CString> {
        Ok(CString::new(format!(
            "{}.{}.{}",
            self.name, self.generation, self.attempt
        ))?)
    }
    fn engine_leaf(&self) -> Result<CString> {
        Ok(CString::new(format!(
            "{}.{}.firecracker-purge",
            self.name, self.generation
        ))?)
    }
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value.bytes().any(|b| b != b'0')
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Snapshot {
    marker_sha: String,
    marker_identity: evidence::Identity,
    directory_identity: evidence::Identity,
    terminal_sha: String,
    archive: bool,
    completion_sha: Option<String>,
    pending_plan_sha: Option<String>,
}

#[derive(Debug)]
struct Record {
    file: File,
    raw: Vec<u8>,
}

impl Record {
    fn open(parent: &File, leaf: &CStr, max: u64) -> Result<Self> {
        let file = marker(parent, leaf)?;
        let meta = file.metadata()?;
        let mut raw = Vec::new();
        (&file).take(max + 1).read_to_end(&mut raw)?;
        let after = file.metadata()?;
        if raw.is_empty()
            || raw.len() as u64 > max
            || raw.len() as u64 != meta.len()
            || meta.len() != after.len()
            || (meta.ctime(), meta.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
        {
            bail!("immutable retirement record changed or exceeded bounds");
        }
        same_inode(&file, &marker(parent, leaf)?)?;
        Ok(Self { file, raw })
    }
    fn identity(&self) -> Result<(u64, u64)> {
        let m = self.file.metadata()?;
        Ok((m.dev(), m.ino()))
    }
    fn revalidate(&self, parent: &File, leaf: &CStr, max: u64) -> Result<()> {
        let now = Self::open(parent, leaf, max)?;
        same_inode(&self.file, &now.file)?;
        if self.raw != now.raw {
            bail!("retirement record changed");
        }
        Ok(())
    }
}

fn children(dir: &File) -> Result<Vec<String>> {
    let path = format!("/proc/self/fd/{}", dir.as_raw_fd());
    same_inode(dir, &File::open(&path)?)?;
    let mut names = std::fs::read_dir(path)?
        .map(|item| {
            item?
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF8 retirement leaf"))
        })
        .collect::<Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}

fn exact_metadata(key: &Key, bytes: &[u8]) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Delegation {
        owner_run_id: String,
        generation: String,
        cmd: Vec<String>,
    }
    let text = std::str::from_utf8(bytes)?;
    let fields = crate::state::parse_conf(text);
    if super::super::conf_text(&fields) != text
        || fields.get("OWNER_RUN_ID") != Some(&key.owner)
        || fields.get("ATTEMPT_ID") != Some(&key.attempt)
        || fields.get("EXPECTED_DISK_ID") != Some(&key.disk)
        || fields.get("IMAGE_DIGEST") != Some(&key.image_digest)
    {
        bail!("foreign or noncanonical app retirement marker");
    }
    let d: Delegation =
        serde_json::from_str(fields.get("DELEGATION").context("missing app delegation")?)?;
    let exact_owner = d.owner_run_id == key.owner;
    if !exact_owner || d.generation != key.generation || d.cmd.len() > 256 {
        bail!("app retirement delegation disagrees");
    }
    Ok(())
}

#[derive(Debug)]
struct Local<'a> {
    cfg: &'a Config,
    key: &'a Key,
    root: File,
    parent: File,
    directory: File,
    marker: Record,
    archive: bool,
    terminal: evidence::Terminal,
}

impl<'a> Local<'a> {
    fn open(cfg: &'a Config, key: &'a Key, recover: bool) -> Result<Self> {
        key.verify()?;
        let root = open_root(&cfg.state_dir)?.context("missing exact project state")?;
        let name = CString::new(key.name.as_str())?;
        legacy_absent(&root, &name)?;
        let active_parent = directory(&root, APP)?;
        let retired_parent = directory(&root, ARCHIVED)?;
        let active = active_parent
            .as_ref()
            .map(|p| directory(p, &name))
            .transpose()?
            .flatten();
        let leaf = key.archive_leaf()?;
        let retired = retired_parent
            .as_ref()
            .map(|p| directory(p, &leaf))
            .transpose()?
            .flatten();
        let (parent, dir, archive) = match (active, retired) {
            (Some(dir), None) => (
                active_parent.context("app marker parent vanished")?,
                dir,
                false,
            ),
            (None, Some(dir)) if recover => (
                retired_parent.context("archive parent vanished")?,
                dir,
                true,
            ),
            _ => bail!("retirement marker location is ambiguous; preserving both namespaces"),
        };
        let marker = Record::open(&dir, MARKER, super::MAX_BYTES)?;
        exact_metadata(key, &marker.raw)?;
        let terminal = evidence::Terminal::open(&root, key)?;
        let local = Self {
            cfg,
            key,
            root,
            parent,
            directory: dir,
            marker,
            archive,
            terminal,
        };
        local.revalidate()?;
        Ok(local)
    }

    fn revalidate(&self) -> Result<()> {
        same_inode(
            &self.root,
            &open_root(&self.cfg.state_dir)?.context("root disappeared")?,
        )?;
        legacy_absent(&self.root, &CString::new(self.key.name.as_str())?)?;
        let (parent, leaf) = if self.archive {
            (ARCHIVED, self.key.archive_leaf()?)
        } else {
            (APP, CString::new(self.key.name.as_str())?)
        };
        same_inode(
            &self.parent,
            &directory(&self.root, parent)?.context("marker parent disappeared")?,
        )?;
        same_inode(
            &self.directory,
            &directory(&self.parent, &leaf)?.context("marker directory disappeared")?,
        )?;
        self.marker
            .revalidate(&self.directory, MARKER, super::MAX_BYTES)?;
        if entry_exists(&self.directory, PENDING)? {
            bail!("pending app marker is on HOLD");
        }
        let names = children(&self.directory)?;
        if names != ["instance.conf"] && names != ["instance.conf", "retirement.json"] {
            bail!("unknown app retirement directory member");
        }
        self.terminal.revalidate(&self.root, self.key)
    }

    fn snapshot(&self, recover: bool) -> Result<Snapshot> {
        self.revalidate()?;
        let complete = evidence::completion(&self.root, self.key, &self.terminal.sha)?;
        if self.archive || entry_exists(&self.directory, ATTESTATION)? {
            if !recover {
                bail!("unexpected previous retirement transaction");
            }
            let complete = complete
                .as_ref()
                .context("archive without qualified completion")?;
            self.verify_attestation(complete)?;
        }
        if !recover && evidence::pending_exists(&self.root, self.key)? {
            bail!("unrecorded provider retirement");
        }
        Ok(Snapshot {
            marker_sha: hash(&self.marker.raw),
            marker_identity: evidence::identity(&self.marker.file)?,
            directory_identity: evidence::identity(&self.directory)?,
            terminal_sha: self.terminal.sha.clone(),
            archive: self.archive,
            completion_sha: complete.map(|v| v.sha),
            pending_plan_sha: evidence::pending_plan(&self.root, self.key)?,
        })
    }

    fn attestation(&self, complete: &evidence::Completion) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Attestation<'a> {
            schema: &'static str,
            name: &'a str,
            owner_run_id: &'a str,
            generation: &'a str,
            attempt_id: &'a str,
            disk_id: &'a str,
            marker_sha256: String,
            marker_identity: evidence::Identity,
            directory_identity: evidence::Identity,
            completion_sha256: &'a str,
        }
        Ok(serde_json::to_vec(&Attestation {
            schema: "veltile.dev/app-metadata-retirement/v1",
            name: &self.key.name,
            owner_run_id: &self.key.owner,
            generation: &self.key.generation,
            attempt_id: &self.key.attempt,
            disk_id: &self.key.disk,
            marker_sha256: hash(&self.marker.raw),
            marker_identity: evidence::identity(&self.marker.file)?,
            directory_identity: evidence::identity(&self.directory)?,
            completion_sha256: &complete.sha,
        })?)
    }

    fn verify_attestation(&self, complete: &evidence::Completion) -> Result<()> {
        let expected = self.attestation(complete)?;
        if Record::open(&self.directory, ATTESTATION, 4096)?.raw != expected {
            bail!("app retirement attestation disagrees");
        }
        Ok(())
    }

    fn ensure_attestation(&self, complete: &evidence::Completion) -> Result<()> {
        if !entry_exists(&self.directory, ATTESTATION)? {
            let bytes = self.attestation(complete)?;
            let mut file = super::open_at(
                &self.directory,
                ATTESTATION,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )?;
            super::private(&file, false)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            self.directory.sync_all()?;
            same_inode(&file, &marker(&self.directory, ATTESTATION)?)?;
        }
        Ok(())
    }

    fn archive(self, complete: &evidence::Completion) -> Result<()> {
        self.revalidate()?;
        let checked = evidence::completion(&self.root, self.key, &self.terminal.sha)?
            .context("completion disappeared before app archive")?;
        if checked.sha != complete.sha {
            bail!("completion changed before app archive");
        }
        self.ensure_attestation(complete)?;
        self.verify_attestation(complete)?;
        let checked = evidence::completion(&self.root, self.key, &self.terminal.sha)?
            .context("completion disappeared before marker move")?;
        if checked.sha != complete.sha {
            bail!("completion changed before marker move");
        }
        if self.archive {
            return Ok(());
        }
        let target = make_directory(&self.root, ARCHIVED, false)?;
        let name = CString::new(self.key.name.as_str())?;
        let leaf = self.key.archive_leaf()?;
        self.revalidate()?;
        // SAFETY: source/target are held app-only dirs; names are checked
        // single components, no replacement and no recursive deletion.
        let status = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::c_long::from(self.parent.as_raw_fd()),
                name.as_ptr(),
                libc::c_long::from(target.as_raw_fd()),
                leaf.as_ptr(),
                libc::c_ulong::from(libc::RENAME_NOREPLACE),
            )
        };
        if status != 0 {
            return Err(io::Error::last_os_error().into());
        }
        self.parent.sync_all()?;
        target.sync_all()?;
        self.root.sync_all()?;
        if entry_exists(&self.parent, &name)? {
            bail!("app marker archive source unexpectedly remains");
        }
        same_inode(
            &target,
            &directory(&self.root, ARCHIVED)?.context("archive root disappeared")?,
        )?;
        let archived = directory(&target, &leaf)?.context("archive lost")?;
        same_inode(&self.directory, &archived)?;
        self.marker
            .revalidate(&archived, MARKER, super::MAX_BYTES)?;
        self.verify_attestation(complete)?;
        Ok(())
    }
}

/// Re-read the exact retained terminal and app marker, never infer stopped
/// from a path or a status string.
pub(crate) fn verify_stopped(cfg: &Config, key: &Key) -> Result<()> {
    super::super::require_linux_retirement_capabilities(cfg)?;
    let local = Local::open(cfg, key, false)?;
    local.snapshot(false)?;
    verify_stop_observation(cfg, key, true)?;
    local.revalidate()
}

fn verify_stop_observation(cfg: &Config, key: &Key, terminal: bool) -> Result<()> {
    let raw = super::super::read_delegated_status(cfg, &key.name, || {
        Ok(std::time::Duration::from_secs(30))
    })?;
    if raw.json["disk_id"].as_str() != Some(key.disk.as_str()) {
        bail!("managed Linux Stop runtime disk identity is unverified");
    }
    let observed = super::super::bind_delegated_runtime(
        &key.name,
        &key.owner,
        &key.generation,
        &key.attempt,
        raw,
    )?
    .context("managed Linux Stop requires an existing exact attempt")?;
    let state_ok = if terminal {
        observed.state == "stopped"
    } else {
        matches!(
            observed.state.as_str(),
            "running" | "agent_unreachable" | "stopped"
        )
    };
    if observed.attempt_id.as_deref() != Some(&key.attempt) || !state_ok {
        bail!("managed Linux Stop has no exact current runtime observation");
    }
    Ok(())
}

fn verify_stop_marker(slot: &Slot<'_>, marker: &Record, key: &Key) -> Result<()> {
    slot.revalidate()?;
    if children(&slot.dir)? != ["instance.conf"] {
        bail!("managed Linux Stop metadata has a foreign or pending member");
    }
    marker.revalidate(&slot.dir, MARKER, super::MAX_BYTES)?;
    exact_metadata(key, &marker.raw)
}

/// Whole-plan read-only Stop veto before the application changes a phase.
pub(crate) fn admit_stop(cfg: &Config, key: &Key) -> Result<()> {
    key.verify()?;
    super::super::require_linux_retirement_capabilities(cfg)?;
    let slot = Slot::open(cfg, &key.name, false)?.context("missing active Stop metadata")?;
    let marker = Record::open(&slot.dir, MARKER, super::MAX_BYTES)?;
    verify_stop_marker(&slot, &marker, key)?;
    verify_stop_observation(cfg, key, false)?;
    verify_stop_marker(&slot, &marker, key)
}

/// Dispatch only an exact flush-bound Stop, hold the app marker through
/// completion, and compare the returned bytes with the independently read
/// engine chain. The stopped attempt remains available for Resume/Purge.
pub(crate) fn stop(cfg: &Config, key: &Key, force: bool) -> Result<()> {
    if force {
        bail!("managed Linux Stop always requires guest flush and shutdown");
    }
    key.verify()?;
    super::super::require_linux_retirement_capabilities(cfg)?;
    let slot = Slot::open(cfg, &key.name, false)?.context("missing active Stop metadata")?;
    let marker = Record::open(&slot.dir, MARKER, super::MAX_BYTES)?;
    verify_stop_marker(&slot, &marker, key)?;
    verify_stop_observation(cfg, key, false)?;
    verify_stop_marker(&slot, &marker, key)?;
    let out = crate::backends::run_bounded(
        super::super::vmicro_command(cfg)?.args([
            "stop",
            "--name",
            &key.name,
            "--owner",
            &key.owner,
            "--generation",
            &key.generation,
            "--attempt",
            &key.attempt,
            "--flush-guest",
        ]),
        std::time::Duration::from_secs(75),
        "vmicro managed Linux stop",
    )?;
    if !out.status.success() {
        bail!("managed Linux Stop refused; preserving runtime and app metadata");
    }
    verify_stop_marker(&slot, &marker, key)?;
    let terminal = evidence::Terminal::open(&slot.root, key)?;
    terminal.check_reply(&out.stdout)?;
    verify_stop_observation(cfg, key, true)?;
    verify_stop_marker(&slot, &marker, key)?;
    terminal.revalidate(&slot.root, key)
}

pub(crate) fn preview(cfg: &Config, key: &Key, recover: bool) -> Result<Snapshot> {
    super::super::require_linux_retirement_capabilities(cfg)?;
    let snapshot = Local::open(cfg, key, recover)?.snapshot(recover)?;
    Ok(snapshot)
}

pub(crate) fn purge(cfg: &Config, key: &Key, expected: &Snapshot) -> Result<()> {
    super::super::require_linux_retirement_capabilities(cfg)?;
    let local = Local::open(cfg, key, true)?;
    if local.snapshot(true)? != *expected {
        bail!("retirement preview changed");
    }
    let out = crate::backends::run_bounded(
        super::super::vmicro_command(cfg)?.args([
            "purge",
            "--name",
            &key.name,
            "--generation",
            &key.generation,
            "--attempt",
            &key.attempt,
            "--owner",
            &key.owner,
            "--disk-id",
            &key.disk,
            "--flush-guest",
        ]),
        std::time::Duration::from_secs(120),
        "vmicro managed Linux purge",
    )?;
    if !out.status.success() {
        bail!("managed Linux Purge refused; app metadata preserved");
    }
    local.revalidate()?;
    let complete = evidence::completion(&local.root, key, &local.terminal.sha)?
        .context("missing immutable retirement completion")?;
    complete.check_reply(&out.stdout)?;
    local.archive(&complete)
}
