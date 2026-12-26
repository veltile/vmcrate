//! Test-only descriptor-held project row and immutable checkpoint chain.
//! All reopened non-genesis state requires an independently persisted cursor.
use super::super::{open_at, open_root, private, same_inode};
use super::{
    Record,
    durable_admission::{Identity, read_identity},
    hash, hex,
};
use crate::config::Config;
use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::Write as _;
use std::os::fd::AsRawFd as _;

const PROJECT: &CStr = c"project.json";
const LIMIT: u64 = 4 * 1024 * 1024;
const SEAL_LIMIT: u64 = 32 * 1024;
const MAX_CHAIN: usize = 128;
const MAX_DIRECTORY_ENTRIES: usize = 20_000;
const PREFIX: &str = "project.checked-stop-";
const SCHEMA: &str = "veltile.dev/app-project-stop-checkpoint/v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::backends::micro) enum Fault {
    None,
    AfterCreate,
    AfterFileSync,
    AfterSealSync,
    AfterExchange,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::backends::micro) enum Stage {
    Stopping,
    Stopped,
}

impl Stage {
    const fn label(self) -> &'static str {
        match self {
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct FileSeal {
    identity: Identity,
    raw_sha256: String,
}

impl FileSeal {
    fn create(file: &File, raw: &[u8]) -> Result<Self> {
        Ok(Self {
            identity: read_identity(file)?,
            raw_sha256: hash(raw),
        })
    }

    fn verify(&self, record: &Record) -> Result<()> {
        if !hex(&self.raw_sha256, 64) || &Self::create(&record.file, &record.raw)? != self {
            bail!("project checkpoint original inode or bytes differ");
        }
        Ok(())
    }
}

/// Cursor stored by an independent authority, never reconstructed from
/// named project rows or checkpoint files on reopen.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::backends::micro) struct Receipt {
    leaf: String,
    seal: FileSeal,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    schema: String,
    operation: String,
    stage: Stage,
    ordinal: u32,
    root: Identity,
    displaced: String,
    predecessor: FileSeal,
    successor: FileSeal,
    previous: Option<Receipt>,
}

fn row_leaf(operation: &str, stage: Stage) -> Result<String> {
    if !hex(operation, 32) {
        bail!("invalid Stop checkpoint operation identity");
    }
    Ok(format!("{PREFIX}{operation}-{}.json", stage.label()))
}

fn seal_leaf(operation: &str, stage: Stage) -> Result<String> {
    let row = row_leaf(operation, stage)?;
    Ok(format!(
        "{}.seal.json",
        row.strip_suffix(".json")
            .context("invalid checkpoint leaf")?
    ))
}

fn checked_receipt_leaf(receipt: &Receipt) -> Result<CString> {
    let (operation, stage) = receipt
        .leaf
        .strip_prefix(PREFIX)
        .and_then(|s| s.strip_suffix(".seal.json"))
        .and_then(|s| s.rsplit_once('-'))
        .context("malformed durable checkpoint receipt leaf")?;
    let stage = match stage {
        "stopping" => Stage::Stopping,
        "stopped" => Stage::Stopped,
        _ => bail!("unknown durable checkpoint stage"),
    };
    if seal_leaf(operation, stage)? != receipt.leaf {
        bail!("noncanonical durable checkpoint receipt leaf");
    }
    Ok(CString::new(receipt.leaf.as_str())?)
}

fn read_checkpoint(root: &File, receipt: &Receipt) -> Result<(Record, Checkpoint)> {
    let leaf = checked_receipt_leaf(receipt)?;
    let record = Record::open(root, &leaf, SEAL_LIMIT)?;
    receipt.seal.verify(&record)?;
    let value: Checkpoint = serde_json::from_slice(&record.raw)?;
    if serde_json::to_vec(&value)? != record.raw
        || value.schema != SCHEMA
        || value.root != read_identity(root)?
        || seal_leaf(&value.operation, value.stage)? != receipt.leaf
        || row_leaf(&value.operation, value.stage)? != value.displaced
    {
        bail!("foreign or noncanonical project checkpoint");
    }
    Ok((record, value))
}

fn checkpoint_inventory(root: &File) -> Result<BTreeSet<String>> {
    let path = format!("/proc/self/fd/{}", root.as_raw_fd());
    same_inode(root, &File::open(&path)?)?;
    let mut names = BTreeSet::new();
    for (count, entry) in fs::read_dir(&path)?.enumerate() {
        if count >= MAX_DIRECTORY_ENTRIES {
            bail!("project checkpoint root inventory exceeds bound");
        }
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().context("non-UTF8 project root entry")?;
        if name.starts_with(PREFIX) && !names.insert(name.to_owned()) {
            bail!("duplicate project checkpoint root entry");
        }
    }
    same_inode(root, &File::open(&path)?)?;
    Ok(names)
}

struct Verified {
    ordinal: u32,
    names: BTreeSet<String>,
}

fn verify_chain(root: &File, row: &Record, cursor: &Receipt) -> Result<Verified> {
    let mut receipt = cursor.clone();
    let mut expected_successor = FileSeal::create(&row.file, &row.raw)?;
    let mut names = BTreeSet::new();
    let mut latest = None;
    let mut expected_ordinal = None;
    for _ in 0..MAX_CHAIN {
        let (record, checkpoint) = read_checkpoint(root, &receipt)?;
        if !names.insert(receipt.leaf.clone())
            || !names.insert(checkpoint.displaced.clone())
            || checkpoint.successor != expected_successor
            || expected_ordinal.is_some_and(|n| n != checkpoint.ordinal)
        {
            bail!("durable project checkpoint chain is displaced, stale or ambiguous");
        }
        latest.get_or_insert(checkpoint.ordinal);
        let leaf = CString::new(checkpoint.displaced.as_str())?;
        let prior = Record::open(root, &leaf, LIMIT)?;
        checkpoint.predecessor.verify(&prior)?;
        prior.revalidate(root, &leaf, LIMIT)?;
        record.revalidate(root, &checked_receipt_leaf(&receipt)?, SEAL_LIMIT)?;
        receipt.seal.verify(&record)?;
        match checkpoint.previous {
            None if checkpoint.ordinal == 0 => {
                return Ok(Verified {
                    ordinal: latest.context("empty checkpoint chain")?,
                    names,
                });
            }
            Some(previous) if checkpoint.ordinal > 0 => {
                expected_successor = checkpoint.predecessor;
                expected_ordinal = checkpoint.ordinal.checked_sub(1);
                receipt = previous;
            }
            _ => bail!("project checkpoint predecessor is partial or out of order"),
        }
    }
    bail!("project checkpoint chain exceeds bound")
}

fn verify_inventory(root: &File, row: &Record, cursor: Option<&Receipt>) -> Result<Option<u32>> {
    let known = cursor
        .map(|receipt| verify_chain(root, row, receipt))
        .transpose()?;
    let actual = checkpoint_inventory(root)?;
    if known
        .as_ref()
        .map_or_else(|| !actual.is_empty(), |chain| chain.names != actual)
    {
        bail!("unknown, partial or unpersisted project checkpoint; HOLD");
    }
    Ok(known.map(|chain| chain.ordinal))
}

pub(in crate::backends::micro) struct Row<'a> {
    cfg: &'a Config,
    root: File,
    record: Record,
    cursor: Option<Receipt>,
}

impl<'a> Row<'a> {
    pub(in crate::backends::micro) fn open(
        cfg: &'a Config,
        cursor: Option<&Receipt>,
    ) -> Result<Self> {
        let root = open_root(&cfg.state_dir)?.context("missing qualified project root")?;
        let record = Record::open(&root, PROJECT, LIMIT)?;
        let held = Self {
            cfg,
            root,
            record,
            cursor: cursor.cloned(),
        };
        held.revalidate()?;
        held.record.file.sync_all()?;
        held.root.sync_all()?;
        held.revalidate()?;
        Ok(held)
    }

    pub(in crate::backends::micro) fn bytes(&self) -> &[u8] {
        &self.record.raw
    }

    fn revalidate_current(&self) -> Result<()> {
        same_inode(
            &self.root,
            &open_root(&self.cfg.state_dir)?.context("project root disappeared")?,
        )?;
        self.record.revalidate(&self.root, PROJECT, LIMIT)
    }

    pub(in crate::backends::micro) fn revalidate(&self) -> Result<()> {
        self.revalidate_current()?;
        verify_inventory(&self.root, &self.record, self.cursor.as_ref())?;
        self.revalidate_current()
    }

    fn stage(&self, leaf: &CStr, raw: &[u8], fault: Fault) -> Result<(File, FileSeal)> {
        let mut file = open_at(
            &self.root,
            leaf,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            0o600,
        )?;
        private(&file, false)?;
        fail_at(fault, Fault::AfterCreate)?;
        file.write_all(raw)?;
        file.sync_all()?;
        fail_at(fault, Fault::AfterFileSync)?;
        let seal = FileSeal::create(&file, raw)?;
        let staged = Record::open(&self.root, leaf, LIMIT)?;
        same_inode(&file, &staged.file)?;
        seal.verify(&staged)?;
        Ok((file, seal))
    }

    fn write_checkpoint(&self, checkpoint: &Checkpoint) -> Result<Receipt> {
        let leaf = seal_leaf(&checkpoint.operation, checkpoint.stage)?;
        let name = CString::new(leaf.as_str())?;
        let raw = serde_json::to_vec(checkpoint)?;
        if raw.len() as u64 > SEAL_LIMIT {
            bail!("project checkpoint seal exceeds bound");
        }
        let mut file = open_at(
            &self.root,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            0o600,
        )?;
        private(&file, false)?;
        file.write_all(&raw)?;
        file.sync_all()?;
        self.root.sync_all()?;
        let receipt = Receipt {
            leaf,
            seal: FileSeal::create(&file, &raw)?,
        };
        let (observed, actual) = read_checkpoint(&self.root, &receipt)?;
        same_inode(&file, &observed.file)?;
        if &actual != checkpoint {
            bail!("immutable project checkpoint changed after sync");
        }
        Ok(receipt)
    }

    /// Sync immutable intended successor and original displaced row seals
    /// before exchange. Return original checkpoint fd seal only after
    /// verifying both names and parent sync. Caller persists this receipt
    /// independently before dispatch or reporting a durable disposition.
    pub(in crate::backends::micro) fn exchange(
        &mut self,
        operation: &str,
        stage: Stage,
        raw: &[u8],
        fault: Fault,
    ) -> Result<Receipt> {
        if raw.is_empty() || raw.len() as u64 > LIMIT {
            bail!("invalid Stop project row transaction");
        }
        self.revalidate()?;
        let ordinal = verify_inventory(&self.root, &self.record, self.cursor.as_ref())?
            .map_or(Some(0), |n| n.checked_add(1))
            .context("checkpoint sequence exhausted")?;
        if usize::try_from(ordinal)? >= MAX_CHAIN {
            bail!("project checkpoint chain exceeds bound");
        }
        let displaced = row_leaf(operation, stage)?;
        let leaf = CString::new(displaced.as_str())?;
        let (file, successor) = self.stage(&leaf, raw, fault)?;
        let checkpoint = Checkpoint {
            schema: SCHEMA.into(),
            operation: operation.into(),
            stage,
            ordinal,
            root: read_identity(&self.root)?,
            displaced,
            predecessor: FileSeal::create(&self.record.file, &self.record.raw)?,
            successor,
            previous: self.cursor.clone(),
        };
        let receipt = self.write_checkpoint(&checkpoint)?;
        fail_at(fault, Fault::AfterSealSync)?;
        self.revalidate_current()?;
        checkpoint.predecessor.verify(&self.record)?;
        let staged = Record::open(&self.root, &leaf, LIMIT)?;
        same_inode(&file, &staged.file)?;
        checkpoint.successor.verify(&staged)?;
        exchange(&self.root, &leaf)?;
        fail_at(fault, Fault::AfterExchange)?;
        self.root.sync_all()?;
        let after = Record::open(&self.root, PROJECT, LIMIT)?;
        same_inode(&file, &after.file)?;
        checkpoint.successor.verify(&after)?;
        self.record.revalidate(&self.root, &leaf, LIMIT)?;
        checkpoint.predecessor.verify(&self.record)?;
        self.record = after;
        self.cursor = Some(receipt.clone());
        self.revalidate()?;
        Ok(receipt)
    }
}

fn fail_at(actual: Fault, boundary: Fault) -> Result<()> {
    if actual == boundary {
        bail!("synthetic project row interruption at {boundary:?}");
    }
    Ok(())
}

fn exchange(root: &File, leaf: &CStr) -> Result<()> {
    let fd = root.as_raw_fd();
    // SAFETY: held private root, fixed relative leaves and exchange flag.
    // Both files remain present; no deletion.
    if unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::c_long::from(fd),
            leaf.as_ptr(),
            libc::c_long::from(fd),
            PROJECT.as_ptr(),
            libc::c_ulong::from(libc::RENAME_EXCHANGE),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
