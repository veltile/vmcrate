//! Test-only descriptor-held project row transaction for durable Stop.
//! Preserves the displaced row and interrupted checkpoint; no unlink or retry.
use super::super::{open_at, open_root, private, same_inode};
use super::{Record, hash, hex};
use crate::config::Config;
use anyhow::{Context as _, Result, bail};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;

const PROJECT: &CStr = c"project.json";
const LIMIT: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::backends::micro) enum Fault {
    None,
    AfterCreate,
    AfterFileSync,
    AfterExchange,
}

#[derive(Clone, Copy)]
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

pub(in crate::backends::micro) struct Row<'a> {
    cfg: &'a Config,
    root: File,
    record: Record,
}

impl<'a> Row<'a> {
    pub(in crate::backends::micro) fn open(cfg: &'a Config) -> Result<Self> {
        let root = open_root(&cfg.state_dir)?.context("missing qualified project root")?;
        let record = Record::open(&root, PROJECT, LIMIT)?;
        let held = Self { cfg, root, record };
        held.revalidate()?;
        // Reopened observed row may be the result of an earlier uncertain
        // directory sync. Qualify its currently held bytes and directory
        // before interpreting a durable disposition.
        held.record.file.sync_all()?;
        held.root.sync_all()?;
        held.revalidate()?;
        Ok(held)
    }

    pub(in crate::backends::micro) fn bytes(&self) -> &[u8] {
        &self.record.raw
    }

    pub(in crate::backends::micro) fn revalidate(&self) -> Result<()> {
        same_inode(
            &self.root,
            &open_root(&self.cfg.state_dir)?.context("project root disappeared")?,
        )?;
        self.record.revalidate(&self.root, PROJECT, LIMIT)
    }

    /// A successful return means file and parent directory are synced,
    /// named row equals new bytes, old row remains at exact stage leaf.
    /// Failure preserves any created/displaced evidence.
    pub(in crate::backends::micro) fn exchange(
        &mut self,
        operation: &str,
        stage: Stage,
        raw: &[u8],
        fault: Fault,
    ) -> Result<()> {
        if !hex(operation, 32) || raw.is_empty() || raw.len() as u64 > LIMIT {
            bail!("invalid Stop project row transaction");
        }
        self.revalidate()?;
        let leaf = CString::new(format!(
            "project.checked-stop-{operation}-{}.json",
            stage.label()
        ))?;
        let mut file = open_at(
            &self.root,
            &leaf,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            0o600,
        )?;
        private(&file, false)?;
        fail_at(fault, Fault::AfterCreate)?;
        file.write_all(raw)?;
        file.sync_all()?;
        fail_at(fault, Fault::AfterFileSync)?;
        self.revalidate()?;
        let staged = Record::open(&self.root, &leaf, LIMIT)?;
        same_inode(&file, &staged.file)?;
        if staged.raw != raw {
            bail!("Stop staged project row changed");
        }
        exchange(&self.root, &leaf)?;
        fail_at(fault, Fault::AfterExchange)?;
        self.root.sync_all()?;
        let after = Record::open(&self.root, PROJECT, LIMIT)?;
        same_inode(&file, &after.file)?;
        if hash(&after.raw) != hash(raw) || after.raw != raw {
            bail!("Stop exchanged row differs from intended bytes");
        }
        self.record.revalidate(&self.root, &leaf, LIMIT)?;
        self.record = after;
        self.revalidate()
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
    // SAFETY: held private root, both known relative leaves and fixed
    // RENAME_EXCHANGE. Both files remain present; no deletion.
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
