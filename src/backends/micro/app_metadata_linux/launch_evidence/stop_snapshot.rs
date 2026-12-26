//! Internal checked-Stop rehearsal snapshots. No runtime mutation or authority.

use super::{
    Commit, Key, LIMIT, LaunchIntent, Record, Terminal, check_predecessor, hash, open_root,
    read_lock, same_inode, terminal,
};
use crate::config::Config;
use anyhow::{Context as _, Result, bail};
use std::ffi::CString;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::backends::micro) struct TerminalSnapshot {
    pub(in crate::backends::micro) raw: Vec<u8>,
    pub(in crate::backends::micro) sha: String,
    pub(in crate::backends::micro) pid: u32,
    pub(in crate::backends::micro) commit_sha: String,
}

pub(in crate::backends::micro) fn terminal_snapshot(
    cfg: &Config,
    key: &Key,
    spec_sha: &str,
    predecessor: Option<(&str, &str)>,
    boot: &str,
) -> Result<TerminalSnapshot> {
    // Existing proof checks the held workspace, all six records and prior retirement fences.
    let before = terminal(cfg, key)?;
    let root = open_root(&cfg.state_dir)?.context("missing Stop proof root")?;
    let held = Terminal::open(&root, key)?;
    held.revalidate(&root, key)?;
    let launch: LaunchIntent = serde_json::from_slice(&held.records[0].1.raw)?;
    let commit: Commit = serde_json::from_slice(&held.records[1].1.raw)?;
    if commit.binding.spec_sha256 != spec_sha || commit.boot != boot {
        bail!("checked Stop terminal launch specification or host boot differs");
    }
    check_predecessor(&root, key, &launch, &commit, predecessor)?;
    let raw = held.records[5].1.raw.clone();
    let snapshot = TerminalSnapshot {
        raw,
        sha: held.sha,
        pid: held.pid,
        commit_sha: hash(&held.records[1].1.raw),
    };
    if before.0 != snapshot.sha
        || before.1 != snapshot.pid
        || terminal(cfg, key)? != before
        || hash(&snapshot.raw) != snapshot.sha
    {
        bail!("Linux qualified terminal changed while reading Stop proof");
    }
    same_inode(
        &root,
        &open_root(&cfg.state_dir)?.context("Stop proof root disappeared")?,
    )?;
    Ok(snapshot)
}

pub(in crate::backends::micro) fn check_admitted_terminal(
    terminal: &TerminalSnapshot,
    admitted_pid: u32,
    admitted_commit: &str,
) -> Result<()> {
    if terminal.pid != admitted_pid || terminal.commit_sha != admitted_commit {
        bail!(
            "qualified Stop terminal is not for the admitted process and immutable launch commitment"
        );
    }
    Ok(())
}

pub(in crate::backends::micro) fn commit_digest(
    cfg: &Config,
    key: &Key,
    pid: u32,
    boot: &str,
) -> Result<String> {
    let root = open_root(&cfg.state_dir)?.context("missing Stop proof root")?;
    let (_, locks) = read_lock(&root)?;
    let leaf = CString::new(format!(
        "{}.{}.firecracker-commit.json",
        key.name, key.attempt
    ))?;
    let record = Record::open(&locks, &leaf, LIMIT)?;
    let commit: Commit = serde_json::from_slice(&record.raw)?;
    if !commit.binding.binds(key) || commit.provider.pid != pid || commit.boot != boot {
        bail!("Stop commitment differs from the recorded launch");
    }
    record.revalidate(&locks, &leaf, LIMIT)?;
    same_inode(&locks, &read_lock(&root)?.1)?;
    same_inode(
        &root,
        &open_root(&cfg.state_dir)?.context("Stop proof root disappeared")?,
    )?;
    Ok(hash(&record.raw))
}
