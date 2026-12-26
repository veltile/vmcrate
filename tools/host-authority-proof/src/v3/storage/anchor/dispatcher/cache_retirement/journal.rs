//! The root-owned immutable intent/receipt fence. Existing or partial files
//! are uncertainty; no automatic restart/retry or overwriting is admitted.
use super::super::{
    canonical,
    custody::{HeldRootScope, Seal, open_child, read_bytes},
    hash,
};
use crate::{Decision, Refusal, custody::require_no_acl, ledger::Digest};
use serde::Serialize;
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::Write as _,
    os::{fd::AsRawFd as _, unix::fs::MetadataExt as _},
};
const LIMIT: u64 = 64 * 1024;
fn check(file: &File) -> Decision<Seal> {
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o7777 != 0o400 {
        return Err(Refusal::Identity);
    }
    require_no_acl(file, false).map_err(|_| Refusal::Identity)?;
    Seal::observe(file)
}
pub(super) struct ImmutableRecord {
    file: File,
    leaf: CString,
    seal: Seal,
    raw: Vec<u8>,
}
impl ImmutableRecord {
    pub(super) fn publish(
        scope: &HeldRootScope,
        name: &CStr,
        value: &impl Serialize,
    ) -> Decision<Self> {
        scope.require()?;
        let raw = canonical(value)?;
        if raw.is_empty() || raw.len() as u64 > LIMIT {
            return Err(Refusal::Corrupt);
        }
        super::assets::absent(&scope.dispatch.file, name)?;
        let mut writer = open_child(
            &scope.dispatch.file,
            name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        let created = Seal::observe(&writer)?;
        writer.write_all(&raw)?;
        writer.sync_all()?;
        // SAFETY: exclusively newly created exact receipt, owned writable descriptor.
        if unsafe { libc::fchmod(writer.as_raw_fd(), 0o400) } != 0 {
            return Err(Refusal::Uncertain);
        }
        writer.sync_all()?;
        scope.dispatch.file.sync_all()?;
        let file = open_child(
            &scope.dispatch.file,
            name,
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
        )?;
        let seal = check(&file)?;
        if seal != created
            || seal.mount != scope.dispatch.seal.mount
            || seal.device != scope.dispatch.seal.device
            || read_bytes(&file, LIMIT)? != raw
        {
            return Err(Refusal::Uncertain);
        }
        let record = Self {
            file,
            leaf: name.to_owned(),
            seal,
            raw,
        };
        record.require(scope)?;
        if Seal::observe(&writer)? != record.seal {
            return Err(Refusal::Uncertain);
        }
        drop(writer);
        Ok(record)
    }
    pub(super) fn digest(&self) -> Digest {
        hash(&self.raw)
    }
    pub(super) fn require(&self, scope: &HeldRootScope) -> Decision<()> {
        scope.require()?;
        let current = open_child(
            &scope.dispatch.file,
            &self.leaf,
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
        )?;
        if check(&self.file)? != self.seal
            || check(&current)? != self.seal
            || read_bytes(&self.file, LIMIT)? != self.raw
            || read_bytes(&current, LIMIT)? != self.raw
        {
            return Err(Refusal::Uncertain);
        }
        scope.require()
    }
}
