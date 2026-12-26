//! Fresh v3 immutable-prefix journal. No adoption, catch-up, provider token,
//! or repair of a torn/ambiguous journal; its entire authority stays HOLD.
mod anchor;
use anchor::{Anchor, Tip};
pub(crate) use anchor::{
    AuthenticatedCreate, CreateSession, NativeCreateOutcome, NativeDispatchState,
    NativeOperationCustody, NativeOwnedOperationOutcome, NativeWorkerCustody, RootJournal,
    initialize_root,
};

use super::ledger::{Ledger, Outcome};
use super::schema::{Event, Policy};
use crate::ledger::{Digest, Summary};
use crate::storage::sync;
use crate::{Decision, Refusal};
#[cfg(test)]
use crate::{Safety, storage::Recorded};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs::{File, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};

const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EVENTS: u32 = 65_536;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    index: u32,
    prior: Digest,
    event: Event,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Checked {
    frame: Frame,
    checksum: Digest,
}

#[derive(Debug)]
struct Loaded {
    ledger: Ledger,
    len: u64,
    index: u32,
    tip: Digest,
    bytes_sha256: Digest,
    history: Vec<Tip>,
}
impl Loaded {
    fn tip(&self) -> Tip {
        Tip {
            index: self.index,
            len: self.len,
            tip: self.tip,
            prefix: self.bytes_sha256,
        }
    }
}

#[derive(Debug)]
pub(super) struct Journal {
    file: File,
    locked: bool,
    anchor: Anchor,
    loaded: Loaded,
    poisoned: bool,
}
impl Journal {
    pub(super) fn open(mut file: File, anchor_file: File, expected: &Policy) -> Decision<Self> {
        validate_distinct(&file, &anchor_file)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Refusal::Busy),
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
        let loaded = match load(&mut file, expected) {
            Ok(loaded) => loaded,
            Err(e) => {
                file.unlock()?;
                return Err(e);
            }
        };
        let anchor = match Anchor::open(anchor_file, &file, expected.installation, &loaded.history)
        {
            Ok(anchor) => anchor,
            Err(error) => {
                file.unlock()?;
                return Err(error);
            }
        };
        Ok(Self {
            file,
            locked: true,
            anchor,
            loaded,
            poisoned: false,
        })
    }
    /// Explicit new v3 store only, on caller-supplied held empty private files.
    /// Never correct or recreate one side if a prior initialization is partial.
    pub(super) fn initialize(file: &mut File, anchor: &mut File, policy: &Policy) -> Decision<()> {
        validate_distinct(file, anchor)?;
        if !policy.valid() {
            return Err(Refusal::Identity);
        }
        lock(file)?;
        if let Err(error) = lock(anchor) {
            file.unlock()?;
            return Err(error);
        }
        let result = initialize_locked(file, anchor, policy);
        let release_anchor = anchor.unlock();
        let release_file = file.unlock();
        result?;
        release_anchor?;
        release_file?;
        Ok(())
    }

    pub(super) fn summary(&mut self) -> Decision<Summary> {
        self.require_unchanged()?;
        self.loaded.ledger.summary()
    }

    fn require_unchanged(&mut self) -> Decision<()> {
        validate_distinct(&self.file, self.anchor.held())?;
        if self.poisoned || self.file.metadata()?.len() != self.loaded.len {
            return Err(Refusal::Uncertain);
        }
        self.anchor.require(self.loaded.tip())?;
        // Size alone cannot prove the exact immutable recorded prefix.
        self.file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        (&self.file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != self.loaded.len
            || <[u8; 32]>::from(Sha256::digest(&bytes)) != self.loaded.bytes_sha256
        {
            return Err(Refusal::Uncertain);
        }
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn record(&mut self, event: Event, safety: Option<Safety>) -> Decision<Recorded> {
        self.record_checked(event, || {
            safety
                .as_ref()
                .ok_or(Refusal::UnknownHeadroom)?
                .require_normal()
                .map_err(|_| Refusal::Pressure)
        })
    }

    // Test-only deterministic check injection to prove post-append stale
    // outcomes retain the anchored charge. No real sampler is available.
    #[cfg(test)]
    pub(super) fn record_checked(
        &mut self,
        event: Event,
        mut check: impl FnMut() -> Decision<()>,
    ) -> Decision<Recorded> {
        self.require_unchanged()?;
        let growth = event.growth();
        if growth {
            check()?;
        }
        let mut next = self.loaded.ledger.clone();
        let result = next.apply(&event)?;
        if result == Outcome::AlreadyRecorded {
            return Ok(Recorded::AlreadyRecorded);
        }
        self.append(event, next)?;
        if growth {
            check().map_err(|_| Refusal::Stale)?;
        }
        Ok(Recorded::Changed)
    }

    fn append(&mut self, event: Event, ledger: Ledger) -> Decision<()> {
        let index = self.loaded.index.checked_add(1).ok_or(Refusal::Capacity)?;
        if index > MAX_EVENTS {
            return Err(Refusal::Capacity);
        }
        let frame = Frame {
            index,
            prior: self.loaded.tip,
            event,
        };
        let checked = Checked {
            checksum: checksum(&frame)?,
            frame,
        };
        let data = serde_json::to_vec(&checked).map_err(|_| Refusal::Corrupt)?;
        let len = self
            .loaded
            .len
            .checked_add(data.len() as u64 + 1)
            .ok_or(Refusal::Capacity)?;
        if len > MAX_BYTES {
            return Err(Refusal::Capacity);
        }
        self.poisoned = true;
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(&data)?;
        self.file.write_all(b"\n")?;
        sync(&self.file)?;
        self.file.seek(SeekFrom::Start(0))?;
        let mut prefix = Vec::new();
        (&self.file).take(MAX_BYTES + 1).read_to_end(&mut prefix)?;
        if prefix.len() as u64 != len
            || self.file.metadata()?.len() != len
            || !prefix.ends_with(&[data.as_slice(), b"\n"].concat())
            || <[u8; 32]>::from(Sha256::digest(&prefix[..self.loaded.len as usize]))
                != self.loaded.bytes_sha256
        {
            return Err(Refusal::Uncertain);
        }
        let tip = Tip {
            index,
            len,
            tip: Sha256::digest(&data).into(),
            prefix: Sha256::digest(&prefix).into(),
        };
        self.anchor.append(tip)?;
        self.loaded.ledger = ledger;
        self.loaded.len = tip.len;
        self.loaded.index = tip.index;
        self.loaded.tip = tip.tip;
        self.loaded.bytes_sha256 = tip.prefix;
        self.loaded.history.push(tip);
        self.poisoned = false;
        Ok(())
    }
}
impl Drop for Journal {
    fn drop(&mut self) {
        if self.locked {
            let _ = self.file.unlock();
            self.locked = false;
        }
    }
}
fn validate_distinct(file: &File, anchor: &File) -> Decision<()> {
    let mut identities = Vec::new();
    for file in [file, anchor] {
        let meta = file.metadata()?;
        use std::os::unix::fs::MetadataExt as _;
        // SAFETY: read-only effective process credential. No privilege change.
        let uid = unsafe { libc::geteuid() };
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o600
            || meta.uid() != uid
        {
            return Err(Refusal::Identity);
        }
        identities.push((meta.dev(), meta.ino()));
    }
    if identities[0] == identities[1] {
        return Err(Refusal::Identity);
    }
    Ok(())
}

fn lock(file: &File) -> Decision<()> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(Refusal::Busy),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

fn initialize_locked(file: &mut File, anchor: &mut File, policy: &Policy) -> Decision<()> {
    validate_distinct(file, anchor)?;
    if file.metadata()?.len() != 0 || anchor.metadata()?.len() != 0 {
        return Err(Refusal::Identity);
    }
    file.seek(SeekFrom::Start(0))?;
    let genesis = serde_json::to_vec(policy).map_err(|_| Refusal::Invalid)?;
    file.write_all(&genesis)?;
    file.write_all(b"\n")?;
    sync(file)?;
    let state = load(file, policy)?;
    if state.index != 0 {
        return Err(Refusal::Corrupt);
    }
    anchor.seek(SeekFrom::Start(0))?;
    Anchor::initialize(anchor, policy.installation, state.tip())
}

fn checksum(frame: &Frame) -> Decision<Digest> {
    let mut hash = Sha256::new();
    hash.update(b"veltile-host-generation-frame-v3-catalog\0");
    hash.update(serde_json::to_vec(frame).map_err(|_| Refusal::Corrupt)?);
    Ok(hash.finalize().into())
}
fn load(file: &mut File, expected: &Policy) -> Decision<Loaded> {
    let len = file.metadata()?.len();
    if len == 0 || len > MAX_BYTES {
        return Err(Refusal::Corrupt);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    (&*file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len || file.metadata()?.len() != len {
        return Err(Refusal::Uncertain);
    }
    let records = bytes.strip_suffix(b"\n").ok_or(Refusal::Corrupt)?;
    let mut records = records.split(|b| *b == b'\n');
    let header = records.next().ok_or(Refusal::Corrupt)?;
    let genesis: Policy = serde_json::from_slice(header).map_err(|_| Refusal::Corrupt)?;
    if &genesis != expected || !genesis.valid() {
        return Err(Refusal::Identity);
    }
    if serde_json::to_vec(&genesis).map_err(|_| Refusal::Corrupt)? != header {
        return Err(Refusal::Corrupt);
    }
    let mut prefix = Sha256::new();
    prefix.update(header);
    prefix.update(b"\n");
    let first = Tip {
        index: 0,
        len: header.len() as u64 + 1,
        tip: Sha256::digest(header).into(),
        prefix: prefix.clone().finalize().into(),
    };
    let mut state = Loaded {
        ledger: Ledger::new(genesis)?,
        len: first.len,
        index: first.index,
        tip: first.tip,
        bytes_sha256: first.prefix,
        history: vec![first],
    };
    for data in records {
        replay_row(&mut state, &mut prefix, data)?;
    }
    if state.len != len {
        return Err(Refusal::Corrupt);
    }
    state.ledger.summary()?;
    Ok(state)
}

fn replay_row(state: &mut Loaded, prefix: &mut Sha256, data: &[u8]) -> Decision<()> {
    let checked: Checked = serde_json::from_slice(data).map_err(|_| Refusal::Corrupt)?;
    if serde_json::to_vec(&checked).map_err(|_| Refusal::Corrupt)? != data {
        return Err(Refusal::Corrupt);
    }
    state.index = state.index.checked_add(1).ok_or(Refusal::Corrupt)?;
    if state.index > MAX_EVENTS
        || checked.frame.index != state.index
        || checked.frame.prior != state.tip
        || checksum(&checked.frame)? != checked.checksum
        || state
            .ledger
            .apply(&checked.frame.event)
            .map_err(|_| Refusal::Corrupt)?
            != Outcome::Changed
    {
        return Err(Refusal::Corrupt);
    }
    state.len = state
        .len
        .checked_add(data.len() as u64 + 1)
        .ok_or(Refusal::Corrupt)?;
    state.tip = Sha256::digest(data).into();
    prefix.update(data);
    prefix.update(b"\n");
    state.bytes_sha256 = prefix.clone().finalize().into();
    // Compare every retained anchor row against this exact journal prefix,
    // not merely genesis and final tip. Incremental hashing avoids replaying
    // the entire growing prefix for each row.
    state.history.push(state.tip());
    Ok(())
}
