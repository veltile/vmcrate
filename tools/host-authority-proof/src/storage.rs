//! Exclusive immutable-prefix global journal. Exact policy, one held inode
//! and a single durable state transition before any possible effect.
mod anchor;
use anchor::{Anchor, Tip};

use crate::ledger::{Digest, Event, Ledger, Outcome, Policy, Summary};
use crate::{Decision, Refusal, Safety};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs::{File, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};

const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EVENTS: u32 = 65_536;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Recorded {
    /// Durable record only. This is not a provider dispatch token.
    Changed,
    AlreadyRecorded,
}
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
    genesis: Tip,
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
pub(crate) struct Journal {
    file: File,
    locked: bool,
    anchor: Anchor,
    loaded: Loaded,
    poisoned: bool,
}
impl Journal {
    pub(crate) fn open(mut file: File, anchor_file: File, expected: &Policy) -> Decision<Self> {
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
        let anchor = match Anchor::open(
            anchor_file,
            &file,
            expected.installation,
            loaded.genesis,
            loaded.tip(),
        ) {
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
    pub(crate) fn initialize_anchor(
        file: &mut File,
        anchor: &mut File,
        expected: &Policy,
    ) -> Decision<()> {
        let state = load(file, expected)?;
        if state.index != 0 {
            return Err(Refusal::Corrupt);
        }
        Anchor::initialize(anchor, expected.installation, state.tip())
    }
    pub(crate) fn held_anchor(&self) -> &File {
        self.anchor.held()
    }
    pub(crate) const fn held(&self) -> &File {
        &self.file
    }
    pub(crate) fn summary(&mut self) -> Decision<Summary> {
        self.require_unchanged()?;
        self.loaded.ledger.summary()
    }

    pub(crate) fn require_fresh(&mut self) -> Decision<()> {
        self.require_unchanged()?;
        if self.loaded.index == 0 {
            Ok(())
        } else {
            Err(Refusal::Identity)
        }
    }
    fn require_unchanged(&mut self) -> Decision<()> {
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
    pub(crate) fn record(&mut self, event: Event, safety: Option<Safety>) -> Decision<Recorded> {
        self.require_unchanged()?;
        let growth = matches!(
            event,
            Event::Reserve(_)
                | Event::ReserveAndDispatch(_)
                | Event::Dispatch(_)
                | Event::Resume { .. }
        );
        if growth {
            safety
                .as_ref()
                .ok_or(Refusal::UnknownHeadroom)?
                .require_normal()
                .map_err(|_| Refusal::Pressure)?;
        }
        let mut next = self.loaded.ledger.clone();
        let result = next.apply(&event)?;
        if result == Outcome::AlreadyRecorded {
            return Ok(Recorded::AlreadyRecorded);
        }
        self.append(event, next)?;
        if growth {
            safety
                .as_ref()
                .ok_or(Refusal::UnknownHeadroom)?
                .require_normal()
                .map_err(|_| Refusal::Stale)?;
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
        let next = Loaded {
            ledger,
            len,
            index,
            tip: Sha256::digest(&data).into(),
            bytes_sha256: Sha256::digest(&prefix).into(),
            genesis: self.loaded.genesis,
        };
        self.anchor.append(next.tip())?;
        self.loaded = next;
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
pub(crate) fn sync(file: &File) -> Decision<()> {
    file.sync_all()?;
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: held file descriptor, F_FULLFSYNC needs no argument.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) } != 0 {
            return Err(Refusal::Uncertain);
        }
    }
    Ok(())
}
fn checksum(frame: &Frame) -> Decision<Digest> {
    Ok(Sha256::digest(serde_json::to_vec(frame).map_err(|_| Refusal::Corrupt)?).into())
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
    if &genesis != expected {
        return Err(Refusal::Identity);
    }
    let mut state = Loaded {
        ledger: Ledger::new(genesis)?,
        len,
        index: 0,
        tip: Sha256::digest(header).into(),
        bytes_sha256: Sha256::digest(&bytes).into(),
        genesis: Tip {
            index: 0,
            len: header.len() as u64 + 1,
            tip: Sha256::digest(header).into(),
            prefix: Sha256::digest(&bytes[..header.len() + 1]).into(),
        },
    };
    for data in records {
        let checked: Checked = serde_json::from_slice(data).map_err(|_| Refusal::Corrupt)?;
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
        state.tip = Sha256::digest(data).into();
    }
    state.ledger.summary()?;
    Ok(state)
}
