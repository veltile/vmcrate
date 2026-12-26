//! Separate v3 durable tip history. Neither file may catch up the other
//! after a crash. Paired rollback is outside the local model.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod dispatcher;
use super::{MAX_EVENTS, sync};
use crate::ledger::Digest;
use crate::{Decision, Refusal};
pub(crate) use dispatcher::{
    AuthenticatedCreate, CreateSession, NativeCreateOutcome, NativeDispatchState,
    NativeOperationCustody, NativeOwnedOperationOutcome, NativeWorkerCustody, RootJournal,
    initialize_root,
};
use sha2::{Digest as _, Sha256};
use std::fs::{File, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;

const MAGIC: &[u8; 8] = b"VHTIPC03";
const HEADER: usize = 24;
const ROW: usize = 108;
const MAX_BYTES: usize = HEADER + ROW * (MAX_EVENTS as usize + 1);

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) struct Tip {
    pub(super) index: u32,
    pub(super) len: u64,
    pub(super) tip: Digest,
    pub(super) prefix: Digest,
}
impl Tip {
    fn encode(self, previous: Digest) -> [u8; ROW] {
        let mut row = [0; ROW];
        row[..4].copy_from_slice(&self.index.to_be_bytes());
        row[4..12].copy_from_slice(&self.len.to_be_bytes());
        row[12..44].copy_from_slice(&self.tip);
        row[44..76].copy_from_slice(&self.prefix);
        row[76..].copy_from_slice(&previous);
        row
    }
    fn decode(row: &[u8], previous: Digest) -> Decision<Self> {
        if row.len() != ROW || row[76..] != previous {
            return Err(Refusal::Corrupt);
        }
        let index = u32::from_be_bytes(row[..4].try_into().map_err(|_| Refusal::Corrupt)?);
        let len = u64::from_be_bytes(row[4..12].try_into().map_err(|_| Refusal::Corrupt)?);
        Ok(Self {
            index,
            len,
            tip: row[12..44].try_into().map_err(|_| Refusal::Corrupt)?,
            prefix: row[44..76].try_into().map_err(|_| Refusal::Corrupt)?,
        })
    }
}
#[derive(Debug)]
struct Held(File);
impl Drop for Held {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
#[derive(Debug)]
pub(super) struct Anchor {
    held: Held,
    current: Tip,
    last: Digest,
    bytes: Vec<u8>,
}
impl Anchor {
    pub(super) fn initialize(
        file: &mut File,
        installation: [u8; 16],
        genesis: Tip,
    ) -> Decision<()> {
        if file.metadata()?.len() != 0 || genesis.index != 0 {
            return Err(Refusal::Corrupt);
        }
        file.write_all(MAGIC)?;
        file.write_all(&installation)?;
        let start: Digest = Sha256::digest([MAGIC.as_slice(), &installation].concat()).into();
        file.write_all(&genesis.encode(start))?;
        sync(file)
    }
    pub(super) fn open(
        file: File,
        journal: &File,
        installation: [u8; 16],
        history: &[Tip],
    ) -> Decision<Self> {
        let meta = file.metadata()?;
        let journal = journal.metadata()?;
        if meta.dev() == journal.dev() && meta.ino() == journal.ino() {
            return Err(Refusal::Identity);
        }
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Refusal::Busy),
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
        let mut held = Held(file);
        let bytes = read(&mut held.0)?;
        if bytes.len() < HEADER + ROW || &bytes[..8] != MAGIC || bytes[8..HEADER] != installation {
            return Err(Refusal::Corrupt);
        }
        let last = verify(&bytes, history)?;
        Ok(Self {
            held,
            current: *history.last().ok_or(Refusal::Corrupt)?,
            last,
            bytes,
        })
    }
    pub(super) fn held(&self) -> &File {
        &self.held.0
    }
    pub(super) fn require(&mut self, expected: Tip) -> Decision<()> {
        if self.current != expected || read(&mut self.held.0)? != self.bytes {
            return Err(Refusal::Uncertain);
        }
        Ok(())
    }
    pub(super) fn append(&mut self, next: Tip) -> Decision<()> {
        self.require(self.current)?;
        if self.current.index.checked_add(1) != Some(next.index) || next.len <= self.current.len {
            return Err(Refusal::Corrupt);
        }
        let row = next.encode(self.last);
        self.held.0.seek(SeekFrom::End(0))?;
        self.held.0.write_all(&row)?;
        sync(&self.held.0)?;
        self.bytes.extend_from_slice(&row);
        if read(&mut self.held.0)? != self.bytes {
            return Err(Refusal::Uncertain);
        }
        self.last = Sha256::digest(row).into();
        self.current = next;
        Ok(())
    }
}
fn read(file: &mut File) -> Decision<Vec<u8>> {
    let len = file.metadata()?.len();
    if len > MAX_BYTES as u64 {
        return Err(Refusal::Corrupt);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    (&*file)
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len || file.metadata()?.len() != len {
        return Err(Refusal::Uncertain);
    }
    Ok(bytes)
}
fn verify(bytes: &[u8], history: &[Tip]) -> Decision<Digest> {
    let tail = &bytes[HEADER..];
    let (rows, remainder) = tail.as_chunks::<ROW>();
    if !remainder.is_empty() || history.is_empty() || rows.len() != history.len() {
        return Err(Refusal::Uncertain);
    }
    let mut previous: Digest = Sha256::digest(&bytes[..HEADER]).into();
    let mut len = 0;
    for (i, (row, expected)) in rows.iter().zip(history).enumerate() {
        let current = Tip::decode(row, previous)?;
        if current.index as usize != i || current.len <= len || current != *expected {
            return Err(Refusal::Corrupt);
        }
        len = current.len;
        previous = Sha256::digest(row).into();
    }
    Ok(previous)
}
