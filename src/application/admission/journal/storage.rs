//! Held immutable-prefix journal. The caller must separately prove custody of
//! the pre-existing inode, ancestor chain and exact account installation. A
//! failed partial append is a HOLD, never a truncation or initialized ledger.

#[cfg(test)]
use super::Attempt;
#[cfg(any(unix, test))]
use super::Compute;
use super::ConfirmedStart;
#[cfg(test)]
use super::ConfirmedStop;
use super::Decision;
use super::Event;
use super::Ledger;
use super::Phase;
use super::Refusal;
use super::Request;
#[cfg(test)]
use super::Sample;
use super::StaticPressure;
use serde::Deserialize;
use serde::Serialize;
use sha2::Digest as _;
use sha2::Sha256;
use std::fs::File;
#[cfg(any(unix, test))]
use std::fs::TryLockError;
#[cfg(any(unix, test))]
use std::io::Read as _;
use std::io::Seek as _;
use std::io::SeekFrom;
use std::io::Write as _;
use std::time::Instant;

const MAX_BYTES: u64 = 4 * 1024 * 1024;
const MAX_EVENTS: u32 = 4_096;

#[cfg(any(unix, test))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::application::admission) struct Genesis {
    pub(in crate::application::admission) version: u8,
    pub(in crate::application::admission) install: [u8; 16],
    pub(in crate::application::admission) limit: Compute,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    index: u32,
    prior: [u8; 32],
    event: Event,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CheckedFrame {
    frame: Frame,
    checksum: [u8; 32],
}

fn checksum(frame: &Frame) -> Decision<[u8; 32]> {
    let encoded = serde_json::to_vec(frame).map_err(|_| Refusal::Corrupt)?;
    Ok(Sha256::digest(encoded).into())
}

/// Owns exactly one successfully acquired lock. Closing a File is
/// insufficient when a concurrently forked process inherited its open-file
/// description; explicitly unlock when the owning admission scope ends.
#[derive(Debug)]
struct LockedFile {
    file: File,
    locked: bool,
}

impl LockedFile {
    #[cfg(any(unix, test))]
    fn acquire(file: File) -> Decision<Self> {
        match file.try_lock() {
            Ok(()) => Ok(Self { file, locked: true }),
            Err(TryLockError::WouldBlock) => Err(Refusal::Busy),
            Err(TryLockError::Error(error)) => Err(error.into()),
        }
    }

    #[cfg(test)]
    fn finish(mut self) -> Decision<()> {
        let result = self.file.unlock();
        self.locked = false;
        Ok(result?)
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        if self.locked {
            // No retry, timeout or other owner's descriptor. A failure
            // cannot authorize another effect; ordinary close is the fallback.
            let _ = self.file.unlock();
        }
    }
}

#[derive(Debug)]
pub(in crate::application::admission) struct Journal {
    ledger: Ledger,
    sequence: u32,
    tip: [u8; 32],
    len: u64,
    poisoned: bool,
    // The same independently opened file description retains exclusive lock.
    held: LockedFile,
}

/// One exact committed reservation; never survives an uncertain append.
/// The journal remains locked while the consumer may use it.
#[cfg(test)]
#[derive(Debug)]
pub(super) struct Reserved<'journal> {
    saved: &'journal [Request],
}

#[cfg(test)]
impl Reserved<'_> {
    pub(super) fn contains(&self, target: &Attempt) -> bool {
        self.saved.iter().any(|request| &request.target == target)
    }
}

impl Journal {
    #[cfg(any(unix, test))]
    pub(in crate::application::admission) fn open(
        held: File,
        expected: &Genesis,
    ) -> Decision<Self> {
        Self::load(held, expected, false)
    }

    #[cfg(test)]
    pub(super) fn open_fixture(held: File, expected: &Genesis) -> Decision<Self> {
        Self::load(held, expected, true)
    }

    #[cfg(test)]
    pub(super) fn finish_fixture(self) -> Decision<()> {
        self.held.finish()
    }

    #[cfg(any(unix, test))]
    fn load(held: File, expected: &Genesis, fixture_release: bool) -> Decision<Self> {
        let mut held = LockedFile::acquire(held)?;
        let size = held.file.metadata()?.len();
        if size == 0 || size > MAX_BYTES {
            return Err(Refusal::Corrupt);
        }
        held.file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::new();
        (&held.file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != size || held.file.metadata()?.len() != size {
            return Err(Refusal::Uncertain);
        }
        let (ledger, sequence, tip) = replay(&bytes, expected, fixture_release)?;
        Ok(Self {
            ledger,
            sequence,
            tip,
            len: size,
            poisoned: false,
            held,
        })
    }

    #[cfg(test)]
    pub(in crate::application::admission) fn committed(&self) -> Decision<Compute> {
        if self.poisoned {
            return Err(Refusal::Uncertain);
        }
        self.ledger.committed()
    }

    #[cfg(test)]
    pub(super) fn reserve<'journal>(
        &'journal mut self,
        sample: Sample,
        requests: &'journal [Request],
        now: Instant,
    ) -> Decision<Reserved<'journal>> {
        let incoming = self.ledger.proposed(requests)?;
        sample.admit(now, self.ledger.committed()?.add(incoming)?)?;
        self.append(Event::Reserve(requests.to_vec()))?;
        // A slow persistence step cannot turn an expired sample into
        // launch authority. The unresolved claim remains charged.
        sample.admit(Instant::now(), self.ledger.committed()?)?;
        Ok(Reserved { saved: requests })
    }

    pub(in crate::application::admission) fn commit(
        &mut self,
        proof: ConfirmedStart,
    ) -> Decision<()> {
        self.append(Event::Commit(proof.0))
    }

    #[cfg(test)]
    pub(super) fn release(&mut self, proof: ConfirmedStop) -> Decision<()> {
        self.append(Event::Release {
            target: proof.target,
            receipt: proof.receipt,
        })
    }

    #[cfg(unix)]
    pub(in crate::application::admission) const fn held(&self) -> &File {
        &self.held.file
    }

    pub(in crate::application::admission) fn require_reserved(
        &self,
        request: &Request,
    ) -> Decision<()> {
        if self.poisoned || self.held.file.metadata()?.len() != self.len {
            return Err(Refusal::Uncertain);
        }
        let claim = self
            .ledger
            .claims
            .get(&request.target)
            .ok_or(Refusal::Identity)?;
        if claim.phase != Phase::Reserved || claim.compute != request.compute {
            return Err(Refusal::Identity);
        }
        Ok(())
    }

    pub(in crate::application::admission) fn reserve_static(
        &mut self,
        observed: StaticPressure,
        requests: &[Request],
    ) -> Decision<()> {
        observed.require_normal(Instant::now())?;
        self.append(Event::Reserve(requests.to_vec()))?;
        // Slow persistence leaves this batch charged but cannot authorize
        // dispatch with an expired pressure veto.
        observed.require_normal(Instant::now())
    }

    fn append(&mut self, event: Event) -> Decision<()> {
        if self.poisoned || self.held.file.metadata()?.len() != self.len {
            return Err(Refusal::Uncertain);
        }
        let index = self.sequence.checked_add(1).ok_or(Refusal::Corrupt)?;
        if index > MAX_EVENTS {
            return Err(Refusal::Capacity);
        }
        let frame = Frame {
            index,
            prior: self.tip,
            event,
        };
        let checked = CheckedFrame {
            checksum: checksum(&frame)?,
            frame,
        };
        let encoded = serde_json::to_vec(&checked).map_err(|_| Refusal::Invalid)?;
        let len = self
            .len
            .checked_add(encoded.len() as u64 + 1)
            .ok_or(Refusal::Invalid)?;
        if len > MAX_BYTES {
            return Err(Refusal::Capacity);
        }
        // In-memory application happens before disk effects, and only the
        // validated immutable frame may be appended. Any following I/O
        // error poisons this session; it cannot mint a second permit.
        self.ledger.replay(&checked.frame.event)?;
        self.poisoned = true;
        self.held.file.seek(SeekFrom::End(0))?;
        self.held.file.write_all(&encoded)?;
        self.held.file.write_all(b"\n")?;
        self.held.file.sync_all()?;
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd as _;
            // SAFETY: this descriptor is held and F_FULLFSYNC needs no argument.
            if unsafe { libc::fcntl(self.held.file.as_raw_fd(), libc::F_FULLFSYNC) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        if self.held.file.metadata()?.len() != len {
            return Err(Refusal::Uncertain);
        }
        self.len = len;
        self.tip = Sha256::digest(&encoded).into();
        self.sequence = index;
        self.poisoned = false;
        Ok(())
    }
}

#[cfg(any(unix, test))]
fn replay(
    bytes: &[u8],
    expected: &Genesis,
    fixture_release: bool,
) -> Decision<(Ledger, u32, [u8; 32])> {
    let complete = bytes.strip_suffix(b"\n").ok_or(Refusal::Corrupt)?;
    let mut records = complete.split(|byte| *byte == b'\n');
    let header = records.next().ok_or(Refusal::Corrupt)?;
    let genesis: Genesis = serde_json::from_slice(header).map_err(|_| Refusal::Corrupt)?;
    if &genesis != expected || genesis.version != 1 || genesis.install == [0; 16] {
        return Err(Refusal::Identity);
    }
    let mut ledger = Ledger::new(genesis.limit).map_err(|_| Refusal::Corrupt)?;
    let mut sequence = 0_u32;
    let mut tip = Sha256::digest(header).into();
    for bytes in records {
        let checked: CheckedFrame = serde_json::from_slice(bytes).map_err(|_| Refusal::Corrupt)?;
        let frame = checked.frame;
        if checked.checksum != checksum(&frame)? {
            return Err(Refusal::Corrupt);
        }
        sequence = sequence.checked_add(1).ok_or(Refusal::Corrupt)?;
        if sequence > MAX_EVENTS || frame.index != sequence || frame.prior != tip {
            return Err(Refusal::Corrupt);
        }
        // The enrolled profile has no qualified terminal producer yet.
        // Never accept a hypothetical release, including at process replay.
        if !fixture_release && matches!(frame.event, Event::Release { .. }) {
            return Err(Refusal::Corrupt);
        }
        ledger.replay(&frame.event).map_err(|_| Refusal::Corrupt)?;
        tip = Sha256::digest(bytes).into();
    }
    Ok((ledger, sequence, tip))
}
