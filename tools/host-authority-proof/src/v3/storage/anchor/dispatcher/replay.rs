//! Exact immutable RO worker replay while broker holds both exclusive locks.
//! No worker flock, no repair/truncation and no authority from raw bytes.
use super::super::super::{Checked, Journal, MAX_BYTES, load};
use super::super::{HEADER, MAGIC, MAX_BYTES as MAX_ANCHOR, Tip, verify};
use super::{
    custody::{Held, read_bytes},
    hash,
};
use crate::ledger::Digest;
use crate::v3::schema::{Event, Policy, Target};
use crate::{Decision, Refusal};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Snapshot {
    pub(super) tip: Tip,
    pub(super) anchor_sha256: Digest,
}
pub(super) struct ReadOnlyView {
    pub(super) store: Held,
    pub(super) journal: Held,
    pub(super) anchor: Held,
    pub(super) policy: Policy,
}
impl ReadOnlyView {
    pub(super) fn require_same(&self, journal: &Journal) -> Decision<()> {
        self.store.require()?;
        self.store.child(c"journal", &self.journal)?;
        self.store.child(c"ledger-tip", &self.anchor)?;
        self.journal.same(&journal.file)?;
        self.anchor.same(journal.anchor.held())?;
        if self.journal.seal == self.anchor.seal {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    // Validate the policy and both complete files before any reservation.
    pub(super) fn before(&self, journal: &mut Journal) -> Decision<()> {
        journal.require_unchanged()?;
        self.require_same(journal)?;
        let (snapshot, _) = self.read_snapshot()?;
        if snapshot.tip != journal.loaded.tip() {
            return Err(Refusal::Uncertain);
        }
        journal.require_unchanged()
    }

    pub(super) fn verify(
        &self,
        journal: &mut Journal,
        event_sha256: Digest,
        target: &Target,
    ) -> Decision<Snapshot> {
        journal.require_unchanged()?;
        self.require_same(journal)?;
        let (snapshot, journal_raw) = self.read_snapshot()?;
        if snapshot.tip != journal.loaded.tip() {
            return Err(Refusal::Uncertain);
        }
        require_last_event(&journal_raw, event_sha256, target)?;
        journal.require_unchanged()?;
        self.require_same(journal)?;
        Ok(snapshot)
    }

    // Independent worker read-only view. Expected snapshot comes from the
    // independently sealed dispatch record, not caller bytes. No broker-held
    // lock object or File::lock is needed, so no same-ledger deadlock.
    pub(super) fn verify_independent(
        &self,
        expected: Snapshot,
        event_sha256: Digest,
        target: &Target,
    ) -> Decision<()> {
        let (actual, raw) = self.read_snapshot()?;
        if actual != expected {
            return Err(Refusal::Uncertain);
        }
        require_last_event(&raw, event_sha256, target)
    }

    fn read_snapshot(&self) -> Decision<(Snapshot, Vec<u8>)> {
        self.store.require()?;
        self.store.child(c"journal", &self.journal)?;
        self.store.child(c"ledger-tip", &self.anchor)?;
        let checked = load(&mut self.journal.file.try_clone()?, &self.policy)?;
        let tip = checked.tip();
        let journal_raw = read_bytes(&self.journal.file, MAX_BYTES)?;
        if hash(&journal_raw) != tip.prefix || journal_raw.len() as u64 != tip.len {
            return Err(Refusal::Uncertain);
        }
        let anchor_raw = read_bytes(&self.anchor.file, MAX_ANCHOR as u64)?;
        if anchor_raw.len() < HEADER
            || &anchor_raw[..8] != MAGIC
            || anchor_raw[8..HEADER] != self.policy.installation
        {
            return Err(Refusal::Corrupt);
        }
        verify(&anchor_raw, &checked.history)?;
        if read_bytes(&self.anchor.file, MAX_ANCHOR as u64)? != anchor_raw
            || read_bytes(&self.journal.file, MAX_BYTES)? != journal_raw
        {
            return Err(Refusal::Uncertain);
        }
        self.store.child(c"journal", &self.journal)?;
        self.store.child(c"ledger-tip", &self.anchor)?;
        Ok((
            Snapshot {
                tip,
                anchor_sha256: hash(&anchor_raw),
            },
            journal_raw,
        ))
    }
}
fn require_last_event(bytes: &[u8], expected: Digest, target: &Target) -> Decision<()> {
    let last = bytes
        .strip_suffix(b"\n")
        .and_then(|raw| raw.rsplit(|b| *b == b'\n').next())
        .ok_or(Refusal::Corrupt)?;
    let frame: Checked = serde_json::from_slice(last).map_err(|_| Refusal::Corrupt)?;
    let event = frame.frame.event;
    if hash(&serde_json::to_vec(&event).map_err(|_| Refusal::Corrupt)?) != expected
        || !matches!(event, Event::ReserveAndDispatch(actual) if actual == *target)
    {
        return Err(Refusal::Identity);
    }
    Ok(())
}
