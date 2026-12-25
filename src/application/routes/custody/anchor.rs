//! Separate project-authority anchor storage. No route activation authority.
use super::super::{broker::BrokerIdentity, policy::RoutePolicy};
use super::{
    Authority, Decision, Refusal, Store, digest,
    records::{
        Checkpoint, CurrentPair, CurrentRun, Digest, Event, Id, MAX_RECORDS, Reservation,
        SessionRequest, VerifiedDrain,
    },
    storage::{self, HeldLock, Inode},
};
use serde::{Deserialize, Serialize};
use std::fs::File;

/// Independently retained authority, never built from a discovered journal tip.
/// The caller must hold account/project and any sorted lifecycle authorities.
/// Threat model: cooperating trusted service account; rollback of *both*
/// stores and the independent expected tip is not covered.
#[derive(Clone, Debug)]
pub(super) struct AnchorPin {
    pub(super) parent: Inode,
    pub(super) directory: Inode,
    pub(super) lock: Inode,
    pub(super) route_genesis: Digest,
    pub(super) expected: AnchorTip,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AnchorTip {
    pub(super) checkpoint: Checkpoint,
    pub(super) anchor_digest: Digest,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AnchorRecord {
    pub(super) route_genesis: Digest,
    pub(super) previous_anchor: Digest,
    pub(super) checkpoint: Checkpoint,
}
struct Anchor<'a> {
    parent: &'a File,
    directory: &'a File,
    lock: HeldLock,
    pin: AnchorPin,
}
impl<'a> Anchor<'a> {
    fn open(parent: &'a File, directory: &'a File, pin: AnchorPin) -> Decision<Self> {
        storage::verify(directory, storage::uid()?, true, pin.directory)?;
        let lock = storage::open_at(directory, storage::LOCK, libc::O_RDWR | libc::O_NONBLOCK)?;
        storage::verify(&lock, storage::uid()?, false, pin.directory)?;
        if Inode::of(directory)? != pin.directory
            || Inode::of(&lock)? != pin.lock
            || lock.metadata()?.len() != 0
            || pin.expected.checkpoint.sequence > MAX_RECORDS
            || pin.expected.anchor_digest == [0; 32]
            || pin.route_genesis == [0; 32]
        {
            return Err(Refusal::Identity);
        }
        let lock = HeldLock::acquire(lock)?;
        let anchor = Self {
            parent,
            directory,
            lock,
            pin,
        };
        anchor.verify()?;
        Ok(anchor)
    }
    fn revalidate(&self) -> Decision<()> {
        let uid = storage::uid()?;
        storage::verify(self.parent, uid, true, self.pin.parent)?;
        let named_directory = storage::open_at(
            self.parent,
            c"route-anchor-v1",
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        storage::verify(&named_directory, uid, true, self.pin.directory)?;
        if Inode::of(self.parent)? != self.pin.parent
            || Inode::of(&named_directory)? != self.pin.directory
        {
            return Err(Refusal::Identity);
        }
        storage::verify(self.directory, uid, true, self.pin.directory)?;
        storage::verify(&self.lock, uid, false, self.pin.directory)?;
        let named = storage::open_record(self.directory, storage::LOCK, uid, self.pin.directory)?;
        if Inode::of(self.directory)? != self.pin.directory
            || Inode::of(&self.lock)? != self.pin.lock
            || Inode::of(&named)? != self.pin.lock
            || named.metadata()?.len() != 0
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    /// Read exactly the independently expected immutable prefix: no newer
    /// found tip, truncated files, extra entries, or implicit initialization.
    fn verify(&self) -> Decision<Vec<Checkpoint>> {
        self.revalidate()?;
        let final_seq = self.pin.expected.checkpoint.sequence;
        let count = final_seq as usize + 2;
        let entries = storage::entries(self.directory, count)?;
        if entries.len() != count || !entries.contains(storage::LOCK.to_bytes()) {
            return Err(Refusal::Hold);
        }
        let mut prior = [0; 32];
        let mut checkpoints = Vec::with_capacity(final_seq as usize + 1);
        for sequence in 0..=final_seq {
            let name = storage::record_name(sequence)?;
            if !entries.contains(name.to_bytes()) {
                return Err(Refusal::Hold);
            }
            let raw = storage::read(&storage::open_record(
                self.directory,
                &name,
                storage::uid()?,
                self.pin.directory,
            )?)?;
            let record: AnchorRecord =
                serde_json::from_slice(&raw).map_err(|_| Refusal::Corrupt)?;
            if serde_json::to_vec(&record).map_err(|_| Refusal::Corrupt)? != raw
                || record.previous_anchor != prior
                || record.route_genesis != self.pin.route_genesis
                || record.checkpoint.sequence != sequence
                || record.checkpoint.sha256 == [0; 32]
                || (sequence == 0 && record.checkpoint.sha256 != self.pin.route_genesis)
            {
                return Err(Refusal::Hold);
            }
            prior = digest(&raw);
            checkpoints.push(record.checkpoint);
        }
        if checkpoints.last() != Some(&self.pin.expected.checkpoint)
            || prior != self.pin.expected.anchor_digest
        {
            return Err(Refusal::Hold);
        }
        self.revalidate()?;
        Ok(checkpoints)
    }

    fn publish(&mut self, checkpoint: Checkpoint) -> Decision<AnchorTip> {
        self.verify()?;
        if Some(checkpoint.sequence) != self.pin.expected.checkpoint.sequence.checked_add(1)
            || checkpoint.sequence > MAX_RECORDS
            || checkpoint.sha256 == [0; 32]
        {
            return Err(Refusal::Hold);
        }
        let raw = serde_json::to_vec(&AnchorRecord {
            route_genesis: self.pin.route_genesis,
            previous_anchor: self.pin.expected.anchor_digest,
            checkpoint,
        })
        .map_err(|_| Refusal::Corrupt)?;
        storage::write_record(
            self.directory,
            &storage::record_name(checkpoint.sequence)?,
            storage::uid()?,
            self.pin.directory,
            &raw,
        )?;
        self.pin.expected = AnchorTip {
            checkpoint,
            anchor_digest: digest(&raw),
        };
        self.verify()?;
        Ok(self.pin.expected)
    }
}

/// A single transaction takes separate project anchor lock THEN route lock.
/// The enclosing account/project and lifecycle guards are mandatory prior to
/// entry. No current call site can dispatch a route using this prototype.
pub(super) struct AnchorLocation<'a> {
    pub(super) parent: &'a File,
    pub(super) directory: &'a File,
    pub(super) pin: AnchorPin,
}
pub(super) struct AnchoredStore<'a> {
    route: Store<'a>,
    anchor: Anchor<'a>,
}

/// Return proposed checkpoint while retaining both locks. Caller must publish
/// independent externally trusted tip before dropping the guards. Crash or
/// uncertain external publication leaves suffix HOLD. Not a permit or drain.
pub(super) struct PendingCommit<'a> {
    _held: AnchoredStore<'a>,
    pub(super) proposed: AnchorTip,
}
impl<'a> AnchoredStore<'a> {
    pub(super) fn open(
        scope: &'a File,
        authority: Authority,
        live_broker: BrokerIdentity,
        location: AnchorLocation<'a>,
    ) -> Decision<Self> {
        let AnchorLocation {
            parent: anchor_parent,
            directory: anchor_directory,
            pin,
        } = location;
        if authority.scope == pin.directory
            || authority.namespace == pin.directory
            || authority.lock == pin.lock
            || authority.genesis_sha256 != pin.route_genesis
            || authority.anchored != pin.expected.checkpoint
        {
            return Err(Refusal::Identity);
        }
        let anchor = Anchor::open(anchor_parent, anchor_directory, pin)?;
        let route = Store::open(scope, authority, live_broker)?;
        let held = Self { route, anchor };
        held.crosscheck()?;
        Ok(held)
    }
    fn crosscheck(&self) -> Decision<()> {
        self.route.revalidate()?;
        let checkpoints = self.anchor.verify()?;
        for checkpoint in checkpoints.into_iter().skip(1) {
            let raw = storage::read(&storage::open_record(
                &self.route.namespace,
                &storage::record_name(checkpoint.sequence)?,
                storage::uid()?,
                self.route.authority.scope,
            )?)?;
            if digest(&raw) != checkpoint.sha256 {
                return Err(Refusal::Hold);
            }
        }
        self.route.replay()?;
        self.route.revalidate()
    }
    /// Only legal ledger transitions pass `append_held`. Error never returns a
    /// permit or a replacement authority, and an unanchored record remains.
    fn commit(mut self, event: Event) -> Decision<PendingCommit<'a>> {
        self.crosscheck()?;
        let checkpoint = self.route.append_held(event)?;
        let proposed = self.anchor.publish(checkpoint)?;
        self.crosscheck()?;
        Ok(PendingCommit {
            _held: self,
            proposed,
        })
    }
    pub(super) fn reserve(
        self,
        policy: &RoutePolicy,
        pair: CurrentPair<'_>,
        service: &str,
        request: SessionRequest,
    ) -> Decision<PendingCommit<'a>> {
        let reservation = Reservation::joint_bound(
            &self.route.authority.genesis,
            policy,
            pair,
            service,
            request,
        )?;
        self.commit(Event::Reserve(reservation))
    }
    pub(super) fn mark_may_dispatch(
        self,
        policy: &RoutePolicy,
        pair: CurrentPair<'_>,
        service: &str,
        request: SessionRequest,
    ) -> Decision<PendingCommit<'a>> {
        let reservation = Reservation::joint_bound(
            &self.route.authority.genesis,
            policy,
            pair,
            service,
            request,
        )?;
        self.route.ledger.require_joint(&reservation)?;
        self.commit(Event::EffectMayDispatch(reservation))
    }
    pub(super) fn fence_run(
        self,
        policy: &RoutePolicy,
        run: CurrentRun<'_>,
    ) -> Decision<PendingCommit<'a>> {
        run.verify(&self.route.authority.genesis, policy)?;
        self.commit(Event::FenceRun(run.endpoint.clone()))
    }
    pub(super) fn request_revoke(self, id: Id) -> Decision<PendingCommit<'a>> {
        self.commit(Event::RevokeRequested(id))
    }
    /// Caller closes the exact owned data gate before entering. Keep
    /// pending route charged and fence both exact attempts atomically.
    pub(super) fn quarantine_joint(
        self,
        policy: &RoutePolicy,
        pair: CurrentPair<'_>,
        service: &str,
        request: SessionRequest,
    ) -> Decision<PendingCommit<'a>> {
        let reservation = Reservation::joint_bound(
            &self.route.authority.genesis,
            policy,
            pair,
            service,
            request,
        )?;
        self.route.ledger.require_joint(&reservation)?;
        self.commit(Event::QuarantineJoint(reservation))
    }
    pub(super) fn route_barrier(&self, policy: &RoutePolicy, run: CurrentRun<'_>) -> Decision<()> {
        self.crosscheck()?;
        self.route.route_barrier(policy, run)?;
        self.crosscheck()
    }
    pub(super) fn record_exact_drain(self, proof: VerifiedDrain) -> Decision<PendingCommit<'a>> {
        self.commit(proof.into_event())
    }
}
