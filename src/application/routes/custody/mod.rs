//! Private project-scoped Linux route custody. Account→project→route lock
//! order required. No public effect or shutdown path is wired.
mod anchor;
mod coordination;
mod records;
mod storage;
mod ticket_read;
#[allow(clippy::redundant_pub_crate)]
pub(crate) use ticket_read::{read_route_manifest, read_route_registry};
#[cfg(test)]
mod tests;
use super::{broker::BrokerIdentity, policy::RoutePolicy};
use records::{Checkpoint, CurrentRun, Event, Genesis, Ledger};
#[cfg(test)]
use records::{CurrentPair, Id, Reservation, VerifiedDrain};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs::File;
use storage::{GENESIS, Inode, LOCK, NAMESPACE};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    Identity,
    Denied,
    Busy,
    Corrupt,
    Capacity,
    Hold,
}
impl From<std::io::Error> for Refusal {
    fn from(_: std::io::Error) -> Self {
        Self::Hold
    }
}
type Decision<T> = Result<T, Refusal>;

/// Pre-existing separately verified scope and checkpoint pin. Never derive
/// from the record being checked or an uncommitted returned proposal.
#[derive(Clone, Debug)]
struct Authority {
    scope: Inode,
    namespace: Inode,
    lock: Inode,
    genesis: Genesis,
    genesis_sha256: records::Digest,
    anchored: Checkpoint,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    sequence: u32,
    prior: records::Digest,
    event: Event,
}
#[derive(Debug)]
struct Store<'a> {
    scope: &'a File,
    namespace: File,
    lock: storage::HeldLock,
    authority: Authority,
    ledger: Ledger,
}
impl<'a> Store<'a> {
    fn open(scope: &'a File, authority: Authority, live_broker: BrokerIdentity) -> Decision<Self> {
        // The current broker incarnation is separately obtained from actual
        // process/installation custody, never copied from stored genesis.
        if live_broker != authority.genesis.broker() {
            return Err(Refusal::Identity);
        }
        let uid = storage::uid()?;
        if !authority.genesis.valid() || authority.anchored.sequence > records::MAX_RECORDS {
            return Err(Refusal::Corrupt);
        }
        storage::verify(scope, uid, true, authority.scope)?;
        if Inode::of(scope)? != authority.scope {
            return Err(Refusal::Identity);
        }
        let namespace = storage::open_at(scope, NAMESPACE, libc::O_RDONLY | libc::O_DIRECTORY)?;
        storage::verify(&namespace, uid, true, authority.scope)?;
        let lock = storage::open_at(&namespace, LOCK, libc::O_RDWR | libc::O_NONBLOCK)?;
        storage::verify(&lock, uid, false, authority.scope)?;
        let lock = storage::HeldLock::acquire(lock)?;
        let mut store = Self {
            scope,
            namespace,
            lock,
            authority,
            ledger: Ledger::default(),
        };
        store.revalidate()?;
        store.ledger = store.replay()?;
        store.revalidate()?;
        Ok(store)
    }
    fn revalidate(&self) -> Decision<()> {
        let uid = storage::uid()?;
        let device = self.authority.scope;
        storage::verify(self.scope, uid, true, device)?;
        storage::verify(&self.namespace, uid, true, device)?;
        storage::verify(&self.lock, uid, false, device)?;
        let named = storage::open_at(self.scope, NAMESPACE, libc::O_RDONLY | libc::O_DIRECTORY)?;
        storage::verify(&named, uid, true, device)?;
        let lock = storage::open_record(&self.namespace, LOCK, uid, device)?;
        if Inode::of(self.scope)? != self.authority.scope
            || Inode::of(&self.namespace)? != self.authority.namespace
            || Inode::of(&named)? != self.authority.namespace
            || Inode::of(&self.lock)? != self.authority.lock
            || Inode::of(&lock)? != self.authority.lock
            || lock.metadata()?.len() != 0
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    fn replay(&self) -> Decision<Ledger> {
        let uid = storage::uid()?;
        let device = self.authority.scope;
        let anchor = self.authority.anchored;
        let genesis = storage::read(&storage::open_record(
            &self.namespace,
            GENESIS,
            uid,
            device,
        )?)?;
        if digest(&genesis) != self.authority.genesis_sha256
            || serde_json::to_vec(&self.authority.genesis).map_err(|_| Refusal::Corrupt)? != genesis
        {
            return Err(Refusal::Identity);
        }
        self.inventory(anchor.sequence)?;
        let mut tip = self.authority.genesis_sha256;
        let mut ledger = Ledger::default();
        for sequence in 1..=anchor.sequence {
            let name = storage::record_name(sequence)?;
            let bytes = storage::read(&storage::open_record(&self.namespace, &name, uid, device)?)?;
            let frame: Frame = serde_json::from_slice(&bytes).map_err(|_| Refusal::Corrupt)?;
            if frame.sequence != sequence
                || frame.prior != tip
                || serde_json::to_vec(&frame).map_err(|_| Refusal::Corrupt)? != bytes
            {
                return Err(Refusal::Corrupt);
            }
            tip = digest(&bytes);
            ledger.replay(
                &self.authority.genesis,
                &frame.event,
                Checkpoint {
                    sequence,
                    sha256: tip,
                },
            )?;
        }
        if tip != anchor.sha256 {
            return Err(Refusal::Hold);
        }
        self.inventory(anchor.sequence)?;
        Ok(ledger)
    }
    fn inventory(&self, sequence: u32) -> Decision<()> {
        let count = sequence as usize + 2;
        let entries = storage::entries(&self.namespace, count)?;
        if entries.len() != count
            || !entries.contains(LOCK.to_bytes())
            || !entries.contains(GENESIS.to_bytes())
        {
            return Err(Refusal::Hold);
        }
        for number in 1..=sequence {
            if !entries.contains(storage::record_name(number)?.to_bytes()) {
                return Err(Refusal::Hold);
            }
        }
        Ok(())
    }
    /// Consumes lock scope. Durable suffix is not an independently committed
    /// checkpoint; reopening with old anchor necessarily HOLDs.
    #[cfg(test)]
    fn append(mut self, event: Event) -> Decision<Checkpoint> {
        self.append_held(event)
    }
    /// The independent anchor transaction can keep the same acquired route
    /// lock held across both durable publications and final checks.
    fn append_held(&mut self, event: Event) -> Decision<Checkpoint> {
        self.revalidate()?;
        self.ledger = self.replay()?;
        let sequence = self
            .authority
            .anchored
            .sequence
            .checked_add(1)
            .ok_or(Refusal::Capacity)?;
        if sequence > records::MAX_RECORDS {
            return Err(Refusal::Capacity);
        }
        let frame = Frame {
            sequence,
            prior: self.authority.anchored.sha256,
            event,
        };
        let encoded = serde_json::to_vec(&frame).map_err(|_| Refusal::Corrupt)?;
        let checkpoint = Checkpoint {
            sequence,
            sha256: digest(&encoded),
        };
        self.ledger
            .replay(&self.authority.genesis, &frame.event, checkpoint)?;
        storage::write_record(
            &self.namespace,
            &storage::record_name(sequence)?,
            storage::uid()?,
            self.authority.scope,
            &encoded,
        )?;
        self.authority.anchored = checkpoint;
        self.revalidate()?;
        self.replay()?;
        self.revalidate()?;
        Ok(checkpoint)
    }
    #[cfg(test)]
    fn reserve(
        self,
        policy: &RoutePolicy,
        pair: CurrentPair<'_>,
        service: &str,
        id: Id,
    ) -> Decision<Checkpoint> {
        let reservation = Reservation::joint(&self.authority.genesis, policy, pair, service, id)?;
        self.append(Event::Reserve(reservation))
    }
    #[cfg(test)]
    fn mark_may_dispatch(
        self,
        policy: &RoutePolicy,
        pair: CurrentPair<'_>,
        service: &str,
        id: Id,
    ) -> Decision<Checkpoint> {
        let reservation = Reservation::joint(&self.authority.genesis, policy, pair, service, id)?;
        self.ledger.require_joint(&reservation)?;
        self.append(Event::EffectMayDispatch(reservation))
    }
    #[cfg(test)]
    fn fence_run(self, policy: &RoutePolicy, run: CurrentRun<'_>) -> Decision<Checkpoint> {
        run.verify(&self.authority.genesis, policy)?;
        self.append(Event::FenceRun(run.endpoint.clone()))
    }
    #[cfg(test)]
    fn request_revoke(self, id: Id) -> Decision<Checkpoint> {
        self.append(Event::RevokeRequested(id))
    }
    #[cfg(test)]
    fn record_exact_drain(self, proof: VerifiedDrain) -> Decision<Checkpoint> {
        self.append(proof.into_event())
    }
    fn route_barrier(&self, policy: &RoutePolicy, run: CurrentRun<'_>) -> Decision<()> {
        run.verify(&self.authority.genesis, policy)?;
        self.revalidate()?;
        self.replay()?.route_barrier(run.endpoint)?;
        self.revalidate()
    }
    #[cfg(test)]
    fn close(self) -> Decision<()> {
        self.lock.finish()
    }
}
fn digest(bytes: &[u8]) -> records::Digest {
    Sha256::digest(bytes).into()
}
