//! Host-global generation lease; adapted from the prior V2 lease core.
//! One finite administrator budget spans all enrolled UIDs. Stop never
//! refunds a generation's CPU/RAM/disk reservation.
mod proof;
mod schema;

use crate::{Decision, Refusal};
pub(crate) use proof::{PurgeProof, TerminalProof};
pub use schema::LeaseKey;
pub use schema::{Binding, Genesis as Policy, Provider, ScopeSeal as Scope, Target};
pub(crate) use schema::{Event, RetiredAttempt, SCHEMA, SCHEMA_V2};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A finite logical quota, not physical free host capacity.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    pub vcpu: u32,
    pub memory_mib: u64,
    pub disk_bytes: u64,
}
impl Budget {
    pub fn valid(self) -> bool {
        self.vcpu > 0 && self.memory_mib > 0 && self.disk_bytes > 0
    }
    pub(crate) fn add(self, other: Self) -> Decision<Self> {
        Ok(Self {
            vcpu: self.vcpu.checked_add(other.vcpu).ok_or(Refusal::Capacity)?,
            memory_mib: self
                .memory_mib
                .checked_add(other.memory_mib)
                .ok_or(Refusal::Capacity)?,
            disk_bytes: self
                .disk_bytes
                .checked_add(other.disk_bytes)
                .ok_or(Refusal::Capacity)?,
        })
    }
    pub(crate) fn available(self, used: Self) -> Option<Self> {
        Some(Self {
            vcpu: self.vcpu.checked_sub(used.vcpu)?,
            memory_mib: self.memory_mib.checked_sub(used.memory_mib)?,
            disk_bytes: self.disk_bytes.checked_sub(used.disk_bytes)?,
        })
    }
}
const LEASE_LIMIT: usize = 1024;
const ATTEMPT_LIMIT: usize = 32;
pub type Digest = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AttemptPhase {
    Prepared,
    MayHaveDispatched,
    Started(Digest),
    Stopped(TerminalProof),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Run {
    attempt: String,
    spec_sha256: Option<Digest>,
    phase: AttemptPhase,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Closed {
    Cancelled(Digest),
    Purged(Digest),
}

#[derive(Clone, Debug)]
struct Lease {
    binding: Binding,
    attempts: Vec<Run>,
    closed: Option<Closed>,
}

impl Lease {
    fn latest(&self, target: &Target) -> Decision<&Run> {
        let current = self.attempts.last().ok_or(Refusal::Corrupt)?;
        if self.binding != target.binding
            || current.attempt != target.attempt
            || current.spec_sha256 != target.spec_sha256
        {
            return Err(Refusal::Identity);
        }
        Ok(current)
    }

    fn set_phase(&mut self, phase: AttemptPhase) -> Decision<()> {
        self.attempts.last_mut().ok_or(Refusal::Corrupt)?.phase = phase;
        Ok(())
    }

    fn conflicts_with(&self, prior: &LeaseKey, target: &Target) -> bool {
        if self.closed.is_some() {
            return false;
        }
        let key = &target.binding.key;
        let prior_scope = &self.binding.scope;
        let scope = &target.binding.scope;
        if prior.owner == key.owner {
            return prior.same_machine(key) || prior_scope != scope;
        }
        // Different projects cannot alias the same active state root. A
        // recycled inode/path is also held until the original lease retires.
        prior_scope.canonical_state_path_sha256 == scope.canonical_state_path_sha256
            || (prior_scope.state_device == scope.state_device
                && prior_scope.state_inode == scope.state_inode)
    }

    fn retired_attempts(&self) -> Decision<Vec<RetiredAttempt>> {
        self.attempts
            .iter()
            .map(|attempt| match attempt.phase {
                AttemptPhase::Stopped(proof) => Ok(RetiredAttempt {
                    attempt: attempt.attempt.clone(),
                    terminal_chain_sha256: proof.digest()?,
                }),
                _ => Err(Refusal::Uncertain),
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    Changed,
    AlreadyRecorded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub charged: Budget,
    pub remaining_quota: Budget,
    pub active_leases: usize,
    pub stopped_leases: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct Ledger {
    genesis: Policy,
    leases: BTreeMap<LeaseKey, Lease>,
    nonces: BTreeSet<String>,
    evidence: BTreeSet<Digest>,
}

impl Ledger {
    pub(crate) fn new(genesis: Policy) -> Decision<Self> {
        if !genesis.valid() {
            return Err(Refusal::Identity);
        }
        Ok(Self {
            genesis,
            leases: BTreeMap::new(),
            nonces: BTreeSet::new(),
            evidence: BTreeSet::new(),
        })
    }

    pub(crate) fn summary(&self) -> Decision<Summary> {
        let active = || self.leases.values().filter(|lease| lease.closed.is_none());
        let charged = active().try_fold(Budget::default(), |total, lease| {
            total.add(lease.binding.compute)
        })?;
        let remaining_quota = self
            .genesis
            .limit
            .available(charged)
            .ok_or(Refusal::Corrupt)?;
        Ok(Summary {
            charged,
            remaining_quota,
            active_leases: active().count(),
            stopped_leases: active()
                .filter(|lease| {
                    lease
                        .attempts
                        .last()
                        .is_some_and(|run| matches!(run.phase, AttemptPhase::Stopped(_)))
                })
                .count(),
        })
    }

    /// Atomic in-memory decision. Durable storage publishes only `Changed`.
    pub(crate) fn apply(&mut self, event: &Event) -> Decision<Outcome> {
        let mut candidate = self.clone();
        let outcome = candidate.transition(event)?;
        if outcome == Outcome::Changed {
            *self = candidate;
        }
        Ok(outcome)
    }

    fn transition(&mut self, event: &Event) -> Decision<Outcome> {
        if self.genesis.schema == SCHEMA_V2 {
            // V2 has no retirement/credit or Resume authority yet. The only
            // modeled growth record embodies reserve and MayHaveDispatched
            // together, never a reusable prepared token.
            return match event {
                Event::ReserveAndDispatch(target) => self.reserve_and_dispatch(target),
                _ => Err(Refusal::Identity),
            };
        }
        match event {
            Event::ReserveAndDispatch(_) => Err(Refusal::Identity),
            Event::Reserve(targets) => self.reserve(targets),
            Event::Dispatch(target) => self.dispatch(target),
            Event::Commit {
                target,
                start_sha256,
            } => self.commit(target, *start_sha256),
            Event::Stop { target, proof } => self.stop(target, proof),
            Event::Resume {
                previous,
                previous_terminal_sha256,
                next_attempt,
            } => self.resume(previous, *previous_terminal_sha256, next_attempt),
            Event::Cancel {
                target,
                never_dispatched_sha256,
            } => self.cancel(target, *never_dispatched_sha256),
            Event::Purge {
                target,
                retired,
                proof,
            } => self.purge(target, retired, proof),
        }
    }

    fn reserve_and_dispatch(&mut self, target: &Target) -> Decision<Outcome> {
        if self.reserve(std::slice::from_ref(target))? != Outcome::Changed
            || self.dispatch(target)? != Outcome::Changed
        {
            return Err(Refusal::Identity);
        }
        Ok(Outcome::Changed)
    }

    fn reserve(&mut self, targets: &[Target]) -> Decision<Outcome> {
        if targets.is_empty() || targets.len() > LEASE_LIMIT.saturating_sub(self.leases.len()) {
            return Err(Refusal::Capacity);
        }
        for target in targets {
            let key = &target.binding.key;
            if !target.valid(&self.genesis)
                || self.leases.contains_key(key)
                || self
                    .leases
                    .iter()
                    .any(|(prior, lease)| lease.conflicts_with(prior, target))
                || self
                    .leases
                    .keys()
                    .any(|prior| prior.generation == key.generation)
                || self
                    .leases
                    .values()
                    .any(|lease| lease.binding.disk_id == target.binding.disk_id)
                || !self.nonces.insert(target.attempt.clone())
            {
                return Err(Refusal::Identity);
            }
            self.leases.insert(
                key.clone(),
                Lease {
                    binding: target.binding.clone(),
                    attempts: vec![Run {
                        attempt: target.attempt.clone(),
                        spec_sha256: target.spec_sha256,
                        phase: AttemptPhase::Prepared,
                    }],
                    closed: None,
                },
            );
        }
        // The enclosing atomic candidate is discarded entirely if the
        // complete batch exceeds the certified quota.
        self.summary().map_err(|_| Refusal::Capacity)?;
        Ok(Outcome::Changed)
    }

    fn lookup(&mut self, target: &Target) -> Decision<&mut Lease> {
        let lease = self
            .leases
            .get_mut(&target.binding.key)
            .ok_or(Refusal::Identity)?;
        lease.latest(target)?;
        Ok(lease)
    }

    fn phase(&mut self, target: &Target) -> Decision<AttemptPhase> {
        let lease = self.lookup(target)?;
        if lease.closed.is_some() {
            return Err(Refusal::Identity);
        }
        Ok(lease.latest(target)?.phase)
    }

    fn remember(&mut self, digest: Digest) -> Decision<()> {
        if !nonzero(digest) || !self.evidence.insert(digest) {
            return Err(Refusal::Identity);
        }
        Ok(())
    }

    fn dispatch(&mut self, target: &Target) -> Decision<Outcome> {
        if self.phase(target)? != AttemptPhase::Prepared {
            // A repeated dispatch is never an idempotent permission.
            return Err(Refusal::Uncertain);
        }
        self.lookup(target)?
            .set_phase(AttemptPhase::MayHaveDispatched)?;
        Ok(Outcome::Changed)
    }

    fn commit(&mut self, target: &Target, proof: Digest) -> Decision<Outcome> {
        match self.phase(target)? {
            AttemptPhase::Started(existing) if existing == proof => {
                return Ok(Outcome::AlreadyRecorded);
            }
            AttemptPhase::MayHaveDispatched => {}
            _ => return Err(Refusal::Identity),
        }
        self.remember(proof)?;
        self.lookup(target)?
            .set_phase(AttemptPhase::Started(proof))?;
        Ok(Outcome::Changed)
    }

    fn stop(&mut self, target: &Target, proof: &TerminalProof) -> Decision<Outcome> {
        proof.verify_kind(self.genesis.provider)?;
        match self.phase(target)? {
            AttemptPhase::Stopped(existing) if &existing == proof => {
                return Ok(Outcome::AlreadyRecorded);
            }
            // A process can be stopped before its Ready commit was saved.
            AttemptPhase::MayHaveDispatched | AttemptPhase::Started(_) => {}
            _ => return Err(Refusal::Identity),
        }
        self.remember(proof.digest()?)?;
        self.lookup(target)?
            .set_phase(AttemptPhase::Stopped(*proof))?;
        Ok(Outcome::Changed)
    }

    fn resume(&mut self, previous: &Target, terminal: Digest, next: &str) -> Decision<Outcome> {
        let AttemptPhase::Stopped(proof) = self.phase(previous)? else {
            return Err(Refusal::Identity);
        };
        if proof.digest()? != terminal || !valid_id(next) || !self.nonces.insert(next.to_owned()) {
            return Err(Refusal::Identity);
        }
        let lease = self.lookup(previous)?;
        if lease.attempts.len() >= ATTEMPT_LIMIT {
            return Err(Refusal::Capacity);
        }
        lease.attempts.push(Run {
            attempt: next.to_owned(),
            spec_sha256: None,
            phase: AttemptPhase::Prepared,
        });
        // Same generation, disk, image and compute cost. No release or
        // second quota allocation is implied by a checked Stop.
        Ok(Outcome::Changed)
    }

    fn cancel(&mut self, target: &Target, proof: Digest) -> Decision<Outcome> {
        let lease = self.lookup(target)?;
        if lease.closed == Some(Closed::Cancelled(proof)) {
            return Ok(Outcome::AlreadyRecorded);
        }
        if lease.closed.is_some()
            || lease.attempts.len() != 1
            || lease.latest(target)?.phase != AttemptPhase::Prepared
        {
            return Err(Refusal::Uncertain);
        }
        self.remember(proof)?;
        self.lookup(target)?.closed = Some(Closed::Cancelled(proof));
        Ok(Outcome::Changed)
    }

    fn purge(
        &mut self,
        target: &Target,
        retired: &[RetiredAttempt],
        proof: &PurgeProof,
    ) -> Decision<Outcome> {
        let provider = self.genesis.provider;
        let lease = self.lookup(target)?;
        if lease.retired_attempts()? != retired || retired.is_empty() {
            return Err(Refusal::Identity);
        }
        let AttemptPhase::Stopped(terminal) = lease.latest(target)?.phase else {
            return Err(Refusal::Uncertain);
        };
        proof.verify(provider, &terminal)?;
        let digest = proof.digest()?;
        if lease.closed == Some(Closed::Purged(digest)) {
            return Ok(Outcome::AlreadyRecorded);
        }
        if lease.closed.is_some() {
            return Err(Refusal::Identity);
        }
        self.remember(digest)?;
        self.lookup(target)?.closed = Some(Closed::Purged(digest));
        Ok(Outcome::Changed)
    }
}

fn valid_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && value.bytes().any(|byte| byte != b'0')
}

const fn nonzero(value: Digest) -> bool {
    // Use a bytewise nonzero check without requiring const equality of arrays.
    let mut index = 0;
    while index < value.len() {
        if value[index] != 0 {
            return true;
        }
        index += 1;
    }
    false
}
