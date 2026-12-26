//! Exact route custody records; no provider effects.
use super::{Decision, Refusal};
use crate::application::{
    project::RunKey,
    routes::{broker::BrokerIdentity, policy::RoutePolicy, projection::project_launch},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub(super) type Id = [u8; 16];
pub(super) type Digest = [u8; 32];
pub(super) const MAX_SESSIONS: usize = 128;
const MAX_ACTIVE_PER_ROUTE: usize = 8;
pub(super) const MAX_RECORDS: u32 = 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Genesis {
    pub(super) schema: u8,
    pub(super) owner: String,
    pub(super) installation: Id,
    pub(super) incarnation: Id,
    pub(super) epoch: Digest,
}
impl Genesis {
    pub(super) fn valid(&self) -> bool {
        self.schema == 1
            && self
                .owner
                .strip_prefix('p')
                .is_some_and(|id| hex_id(id, 64))
            && self.installation != [0; 16]
            && self.incarnation != [0; 16]
            && self.epoch != [0; 32]
    }
    pub(super) const fn broker(&self) -> BrokerIdentity {
        BrokerIdentity {
            installation: self.installation,
            incarnation: self.incarnation,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Endpoint {
    pub(super) owner: String,
    pub(super) name: String,
    pub(super) generation: String,
    pub(super) attempt: String,
    pub(super) boot_nonce: Id,
    pub(super) projection_sha256: Digest,
}
impl Endpoint {
    fn valid(&self, genesis: &Genesis) -> bool {
        self.owner == genesis.owner
            && crate::security::check_vm_name(&self.name).is_ok()
            && hex_id(&self.generation, 32)
            && hex_id(&self.attempt, 32)
            && self.boot_nonce != [0; 16]
            && self.projection_sha256 != [0; 32]
    }
    fn same_machine(&self, other: &Self) -> bool {
        self.owner == other.owner && self.name == other.name
    }
    fn same_attempt(&self, other: &Self) -> bool {
        self.same_machine(other)
            && self.generation == other.generation
            && self.attempt == other.attempt
    }
}

/// Both pins must come from independently held launch reservations.
#[derive(Clone, Copy, Debug)]
pub(super) struct CurrentRun<'a> {
    pub(super) run: &'a RunKey,
    pub(super) endpoint: &'a Endpoint,
}
impl CurrentRun<'_> {
    pub(super) fn verify(&self, genesis: &Genesis, policy: &RoutePolicy) -> Decision<()> {
        let endpoint = self.endpoint;
        let owner = format!(
            "p{:x}",
            Sha256::digest(self.run.machine.scope.0.as_os_str().as_encoded_bytes())
        );
        let projection =
            project_launch(policy, self.run, genesis.broker()).map_err(|_| Refusal::Denied)?;
        if !endpoint.valid(genesis)
            || endpoint.owner != owner
            || endpoint.name != self.run.machine.machine
            || endpoint.generation != self.run.generation
            || endpoint.attempt != self.run.attempt
            || endpoint.projection_sha256 != projection.sha256
            || policy.epoch != genesis.epoch
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct CurrentPair<'a> {
    pub(super) source: CurrentRun<'a>,
    pub(super) destination: CurrentRun<'a>,
}

/// Exact two role challenges and correlated request IDs pinned before effect.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Correlations {
    pub(super) challenges: (Digest, Digest),
    pub(super) requests: (Id, Id),
}
#[derive(Clone, Debug)]
pub(super) struct SessionRequest {
    pub(super) id: Id,
    pub(super) correlations: Correlations,
}

impl Correlations {
    fn valid(&self) -> bool {
        self.challenges.0 != [0; 32]
            && self.challenges.1 != [0; 32]
            && self.challenges.0 != self.challenges.1
            && self.requests.0 != [0; 16]
            && self.requests.1 != [0; 16]
            && self.requests.0 != self.requests.1
    }
    #[cfg(test)]
    pub(super) fn fixture(id: Id) -> Self {
        let mut x = [0; 32];
        x[..16].copy_from_slice(&id);
        x[31] = 1;
        let mut y = x;
        y[31] = 2;
        let mut other = id;
        other[15] ^= 0xff;
        Self {
            challenges: (x, y),
            requests: (id, other),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reservation {
    pub(super) id: Id,
    pub(super) source: Endpoint,
    pub(super) destination: Endpoint,
    service: String,
    port: u16,
    correlations: Correlations,
}
impl Reservation {
    #[cfg(test)]
    pub(super) fn joint(
        genesis: &Genesis,
        policy: &RoutePolicy,
        pair: CurrentPair<'_>,
        service: &str,
        id: Id,
    ) -> Decision<Self> {
        Self::joint_bound(
            genesis,
            policy,
            pair,
            service,
            SessionRequest {
                id,
                correlations: Correlations::fixture(id),
            },
        )
    }
    pub(super) fn joint_bound(
        genesis: &Genesis,
        policy: &RoutePolicy,
        pair: CurrentPair<'_>,
        service: &str,
        request: SessionRequest,
    ) -> Decision<Self> {
        let SessionRequest { id, correlations } = request;
        let CurrentPair {
            source,
            destination,
        } = pair;
        source.verify(genesis, policy)?;
        destination.verify(genesis, policy)?;
        let port = policy
            .authorize(source.run, destination.run, service)
            .map_err(|_| Refusal::Denied)?
            .0;
        let reservation = Self {
            id,
            source: source.endpoint.clone(),
            destination: destination.endpoint.clone(),
            service: service.to_owned(),
            port,
            correlations,
        };
        reservation.valid(genesis)?;
        Ok(reservation)
    }
    fn valid(&self, genesis: &Genesis) -> Decision<()> {
        if !self.correlations.valid()
            || self.id == [0; 16]
            || !self.source.valid(genesis)
            || !self.destination.valid(genesis)
            || self.source.same_machine(&self.destination)
            || self.source.boot_nonce == self.destination.boot_nonce
            || self.port == 0
            || self.service.is_empty()
            || self.service.len() > 128
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    fn same_route(&self, other: &Self) -> bool {
        self.source.same_machine(&other.source)
            && self.destination.same_machine(&other.destination)
            && self.port == other.port
    }
    fn touches(&self, endpoint: &Endpoint) -> bool {
        self.source.same_machine(endpoint) || self.destination.same_machine(endpoint)
    }
    fn matches_current(&self, other: &Self, active: bool) -> bool {
        let compatible = |incoming: &Endpoint, existing: &Endpoint| {
            let conflict = if active {
                incoming.same_machine(existing)
            } else {
                incoming.same_attempt(existing)
            };
            !conflict || incoming == existing
        };
        compatible(&self.source, &other.source)
            && compatible(&self.source, &other.destination)
            && compatible(&self.destination, &other.source)
            && compatible(&self.destination, &other.destination)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Checkpoint {
    pub(super) sequence: u32,
    pub(super) sha256: Digest,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DrainEvidence {
    session: Id,
    revoke: Checkpoint,
    source: Endpoint,
    destination: Endpoint,
    source_ack: Digest,
    destination_ack: Digest,
}
/// Opaque receipt token. Until a trusted provider adapter verifies both actual
/// held-peer ACKs, only test fixtures can construct this type.
#[derive(Debug)]
pub(super) struct VerifiedDrain(DrainEvidence);
impl VerifiedDrain {
    #[cfg(test)]
    pub(super) fn fixture(
        reservation: &Reservation,
        revoke: Checkpoint,
        source_ack: Digest,
        destination_ack: Digest,
    ) -> Self {
        Self(DrainEvidence {
            session: reservation.id,
            revoke,
            source: reservation.source.clone(),
            destination: reservation.destination.clone(),
            source_ack,
            destination_ack,
        })
    }
    pub(super) fn into_event(self) -> Event {
        Event::DrainedExact(self.0)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Event {
    Reserve(Reservation),
    EffectMayDispatch(Reservation),
    QuarantineJoint(Reservation),
    FenceRun(Endpoint),
    RevokeRequested(Id),
    DrainedExact(DrainEvidence),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Reserved,
    EffectMayDispatch,
    Revoked(Checkpoint),
    Drained,
}
#[derive(Debug)]
struct Session {
    reservation: Reservation,
    phase: Phase,
}
#[derive(Debug, Default)]
pub(super) struct Ledger {
    sessions: BTreeMap<Id, Session>,
    fenced: BTreeSet<Endpoint>,
}
impl Ledger {
    pub(super) fn replay(
        &mut self,
        genesis: &Genesis,
        event: &Event,
        checkpoint: Checkpoint,
    ) -> Decision<()> {
        match event {
            Event::Reserve(reservation) => self.reserve(genesis, reservation),
            Event::EffectMayDispatch(reservation) => {
                self.require_joint(reservation)?;
                self.effect(reservation.id)
            }
            Event::QuarantineJoint(reservation) => self.quarantine_joint(reservation),
            Event::FenceRun(endpoint) => {
                if !endpoint.valid(genesis)
                    || self.fenced.iter().any(|prior| prior.same_attempt(endpoint))
                    || self.sessions.values().any(|session| {
                        [
                            &session.reservation.source,
                            &session.reservation.destination,
                        ]
                        .iter()
                        .any(|prior| prior.same_attempt(endpoint) && *prior != endpoint)
                    })
                    || !self.fenced.insert(endpoint.clone())
                {
                    return Err(Refusal::Hold);
                }
                Ok(())
            }
            Event::RevokeRequested(id) => self.revoke(*id, checkpoint),
            Event::DrainedExact(evidence) => self.drained(evidence),
        }
    }
    fn reserve(&mut self, genesis: &Genesis, reservation: &Reservation) -> Decision<()> {
        reservation.valid(genesis)?;
        if self.sessions.len() >= MAX_SESSIONS
            || self.sessions.contains_key(&reservation.id)
            || self.fenced.iter().any(|prior| {
                prior.same_attempt(&reservation.source)
                    || prior.same_attempt(&reservation.destination)
            })
            || self.sessions.values().any(|session| {
                !reservation.matches_current(&session.reservation, session.phase != Phase::Drained)
            })
            || self
                .sessions
                .values()
                .filter(|session| {
                    session.phase != Phase::Drained && reservation.same_route(&session.reservation)
                })
                .count()
                >= MAX_ACTIVE_PER_ROUTE
        {
            return Err(Refusal::Hold);
        }
        self.sessions.insert(
            reservation.id,
            Session {
                reservation: reservation.clone(),
                phase: Phase::Reserved,
            },
        );
        Ok(())
    }
    fn quarantine_joint(&mut self, reservation: &Reservation) -> Decision<()> {
        self.require_joint(reservation)?;
        let session = self
            .sessions
            .get(&reservation.id)
            .ok_or(Refusal::Identity)?;
        if session.phase != Phase::EffectMayDispatch {
            return Err(Refusal::Hold);
        }
        for endpoint in [&reservation.source, &reservation.destination] {
            if self
                .fenced
                .iter()
                .any(|prior| prior.same_attempt(endpoint) && prior != endpoint)
            {
                return Err(Refusal::Hold);
            }
        }
        self.fenced.insert(reservation.source.clone());
        self.fenced.insert(reservation.destination.clone());
        // Preserve pending custody and quota; no drain or terminal claim.
        Ok(())
    }
    fn effect(&mut self, id: Id) -> Decision<()> {
        let session = self.sessions.get_mut(&id).ok_or(Refusal::Identity)?;
        if session.phase != Phase::Reserved
            || self.fenced.contains(&session.reservation.source)
            || self.fenced.contains(&session.reservation.destination)
        {
            return Err(Refusal::Hold);
        }
        session.phase = Phase::EffectMayDispatch;
        Ok(())
    }
    fn revoke(&mut self, id: Id, checkpoint: Checkpoint) -> Decision<()> {
        let session = self.sessions.get_mut(&id).ok_or(Refusal::Identity)?;
        if !matches!(session.phase, Phase::Reserved | Phase::EffectMayDispatch)
            || !(self.fenced.contains(&session.reservation.source)
                || self.fenced.contains(&session.reservation.destination))
        {
            return Err(Refusal::Hold);
        }
        session.phase = Phase::Revoked(checkpoint);
        Ok(())
    }
    fn drained(&mut self, evidence: &DrainEvidence) -> Decision<()> {
        let session = self
            .sessions
            .get_mut(&evidence.session)
            .ok_or(Refusal::Identity)?;
        if session.phase != Phase::Revoked(evidence.revoke)
            || session.reservation.source != evidence.source
            || session.reservation.destination != evidence.destination
            || evidence.source_ack == [0; 32]
            || evidence.destination_ack == [0; 32]
            || evidence.source_ack == evidence.destination_ack
        {
            return Err(Refusal::Hold);
        }
        session.phase = Phase::Drained;
        Ok(())
    }
    /// Only route custody, never actual VM terminal proof. Even a zero-route
    /// endpoint requires its exact durable admission fence.
    pub(super) fn route_barrier(&self, endpoint: &Endpoint) -> Decision<()> {
        if !self.fenced.contains(endpoint)
            || self.sessions.values().any(|session| {
                session.reservation.touches(endpoint) && session.phase != Phase::Drained
            })
        {
            return Err(Refusal::Hold);
        }
        Ok(())
    }
    pub(super) fn require_joint(&self, reservation: &Reservation) -> Decision<()> {
        let session = self
            .sessions
            .get(&reservation.id)
            .ok_or(Refusal::Identity)?;
        if session.reservation != *reservation {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
}
fn hex_id(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && value.bytes().any(|byte| byte != b'0')
}
