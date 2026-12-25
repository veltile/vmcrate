//! Single-owner host broker. Transport operations must complete or report
//! uncertainty within the supplied deadline. No asynchronous data queue or
//! ambient host socket is created here.

use super::policy::{RouteError, RoutePolicy, RouteResult, ServicePort};
use crate::application::project::RunKey;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const MAX_SESSIONS: usize = 128;
const MAX_SESSIONS_PER_ROUTE: usize = 8;
const MAX_FRAME: usize = 64 * 1024;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const LIFETIME: Duration = Duration::from_secs(300);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);
static NEXT_BROKER: AtomicU64 = AtomicU64::new(1);

/// A channel identifier from the trusted provider adapter, not from guest
/// arguments. It has no authorization meaning without `identify()`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct PeerRef(pub(super) u64);

/// Trusted host installation and fresh process incarnation, produced by
/// the actual provider adapter. No guest or persisted user token is a source.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct BrokerIdentity {
    pub(super) installation: [u8; 16],
    pub(super) incarnation: [u8; 16],
}

/// Host-only routing id. Construction is confined to Broker; do not
/// serialize this as an unauthenticated guest-supplied capability.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct StreamId {
    identity: BrokerIdentity,
    broker: u64,
    sequence: u64,
}

#[derive(Debug)]
pub(super) struct Permit(StreamId);

#[derive(Debug)]
pub(super) struct Session(StreamId);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct BoundEndpoint {
    pub(super) channel: PeerRef,
    pub(super) run: RunKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct BoundRoute {
    pub(super) epoch: [u8; 32],
    pub(super) source: BoundEndpoint,
    pub(super) destination: BoundEndpoint,
    pub(super) service: ServicePort,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Direction {
    Request,
    Response,
}

#[derive(Debug)]
pub(super) struct Delivery<'a> {
    pub(super) id: StreamId,
    pub(super) expected: &'a BoundRoute,
    pub(super) direction: Direction,
    pub(super) frame: &'a [u8],
    pub(super) deadline: Instant,
}

/// Trusted transport port: identify must prove the exact current
/// authenticated peer, provider process and generation/attempt. A controller
/// must not construct it from an address, guest string, CID, or cached status.
///
/// connect may only open the registered service on the bound destination
/// via the authenticated channel. connect and deliver MUST use the supplied
/// bound endpoint identity as an effect-time fence within the provider, not
/// rely only on identify's earlier observation. deliver is synchronously
/// bounded, for this same stream, never directly routed on the host network. cancel fences the
/// exact stream, and drained requires proof of closure including buffered or
/// in-flight provider writes. The public feature remains disabled until a
/// real adapter demonstrates that contract.
pub(super) trait Transport {
    fn broker_identity(&self) -> BrokerIdentity;
    fn identify(&mut self, channel: PeerRef, deadline: Instant) -> RouteResult<RunKey>;
    fn connect(&mut self, id: StreamId, route: &BoundRoute, deadline: Instant) -> RouteResult<()>;
    fn deliver(&mut self, delivery: Delivery<'_>) -> RouteResult<()>;
    fn cancel(&mut self, id: StreamId, deadline: Instant) -> RouteResult<()>;
    fn drained(&mut self, id: StreamId, deadline: Instant) -> RouteResult<bool>;
}

#[derive(Clone, Debug)]
struct Lease {
    route: BoundRoute,
    expires: Instant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Connecting,
    Active,
    CancelPending,
    Draining,
}

#[derive(Debug)]
struct Stream {
    lease: Lease,
    phase: Phase,
    bytes: usize,
}

#[derive(Debug)]
pub(super) struct Broker {
    identity: BrokerIdentity,
    id: u64,
    sequence: u64,
    enabled: bool,
    policy: RoutePolicy,
    pending: HashMap<StreamId, Lease>,
    streams: HashMap<StreamId, Stream>,
}

impl Broker {
    pub(super) fn new(policy: RoutePolicy, identity: BrokerIdentity) -> RouteResult<Self> {
        if identity.installation == [0; 16] || identity.incarnation == [0; 16] {
            return Err(RouteError::Denied);
        }
        let id = NEXT_BROKER
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| RouteError::Limit)?;
        Ok(Self {
            identity,
            id,
            sequence: 0,
            policy,
            enabled: true,
            pending: HashMap::new(),
            streams: HashMap::new(),
        })
    }

    /// Admission consumes no provider connect. Both endpoints and the
    /// current manifest must authorize this exact directional tuple.
    pub(super) fn issue(
        &mut self,
        transport: &mut impl Transport,
        source: PeerRef,
        destination: PeerRef,
        service: &str,
    ) -> RouteResult<Permit> {
        self.expire_pending();
        if transport.broker_identity() != self.identity
            || !self.enabled
            || source == destination
            || service.len() > 128
        {
            return Err(RouteError::Denied);
        }
        if self.pending.len() + self.streams.len() >= MAX_SESSIONS {
            return Err(RouteError::Limit);
        }
        let expires = Instant::now() + LIFETIME;
        let deadline = control_deadline(expires)?;
        let source = BoundEndpoint {
            channel: source,
            run: transport.identify(source, deadline)?,
        };
        let destination = BoundEndpoint {
            channel: destination,
            run: transport.identify(destination, deadline)?,
        };
        let service = self
            .policy
            .authorize(&source.run, &destination.run, service)?;
        let route = BoundRoute {
            epoch: self.policy.epoch,
            source,
            destination,
            service,
        };
        if self.route_count(&route) >= MAX_SESSIONS_PER_ROUTE {
            return Err(RouteError::Limit);
        }
        self.sequence = self.sequence.checked_add(1).ok_or(RouteError::Limit)?;
        let id = StreamId {
            identity: self.identity,
            broker: self.id,
            sequence: self.sequence,
        };
        self.pending.insert(id, Lease { route, expires });
        Ok(Permit(id))
    }

    fn route_count(&self, route: &BoundRoute) -> usize {
        let same = |lease: &Lease| {
            lease.route.source.run.machine == route.source.run.machine
                && lease.route.destination.run.machine == route.destination.run.machine
                && lease.route.service == route.service
        };
        self.pending.values().filter(|lease| same(lease)).count()
            + self
                .streams
                .values()
                .filter(|stream| same(&stream.lease))
                .count()
    }

    /// Spend the permit exactly once. A connecting record is retained if
    /// the attempted transport outcome is uncertain.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "opaque permit is intentionally consumed by this operation"
    )]
    pub(super) fn connect(
        &mut self,
        transport: &mut impl Transport,
        permit: Permit,
    ) -> RouteResult<Session> {
        let id = permit.0;
        if (id.identity, id.broker) != (self.identity, self.id) {
            return Err(RouteError::Denied);
        }
        let lease = self.pending.remove(&id).ok_or(RouteError::Stale)?;
        let deadline = self.recheck(transport, &lease)?;
        self.streams.insert(
            id,
            Stream {
                lease: lease.clone(),
                phase: Phase::Connecting,
                bytes: 0,
            },
        );
        let result = transport
            .connect(id, &lease.route, deadline)
            .and_then(|()| self.recheck_at(transport, &lease, deadline).map(drop));
        if result.is_err() {
            return self.cancel_failed(transport, id);
        }
        self.streams.get_mut(&id).ok_or(RouteError::Hold)?.phase = Phase::Active;
        Ok(Session(id))
    }

    /// Reverify both authenticated bindings at the point of use.
    fn recheck(&self, transport: &mut impl Transport, lease: &Lease) -> RouteResult<Instant> {
        self.recheck_at(transport, lease, control_deadline(lease.expires)?)
    }

    fn recheck_at(
        &self,
        transport: &mut impl Transport,
        lease: &Lease,
        deadline: Instant,
    ) -> RouteResult<Instant> {
        if transport.broker_identity() != self.identity
            || !self.enabled
            || lease.route.epoch != self.policy.epoch
        {
            return Err(RouteError::Stale);
        }
        let deadline = deadline.min(lease.expires);
        for endpoint in [&lease.route.source, &lease.route.destination] {
            if Instant::now() >= deadline
                || transport.identify(endpoint.channel, deadline)? != endpoint.run
            {
                return Err(RouteError::Stale);
            }
        }
        if Instant::now() >= deadline {
            return Err(RouteError::Stale);
        }
        Ok(deadline)
    }

    /// The adapter supplies the authenticated ingress channel. Replies
    /// belong to the same established stream; a reverse connection still
    /// needs an independent directional route and permit.
    pub(super) fn send(
        &mut self,
        transport: &mut impl Transport,
        session: &Session,
        sender: PeerRef,
        frame: &[u8],
    ) -> RouteResult<()> {
        let id = session.0;
        let stream = self
            .streams
            .get(&id)
            .filter(|stream| stream.phase == Phase::Active)
            .ok_or(RouteError::Denied)?;
        let direction = if sender == stream.lease.route.source.channel {
            Direction::Request
        } else if sender == stream.lease.route.destination.channel {
            Direction::Response
        } else {
            return Err(RouteError::Denied);
        };
        let lease = stream.lease.clone();
        if frame.is_empty()
            || frame.len() > MAX_FRAME
            || stream
                .bytes
                .checked_add(frame.len())
                .is_none_or(|total| total > MAX_BYTES)
        {
            return Err(RouteError::Limit);
        }
        let Ok(deadline) = self.recheck(transport, &lease) else {
            return self.cancel_failed(transport, id);
        };
        self.streams.get_mut(&id).ok_or(RouteError::Hold)?.bytes += frame.len();
        if transport
            .deliver(Delivery {
                id,
                expected: &lease.route,
                direction,
                frame,
                deadline,
            })
            .is_err()
            || Instant::now() >= deadline
        {
            return self.cancel_failed(transport, id);
        }
        Ok(())
    }

    fn cancel_failed<T>(&mut self, transport: &mut impl Transport, id: StreamId) -> RouteResult<T> {
        self.cancel_once(transport, id, Instant::now() + CONTROL_TIMEOUT)?;
        Err(RouteError::Hold)
    }

    fn cancel_once(
        &mut self,
        transport: &mut impl Transport,
        id: StreamId,
        deadline: Instant,
    ) -> RouteResult<()> {
        let stream = self.streams.get_mut(&id).ok_or(RouteError::Denied)?;
        if stream.phase == Phase::Draining {
            return Err(RouteError::Hold);
        }
        stream.phase = Phase::CancelPending;
        if transport.broker_identity() != self.identity || Instant::now() >= deadline {
            return Err(RouteError::Hold);
        }
        stream.phase = Phase::Draining;
        transport.cancel(id, deadline).map_err(|_| RouteError::Hold)
    }

    /// Begin cancellation: success is not a confirmed drain.
    pub(super) fn begin_revoke(
        &mut self,
        transport: &mut impl Transport,
        session: &Session,
    ) -> RouteResult<()> {
        self.cancel_once(transport, session.0, Instant::now() + CONTROL_TIMEOUT)
    }

    /// Policy changes close admission before cancellation. Unknown closes
    /// retain their quota until the same adapter proves drain.
    pub(super) fn begin_revoke_all(&mut self, transport: &mut impl Transport) -> RouteResult<()> {
        self.enabled = false;
        self.pending.clear();
        let ids: Vec<_> = self
            .streams
            .iter()
            .filter(|(_, stream)| stream.phase != Phase::Draining)
            .map(|(id, _)| *id)
            .collect();
        let deadline = Instant::now() + CONTROL_TIMEOUT;
        let mut uncertain = false;
        for id in ids {
            uncertain |= self.cancel_once(transport, id, deadline).is_err();
        }
        if uncertain {
            Err(RouteError::Hold)
        } else {
            Ok(())
        }
    }

    pub(super) fn reap_drained(&mut self, transport: &mut impl Transport) -> RouteResult<usize> {
        if transport.broker_identity() != self.identity {
            return Err(RouteError::Hold);
        }
        let ids: Vec<_> = self
            .streams
            .iter()
            .filter(|(_, stream)| stream.phase == Phase::Draining)
            .map(|(id, _)| *id)
            .collect();
        let deadline = Instant::now() + CONTROL_TIMEOUT;
        let mut released = 0;
        for id in ids {
            if Instant::now() < deadline && transport.drained(id, deadline).unwrap_or(false) {
                self.streams.remove(&id);
                released += 1;
            }
        }
        if self
            .streams
            .values()
            .any(|stream| matches!(stream.phase, Phase::CancelPending | Phase::Draining))
        {
            return Err(RouteError::Hold);
        }
        Ok(released)
    }

    /// Apply a revision only after every prior session is terminal. A fresh
    /// broker does not reconstruct old permits, sessions or peer authority.
    pub(super) fn install(&mut self, policy: RoutePolicy) -> RouteResult<()> {
        if self.enabled
            || !self.pending.is_empty()
            || !self.streams.is_empty()
            || policy.scope != self.policy.scope
        {
            return Err(RouteError::Hold);
        }
        self.policy = policy;
        self.enabled = true;
        Ok(())
    }

    /// Host timer, not a guest request, fences every expired active
    /// stream and discards expired unspent permits. Transport cancellation
    /// has one bounded control window; uncertain streams remain charged.
    pub(super) fn maintain(&mut self, transport: &mut impl Transport) -> RouteResult<()> {
        self.expire_pending();
        let deadline = Instant::now() + CONTROL_TIMEOUT;
        let ids: Vec<_> = self
            .streams
            .iter()
            .filter(|(_, stream)| stream.phase != Phase::Draining)
            .map(|(id, _)| *id)
            .collect();
        let mut uncertain = false;
        for id in ids {
            let stream = self.streams.get(&id).ok_or(RouteError::Hold)?;
            let needs_cancel = stream.phase != Phase::Active
                || self.recheck_at(transport, &stream.lease, deadline).is_err();
            if needs_cancel {
                uncertain |= self.cancel_once(transport, id, deadline).is_err();
            }
        }
        if uncertain {
            Err(RouteError::Hold)
        } else {
            Ok(())
        }
    }

    fn expire_pending(&mut self) {
        let now = Instant::now();
        self.pending.retain(|_, lease| lease.expires > now);
    }
}

fn control_deadline(expires: Instant) -> RouteResult<Instant> {
    let now = Instant::now();
    if now >= expires {
        return Err(RouteError::Stale);
    }
    Ok(expires.min(now + CONTROL_TIMEOUT))
}

#[cfg(test)]
#[path = "broker_tests.rs"]
mod tests;
