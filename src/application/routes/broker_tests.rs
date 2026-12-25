//! Transport-fixture tests for the inactive broker.
use super::*;
use crate::application::project::{MachineKey, ProjectScopeKey};
use std::path::PathBuf;

const SOURCE: PeerRef = PeerRef(10);
const DESTINATION: PeerRef = PeerRef(20);
const FOREIGN: PeerRef = PeerRef(30);
const MANIFEST: &str = "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: a\n  - name: b\n    services: [{ name: http, port: 8080, protocol: tcp }]\nroutes: [{ from: a, to: b, service: http }]\n";

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Fault {
    Connect,
    Delivery,
    Cancel,
    Replacement,
}

#[derive(Default)]
struct Fake {
    peers: HashMap<PeerRef, RunKey>,
    connects: Vec<(StreamId, BoundRoute)>,
    frames: Vec<(StreamId, Direction, Vec<u8>)>,
    cancels: Vec<StreamId>,
    faults: std::collections::HashSet<Fault>,
    closed: bool,
    replacement_incarnation: bool,
}

impl Fake {
    fn exact(&self, expected: &BoundRoute) -> RouteResult<()> {
        [&expected.source, &expected.destination]
            .iter()
            .all(|peer| self.peers.get(&peer.channel) == Some(&peer.run))
            .then_some(())
            .ok_or(RouteError::Stale)
    }
}

impl Transport for Fake {
    fn broker_identity(&self) -> BrokerIdentity {
        BrokerIdentity {
            installation: [1; 16],
            incarnation: if self.replacement_incarnation {
                [3; 16]
            } else {
                [2; 16]
            },
        }
    }

    fn identify(&mut self, peer: PeerRef, _deadline: Instant) -> RouteResult<RunKey> {
        self.peers
            .get(&peer)
            .cloned()
            .ok_or(RouteError::UnknownPeer)
    }

    fn connect(&mut self, id: StreamId, route: &BoundRoute, _deadline: Instant) -> RouteResult<()> {
        self.exact(route)?;
        self.connects.push((id, route.clone()));
        if self.faults.contains(&Fault::Connect) {
            Err(RouteError::Hold)
        } else {
            Ok(())
        }
    }

    fn deliver(&mut self, delivery: Delivery<'_>) -> RouteResult<()> {
        if self.faults.contains(&Fault::Replacement) {
            self.peers.remove(&delivery.expected.destination.channel);
        }
        self.exact(delivery.expected)?;
        if Instant::now() >= delivery.deadline {
            return Err(RouteError::Stale);
        }
        self.frames
            .push((delivery.id, delivery.direction, delivery.frame.to_vec()));
        if self.faults.contains(&Fault::Delivery) {
            Err(RouteError::Hold)
        } else {
            Ok(())
        }
    }

    fn cancel(&mut self, id: StreamId, _deadline: Instant) -> RouteResult<()> {
        self.cancels.push(id);
        if self.faults.contains(&Fault::Cancel) {
            Err(RouteError::Hold)
        } else {
            Ok(())
        }
    }

    fn drained(&mut self, _id: StreamId, _deadline: Instant) -> RouteResult<bool> {
        Ok(self.closed)
    }
}

fn scope() -> ProjectScopeKey {
    ProjectScopeKey(PathBuf::from("/fixture/veltile.yaml"))
}

fn run(machine: &str, project: ProjectScopeKey) -> RunKey {
    RunKey {
        machine: MachineKey {
            scope: project,
            machine: machine.into(),
        },
        generation: "a".repeat(32),
        attempt: "b".repeat(32),
    }
}

fn fixture() -> RouteResult<(Broker, Fake)> {
    let policy = RoutePolicy::compile(scope(), MANIFEST)?;
    let mut transport = Fake::default();
    transport.peers.insert(SOURCE, run("a", scope()));
    transport.peers.insert(DESTINATION, run("b", scope()));
    transport.peers.insert(
        FOREIGN,
        run(
            "foreign",
            ProjectScopeKey(PathBuf::from("/separate/veltile.yaml")),
        ),
    );
    Ok((Broker::new(policy, transport.broker_identity())?, transport))
}

fn open(broker: &mut Broker, transport: &mut Fake) -> RouteResult<Session> {
    let permit = broker.issue(transport, SOURCE, DESTINATION, "http")?;
    broker.connect(transport, permit)
}

#[test]
fn default_deny_foreign_unknown_and_reverse_connections() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    for (from, to, service) in [
        (DESTINATION, SOURCE, "http"),
        (SOURCE, DESTINATION, "ssh"),
        (SOURCE, FOREIGN, "http"),
        (SOURCE, SOURCE, "http"),
        (SOURCE, PeerRef(99), "http"),
    ] {
        assert!(broker.issue(&mut transport, from, to, service).is_err());
    }
    assert_eq!(transport.connects, []);
    let mut blank = Broker::new(
        RoutePolicy::compile(
            scope(),
            &MANIFEST.replace("routes: [{ from: a, to: b, service: http }]\n", ""),
        )?,
        transport.broker_identity(),
    )?;
    assert!(
        blank
            .issue(&mut transport, SOURCE, DESTINATION, "http")
            .is_err()
    );
    Ok(())
}

#[test]
fn exact_port_stream_and_direction_own_the_channel() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    let session = open(&mut broker, &mut transport)?;
    let route = &transport.connects[0].1;
    assert_eq!(route.service, ServicePort(8080));
    assert_eq!(route.source.run, run("a", scope()));
    assert_eq!(route.destination.run, run("b", scope()));
    assert!(
        broker
            .send(&mut transport, &session, FOREIGN, b"foreign")
            .is_err()
    );
    broker.send(&mut transport, &session, SOURCE, b"question")?;
    broker.send(&mut transport, &session, DESTINATION, b"answer")?;
    assert_eq!(
        transport.frames,
        [
            (session.0, Direction::Request, b"question".to_vec()),
            (session.0, Direction::Response, b"answer".to_vec())
        ]
    );
    Ok(())
}

#[test]
fn recreated_endpoint_never_spends_stale_permit() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    let permit = broker.issue(&mut transport, SOURCE, DESTINATION, "http")?;
    transport
        .peers
        .get_mut(&DESTINATION)
        .ok_or(RouteError::UnknownPeer)?
        .attempt = "c".repeat(32);
    assert_eq!(
        broker.connect(&mut transport, permit).unwrap_err(),
        RouteError::Stale
    );
    assert_eq!(transport.connects, []);
    Ok(())
}

#[test]
fn cross_broker_capability_rejected_before_connect() -> RouteResult<()> {
    let (mut original, mut transport) = fixture()?;
    let (mut other, _) = fixture()?;
    let permit = original.issue(&mut transport, SOURCE, DESTINATION, "http")?;
    assert!(other.connect(&mut transport, permit).is_err());
    assert_eq!(transport.connects, []);
    Ok(())
}

#[test]
fn revoke_and_pending_revision_close_admission_no_data() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    let session = open(&mut broker, &mut transport)?;
    let stale = broker.issue(&mut transport, SOURCE, DESTINATION, "http")?;
    broker.begin_revoke_all(&mut transport)?;
    assert_eq!(transport.cancels, [session.0]);
    assert!(
        broker
            .send(&mut transport, &session, SOURCE, b"late")
            .is_err()
    );
    assert!(
        broker
            .issue(&mut transport, SOURCE, DESTINATION, "http")
            .is_err()
    );
    assert!(broker.connect(&mut transport, stale).is_err());
    assert!(
        broker
            .install(RoutePolicy::compile(scope(), MANIFEST)?)
            .is_err()
    );
    assert_eq!(broker.reap_drained(&mut transport), Err(RouteError::Hold));
    transport.closed = true;
    assert_eq!(broker.reap_drained(&mut transport)?, 1);
    broker.install(RoutePolicy::compile(
        scope(),
        &format!("{MANIFEST}# next revision\n"),
    )?)?;
    assert!(
        broker
            .send(&mut transport, &session, SOURCE, b"old-session")
            .is_err()
    );
    assert_eq!(transport.frames, []);
    Ok(())
}

#[test]
fn changed_attempt_fences_established_stream() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    let session = open(&mut broker, &mut transport)?;
    transport
        .peers
        .get_mut(&SOURCE)
        .ok_or(RouteError::UnknownPeer)?
        .attempt = "e".repeat(32);
    assert_eq!(
        broker.send(&mut transport, &session, SOURCE, b"late"),
        Err(RouteError::Hold)
    );
    assert_eq!(transport.cancels, [session.0]);
    assert_eq!(transport.frames, []);
    assert!(
        broker
            .send(&mut transport, &session, SOURCE, b"repeat")
            .is_err()
    );
    assert_eq!(transport.cancels, [session.0]);
    Ok(())
}

#[test]
fn uncertain_connect_and_cancel_hold_quota_until_drain_proof() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    transport.faults.insert(Fault::Connect);
    transport.faults.insert(Fault::Cancel);
    let permit = broker.issue(&mut transport, SOURCE, DESTINATION, "http")?;
    assert_eq!(
        broker.connect(&mut transport, permit).unwrap_err(),
        RouteError::Hold
    );
    assert_eq!(transport.connects.len(), 1);
    assert_eq!(transport.cancels.len(), 1);
    assert_eq!(broker.streams.len(), 1);
    assert_eq!(broker.reap_drained(&mut transport), Err(RouteError::Hold));
    assert_eq!(broker.streams.len(), 1);
    transport.closed = true;
    assert_eq!(broker.reap_drained(&mut transport)?, 1);
    assert_eq!(broker.streams.len(), 0);
    Ok(())
}

#[test]
fn pending_permits_and_active_streams_share_per_route_limit() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    let _session = open(&mut broker, &mut transport)?;
    for _ in 1..MAX_SESSIONS_PER_ROUTE {
        let _permit = broker.issue(&mut transport, SOURCE, DESTINATION, "http")?;
    }
    assert_eq!(
        broker
            .issue(&mut transport, SOURCE, DESTINATION, "http")
            .unwrap_err(),
        RouteError::Limit
    );
    assert_eq!(transport.connects.len(), 1);
    Ok(())
}

#[test]
fn frame_and_total_byte_budgets_never_deliver_excess() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    let session = open(&mut broker, &mut transport)?;
    assert_eq!(
        broker.send(&mut transport, &session, SOURCE, &vec![0; MAX_FRAME + 1]),
        Err(RouteError::Limit)
    );
    broker
        .streams
        .get_mut(&session.0)
        .ok_or(RouteError::Denied)?
        .bytes = MAX_BYTES - 1;
    broker.send(&mut transport, &session, SOURCE, b"x")?;
    assert_eq!(
        broker.send(&mut transport, &session, SOURCE, b"x"),
        Err(RouteError::Limit)
    );
    assert_eq!(transport.frames.len(), 1);
    Ok(())
}

#[test]
fn expiry_timer_and_expired_permit_fence_routes() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    let session = open(&mut broker, &mut transport)?;
    broker
        .streams
        .get_mut(&session.0)
        .ok_or(RouteError::Denied)?
        .lease
        .expires = Instant::now();
    let permit = broker.issue(&mut transport, SOURCE, DESTINATION, "http")?;
    broker
        .pending
        .get_mut(&permit.0)
        .ok_or(RouteError::Denied)?
        .expires = Instant::now();
    broker.maintain(&mut transport)?;
    assert!(broker.connect(&mut transport, permit).is_err());
    assert!(
        broker
            .send(&mut transport, &session, SOURCE, b"late")
            .is_err()
    );
    assert_eq!(transport.cancels, [session.0]);
    assert_eq!(transport.frames, []);
    Ok(())
}

#[test]
fn effect_time_replacement_is_refused_by_transport_fence() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    let session = open(&mut broker, &mut transport)?;
    transport.faults.insert(Fault::Replacement);
    assert_eq!(
        broker.send(&mut transport, &session, SOURCE, b"must not send"),
        Err(RouteError::Hold)
    );
    assert_eq!(transport.frames, []);
    assert_eq!(transport.cancels, [session.0]);
    Ok(())
}

#[test]
fn repeated_revoke_does_not_reissue_a_possibly_sent_cancel() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    let session = open(&mut broker, &mut transport)?;
    assert_eq!(
        broker.cancel_once(&mut transport, session.0, Instant::now()),
        Err(RouteError::Hold)
    );
    assert_eq!(transport.cancels, []);
    assert_eq!(broker.reap_drained(&mut transport), Err(RouteError::Hold));
    broker.maintain(&mut transport)?;
    assert_eq!(transport.cancels, [session.0]);
    assert_eq!(
        broker.begin_revoke(&mut transport, &session),
        Err(RouteError::Hold)
    );
    assert_eq!(transport.cancels, [session.0]);
    Ok(())
}

#[test]
fn idle_disconnected_peer_is_fenced_by_timer() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    let first = open(&mut broker, &mut transport)?;
    let second = open(&mut broker, &mut transport)?;
    transport.peers.remove(&SOURCE);
    broker.maintain(&mut transport)?;
    assert_eq!(transport.cancels.len(), 2);
    assert!(transport.cancels.contains(&first.0) && transport.cancels.contains(&second.0));
    assert_eq!(transport.frames, []);
    Ok(())
}

#[test]
fn replacement_transport_incarnation_cannot_send_cancel_or_release_old_stream() -> RouteResult<()> {
    let (mut broker, mut transport) = fixture()?;
    let session = open(&mut broker, &mut transport)?;
    transport.replacement_incarnation = true;
    transport.closed = true;
    assert!(
        broker
            .send(&mut transport, &session, SOURCE, b"orphan")
            .is_err()
    );
    assert_eq!(transport.frames, []);
    assert_eq!(transport.cancels, []);
    assert_eq!(broker.reap_drained(&mut transport), Err(RouteError::Hold));
    assert_eq!(broker.streams.len(), 1);
    assert!(
        broker
            .issue(&mut transport, SOURCE, DESTINATION, "http")
            .is_err()
    );
    Ok(())
}
