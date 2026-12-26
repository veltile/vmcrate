//! Single native owner of the V3 root listener and original worker reapers.
//! A durable dispatch is not Ready, and a worker wait is not a guest terminal.
use super::{V3Accepted, V3Listener, V3Poll};
use crate::{
    Refusal,
    custody::VerifiedBrokerProcess,
    ledger::Digest,
    v3::{
        AuthenticatedCreate, CreateSession, NativeCreateOutcome, NativeDispatchState,
        NativeOperationCustody, NativeOwnedOperationOutcome, NativeWorkerCustody, RootJournal,
    },
};
use anyhow::{Result, bail};
use host_command::{HoldReason, Operation, Outcome, TargetKey, hex};
use sha2::{Digest as _, Sha256};
use std::time::Duration;

fn digest(value: &str) -> Result<Digest> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        bail!("V3 digest refused");
    }
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    if digest == [0; 32] {
        bail!("V3 zero digest refused");
    }
    Ok(digest)
}

fn hold(reason: HoldReason) -> Outcome {
    Outcome::Hold { reason }
}
fn uncertain(dispatch_id: Option<Digest>) -> Outcome {
    Outcome::Uncertain {
        dispatch_id: dispatch_id.as_ref().map(|id| hex(id)),
    }
}
fn refused(error: Refusal) -> Outcome {
    match error {
        Refusal::Invalid => hold(HoldReason::Invalid),
        Refusal::Capacity | Refusal::Pressure => hold(HoldReason::Capacity),
        Refusal::Identity => hold(HoldReason::Identity),
        Refusal::Corrupt => hold(HoldReason::Corrupt),
        Refusal::Busy => hold(HoldReason::Busy),
        Refusal::UnknownHeadroom => hold(HoldReason::UnknownHeadroom),
        Refusal::Stale => hold(HoldReason::Unsupported),
        // An existing durable prefix may already contain native effects.
        Refusal::Uncertain => uncertain(None),
    }
}

/// A catalog is one fresh generation, never a replacement by machine name.
/// Keep even a no-child uncertain reservation in this registry so an ordinary
/// request cannot turn an earlier ambiguous result into another dispatch.
struct OwnedCreate {
    uid: u32,
    target: TargetKey,
    dispatch_id: Digest,
    worker: Option<Box<NativeWorkerCustody>>,
    state: NativeDispatchState,
    diagnostic_wait: Option<Digest>,
    wait_refused: bool,
    pending: Option<PendingOperation>,
    unresolved_mutation: Option<UnresolvedMutation>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mutation {
    Exec,
    Stop,
    Purge,
}
impl Mutation {
    fn operation(operation: &Operation) -> Option<Self> {
        match operation {
            Operation::Exec { .. } => Some(Self::Exec),
            Operation::Stop { .. } => Some(Self::Stop),
            Operation::Purge { .. } => Some(Self::Purge),
            _ => None,
        }
    }
}
#[derive(Clone, Copy)]
struct UnresolvedMutation {
    kind: Mutation,
    op_id: Digest,
    reaped: bool,
}
impl UnresolvedMutation {
    fn blocks(self, next: Mutation, checked_terminal: bool) -> bool {
        // A different checked graceful cleanup is the sole exception for an
        // ambiguous Exec *after its actual transient child was reaped*.
        // Root native admission must still validate exact live/stopped proof.
        !(self.kind == Mutation::Exec
            && self.reaped
            && (next == Mutation::Stop || (next == Mutation::Purge && checked_terminal)))
    }
}
struct PendingOperation {
    child: Box<NativeOperationCustody>,
    wait_refused: bool,
}
impl OwnedCreate {
    fn exact(&self, uid: u32, target: &TargetKey) -> bool {
        self.uid == uid && self.target == *target
    }
    fn retains_wait(&self) -> bool {
        self.pending.is_some()
            || self
                .worker
                .as_ref()
                .is_some_and(|worker| self.diagnostic_wait.is_none() || !worker.terminal_proven())
    }
    fn observe_operation_wait(&mut self, broker: &VerifiedBrokerProcess) {
        let Some(pending) = &mut self.pending else {
            return;
        };
        let Some(worker) = &self.worker else {
            return;
        };
        if pending.wait_refused {
            return;
        }
        match pending.child.observe_reap(worker, broker) {
            Ok(Some(_)) => {
                // Late normal diagnostic wait is not a successful operation
                // result or a terminal provider/ledger proof.
                if let Some(unresolved) = &mut self.unresolved_mutation
                    && unresolved.op_id == pending.child.id()
                {
                    unresolved.reaped = true;
                }
                self.pending = None;
                eprintln!("V3 transient operation wait custody recorded");
            }
            Ok(None) => {}
            Err(_) => {
                pending.wait_refused = true;
                eprintln!("V3 transient operation wait refused; exact custody retained");
            }
        }
    }
    fn observe_provider_commit(
        &mut self,
        journal: &mut RootJournal,
        broker: &VerifiedBrokerProcess,
    ) {
        if self.state != NativeDispatchState::AwaitingEvidence {
            return;
        }
        let Some(worker) = &mut self.worker else {
            return;
        };
        match journal.observe_provider_ready(worker, broker) {
            Ok(_) => eprintln!("V3 provider commitment anchored; guest readiness not yet proven"),
            Err(_) => {
                self.state = NativeDispatchState::Uncertain;
                eprintln!("V3 provider commitment refused; original custody retained");
            }
        }
    }
    fn observe_wait(&mut self, broker: &VerifiedBrokerProcess) {
        if self.wait_refused || self.diagnostic_wait.is_some() {
            return;
        }
        if let Some(worker) = &mut self.worker {
            match worker.observe_reap(broker) {
                Ok(Some(receipt)) => {
                    self.diagnostic_wait = Some(receipt);
                    // Worker wait is a diagnostic only; do not overwrite a
                    // later independently anchored Stopped or Purged.
                    eprintln!("V3 worker terminal custody observation recorded");
                }
                Ok(None) => {}
                Err(_) => {
                    // The underlying reaper refuses a second write/reap after
                    // ambiguity; preserve original child, no PID fallback.
                    self.wait_refused = true;
                    eprintln!("V3 worker wait custody refused; original custody retained");
                }
            }
        }
    }
}

#[derive(Default)]
struct Supervisor {
    create: Option<OwnedCreate>,
    draining: bool,
}
impl Supervisor {
    fn retains_wait(&self) -> bool {
        self.create.as_ref().is_some_and(OwnedCreate::retains_wait)
    }
    fn observe_wait(&mut self, broker: &VerifiedBrokerProcess) {
        if let Some(create) = &mut self.create {
            create.observe_wait(broker);
            create.observe_operation_wait(broker);
        }
    }
    fn create(
        &mut self,
        command: &mut V3Accepted,
        journal: &mut RootJournal,
        broker: &VerifiedBrokerProcess,
    ) -> Result<Outcome> {
        if let Some(previous) = &self.create {
            return Ok(if previous.exact(command.uid(), command.target()) {
                uncertain(Some(previous.dispatch_id))
            } else {
                hold(HoldReason::Busy)
            });
        }
        if self.draining {
            return Ok(hold(HoldReason::Busy));
        }
        let result = {
            let target = command.target();
            let session = command.session();
            let manifest = command
                .manifest()
                .ok_or_else(|| anyhow::anyhow!("V3 Create descriptor absent"))?;
            manifest.verify()?;
            if command.owner_path() != manifest.path()
                || target.manifest_sha256 != hex(&manifest.digest())
                || <[u8; 32]>::from(Sha256::digest(manifest.bytes())) != manifest.digest()
            {
                return Ok(hold(HoldReason::Identity));
            }
            let request = AuthenticatedCreate {
                uid: command.uid(),
                manifest_path: manifest.path(),
                owner: &target.owner,
                machine: &target.machine,
                disk_id: &target.disk_id,
                generation: &target.generation,
                attempt: &target.attempt,
                boot_id: &session.host_boot_id,
                manifest_sha256: manifest.digest(),
            };
            let seal = CreateSession {
                boot_id: session.host_boot_id.clone(),
                broker_incarnation: digest(&session.broker_incarnation)?,
                session_nonce: digest(&session.session_nonce)?,
                deadline_ms: session.deadline_ms,
            };
            command.revalidate(journal.custody(), broker, true)?;
            journal.start_owned_create(&request, seal, broker, command)
        };
        match result {
            NativeCreateOutcome::Refused(error) => {
                eprintln!("V3 Create pre-reserve refused: {error:?}");
                Ok(refused(error))
            }
            NativeCreateOutcome::Uncertain {
                dispatch_id,
                worker,
                state,
            } => {
                // Retain the original child and exact public identity before
                // the response, even if marker/reply delivery later fails.
                self.create = Some(OwnedCreate {
                    uid: command.uid(),
                    target: command.target().clone(),
                    dispatch_id,
                    worker,
                    state,
                    diagnostic_wait: None,
                    wait_refused: false,
                    pending: None,
                    unresolved_mutation: None,
                });
                command.mark_mutation_started()?;
                eprintln!("V3 Create durable reservation attempted; native evidence pending");
                if let Some(owned) = &mut self.create {
                    owned.observe_provider_commit(journal, broker);
                }
                // Guest capability proof requires a fresh authenticated,
                // bounded Status observation; no reuse of a consumed Create
                // challenge after the provider commitment.
                Ok(uncertain(Some(dispatch_id)))
            }
        }
    }
    fn existing(
        &mut self,
        command: &mut V3Accepted,
        journal: &mut RootJournal,
        broker: &VerifiedBrokerProcess,
    ) -> Result<Outcome> {
        let Some(owned) = self
            .create
            .as_mut()
            .filter(|p| p.exact(command.uid(), command.target()))
        else {
            // Missing process custody after restart is not proof of absence.
            return Ok(uncertain(None));
        };
        let mutation = Mutation::operation(command.operation());
        if self.draining && matches!(command.operation(), Operation::Exec { .. }) {
            return Ok(hold(HoldReason::Busy));
        }
        if let Some(pending) = &owned.pending {
            return Ok(uncertain(Some(pending.child.id())));
        }
        let Some(worker) = &mut owned.worker else {
            return Ok(uncertain(Some(owned.dispatch_id)));
        };
        match journal.observe_retired_status(command, worker, broker) {
            Ok(Some(outcome)) => return Ok(outcome),
            Ok(None) => (),
            Err(error) => return Ok(refused(error)),
        }
        if let (Some(unresolved), Some(next)) = (owned.unresolved_mutation, mutation)
            && unresolved.blocks(next, worker.terminal_proven())
        {
            return Ok(uncertain(Some(unresolved.op_id)));
        }
        if worker.provider_commit_sha256().is_none() {
            return Ok(uncertain(Some(owned.dispatch_id)));
        }
        match journal.start_owned_operation(command, worker, broker) {
            NativeOwnedOperationOutcome::Refused(error) => Ok(refused(error)),
            NativeOwnedOperationOutcome::Uncertain { op_id, child } => {
                if let Some(child) = child {
                    owned.pending = Some(PendingOperation {
                        child,
                        wait_refused: false,
                    });
                }
                if let Some(kind) = mutation {
                    owned.unresolved_mutation = Some(UnresolvedMutation {
                        kind,
                        op_id,
                        reaped: false,
                    });
                    command.mark_mutation_started()?;
                }
                eprintln!("V3 transient operation outcome uncertain; retained custody");
                Ok(uncertain(Some(op_id)))
            }
            NativeOwnedOperationOutcome::Exchanged { child } => {
                let op_id = child.id();
                // Always transfer ownership to the registry *before* a
                // terminal proof attempt or writing the public response.
                owned.pending = Some(PendingOperation {
                    child,
                    wait_refused: false,
                });
                if mutation.is_some() {
                    command.mark_mutation_started()?;
                }
                let pending = owned
                    .pending
                    .as_mut()
                    .ok_or_else(|| anyhow::anyhow!("V3 transient custody missing"))?;
                let result = journal.finish_owned_operation(worker, &mut pending.child, broker);
                let settled = pending.child.has_terminal_wait();
                if settled {
                    owned.pending = None;
                }
                let outcome = match result {
                    Ok(outcome) => outcome,
                    Err(_) => {
                        eprintln!("V3 independent operation evidence refused");
                        uncertain(Some(op_id))
                    }
                };
                if let Some(kind) = mutation
                    && matches!(outcome, Outcome::Uncertain { .. } | Outcome::Hold { .. })
                {
                    owned.unresolved_mutation = Some(UnresolvedMutation {
                        kind,
                        op_id,
                        reaped: settled,
                    });
                }
                Ok(outcome)
            }
        }
    }
    fn handle(
        &mut self,
        mut command: V3Accepted,
        journal: &mut RootJournal,
        broker: &VerifiedBrokerProcess,
    ) -> Result<()> {
        let outcome = if command
            .require_before_effect(journal.custody(), broker)
            .is_err()
        {
            hold(HoldReason::Identity)
        } else {
            match command.operation() {
                Operation::Create => self.create(&mut command, journal, broker)?,
                _ => self.existing(&mut command, journal, broker)?,
            }
        };
        command.complete(outcome, journal.custody(), broker)
    }
}

pub(crate) fn serve() -> Result<()> {
    let mut journal = RootJournal::open()?;
    let broker = journal.verify_broker()?;
    let listener = V3Listener::bind(journal.transport_identity(), journal.custody(), &broker)?;
    let mut supervisor = Supervisor::default();
    let mut listener_failed = false;
    eprintln!("V3 broker listener native custody opened");
    loop {
        supervisor.observe_wait(&broker);
        // Once an exact original child is retained, no listener, signal or
        // peer failure may unwind/drop that reaper. Normal SIGTERM initiates
        // drain; a native listener failure stops admission entirely.
        if supervisor.draining && !supervisor.retains_wait() {
            if listener_failed {
                bail!("V3 listener authority lost; no retained worker wait");
            }
            return listener.close(journal.custody(), &broker);
        }
        if listener_failed {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        if journal.revalidate().is_err() {
            supervisor.draining = true;
            listener_failed = true;
            eprintln!("V3 held journal authority refused; draining exact custody");
            continue;
        }
        match listener.poll(journal.custody(), &broker) {
            Ok(V3Poll::Listener) => match listener.accept(journal.custody(), &broker) {
                Ok(Some(accepted)) => {
                    if supervisor.handle(accepted, &mut journal, &broker).is_err() {
                        // A failed connection is not a service exit and never
                        // implies a failed native effect. Registry untouched.
                        eprintln!("V3 command completion refused; custody retained");
                    }
                }
                Ok(None) => {}
                Err(error) => eprintln!(
                    "V3 peer admission refused: {}",
                    super::admission_stage(&error)
                ),
            },
            Ok(V3Poll::Shutdown) => {
                supervisor.draining = true;
                eprintln!("V3 broker shutdown requested; draining retained workers");
            }
            Ok(V3Poll::Timeout) => {}
            Err(_) => {
                supervisor.draining = true;
                listener_failed = true;
                eprintln!("V3 listener polling refused; draining exact custody");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_service_refusal_never_maps_uncertainty_to_hold() {
        assert!(matches!(
            refused(Refusal::Uncertain),
            Outcome::Uncertain { dispatch_id: None }
        ));
        assert!(matches!(
            refused(Refusal::Identity),
            Outcome::Hold {
                reason: HoldReason::Identity
            }
        ));
        assert_eq!(digest(&"a".repeat(64)).unwrap(), [0xaa; 32]);
        assert!(digest(&"A".repeat(64)).is_err());
        assert!(digest(&"0".repeat(64)).is_err());
    }

    #[test]
    fn v3_service_retains_exact_uncertain_generation_without_child() {
        let key = TargetKey {
            owner: format!("p{}", "a".repeat(64)),
            machine: "machine".into(),
            generation: "b".repeat(32),
            attempt: "c".repeat(32),
            disk_id: "c".repeat(32),
            manifest_rel: "project.yaml".into(),
            manifest_sha256: "d".repeat(64),
        };
        let owned = OwnedCreate {
            uid: 1001,
            target: key.clone(),
            dispatch_id: [1; 32],
            worker: None,
            state: NativeDispatchState::Uncertain,
            diagnostic_wait: None,
            wait_refused: false,
            pending: None,
            unresolved_mutation: None,
        };
        assert!(owned.exact(1001, &key));
        assert!(!owned.exact(1002, &key));
        let mut different = key;
        different.generation = "e".repeat(32);
        assert!(!owned.exact(1001, &different));
        assert!(!owned.retains_wait());
    }

    #[test]
    fn v3_service_ambiguous_exec_allows_only_checked_distinct_cleanup_after_reap() {
        let mut unresolved = UnresolvedMutation {
            kind: Mutation::Exec,
            op_id: [1; 32],
            reaped: false,
        };
        assert!(unresolved.blocks(Mutation::Stop, false));
        assert!(unresolved.blocks(Mutation::Purge, true));
        unresolved.reaped = true;
        assert!(unresolved.blocks(Mutation::Exec, false));
        assert!(!unresolved.blocks(Mutation::Stop, false));
        assert!(unresolved.blocks(Mutation::Purge, false));
        assert!(!unresolved.blocks(Mutation::Purge, true));
        for kind in [Mutation::Stop, Mutation::Purge] {
            unresolved.kind = kind;
            for next in [Mutation::Exec, Mutation::Stop, Mutation::Purge] {
                assert!(unresolved.blocks(next, true));
            }
        }
    }
    #[test]
    fn v3_service_entry_compiles_without_native_activation() {
        let _serve = serve;
    }
}
