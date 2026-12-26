//! Concrete native broker Create transaction. Every direct child remains
//! owned on all post-launch outcomes; a sent envelope is not a Ready proof.
pub(super) mod operation_auth;
use super::{
    AuthenticatedCreate, Clock, DispatchEnvelope, DispatchTicket, NativeCapacity, RootJournal,
    SessionSeal, VerifiedWorker, canonical,
    custody::{HeldRootScope, SealedRecord},
    hex,
    native::{
        ChildCustody, NativeClock, NativeOpOutcome, OpChildCustody, dispatch_operation,
        random_challenge,
    },
};
use crate::v3::schema::Target;
use crate::{Decision, Refusal, custody::VerifiedBrokerProcess, ledger::Digest};
use std::{fs::File, io::Read as _, os::fd::AsRawFd as _};

/// Session fields copied only from the independently authenticated V3
/// listener. Dispatch ID is broker-generated inside the lifecycle operation.
pub(crate) struct CreateSession {
    pub(crate) boot_id: String,
    pub(crate) broker_incarnation: Digest,
    pub(crate) session_nonce: Digest,
    pub(crate) deadline_ms: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NativeDispatchState {
    AwaitingEvidence,
    Uncertain,
}
/// Original direct worker child custody; not a guest/provider terminal and
/// never sufficient for quota release or an advertised Ready state.
#[must_use = "retain original worker custody even after a failed HELLO or delivery"]
pub(crate) struct NativeWorkerCustody {
    child: ChildCustody,
    scope: HeldRootScope,
    target: Target,
    dispatch_id: Digest,
    original_record: Option<SealedRecord>,
    worker_process: Option<super::ProcessSeal>,
    exec_allowed: bool,
    ready_attempted: bool,
    ready_record: Option<SealedRecord>,
    provider_commit: Option<crate::v3::schema::CommitProof>,
    ready_proof: Option<super::receipt_proof::VerifiedReady>,
    ready_cache: Option<super::cache_retirement::CacheSeal>,
    ready_outputs: Option<super::receipt_proof::OutputSeals>,
    stopped_proof: Option<StoppedEvidence>,
    purged_proof: Option<RetirementEvidence>,
    worker_wait: Option<(super::native::WorkerExit, Digest)>,
}
impl NativeWorkerCustody {
    pub(super) const fn scope(&self) -> &HeldRootScope {
        &self.scope
    }
    pub(super) const fn target(&self) -> &Target {
        &self.target
    }
    pub(super) fn original_record(&self) -> Decision<&SealedRecord> {
        self.original_record.as_ref().ok_or(Refusal::Uncertain)
    }
    pub(super) fn worker_process(&self) -> Decision<super::ProcessSeal> {
        self.worker_process.ok_or(Refusal::Uncertain)
    }
    pub(crate) const fn dispatch_id(&self) -> Digest {
        self.dispatch_id
    }
    /// Exactly one private Ready frame, bounded by operation observation
    /// deadline. A partial or duplicate frame never turns into Ready.
    fn read_ready_once(&mut self) -> Decision<Vec<u8>> {
        if self.ready_attempted {
            return Err(Refusal::Uncertain);
        }
        self.ready_attempted = true;
        let deadline = NativeClock
            .now_ms()?
            .checked_add(130_000)
            .ok_or(Refusal::Stale)?;
        let mut reader = self.child.ready_reader()?;
        read_ready_frame(&mut reader, deadline)
    }
    pub(super) fn verify_current_provider(&self) -> Decision<&crate::v3::schema::CommitProof> {
        let proof = self.ready_proof.as_ref().ok_or(Refusal::Uncertain)?;
        self.ready_record
            .as_ref()
            .ok_or(Refusal::Uncertain)?
            .require()?;
        proof.revalidate(
            self.scope(),
            self.target(),
            self.original_record()?,
            self.exec_allowed,
        )?;
        Ok(proof.commit())
    }
    pub(super) fn require_live_provider_output(&self) -> Decision<()> {
        self.ready_proof
            .as_ref()
            .ok_or(Refusal::Identity)?
            .require_live_output(self.scope(), self.target())
    }
    pub(super) fn retained_commit(&self) -> Decision<&crate::v3::schema::CommitProof> {
        self.original_record()?.require()?;
        self.ready_record
            .as_ref()
            .ok_or(Refusal::Uncertain)?
            .require()?;
        self.provider_commit.as_ref().ok_or(Refusal::Uncertain)
    }
    pub(super) fn verify_current_stopped(&self) -> Decision<&crate::v3::schema::TerminalProof> {
        use super::receipt_proof::{StoppedInput, verify_stopped_reopened};
        let stopped = self.stopped_proof.as_ref().ok_or(Refusal::Uncertain)?;
        let commit = self.retained_commit()?;
        let actual = verify_stopped_reopened(
            StoppedInput {
                scope: self.scope(),
                target: self.target(),
                prior: commit,
                expected: &stopped.wire,
                jail_uid: stopped.jail_uid,
                outputs: self.ready_outputs.as_ref().ok_or(Refusal::Uncertain)?,
            },
            &stopped.seals,
            &stopped.outputs,
        )?;
        if actual != stopped.terminal {
            return Err(Refusal::Identity);
        }
        Ok(&stopped.terminal)
    }
    pub(super) fn original_cache(&self) -> Decision<&super::cache_retirement::CacheSeal> {
        self.ready_cache.as_ref().ok_or(Refusal::Uncertain)
    }
    pub(crate) fn provider_commit_sha256(&self) -> Option<Digest> {
        self.provider_commit
            .as_ref()
            .map(|p| p.launch_commit_sha256)
    }
    pub(crate) fn ready_record_sha256(&self) -> Option<Digest> {
        self.ready_record.as_ref().map(|r| r.digest)
    }
    pub(super) fn require_original_live(&self, broker: &VerifiedBrokerProcess) -> Decision<()> {
        self.child
            .require_original_live(broker, self.worker_process()?)
    }
    pub(crate) fn observe_reap(
        &mut self,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<Option<Digest>> {
        let observed = self.child.reap_after_record(&self.scope, broker)?;
        if let Some((wait, digest)) = observed {
            self.worker_wait = Some((wait, digest));
            return Ok(Some(digest));
        }
        Ok(None)
    }
    pub(super) fn require_retained_normal_wait(
        &self,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<()> {
        let (wait, digest) = self.worker_wait.ok_or(Refusal::Uncertain)?;
        if wait != super::native::WorkerExit::Exited(0)
            || self.child.require_normal_wait(&self.scope, broker)? != digest
        {
            return Err(Refusal::Uncertain);
        }
        Ok(())
    }
    fn require_original_normal_wait(&mut self, broker: &VerifiedBrokerProcess) -> Decision<()> {
        let deadline = NativeClock
            .now_ms()?
            .checked_add(20_000)
            .ok_or(Refusal::Stale)?;
        loop {
            self.observe_reap(broker)?;
            if let Some((wait, _)) = self.worker_wait {
                self.require_retained_normal_wait(broker)?;
                return (wait == super::native::WorkerExit::Exited(0))
                    .then_some(())
                    .ok_or(Refusal::Uncertain);
            }
            if NativeClock.now_ms()? >= deadline {
                return Err(Refusal::Uncertain);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    pub(crate) const fn terminal_proven(&self) -> bool {
        self.stopped_proof.is_some()
    }
    pub(crate) const fn admin_exec_allowed(&self) -> bool {
        self.exec_allowed
    }
}
/// Pure seal snapshots only: no descriptor of a deleted workspace/jail
/// survives a checked Stop into the generation retirement transaction.
struct StoppedEvidence {
    terminal: crate::v3::schema::TerminalProof,
    wire: host_command::StoppedReceipt,
    seals: super::receipt_proof::StoppedSeals,
    outputs: super::receipt_proof::OutputTerminal,
    jail_uid: u32,
}
struct RetirementEvidence {
    engine: super::receipt_proof::VerifiedPurgeEngine,
    cache: super::cache_retirement::VerifiedCacheRetirement,
    proof: crate::v3::schema::PurgeProof,
}

/// Non-clone private authority: only minted after a real stopped root
/// ledger, original retained worker wait, exact completed provider purge,
/// and observed empty enrolled provider cgroup.
pub(super) struct VerifiedCacheAdmission<'a> {
    root: std::cell::RefCell<&'a mut RootJournal>,
    worker: &'a NativeWorkerCustody,
    prior: &'a crate::v3::schema::TerminalProof,
    broker: &'a VerifiedBrokerProcess,
    dispatch_sha256: Digest,
    engine_completion_sha256: Digest,
}
impl VerifiedCacheAdmission<'_> {
    pub(super) fn require_for(
        &self,
        target: &Target,
        dispatch_sha256: Digest,
        terminal_sha256: Digest,
        engine_completion_sha256: Digest,
    ) -> Decision<()> {
        if self.worker.target() != target
            || self.dispatch_sha256 != dispatch_sha256
            || self.prior.terminal_v3_sha256 != terminal_sha256
            || self.engine_completion_sha256 != engine_completion_sha256
        {
            return Err(Refusal::Identity);
        }
        self.root
            .try_borrow_mut()
            .map_err(|_| Refusal::Busy)?
            .require_cache_stage(self.worker, self.prior, self.broker)
    }
}
/// Pre-effect refusal only when no durable reservation was attempted. Once
/// reserve is attempted, any failure is typed uncertainty, with retained
/// direct child custody whenever a child exists.
#[must_use = "retain worker custody from NativeCreateOutcome"]
pub(crate) enum NativeCreateOutcome {
    Refused(Refusal),
    Uncertain {
        dispatch_id: Digest,
        worker: Option<Box<NativeWorkerCustody>>,
        state: NativeDispatchState,
    },
}
impl RootJournal {
    /// Provider commitment only. The listener must separately obtain a
    /// real authenticated peer/exec/flush probe before advertising Ready.
    pub(crate) fn observe_provider_ready(
        &mut self,
        worker: &mut NativeWorkerCustody,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<Digest> {
        self.revalidate()?;
        worker.require_original_live(broker)?;
        let raw = worker.read_ready_once()?;
        let dispatch = worker.original_record()?;
        let verified = super::receipt_proof::verify_ready(super::receipt_proof::ReadyInput {
            scope: worker.scope(),
            target: worker.target(),
            dispatch,
            raw_ready: &raw,
            exec_allowed: worker.admin_exec_allowed(),
            jail_uid: self.jail_identity().0,
        })?;
        if verified.dispatch_id() != worker.dispatch_id() {
            return Err(Refusal::Identity);
        }
        let marker = worker
            .scope()
            .seal_ready_record(worker.dispatch_id(), &raw)?;
        self.append_verified_ready(worker, &verified, &marker, broker)?;
        let commit = verified.commit().clone();
        let digest = commit.launch_commit_sha256;
        worker.ready_record = Some(marker);
        worker.provider_commit = Some(commit);
        worker.ready_cache = Some(verified.cache().clone());
        worker.ready_outputs = Some(verified.outputs().clone());
        worker.ready_proof = Some(verified);
        Ok(digest)
    }
    /// The transient operation's typed Stop receipt is only an expected
    /// value. Independently observed original provider six-record chain
    /// and exact normal wait are required before the root ledger advances.
    pub(crate) fn observe_stopped(
        &mut self,
        worker: &mut NativeWorkerCustody,
        expected: &host_command::StoppedReceipt,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<host_command::StoppedReceipt> {
        self.revalidate()?;
        worker.require_original_normal_wait(broker)?;
        worker
            .ready_proof
            .as_ref()
            .ok_or(Refusal::Uncertain)?
            .require_stopped_custody(
                worker.scope(),
                worker.target(),
                worker.original_record()?,
                worker.admin_exec_allowed(),
            )?;
        let prior = worker.provider_commit.as_ref().ok_or(Refusal::Uncertain)?;
        let jail_uid = self.jail_identity().0;
        let verified = super::receipt_proof::verify_stopped(super::receipt_proof::StoppedInput {
            scope: worker.scope(),
            target: worker.target(),
            prior,
            expected,
            jail_uid,
            outputs: worker.ready_outputs.as_ref().ok_or(Refusal::Uncertain)?,
        })?;
        self.append_verified_stopped(worker, &verified, broker)?;
        let result = verified.wire();
        let retained = StoppedEvidence {
            terminal: verified.terminal().clone(),
            wire: result.clone(),
            seals: verified.seals(),
            outputs: verified.outputs().clone(),
            jail_uid,
        };
        // None of the held workspace/jail evidence may survive retirement.
        drop(verified);
        worker.ready_proof = None;
        worker.stopped_proof = Some(retained);
        Ok(result)
    }
    fn observe_purged(
        &mut self,
        worker: &mut NativeWorkerCustody,
        terminal_hex: &str,
        completion_hex: &str,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<()> {
        use super::cache_retirement::{CacheContext, CacheRequest, retire_cache};
        if worker.purged_proof.is_some() {
            return Err(Refusal::Uncertain);
        }
        let stopped = worker.stopped_proof.as_ref().ok_or(Refusal::Uncertain)?;
        let prior = &stopped.terminal;
        if hex(prior.terminal_v3_sha256) != terminal_hex {
            return Err(Refusal::Identity);
        }
        self.require_cache_stage(worker, prior, broker)?;
        let purge = super::receipt_proof::verify_purged(super::receipt_proof::PurgeInput {
            scope: worker.scope(),
            target: worker.target(),
            prior,
            expected_completion: completion_hex,
            jail_uid: stopped.jail_uid,
            outputs: &stopped.outputs,
        })?;
        let dispatch = worker.original_record()?;
        let cache = {
            let admission = VerifiedCacheAdmission {
                root: std::cell::RefCell::new(self),
                worker,
                prior,
                broker,
                dispatch_sha256: dispatch.digest,
                engine_completion_sha256: purge.completion_sha256(),
            };
            retire_cache(CacheRequest {
                admission: &admission,
                context: CacheContext {
                    scope: worker.scope(),
                    target: worker.target(),
                    dispatch,
                    prior,
                    purge: &purge,
                    original_cache: worker.original_cache()?,
                },
            })?
        };
        let context = CacheContext {
            scope: worker.scope(),
            target: worker.target(),
            dispatch,
            prior,
            purge: &purge,
            original_cache: worker.original_cache()?,
        };
        let proof = self.append_verified_purged(worker, &context, &cache, broker)?;
        worker.purged_proof = Some(RetirementEvidence {
            engine: purge,
            cache,
            proof,
        });
        Ok(())
    }
    /// No transient worker or second Purge is admitted from the closed
    /// root ledger. Preserve exact independent observed retirement only.
    pub(crate) fn observe_retired_status(
        &mut self,
        accepted: &crate::custody::V3Accepted,
        worker: &NativeWorkerCustody,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<Option<host_command::Outcome>> {
        use host_command::{HoldReason, Observation, Operation, Outcome};
        let Some(retired) = &worker.purged_proof else {
            return Ok(None);
        };
        let stopped = worker.stopped_proof.as_ref().ok_or(Refusal::Uncertain)?;
        let prior = &stopped.terminal;
        self.observe_retired(accepted, worker, &retired.proof, broker)?;
        let context = super::cache_retirement::CacheContext {
            scope: worker.scope(),
            target: worker.target(),
            dispatch: worker.original_record()?,
            prior,
            purge: &retired.engine,
            original_cache: worker.original_cache()?,
        };
        retired.cache.revalidate(&context)?;
        self.observe_retired(accepted, worker, &retired.proof, broker)?;
        let result = if matches!(accepted.operation(), Operation::Status) {
            Outcome::Observed {
                state: Observation::Purged {
                    terminal_v3_sha256: hex(prior.terminal_v3_sha256),
                    retirement_sha256: hex(retired.proof.completion_sha256),
                },
            }
        } else {
            Outcome::Hold {
                reason: HoldReason::NotReady,
            }
        };
        Ok(Some(result))
    }
    pub(crate) fn start_owned_create(
        &mut self,
        request: &AuthenticatedCreate<'_>,
        session: CreateSession,
        broker: &VerifiedBrokerProcess,
        accepted: &crate::custody::V3Accepted,
    ) -> NativeCreateOutcome {
        match self.start_checked(request, session, broker, accepted) {
            Ok(outcome) => outcome,
            Err(error) => NativeCreateOutcome::Refused(error),
        }
    }
    fn start_checked(
        &mut self,
        request: &AuthenticatedCreate<'_>,
        session: CreateSession,
        broker: &VerifiedBrokerProcess,
        accepted: &crate::custody::V3Accepted,
    ) -> Decision<NativeCreateOutcome> {
        let clock = NativeClock;
        let dispatch_id = random_challenge()?;
        let seal = SessionSeal {
            boot_id: session.boot_id,
            broker_incarnation: session.broker_incarnation,
            session_nonce: session.session_nonce,
            dispatch_id,
            deadline_ms: session.deadline_ms,
        };
        seal.require_fresh(clock.now_ms()?)?;
        let pending = self.verify_native_create(request)?;
        let target = self.authorize_native(pending, broker, seal)?;
        let allocation = self.allocation()?;
        allocation.with_resources(|resources| {
            let capacity = NativeCapacity(resources);
            let attempted = std::cell::Cell::new(false);
            let result = self.prepare_authorized(
                target,
                super::admission::NativePrepare {
                    proof: broker,
                    accepted,
                    capacity: &capacity,
                    clock: &clock,
                    attempted: &attempted,
                },
            );
            match result {
                Ok(ticket) => Ok(launch_and_deliver(ticket, broker)),
                Err(error) if !attempted.get() => Ok(NativeCreateOutcome::Refused(error)),
                Err(_) => Ok(NativeCreateOutcome::Uncertain {
                    dispatch_id,
                    worker: None,
                    state: NativeDispatchState::Uncertain,
                }),
            }
        })
    }
}
fn seal_dispatch(
    ticket: &mut DispatchTicket<'_, NativeCapacity<'_, '_>, NativeClock>,
    worker: &VerifiedWorker,
) -> Decision<(SealedRecord, DispatchEnvelope)> {
    ticket.require()?;
    let (raw, envelope) = {
        let record = ticket.record(worker)?;
        let raw = canonical(&record)?;
        let envelope = DispatchEnvelope::for_record(&record, &raw)?;
        (raw, envelope)
    };
    let sealed = ticket
        .target
        .root_scope
        .seal_record(ticket.target.session.dispatch_id, &raw)?;
    sealed.require()?;
    ticket
        .view
        .verify_independent(ticket.snapshot, ticket.event_sha256, &ticket.target.binding)?;
    ticket.require()?;
    worker.require(&ticket.target)?;
    if sealed.bytes()? != raw || sealed.digest != envelope.record_sha256 {
        return Err(Refusal::Uncertain);
    }
    Ok((sealed, envelope))
}
// Keep the exact child and held root scope even when a post-launch step
// fails. The ticket is consumed once to move original custody to the broker
// registry, never reconstructed from names or a PID.
fn launch_and_deliver(
    mut ticket: DispatchTicket<'_, NativeCapacity<'_, '_>, NativeClock>,
    broker: &VerifiedBrokerProcess,
) -> NativeCreateOutcome {
    let dispatch_id = ticket.target.session.dispatch_id;
    let Ok(mut child) = ticket.launch_worker(broker) else {
        return NativeCreateOutcome::Uncertain {
            dispatch_id,
            worker: None,
            state: NativeDispatchState::Uncertain,
        };
    };
    let mut original_record = None;
    let mut worker_process = None;
    let result = (|| -> Decision<()> {
        let worker = child.authenticate(&mut ticket, broker)?;
        worker_process = Some(worker.process);
        let (sealed, envelope) = seal_dispatch(&mut ticket, &worker)?;
        let delivered = child.deliver_reserved(
            &mut ticket,
            broker,
            super::native::Delivery {
                worker: &worker,
                sealed: &sealed,
                envelope: &envelope,
            },
        );
        original_record = Some(sealed);
        delivered
    })();
    let worker = NativeWorkerCustody {
        child,
        scope: ticket.target.root_scope,
        target: ticket.target.binding,
        dispatch_id,
        original_record,
        worker_process,
        exec_allowed: ticket.target.spec.exec_allowed(),
        ready_attempted: false,
        ready_record: None,
        provider_commit: None,
        ready_proof: None,
        ready_cache: None,
        ready_outputs: None,
        stopped_proof: None,
        purged_proof: None,
        worker_wait: None,
    };
    NativeCreateOutcome::Uncertain {
        dispatch_id,
        worker: Some(Box::new(worker)),
        state: if result.is_ok() {
            NativeDispatchState::AwaitingEvidence
        } else {
            NativeDispatchState::Uncertain
        },
    }
}

fn read_ready_frame(reader: &mut &File, deadline: u64) -> Decision<Vec<u8>> {
    const MAX_READY: usize = 64 * 1024;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let now = NativeClock.now_ms()?;
        if now >= deadline {
            return Err(Refusal::Stale);
        }
        let timeout = i32::try_from((deadline - now).min(1000)).map_err(|_| Refusal::Stale)?;
        let mut poll = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN | libc::POLLHUP,
            revents: 0,
        };
        // SAFETY: exact retained pipe descriptor, initialized single pollfd.
        let status = unsafe { libc::poll(&raw mut poll, 1, timeout) };
        if status < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if status == 0 {
            continue;
        }
        if poll.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(Refusal::Uncertain);
        }
        let count = reader.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        if raw
            .len()
            .checked_add(count)
            .is_none_or(|total| total > MAX_READY)
        {
            return Err(Refusal::Corrupt);
        }
        raw.extend_from_slice(&chunk[..count]);
    }
    if raw
        .strip_suffix(b"\n")
        .is_none_or(|line| line.is_empty() || line.contains(&b'\n'))
    {
        return Err(Refusal::Corrupt);
    }
    Ok(raw)
}

#[must_use = "retain original transient operation worker custody"]
pub(crate) struct NativeOperationCustody {
    child: Box<OpChildCustody>,
}
impl NativeOperationCustody {
    pub(crate) fn id(&self) -> Digest {
        self.child.id()
    }
    pub(crate) fn has_terminal_wait(&self) -> bool {
        self.child.has_terminal_wait()
    }
    pub(crate) fn observe_reap(
        &mut self,
        owner: &NativeWorkerCustody,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<Option<Digest>> {
        self.child.observe_reap(owner.scope(), broker)
    }
}
#[must_use = "retain original transient operation worker custody"]
pub(crate) enum NativeOwnedOperationOutcome {
    Refused(Refusal),
    Uncertain {
        op_id: Digest,
        child: Option<Box<NativeOperationCustody>>,
    },
    Exchanged {
        child: Box<NativeOperationCustody>,
    },
}
impl RootJournal {
    pub(crate) fn start_owned_operation(
        &mut self,
        accepted: &crate::custody::V3Accepted,
        worker: &NativeWorkerCustody,
        broker: &VerifiedBrokerProcess,
    ) -> NativeOwnedOperationOutcome {
        let authorization = match self.authorize_owned_operation(accepted, worker, broker) {
            Ok(a) => a,
            Err(e) => return NativeOwnedOperationOutcome::Refused(e),
        };
        match dispatch_operation(authorization, broker) {
            NativeOpOutcome::Refused(e) => NativeOwnedOperationOutcome::Refused(e),
            NativeOpOutcome::Uncertain { op_id, child } => NativeOwnedOperationOutcome::Uncertain {
                op_id,
                child: child.map(|child| Box::new(NativeOperationCustody { child })),
            },
            NativeOpOutcome::Exchanged { child } => NativeOwnedOperationOutcome::Exchanged {
                child: Box::new(NativeOperationCustody { child }),
            },
        }
    }
    pub(crate) fn finish_owned_operation(
        &mut self,
        worker: &mut NativeWorkerCustody,
        operation: &mut NativeOperationCustody,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<host_command::Outcome> {
        use host_command::{Observation, Outcome};
        self.revalidate()?;
        operation
            .child
            .wait_within_operation(worker.scope(), broker)?;
        let outcome = operation
            .child
            .verified_reply(worker.scope(), broker)?
            .outcome
            .clone();
        match &outcome {
            Outcome::Hold { .. } | Outcome::Uncertain { .. } => {}
            Outcome::Observed {
                state: Observation::Ready { ready },
            } => {
                self.require_current_ready(worker, broker)?;
                if ready.commit_sha256
                    != hex(worker.provider_commit_sha256().ok_or(Refusal::Uncertain)?)
                    || ready.dispatch_id != hex(worker.dispatch_id())
                    || !ready.capabilities.peer_v2
                    || !ready.capabilities.flush
                    || (worker.admin_exec_allowed() && !ready.capabilities.exec2)
                {
                    return Err(Refusal::Identity);
                }
            }
            Outcome::ExecResult { .. } => {
                self.require_current_ready(worker, broker)?;
                if !worker.admin_exec_allowed() {
                    return Err(Refusal::Identity);
                }
            }
            Outcome::StatsPage { .. } | Outcome::LogsPage { .. } => {
                if matches!(
                    &outcome,
                    Outcome::LogsPage {
                        log_kind: host_command::LogKind::Provider,
                        ..
                    }
                ) {
                    worker.require_live_provider_output()?;
                }
                self.require_current_ready(worker, broker)?;
            }
            Outcome::Stopped { stopped } => {
                return self
                    .observe_stopped(worker, stopped, broker)
                    .map(|stopped| Outcome::Stopped { stopped });
            }
            Outcome::Observed {
                state: Observation::Stopped { stopped },
            } => {
                let proof = worker.verify_current_stopped()?;
                self.require_current_stopped(worker, proof)?;
                if worker
                    .stopped_proof
                    .as_ref()
                    .ok_or(Refusal::Uncertain)?
                    .wire
                    != *stopped
                {
                    return Err(Refusal::Identity);
                }
            }
            Outcome::Purged {
                terminal_v3_sha256,
                retirement_sha256,
            } => {
                self.observe_purged(worker, terminal_v3_sha256, retirement_sha256, broker)?;
            }
            Outcome::Observed {
                state: Observation::Purged { .. },
            } => return Err(Refusal::Uncertain),
            Outcome::Observed {
                state: Observation::Uncertain,
            } => {}
            Outcome::Ready { .. } => return Err(Refusal::Identity),
        }
        self.revalidate()?;
        Ok(outcome)
    }
}
