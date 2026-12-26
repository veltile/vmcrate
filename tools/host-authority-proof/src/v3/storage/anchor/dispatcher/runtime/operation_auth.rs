//! Exact root-owned, one operation authorization. Caller request is never an
//! authority: live native peer, original Create proof, catalog and current
//! anchored root ledger are independently retained and revalidated.
use super::super::{
    Clock, HeldAssets, HeldRootScope, Journal, ProcessSeal, ReadOnlyView,
    custody::read_bytes,
    hash,
    op_wire::{OpIntent, RuntimePhase},
};
use super::{NativeClock, NativeWorkerCustody};
use crate::{
    Decision, Refusal,
    custody::{EnrollmentCustody, V3Accepted, VerifiedBrokerProcess},
    ledger::Digest,
    v3::schema::{CommitProof, TerminalProof},
};

pub(in crate::v3::storage::anchor::dispatcher) struct AuthorizedExisting<'a> {
    pub(in crate::v3::storage::anchor::dispatcher) intent: OpIntent,
    pub(in crate::v3::storage::anchor::dispatcher) scope: &'a HeldRootScope,
    pub(in crate::v3::storage::anchor::dispatcher) assets: HeldAssets,
    pub(in crate::v3::storage::anchor::dispatcher) view: ReadOnlyView,
    pub(in crate::v3::storage::anchor::dispatcher) broker: ProcessSeal,
    pub(in crate::v3::storage::anchor::dispatcher) broker_sha256: Digest,
    pub(in crate::v3::storage::anchor::dispatcher) worker_sha256: Digest,
    journal: &'a mut Journal,
    enrollment: &'a EnrollmentCustody,
    worker: &'a NativeWorkerCustody,
    accepted: &'a V3Accepted,
}
pub(in crate::v3::storage::anchor::dispatcher) struct OperationContext<'a> {
    pub(in crate::v3::storage::anchor::dispatcher) journal: &'a mut Journal,
    pub(in crate::v3::storage::anchor::dispatcher) enrollment: &'a EnrollmentCustody,
    pub(in crate::v3::storage::anchor::dispatcher) worker: &'a NativeWorkerCustody,
    pub(in crate::v3::storage::anchor::dispatcher) accepted: &'a V3Accepted,
    pub(in crate::v3::storage::anchor::dispatcher) assets: HeldAssets,
    pub(in crate::v3::storage::anchor::dispatcher) view: ReadOnlyView,
    pub(in crate::v3::storage::anchor::dispatcher) broker_sha256: Digest,
    pub(in crate::v3::storage::anchor::dispatcher) worker_sha256: Digest,
}
fn decode(value: &str) -> Decision<Digest> {
    if value.len() != 64 {
        return Err(Refusal::Identity);
    }
    let digit = |byte| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(Refusal::Identity),
    };
    let mut bytes = [0; 32];
    for (slot, pair) in bytes.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        *slot = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    if bytes == [0; 32] {
        return Err(Refusal::Identity);
    }
    Ok(bytes)
}
fn read_anchor(view: &ReadOnlyView) -> Decision<Digest> {
    Ok(hash(&read_bytes(&view.anchor.file, 24 + 108 * 65_537)?))
}
fn current_proof<'a>(
    journal: &'a Journal,
    worker: &NativeWorkerCustody,
    broker: &VerifiedBrokerProcess,
    operation: &host_command::Operation,
) -> Decision<(&'a CommitProof, Option<&'a TerminalProof>)> {
    let target = worker.target();
    if let Ok(commit) = journal.loaded.ledger.committed_proof(target) {
        worker.require_original_live(broker)?;
        if matches!(
            operation,
            host_command::Operation::Logs {
                log_kind: host_command::LogKind::Provider,
                ..
            }
        ) {
            worker.require_live_provider_output()?;
        }
        if worker.verify_current_provider()? != commit {
            return Err(Refusal::Identity);
        }
        return Ok((commit, None));
    }
    let terminal = journal.loaded.ledger.stopped_proof(target)?;
    worker.require_retained_normal_wait(broker)?;
    if worker.verify_current_stopped()? != terminal {
        return Err(Refusal::Identity);
    }
    Ok((&terminal.commit, Some(terminal)))
}
fn consumed_hash(worker: &NativeWorkerCustody) -> Decision<Digest> {
    let raw = worker
        .ready_record
        .as_ref()
        .ok_or(Refusal::Uncertain)?
        .bytes()?;
    let body = raw.strip_suffix(b"\n").ok_or(Refusal::Corrupt)?;
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| Refusal::Corrupt)?;
    serde_json::from_value(
        value
            .get("consumed_sha256")
            .ok_or(Refusal::Corrupt)?
            .clone(),
    )
    .map_err(|_| Refusal::Corrupt)
}
fn intent(context: &OperationContext<'_>, broker: &VerifiedBrokerProcess) -> Decision<OpIntent> {
    let w = context.worker;
    let request = context.accepted;
    let session = request.session();
    let (commit, terminal) = current_proof(context.journal, w, broker, request.operation())?;
    let p = &context.view.policy;
    let request_nonce = decode(&session.request_nonce)?;
    let target_key = request.target().clone();
    let command = request.operation().clone();
    let target_sha256 = hash(&super::super::canonical(&target_key)?);
    let command_sha256 = hash(&super::super::canonical(&command)?);
    let id = super::super::op_wire::op_id(
        &p.installation,
        &session.host_boot_id,
        &w.dispatch_id(),
        &request_nonce,
    )
    .map_err(|_| Refusal::Identity)?;
    let now = NativeClock.now_ms()?;
    let operation_deadline_ms = now
        .checked_add(host_command::MAX_OPERATION_MS)
        .ok_or(Refusal::Stale)?
        .min(request.operation_deadline_ms());
    let intent = OpIntent {
        schema: "veltile.dev/private-worker-op-intent/v1".into(),
        stage: "op_intent".into(),
        installation: p.installation,
        boot_id: session.host_boot_id.clone(),
        broker_incarnation: decode(&session.broker_incarnation)?,
        op_id: id,
        original_create_dispatch_id: w.dispatch_id(),
        original_create_record_sha256: w.original_record()?.digest,
        original_create_consumed_sha256: consumed_hash(w)?,
        original_create_ready_sha256: w.ready_record_sha256().ok_or(Refusal::Uncertain)?,
        native_target_sha256: hash(&serde_json::to_vec(w.target()).map_err(|_| Refusal::Corrupt)?),
        target_sha256,
        target_key,
        uid: request.uid(),
        phase: if terminal.is_some() {
            RuntimePhase::Stopped
        } else {
            RuntimePhase::Ready
        },
        current_commit_sha256: commit.launch_commit_sha256,
        terminal_v3_sha256: terminal.map(|p| p.terminal_v3_sha256),
        ledger_index: context.journal.loaded.index,
        ledger_tip_sha256: context.journal.loaded.tip,
        journal_sha256: context.journal.loaded.bytes_sha256,
        anchor_sha256: read_anchor(&context.view)?,
        command,
        command_sha256,
        session_nonce: decode(&session.session_nonce)?,
        request_nonce,
        deadline_ms: session.deadline_ms,
        operation_deadline_ms,
        enrollment_sha256: hash(
            context
                .enrollment
                .policy_bytes()
                .map_err(|_| Refusal::Identity)?,
        ),
        catalog_sha256: p.catalog_sha256,
        admin_exec_allowed: w.admin_exec_allowed(),
    };
    intent
        .require_admission_time(now)
        .map_err(|_| Refusal::Identity)?;
    Ok(intent)
}
impl<'a> AuthorizedExisting<'a> {
    pub(in crate::v3::storage::anchor::dispatcher) fn new(
        context: OperationContext<'a>,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<Self> {
        context.view.before(context.journal)?;
        let intent = intent(&context, broker)?;
        let identity = broker.identity().map_err(|_| Refusal::Identity)?;
        let broker_seal = ProcessSeal {
            pid: identity.pid,
            birth: identity.birth,
            pidfd_device: identity.pidfd_device,
            pidfd_inode: identity.pidfd_inode,
        };
        let mut result = Self {
            intent,
            scope: context.worker.scope(),
            assets: context.assets,
            view: context.view,
            broker: broker_seal,
            broker_sha256: context.broker_sha256,
            worker_sha256: context.worker_sha256,
            journal: context.journal,
            enrollment: context.enrollment,
            worker: context.worker,
            accepted: context.accepted,
        };
        result.require(broker)?;
        Ok(result)
    }
    pub(in crate::v3::storage::anchor::dispatcher) fn require(
        &mut self,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<()> {
        self.enrollment
            .revalidate()
            .map_err(|_| Refusal::Identity)?;
        self.accepted
            .revalidate(self.enrollment, broker, true)
            .map_err(|_| Refusal::Identity)?;
        let identity = broker.identity().map_err(|_| Refusal::Identity)?;
        if self.broker
            != (ProcessSeal {
                pid: identity.pid,
                birth: identity.birth,
                pidfd_device: identity.pidfd_device,
                pidfd_inode: identity.pidfd_inode,
            })
            || broker.sha256() != self.broker_sha256
        {
            return Err(Refusal::Identity);
        }
        self.scope.require()?;
        self.assets.require()?;
        self.assets.require_named(&self.scope.scope)?;
        self.view.before(self.journal)?;
        let (commit, terminal) =
            current_proof(self.journal, self.worker, broker, self.accepted.operation())?;
        if self.intent.current_commit_sha256 != commit.launch_commit_sha256
            || self.intent.terminal_v3_sha256 != terminal.map(|p| p.terminal_v3_sha256)
            || self.intent.ledger_index != self.journal.loaded.index
            || self.intent.ledger_tip_sha256 != self.journal.loaded.tip
            || self.intent.journal_sha256 != self.journal.loaded.bytes_sha256
            || self.intent.anchor_sha256 != read_anchor(&self.view)?
            || self.intent.enrollment_sha256
                != hash(
                    self.enrollment
                        .policy_bytes()
                        .map_err(|_| Refusal::Identity)?,
                )
            || self.intent.catalog_sha256
                != hash(
                    self.enrollment
                        .catalog_bytes()
                        .map_err(|_| Refusal::Identity)?,
                )
        {
            return Err(Refusal::Identity);
        }
        self.intent
            .require_admission_time(NativeClock.now_ms()?)
            .map_err(|_| Refusal::Stale)
    }
}
