//! Native transient worker exchange. The exclusive root journal owner
//! supplies an opaque current-operation authorization; raw wire DTOs do
//! not construct it. A durable receipt never substitutes the root's
//! independent effect/terminal/retirement verification.
use super::super::{
    AuthorizedExisting, ProcessSeal,
    custody::{Held, HeldRootScope, open_child, read_bytes},
    op_wire::{self, OpConsumed, OpDispatchRecord, OpEnvelope, OpIntent, OpReply},
};
use super::{
    ChildCustody, ChildEntry, ChildLaunch, WorkerExit, WorkerStage, boottime_ms, canonical,
    clone_child, handshake, hash, hex, observe, pidfd_identity, prepare_child, random_challenge,
    send_reserved,
};
use crate::{Decision, Refusal, custody::VerifiedBrokerProcess, ledger::Digest};
use serde::Serialize;
use std::{
    ffi::CString,
    fs::File,
    io::{Read as _, Write as _},
    os::fd::AsRawFd as _,
};

const LIMIT: u64 = 64 * 1024;

#[derive(Clone, Copy)]
enum Leaf {
    Intent,
    Dispatch,
    Consumed,
    Result,
    Wait,
}
impl Leaf {
    fn named(self, id: Digest) -> Decision<CString> {
        if id == [0; 32] {
            return Err(Refusal::Invalid);
        }
        let suffix = match self {
            Self::Intent => "op-intent",
            Self::Dispatch => "op-dispatch",
            Self::Consumed => "op-consumed",
            Self::Result => "op-result",
            Self::Wait => "op-worker-wait",
        };
        CString::new(format!("{}.{suffix}.json", hex(id))).map_err(|_| Refusal::Invalid)
    }
}

/// Retain the actual opened file and directory through each subsequent
/// comparison. The original writer stays held across durable named readback.
struct HeldOperationRecord {
    file: Held,
    parent: Held,
    leaf: CString,
    digest: Digest,
}
impl HeldOperationRecord {
    fn opened(scope: &HeldRootScope, leaf: Leaf, id: Digest) -> Decision<Self> {
        scope.require()?;
        let leaf = leaf.named(id)?;
        let file = Held::inspect(
            open_child(
                &scope.dispatch.file,
                &leaf,
                libc::O_RDONLY | libc::O_NONBLOCK,
                0,
            )?,
            0,
            0o400,
            false,
        )?;
        crate::custody::require_no_acl(&file.file, false).map_err(|_| Refusal::Identity)?;
        let parent = Held::inspect(scope.dispatch.file.try_clone()?, 0, 0o700, true)?;
        let digest = hash(&read_bytes(&file.file, LIMIT)?);
        let record = Self {
            file,
            parent,
            leaf,
            digest,
        };
        record.require(scope)?;
        Ok(record)
    }
    fn create(scope: &HeldRootScope, leaf: Leaf, id: Digest, raw: &[u8]) -> Decision<Self> {
        if raw.is_empty() || raw.len() as u64 > LIMIT {
            return Err(Refusal::Invalid);
        }
        scope.require()?;
        let name = leaf.named(id)?;
        let mut writer = open_child(
            &scope.dispatch.file,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        // A newly opened writer cannot be used as a read-only Held.
        let before = super::super::custody::Seal::observe(&writer)?;
        writer.write_all(raw)?;
        writer.sync_all()?;
        // SAFETY: exact newly created file, no named chmod.
        if unsafe { libc::fchmod(writer.as_raw_fd(), 0o400) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        writer.sync_all()?;
        scope.dispatch.file.sync_all()?;
        let record = Self::opened(scope, leaf, id)?;
        if record.file.seal != before || record.digest != hash(raw) || record.bytes(scope)? != raw {
            return Err(Refusal::Uncertain);
        }
        record.file.same(&writer)?;
        record.require(scope)?;
        record.file.same(&writer)?;
        drop(writer);
        Ok(record)
    }
    fn require(&self, scope: &HeldRootScope) -> Decision<()> {
        scope.require()?;
        self.parent.same(&scope.dispatch.file)?;
        self.parent.child(&self.leaf, &self.file)?;
        if hash(&read_bytes(&self.file.file, LIMIT)?) != self.digest {
            return Err(Refusal::Uncertain);
        }
        self.parent.child(&self.leaf, &self.file)?;
        scope.require()
    }
    fn bytes(&self, scope: &HeldRootScope) -> Decision<Vec<u8>> {
        self.require(scope)?;
        let bytes = read_bytes(&self.file.file, LIMIT)?;
        if hash(&bytes) != self.digest {
            return Err(Refusal::Uncertain);
        }
        self.require(scope)?;
        Ok(bytes)
    }
}

fn wire<T>(value: op_wire::Result<T>) -> Decision<T> {
    value.map_err(|_| Refusal::Identity)
}

fn uid_seal(process: ProcessSeal) -> op_wire::ProcessSeal {
    op_wire::ProcessSeal {
        pid: process.pid,
        birth: process.birth,
        pidfd_device: process.pidfd_device,
        pidfd_inode: process.pidfd_inode,
    }
}

fn poll_result(file: &File, deadline: u64) -> Decision<()> {
    let remaining = deadline
        .checked_sub(boottime_ms()?)
        .filter(|ms| *ms > 0 && *ms <= host_command::MAX_OPERATION_MS)
        .ok_or(Refusal::Stale)?;
    let mut pfd = libc::pollfd {
        fd: file.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one initialized exact child pipe, no effects.
    let result = unsafe {
        libc::poll(
            &raw mut pfd,
            1,
            i32::try_from(remaining).map_err(|_| Refusal::Stale)?,
        )
    };
    if result != 1
        || pfd.revents & (libc::POLLIN | libc::POLLHUP) == 0
        || pfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0
    {
        return Err(Refusal::Uncertain);
    }
    Ok(())
}
fn read_exact_result(mut pipe: &File, mut bytes: &mut [u8], deadline: u64) -> Decision<()> {
    while !bytes.is_empty() {
        poll_result(pipe, deadline)?;
        match pipe.read(bytes) {
            Ok(0) => return Err(Refusal::Uncertain),
            Ok(count) => bytes = &mut bytes[count..],
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
fn response(mut pipe: &File, deadline: u64) -> Decision<Vec<u8>> {
    let mut header = [0; 4];
    read_exact_result(pipe, &mut header, deadline)?;
    let len = usize::try_from(u32::from_be_bytes(header)).map_err(|_| Refusal::Invalid)?;
    if len == 0 || len as u64 > LIMIT {
        return Err(Refusal::Invalid);
    }
    let mut bytes = vec![0; len];
    read_exact_result(pipe, &mut bytes, deadline)?;
    let mut extra = [0];
    loop {
        poll_result(pipe, deadline)?;
        match pipe.read(&mut extra) {
            Ok(0) => break,
            Ok(_) => return Err(Refusal::Identity),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(bytes)
}

#[derive(Serialize)]
struct OpWaitReceipt<'a> {
    schema: &'static str,
    stage: &'static str,
    op_id: Digest,
    intent_sha256: Digest,
    original_create_dispatch_id: Digest,
    record_sha256: Option<Digest>,
    worker: Option<op_wire::ProcessSeal>,
    pid: u32,
    pidfd_device: u64,
    pidfd_inode: u64,
    exit: super::WaitKind,
    worker_stage: WorkerStage,
    boot_id: &'a str,
    installation: [u8; 16],
}

/// Original transient direct child, not the original persistent Create
/// parent. Keep it even when HELLO, delivery, response or wait fails.
#[must_use = "retain original transient operation child until exact durable wait"]
pub(in crate::v3::storage::anchor::dispatcher) struct OpChildCustody {
    child: ChildCustody,
    intent: OpIntent,
    sealed_intent: HeldOperationRecord,
    record: Option<OpDispatchRecord>,
    sealed_dispatch: Option<HeldOperationRecord>,
    consumed: Option<HeldOperationRecord>,
    result: Option<HeldOperationRecord>,
    wait: Option<HeldOperationRecord>,
    reply: Option<OpReply>,
}
impl OpChildCustody {
    pub(in crate::v3::storage::anchor::dispatcher) fn id(&self) -> Digest {
        self.intent.op_id
    }
    pub(in crate::v3::storage::anchor::dispatcher) fn wait_within_operation(
        &mut self,
        scope: &HeldRootScope,
        proof: &VerifiedBrokerProcess,
    ) -> Decision<()> {
        loop {
            if self.observe_reap(scope, proof)?.is_some() {
                return Ok(());
            }
            let left = self
                .intent
                .operation_deadline_ms
                .checked_sub(boottime_ms()?)
                .filter(|left| *left > 0 && *left <= host_command::MAX_OPERATION_MS)
                .ok_or(Refusal::Stale)?;
            let mut pfd = libc::pollfd {
                fd: self.child.pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: original direct child PIDFD, bounded observation only.
            let n = unsafe {
                libc::poll(
                    &raw mut pfd,
                    1,
                    i32::try_from(left).map_err(|_| Refusal::Stale)?,
                )
            };
            if n != 1
                || pfd.revents & (libc::POLLIN | libc::POLLHUP) == 0
                || pfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0
            {
                return Err(Refusal::Uncertain);
            }
        }
    }
    pub(in crate::v3::storage::anchor::dispatcher) fn has_terminal_wait(&self) -> bool {
        self.child.terminal.is_some()
    }
    fn require_scope(&self, scope: &HeldRootScope, proof: &VerifiedBrokerProcess) -> Decision<()> {
        let held = proof.identity().map_err(|_| Refusal::Identity)?;
        let broker = self.child.broker;
        if (held.pid, held.birth, held.pidfd_device, held.pidfd_inode)
            != (
                broker.pid,
                broker.birth,
                broker.pidfd_device,
                broker.pidfd_inode,
            )
            || proof.sha256() != self.child.broker_sha256
            || scope.key != self.child.root_scope_key
            || scope.dispatch.seal != self.child.dispatch_dir_seal
        {
            return Err(Refusal::Identity);
        }
        self.sealed_intent.require(scope)?;
        if let Some(dispatch) = &self.sealed_dispatch {
            dispatch.require(scope)?;
        }
        Ok(())
    }
    /// Durable operation diagnostic wait is independent of the original
    /// Create worker reaper and provider wait. No expiry of existing custody.
    pub(in crate::v3::storage::anchor::dispatcher) fn observe_reap(
        &mut self,
        scope: &HeldRootScope,
        proof: &VerifiedBrokerProcess,
    ) -> Decision<Option<Digest>> {
        self.require_scope(scope, proof)?;
        if let (Some(_), Some(receipt)) = (self.child.terminal, self.child.wait_receipt) {
            let wait = self.wait.as_ref().ok_or(Refusal::Uncertain)?;
            wait.require(scope)?;
            if wait.digest != receipt {
                return Err(Refusal::Identity);
            }
            return Ok(Some(receipt));
        }
        if self.child.wait_record_attempted || self.child.wait_receipt.is_some() {
            return Err(Refusal::Uncertain);
        }
        let Some(exit) = self.child.observe_exit()? else {
            return Ok(None);
        };
        let (device, inode) = pidfd_identity(&self.child.pidfd, self.child.pid, false)
            .map_err(|_| Refusal::Identity)?;
        self.child.wait_record_attempted = true;
        let raw = canonical(&OpWaitReceipt {
            schema: "veltile.dev/private-worker-op-wait/v1",
            stage: "worker_terminal_observed",
            op_id: self.intent.op_id,
            intent_sha256: self.sealed_intent.digest,
            original_create_dispatch_id: self.intent.original_create_dispatch_id,
            record_sha256: self.sealed_dispatch.as_ref().map(|r| r.digest),
            worker: self.child.verified.map(uid_seal),
            pid: self.child.pid,
            pidfd_device: device,
            pidfd_inode: inode,
            exit: super::WaitKind::from(exit),
            worker_stage: self.child.stage,
            boot_id: &self.intent.boot_id,
            installation: self.intent.installation,
        })?;
        let diagnostic = HeldOperationRecord::create(scope, Leaf::Wait, self.intent.op_id, &raw)?;
        let wait_digest = diagnostic.digest;
        self.child.wait_receipt = Some(wait_digest);
        self.wait = Some(diagnostic);
        if self.child.read_wait(libc::WNOWAIT | libc::WNOHANG)? != Some(exit)
            || self.child.read_wait(libc::WNOHANG)? != Some(exit)
        {
            return Err(Refusal::Uncertain);
        }
        self.child.terminal = Some(exit);
        self.child.stage = WorkerStage::Reaped;
        Ok(Some(wait_digest))
    }
    /// A typed result requires both separately named worker receipts, exact
    /// pipe bytes, and original transient PIDFD wait0. This is transport
    /// evidence only; ledger/provider verification remains the root owner.
    pub(in crate::v3::storage::anchor::dispatcher) fn verified_reply(
        &self,
        scope: &HeldRootScope,
        proof: &VerifiedBrokerProcess,
    ) -> Decision<&OpReply> {
        self.require_scope(scope, proof)?;
        if self.child.terminal != Some(WorkerExit::Exited(0)) || self.child.wait_receipt.is_none() {
            return Err(Refusal::Uncertain);
        }
        let wait = self.wait.as_ref().ok_or(Refusal::Uncertain)?;
        wait.require(scope)?;
        if self.child.wait_receipt != Some(wait.digest) {
            return Err(Refusal::Identity);
        }
        let consumed = self.consumed.as_ref().ok_or(Refusal::Uncertain)?;
        let result = self.result.as_ref().ok_or(Refusal::Uncertain)?;
        let record = self.record.as_ref().ok_or(Refusal::Uncertain)?;
        let expected = self.reply.as_ref().ok_or(Refusal::Uncertain)?;
        let checked = wire(OpConsumed::parse(&consumed.bytes(scope)?, record))?;
        let reply = wire(OpReply::parse(&result.bytes(scope)?, record, &checked))?;
        if &reply != expected {
            return Err(Refusal::Identity);
        }
        Ok(expected)
    }

    fn exchange(
        &mut self,
        authorization: &mut AuthorizedExisting<'_>,
        proof: &VerifiedBrokerProcess,
    ) -> Decision<()> {
        authorization.require(proof)?;
        let intent = &self.intent;
        wire(intent.require_admission_time(boottime_ms()?))?;
        self.child.attempted_hello = true;
        self.child.wait_exec(intent.deadline_ms)?;
        self.child.stage = WorkerStage::ExecObserved;
        let broker = authorization.broker;
        let worker = observe(
            &self.child.pidfd,
            self.child.pid,
            broker.pid,
            &self.child.image,
            &self.child.management,
        )?;
        if !worker.valid() || worker == broker {
            return Err(Refusal::Identity);
        }
        self.child.stage = WorkerStage::IdentityObserved;
        let challenge = random_challenge()?;
        let hello = handshake::Challenge::for_operation(intent, authorization, worker, challenge);
        hello.exchange(self.child.stream.as_ref().ok_or(Refusal::Uncertain)?)?;
        authorization.require(proof)?;
        if observe(
            &self.child.pidfd,
            self.child.pid,
            broker.pid,
            &self.child.image,
            &self.child.management,
        )? != worker
        {
            return Err(Refusal::Identity);
        }
        self.child.verified = Some(worker);
        self.child.challenge = Some(challenge);
        self.child.stage = WorkerStage::HelloVerified;
        let scope = authorization.scope;
        let assets = &authorization.assets;
        let view = &authorization.view;
        let files = [
            &scope.scope,
            &assets.manifest,
            &assets.kernel,
            &assets.image,
            &view.store,
            &view.journal,
            &view.anchor,
        ];
        for held in files {
            held.require()?;
        }
        let record = OpDispatchRecord {
            schema: "veltile.dev/private-worker-op-dispatch/v1".into(),
            stage: "op_dispatch_reserved".into(),
            intent: intent.clone(),
            intent_sha256: self.sealed_intent.digest,
            broker: uid_seal(broker),
            worker: uid_seal(worker),
            challenge,
            broker_sha256: authorization.broker_sha256,
            worker_sha256: authorization.worker_sha256,
            root_scope_key: scope.key.clone(),
            runtime_id: scope.runtime_id.clone(),
            seals: files.map(|held| held.seal.operation_seal()),
            engine_seal: scope.engine.seal.operation_seal(),
            dispatch_dir_seal: scope.dispatch.seal.operation_seal(),
            runtime_parent_seal: scope.runtime_parent.seal.operation_seal(),
        };
        wire(record.validate())?;
        let record_raw = wire(op_wire::encode(&record))?;
        if wire(OpDispatchRecord::parse(&record_raw))? != record {
            return Err(Refusal::Identity);
        }
        let sealed = HeldOperationRecord::create(scope, Leaf::Dispatch, intent.op_id, &record_raw)?;
        let envelope = wire(OpEnvelope::from_record(&record))?;
        self.record = Some(record);
        self.sealed_dispatch = Some(sealed);
        authorization.require(proof)?;
        let scope = authorization.scope;
        let assets = &authorization.assets;
        let view = &authorization.view;
        self.require_scope(scope, proof)?;
        wire(intent.require_admission_time(boottime_ms()?))?;
        if observe(
            &self.child.pidfd,
            self.child.pid,
            broker.pid,
            &self.child.image,
            &self.child.management,
        )? != worker
        {
            return Err(Refusal::Identity);
        }
        let envelope_raw = wire(op_wire::encode(&envelope))?;
        if wire(OpEnvelope::parse(
            &envelope_raw,
            self.record.as_ref().ok_or(Refusal::Uncertain)?,
        ))? != envelope
        {
            return Err(Refusal::Identity);
        }
        self.child.envelope_attempted = true;
        self.child.stage = WorkerStage::EnvelopeAttempted;
        send_reserved(
            self.child.stream.as_ref().ok_or(Refusal::Uncertain)?,
            &envelope_raw,
            [
                &scope.scope.file,
                &assets.manifest.file,
                &assets.kernel.file,
                &assets.image.file,
                &view.store.file,
                &view.journal.file,
                &view.anchor.file,
            ],
            intent.deadline_ms,
        )?;
        self.child.stage = WorkerStage::EnvelopeSent;
        self.child.stream.take();
        let raw = response(&self.child.ready, intent.operation_deadline_ms)?;
        let record = self.record.as_ref().ok_or(Refusal::Uncertain)?;
        let consumed = HeldOperationRecord::opened(scope, Leaf::Consumed, intent.op_id)?;
        let checked = wire(OpConsumed::parse(&consumed.bytes(scope)?, record))?;
        let result = HeldOperationRecord::opened(scope, Leaf::Result, intent.op_id)?;
        if result.bytes(scope)? != raw {
            return Err(Refusal::Identity);
        }
        let reply = wire(OpReply::parse(&raw, record, &checked))?;
        self.consumed = Some(consumed);
        self.result = Some(result);
        self.reply = Some(reply);
        Ok(())
    }
}

/// Pre-intent refusal differs from any attempted mutation of the immutable
/// operation journal. Return original process custody on all post-clone
/// outcomes; the caller must retain it before sending a public response.
#[must_use = "retain operation custody, including uncertain outcomes"]
pub(in crate::v3::storage::anchor::dispatcher) enum NativeOpOutcome {
    Refused(Refusal),
    Uncertain {
        op_id: Digest,
        child: Option<Box<OpChildCustody>>,
    },
    Exchanged {
        child: Box<OpChildCustody>,
    },
}
pub(in crate::v3::storage::anchor::dispatcher) fn dispatch_operation(
    mut authorization: AuthorizedExisting<'_>,
    proof: &VerifiedBrokerProcess,
) -> NativeOpOutcome {
    if let Err(error) = authorization.require(proof) {
        return NativeOpOutcome::Refused(error);
    }
    let intent = authorization.intent.clone();
    let raw = match boottime_ms()
        .and_then(|now| wire(intent.require_admission_time(now)))
        .and_then(|()| wire(op_wire::encode(&intent)))
    {
        Ok(raw) => raw,
        Err(error) => return NativeOpOutcome::Refused(error),
    };
    if wire(OpIntent::parse(&raw)).ok().as_ref() != Some(&intent) {
        return NativeOpOutcome::Refused(Refusal::Identity);
    }
    let sealed_intent =
        match HeldOperationRecord::create(authorization.scope, Leaf::Intent, intent.op_id, &raw) {
            Ok(record) => record,
            Err(_) => {
                return NativeOpOutcome::Uncertain {
                    op_id: intent.op_id,
                    child: None,
                };
            }
        };
    let launch = ChildLaunch {
        installation: intent.installation,
        boot_id: intent.boot_id.clone(),
        dispatch_id: intent.op_id,
        event_sha256: sealed_intent.digest,
        root_scope_key: authorization.scope.key.clone(),
        dispatch_dir_seal: authorization.scope.dispatch.seal,
        broker: authorization.broker,
        broker_sha256: authorization.broker_sha256,
        worker_sha256: authorization.worker_sha256,
        entry: ChildEntry::Operation,
    };
    let child = match prepare_child(&launch, proof).and_then(|prepared| {
        authorization.require(proof)?;
        sealed_intent.require(authorization.scope)?;
        wire(intent.require_admission_time(boottime_ms()?))?;
        clone_child(launch, prepared, proof)
    }) {
        Ok(child) => child,
        Err(_) => {
            return NativeOpOutcome::Uncertain {
                op_id: intent.op_id,
                child: None,
            };
        }
    };
    let mut held = Box::new(OpChildCustody {
        child,
        intent,
        sealed_intent,
        record: None,
        sealed_dispatch: None,
        consumed: None,
        result: None,
        wait: None,
        reply: None,
    });
    match held.exchange(&mut authorization, proof) {
        Ok(()) => NativeOpOutcome::Exchanged { child: held },
        Err(_) => {
            eprintln!(
                "V3 transient worker exchange refused: stage={:?} exec_stage_errno={:?}",
                held.child.stage(),
                held.child.exec_failure()
            );
            held.child.stream.take();
            NativeOpOutcome::Uncertain {
                op_id: held.id(),
                child: Some(held),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_op_leaves_are_disjoint_and_exact() {
        let id = [1; 32];
        let names = [
            Leaf::Intent,
            Leaf::Dispatch,
            Leaf::Consumed,
            Leaf::Result,
            Leaf::Wait,
        ]
        .map(|leaf| leaf.named(id).unwrap());
        assert!(
            names
                .iter()
                .enumerate()
                .all(|(i, value)| !names[..i].contains(value))
        );
        assert!(Leaf::Intent.named([0; 32]).is_err());
        assert_eq!(
            names[0].to_str().unwrap(),
            format!("{}.op-intent.json", hex(id))
        );
    }
    #[test]
    fn private_op_response_rejects_extra_frame_on_pipe() {
        let (read, mut write) = super::super::pipe().unwrap();
        write.write_all(&[0, 0, 0, 1, b'x', b'y']).unwrap();
        drop(write);
        assert!(response(&read, boottime_ms().unwrap() + 1000).is_err());
    }
}
