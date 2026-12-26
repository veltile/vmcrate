//! Independent evidence for a root-owned Firecracker launch. The worker
//! frame alone cannot authorize a ledger transition.
mod files;
mod launch;
mod outputs;
pub(super) use outputs::{OutputSeals, OutputTerminal};
pub(super) type StoppedSeals = files::EvidenceSnapshot;
mod purged;
pub(super) use purged::{PinnedAsset, PurgeInput, VerifiedPurgeEngine, verify_purged};
mod stopped;
use super::cache_retirement::{CacheSeal, capture_ready_cache, require_ready_cache};
use super::custody::{HeldRootScope, SealedRecord};
use super::{hash, hex};
use crate::v3::schema::{CommitProof, Target, TerminalProof};
use crate::{Decision, Refusal, ledger::Digest};
use files::{Evidence, Root};
use serde_json::{Value, json};
use std::fs::File;

const LIMIT: u64 = 1024 * 1024;
const FRAME_LIMIT: usize = 4096;

fn canonical_frame(raw: &[u8]) -> Decision<Value> {
    if raw.len() > FRAME_LIMIT {
        return Err(Refusal::Corrupt);
    }
    let body = raw.strip_suffix(b"\n").ok_or(Refusal::Corrupt)?;
    let value: Value = serde_json::from_slice(body).map_err(|_| Refusal::Corrupt)?;
    if super::canonical(&value)? != body {
        return Err(Refusal::Corrupt);
    }
    Ok(value)
}
fn exact_value(raw: &[u8], expected: &Value) -> Decision<()> {
    if super::canonical(expected)? != raw {
        return Err(Refusal::Identity);
    }
    Ok(())
}
fn digest(value: &Value) -> Decision<Digest> {
    let bytes: Digest = serde_json::from_value(value.clone()).map_err(|_| Refusal::Corrupt)?;
    if bytes == [0; 32] {
        return Err(Refusal::Identity);
    }
    Ok(bytes)
}
fn select_fields(record: &Value, fields: &[&str]) -> Decision<serde_json::Map<String, Value>> {
    fields
        .iter()
        .map(|&name| {
            Ok((
                name.into(),
                record.get(name).ok_or(Refusal::Corrupt)?.clone(),
            ))
        })
        .collect()
}
fn worker_consumed(record: &Value, record_hash: Digest) -> Decision<Value> {
    let mut value = select_fields(
        record,
        &[
            "installation",
            "boot_id",
            "broker_incarnation",
            "session_nonce",
            "dispatch_id",
            "event_sha256",
            "ledger_tip_sha256",
            "worker",
            "challenge",
            "worker_sha256",
            "provider_cgroup_seal",
            "catalog_sha256",
            "worker_target_sha256",
        ],
    )?;
    value.insert(
        "schema".into(),
        json!("veltile.dev/private-worker-consumed/v1"),
    );
    value.insert("stage".into(), json!("consumed"));
    value.insert("dispatch_record_sha256".into(), json!(record_hash));
    Ok(value.into())
}
fn pending_value(
    record: &Value,
    record_hash: Digest,
    consumed_hash: Digest,
    launch: &launch::Launch,
    outputs: &OutputSeals,
) -> Decision<Value> {
    let mut value = select_fields(
        record,
        &[
            "installation",
            "boot_id",
            "broker_incarnation",
            "session_nonce",
            "dispatch_id",
            "event_sha256",
            "challenge",
            "ledger_tip_sha256",
            "root_scope_key",
            "runtime_id",
            "provider_cgroup_seal",
            "provider_limits",
            "resource_scope_sha256",
            "catalog_sha256",
            "tool_sha256",
            "tool_seals",
        ],
    )?;
    value.insert(
        "schema".into(),
        json!("veltile.dev/private-worker-provider-pending/v2"),
    );
    value.insert("stage".into(), json!("provider_pending"));
    value.insert("dispatch_record_sha256".into(), json!(record_hash));
    value.insert("consumed_sha256".into(), json!(consumed_hash));
    value.insert("binding".into(), launch.binding());
    value.insert("cid".into(), json!(launch.proof.cid));
    value.insert(
        "intent_sha256".into(),
        json!(hex(launch.proof.launch_intent_sha256)),
    );
    value.insert("child".into(), launch.provider());
    value.insert("jailer_log_seal".into(), json!(outputs.log));
    value.insert("jailer_log_audit_seal".into(), json!(outputs.audit));
    Ok(value.into())
}

pub(super) struct VerifiedReady {
    target: Target,
    commit: CommitProof,
    dispatch_id: Digest,
    evidence: Evidence,
    provider_pidfd: File,
    dispatch_hash: Digest,
    exec_allowed: bool,
    context: launch::ProviderContext,
    cache: CacheSeal,
    outputs: OutputSeals,
    jail_uid: u32,
}
impl VerifiedReady {
    pub(super) const fn cache(&self) -> &CacheSeal {
        &self.cache
    }
    pub(super) const fn outputs(&self) -> &OutputSeals {
        &self.outputs
    }
    pub(super) fn require_live_output(
        &self,
        scope: &HeldRootScope,
        target: &Target,
    ) -> Decision<()> {
        if &self.target != target {
            return Err(Refusal::Identity);
        }
        self.outputs.require_live(scope, target, self.jail_uid)
    }
    pub(super) const fn commit(&self) -> &CommitProof {
        &self.commit
    }
    pub(super) const fn dispatch_id(&self) -> Digest {
        self.dispatch_id
    }
    /// Original held launch/custody must still match after the checked Stop.
    /// Provider liveness is intentionally not inferred from a stopped process.
    pub(super) fn require_stopped_custody(
        &self,
        scope: &HeldRootScope,
        target: &Target,
        dispatch: &SealedRecord,
        exec_allowed: bool,
    ) -> Decision<()> {
        dispatch.require()?;
        if &self.target != target
            || dispatch.digest != self.dispatch_hash
            || self.exec_allowed != exec_allowed
        {
            return Err(Refusal::Identity);
        }
        self.evidence.require(scope)?;
        self.outputs.require(scope, target, self.jail_uid)?;
        require_ready_cache(scope, target, &self.cache)
    }
    pub(super) fn revalidate(
        &self,
        scope: &HeldRootScope,
        target: &Target,
        dispatch: &SealedRecord,
        exec_allowed: bool,
    ) -> Decision<()> {
        dispatch.require()?;
        if &self.target != target
            || dispatch.digest != self.dispatch_hash
            || self.exec_allowed != exec_allowed
            || !self.commit.valid(target)
        {
            return Err(Refusal::Identity);
        }
        self.evidence.require(scope)?;
        launch::require_no_stop(scope, target)?;
        self.context.require(&self.provider_pidfd, &self.commit)?;
        self.outputs.require(scope, target, self.jail_uid)?;
        require_ready_cache(scope, target, &self.cache)?;
        scope.require()
    }
}

/// Verify the root's independently held records, physical provider custody
/// and exact private FD4 line. This is a *provider* commitment only; a fresh
/// authenticated guest probe must precede public Ready.
pub(super) struct ReadyInput<'a> {
    pub(super) scope: &'a HeldRootScope,
    pub(super) target: &'a Target,
    pub(super) dispatch: &'a SealedRecord,
    pub(super) raw_ready: &'a [u8],
    pub(super) exec_allowed: bool,
    pub(super) jail_uid: u32,
}
pub(super) fn verify_ready(input: ReadyInput<'_>) -> Decision<VerifiedReady> {
    let ReadyInput {
        scope,
        target,
        dispatch,
        raw_ready,
        exec_allowed,
        jail_uid,
    } = input;
    scope.require()?;
    dispatch.require()?;
    let frame = canonical_frame(raw_ready)?;
    let raw = dispatch.bytes()?;
    let record: Value = serde_json::from_slice(&raw).map_err(|_| Refusal::Corrupt)?;
    let dispatch_id = digest(&record["dispatch_id"])?;
    if record["engine_spawn_sha256"] != json!(target.spec_sha256)
        || record["boot_id"] != target.boot_id
        || record["runtime_id"] != scope.runtime_id
        || record["root_scope_key"] != scope.key
    {
        return Err(Refusal::Identity);
    }
    let mut evidence = Evidence::new(scope, jail_uid)?;
    let launch = launch::Launch::read(&mut evidence, scope, target)?;
    launch::require_no_stop(scope, target)?;
    let outputs = OutputSeals::capture(scope, target, jail_uid)?;
    let consumed = verify_dispatch(
        &mut evidence,
        scope,
        &DispatchCheck {
            record: &record,
            dispatch_hash: dispatch.digest,
            dispatch_id,
            launch: &launch,
            outputs: &outputs,
        },
    )?;
    let expected = json!({"schema":"veltile.dev/private-worker-ready/v1","dispatch_id":record["dispatch_id"],"event_sha256":record["event_sha256"],"challenge":record["challenge"],"consumed_sha256":consumed,"exec_allowed":exec_allowed,"ready":launch.ready()});
    if frame != expected {
        return Err(Refusal::Identity);
    }
    let context = launch::ProviderContext::new(&record)?;
    let provider_pidfd = context.hold(&launch.proof)?;
    let cache = capture_ready_cache(scope, target, dispatch)?;
    let verified = VerifiedReady {
        target: target.clone(),
        commit: launch.proof,
        dispatch_id,
        evidence,
        provider_pidfd,
        dispatch_hash: dispatch.digest,
        exec_allowed,
        context,
        outputs,
        cache,
        jail_uid,
    };
    verified.revalidate(scope, target, dispatch, exec_allowed)?;
    Ok(verified)
}
struct DispatchCheck<'a> {
    record: &'a Value,
    dispatch_hash: Digest,
    dispatch_id: Digest,
    launch: &'a launch::Launch,
    outputs: &'a OutputSeals,
}
fn verify_dispatch(
    evidence: &mut Evidence,
    scope: &HeldRootScope,
    check: &DispatchCheck<'_>,
) -> Decision<Digest> {
    let DispatchCheck {
        record,
        dispatch_hash,
        dispatch_id,
        launch,
        outputs,
    } = check;
    let id = hex(*dispatch_id);
    let consumed = evidence.record(
        scope,
        Root::Dispatch,
        &[&format!("{id}.consumed.json")],
        64 * 1024,
    )?;
    exact_value(&consumed, &worker_consumed(record, *dispatch_hash)?)?;
    let consumed_hash = hash(&consumed);
    let pending = evidence.record(
        scope,
        Root::Dispatch,
        &[&format!("{id}.provider-pending.json")],
        64 * 1024,
    )?;
    exact_value(
        &pending,
        &pending_value(record, *dispatch_hash, consumed_hash, launch, outputs)?,
    )?;
    Ok(consumed_hash)
}

pub(super) struct VerifiedStopped {
    target: Target,
    terminal: TerminalProof,
    evidence: Evidence,
    outputs: OutputTerminal,
    jail_uid: u32,
}
impl VerifiedStopped {
    pub(super) fn seals(&self) -> StoppedSeals {
        self.evidence.snapshot()
    }
    pub(super) const fn outputs(&self) -> &OutputTerminal {
        &self.outputs
    }
    pub(super) const fn terminal(&self) -> &TerminalProof {
        &self.terminal
    }
    pub(super) fn wire(&self) -> host_command::StoppedReceipt {
        host_command::StoppedReceipt {
            terminal_v3_sha256: hex(self.terminal.terminal_v3_sha256),
            commit_sha256: hex(self.terminal.commit.launch_commit_sha256),
            flush_receipt_sha256: hex(self.terminal.guest_ack_sha256),
            wait_kind: host_command::WaitKind::Exited,
            wait_code: 0,
        }
    }
    pub(super) fn revalidate(
        &self,
        scope: &HeldRootScope,
        target: &Target,
        prior: &CommitProof,
    ) -> Decision<()> {
        if &self.target != target || !self.terminal.valid(target, prior) {
            return Err(Refusal::Identity);
        }
        self.evidence.require(scope)?;
        if self.outputs.seals.terminal(scope, target, self.jail_uid)? != self.outputs {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
}
pub(super) struct StoppedInput<'a> {
    pub(super) scope: &'a HeldRootScope,
    pub(super) target: &'a Target,
    pub(super) prior: &'a CommitProof,
    pub(super) expected: &'a host_command::StoppedReceipt,
    pub(super) jail_uid: u32,
    pub(super) outputs: &'a OutputSeals,
}
pub(super) fn verify_stopped(input: StoppedInput<'_>) -> Decision<VerifiedStopped> {
    let StoppedInput {
        scope,
        target,
        prior,
        expected,
        jail_uid,
        outputs,
    } = input;
    let mut evidence = Evidence::new(scope, jail_uid)?;
    let launch = launch::Launch::read(&mut evidence, scope, target)?;
    if &launch.proof != prior {
        return Err(Refusal::Identity);
    }
    let terminal = stopped::verify(&mut evidence, scope, target, &launch)?;
    let verified = VerifiedStopped {
        target: target.clone(),
        terminal,
        evidence,
        outputs: outputs.terminal(scope, target, jail_uid)?,
        jail_uid,
    };
    if &verified.wire() != expected {
        return Err(Refusal::Identity);
    }
    verified.revalidate(scope, target, prior)?;
    Ok(verified)
}

/// Reopen the exact original stopped evidence, compare saved descriptor
/// identities and log hashes, and release every held descriptor before purge.
pub(super) fn verify_stopped_reopened(
    input: StoppedInput<'_>,
    seals: &StoppedSeals,
    outputs: &OutputTerminal,
) -> Decision<TerminalProof> {
    let verified = verify_stopped(input)?;
    if &verified.seals() != seals || verified.outputs() != outputs {
        return Err(Refusal::Identity);
    }
    Ok(verified.terminal().clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn root_ready_frame_is_exact_canonical_single_line() {
        assert_eq!(
            canonical_frame(b"{\"a\":1,\"b\":2}\n").unwrap(),
            json!({"a":1,"b":2})
        );
        for raw in [
            b"{\"b\":2,\"a\":1}\n".as_slice(),
            b"{\"a\":1,\"a\":2}\n",
            b"{\"a\":1}\n\n",
            b"{\"a\":1}",
        ] {
            assert!(canonical_frame(raw).is_err());
        }
    }
    #[test]
    fn root_consumed_is_exact_independent_dispatch_projection() {
        let record = json!({"installation":[1,2],"boot_id":"boot","broker_incarnation":[3],"session_nonce":[4],"dispatch_id":[5],"event_sha256":[6],"ledger_tip_sha256":[7],"worker":{"pid":29},"challenge":[8],"worker_sha256":[9],"provider_cgroup_seal":{"device":1,"inode":2,"mount":3},"catalog_sha256":[10],"worker_target_sha256":[11]});
        let proof = worker_consumed(&record, [12; 32]).unwrap();
        let expected_hash = [12_u8; 32];
        assert_eq!(proof["dispatch_record_sha256"], json!(expected_hash));
        let raw = super::super::canonical(&proof).unwrap();
        assert!(exact_value(&raw, &proof).is_ok());
        let mut changed = proof.clone();
        changed["challenge"] = json!([99]);
        assert!(exact_value(&raw, &changed).is_err());
        let mut missing = record;
        missing.as_object_mut().unwrap().remove("worker");
        assert!(worker_consumed(&missing, [12; 32]).is_err());
    }
}
