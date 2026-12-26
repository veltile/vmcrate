//! Exact flush acknowledgement and original provider child's qualified wait.
//! A transient command worker exit is never a Firecracker wait receipt.
use super::super::custody::HeldRootScope;
use super::{
    Evidence, hash, hex,
    launch::{Launch, Provider, decode, record, valid_hex},
};
use crate::{
    Decision, Refusal,
    ledger::Digest,
    v3::schema::{Target, TerminalProof},
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stop {
    schema: String,
    name: String,
    generation: String,
    attempt: String,
    owner: String,
    disk: String,
    provider: Provider,
    launch_commit_sha256: String,
    flush: String,
    request_id: [u8; 16],
    guest_budget_ms: u32,
    stop_intent_sha256: Option<String>,
    guest_ack_sha256: Option<String>,
    child_wait_sha256: Option<String>,
    evidence: Option<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildWait {
    schema: String,
    name: String,
    generation: String,
    attempt: String,
    owner: String,
    disk: String,
    boot: String,
    launch_commit_sha256: String,
    provider: Provider,
    wait: Wait,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wait {
    kind: String,
    status: u32,
}
fn same_provider(p: &Provider, l: &Launch) -> bool {
    p.pid == l.proof.pid
        && p.birth == l.proof.process_birth
        && p.pidfs_device == l.proof.pidfs_device
        && p.pidfs_inode == l.proof.pidfs_inode
}
impl Stop {
    fn binds(&self, target: &Target, launch: &Launch) -> bool {
        let key = &target.binding.key;
        self.name == key.machine
            && self.generation == key.generation
            && self.attempt == target.attempt
            && self.owner == key.owner
            && self.disk == target.binding.disk_id
            && same_provider(&self.provider, launch)
            && self.launch_commit_sha256 == hex(launch.proof.launch_commit_sha256)
            && self.request_id != [0; 16]
            && self.guest_budget_ms == 8000
    }
    fn intent(&self) -> bool {
        self.schema == "veltile.dev/firecracker-stop-intent/v2"
            && self.flush == "requested"
            && self.child_wait_sha256.is_none()
            && self.stop_intent_sha256.is_none()
            && self.guest_ack_sha256.is_none()
            && self.evidence.is_none()
    }
    fn ack(&self, intent: &Self, stop_digest: &str, ack: &str) -> bool {
        self.flush == "confirmed"
            && self.request_id == intent.request_id
            && self.stop_intent_sha256.as_deref() == Some(stop_digest)
            && self.guest_ack_sha256.as_deref() == Some(ack)
    }
}
impl ChildWait {
    fn valid(&self, target: &Target, launch: &Launch) -> bool {
        let k = &target.binding.key;
        self.schema == "veltile.dev/firecracker-child-wait/v1"
            && self.name == k.machine
            && self.generation == k.generation
            && self.attempt == target.attempt
            && self.owner == k.owner
            && self.disk == target.binding.disk_id
            && self.boot == target.boot_id
            && self.launch_commit_sha256 == hex(launch.proof.launch_commit_sha256)
            && same_provider(&self.provider, launch)
            && self.wait.kind == "exited"
            && self.wait.status == 0
    }
}
fn ack_hash(attempt: &str, nonce: &str, request: [u8; 16]) -> Decision<Digest> {
    let id = |s: &str| -> Decision<[u8; 16]> {
        if !valid_hex(s, 32) {
            return Err(Refusal::Identity);
        }
        Ok(u128::from_str_radix(s, 16)
            .map_err(|_| Refusal::Identity)?
            .to_be_bytes())
    };
    let mut bytes = vec![b'Q', 1];
    bytes.extend(id(attempt)?);
    bytes.extend(id(nonce)?);
    bytes.extend(request);
    Ok(hash(&bytes))
}
pub(super) fn verify(
    evidence: &mut Evidence,
    scope: &HeldRootScope,
    target: &Target,
    launch: &Launch,
) -> Decision<TerminalProof> {
    let stop = record(evidence, scope, target, "firecracker-stop-intent.json")?;
    let observed = record(evidence, scope, target, "firecracker-terminal.json")?;
    let wait = record(evidence, scope, target, "firecracker-child-wait.json")?;
    let terminal = record(
        evidence,
        scope,
        target,
        "firecracker-qualified-terminal.json",
    )?;
    verify_records(target, launch, [&stop, &observed, &wait, &terminal])
}
fn verify_records(target: &Target, launch: &Launch, raw: [&[u8]; 4]) -> Decision<TerminalProof> {
    let [stop, observed, wait, terminal] = raw;
    let intent: Stop = decode(stop)?;
    let observation: Stop = decode(observed)?;
    let child: ChildWait = decode(wait)?;
    let qualified: Stop = decode(terminal)?;
    if !intent.binds(target, launch) || !intent.intent() {
        return Err(Refusal::Identity);
    }
    let ack = ack_hash(&target.attempt, &launch.shutdown_nonce, intent.request_id)?;
    let stop_digest = hash(stop);
    let child_digest = hash(wait);
    for row in [&observation, &qualified] {
        if !row.binds(target, launch) || !row.ack(&intent, &hex(stop_digest), &hex(ack)) {
            return Err(Refusal::Identity);
        }
    }
    if observation.schema != "veltile.dev/firecracker-terminal/v2"
        || observation.evidence.as_deref() != Some("guest-quiesce-sync-ack-plus-held-pidfd-exit")
        || observation.child_wait_sha256.is_some()
        || qualified.schema != "veltile.dev/firecracker-terminal/v3"
        || qualified.evidence.as_deref()
            != Some("guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero")
        || qualified.child_wait_sha256.as_deref() != Some(hex(child_digest).as_str())
        || !child.valid(target, launch)
    {
        return Err(Refusal::Identity);
    }
    Ok(TerminalProof {
        commit: launch.proof.clone(),
        terminal_v3_sha256: hash(terminal),
        terminal_v2_sha256: hash(observed),
        stop_intent_sha256: stop_digest,
        guest_ack_sha256: ack,
        child_wait_sha256: child_digest,
        guest_flush_confirmed: true,
        child_wait_exited: true,
        child_exit_status: 0,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ack_is_bound_to_attempt_nonce_and_request_without_fake_success() {
        let attempt = "1".repeat(32);
        let nonce = "2".repeat(32);
        let request = [3; 16];
        let digest = ack_hash(&attempt, &nonce, request).unwrap();
        let mut raw = vec![b'Q', 1];
        raw.extend([0x11; 16]);
        raw.extend([0x22; 16]);
        raw.extend(request);
        assert_eq!(digest, hash(&raw));
        assert_ne!(digest, ack_hash(&attempt, &nonce, [4; 16]).unwrap());
        assert!(ack_hash(&"0".repeat(32), &nonce, request).is_err());
    }
}
