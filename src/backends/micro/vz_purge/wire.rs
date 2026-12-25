//! Exact receipt and typed journal wire. The held filesystem reader provides
//! the actual immutable bytes; deserializing an identifier is not authority.
use anyhow::{Result, bail, ensure};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(in crate::backends::micro) struct Key {
    pub(super) name: String,
    pub(super) owner_run_id: String,
    pub(super) generation: String,
    pub(super) attempt_id: String,
    pub(super) disk_id: String,
}

pub(super) fn id(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && value.bytes().any(|b| b != b'0')
}

pub(super) fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

impl Key {
    pub(in crate::backends::micro) fn new(
        name: &str,
        owner: &str,
        generation: &str,
        attempt: &str,
        disk: &str,
    ) -> Result<Self> {
        crate::security::check_vm_name(name)?;
        ensure!(
            owner.starts_with('p')
                && id(&owner[1..], 64)
                && [generation, attempt, disk].iter().all(|v| id(v, 32)),
            "invalid exact VZ purge binding"
        );
        Ok(Self {
            name: name.into(),
            owner_run_id: owner.into(),
            generation: generation.into(),
            attempt_id: attempt.into(),
            disk_id: disk.into(),
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    pub(super) device: u64,
    pub(super) inode: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Context {
    pub(super) root: Identity,
    pub(super) locks: Identity,
    pub(super) guard: Identity,
    pub(super) receipts: Identity,
    pub(super) machine: Identity,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ControlScope {
    pub(super) instance: Identity,
    pub(super) control: Identity,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Stamp {
    pub(super) binding: Key,
    pub(super) state_root: Identity,
    pub(super) directory: Identity,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Journal {
    pub(super) schema: u8,
    pub(super) phase: String,
    pub(super) context: Context,
    pub(super) stamp: Stamp,
}

impl Journal {
    pub(super) fn verify(
        &self,
        phase: &str,
        key: &Key,
        scope: Context,
        control: ControlScope,
    ) -> Result<()> {
        ensure!(
            self.schema == 2
                && self.phase == phase
                && self.context == scope
                && &self.stamp.binding == key
                && self.stamp.state_root == scope.root
                && self.stamp.directory == control.instance,
            "VZ purge journal binding mismatch"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pointer {
    pub(super) attempt_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: u8,
    name: String,
    generation: String,
    attempt_id: String,
    owner_run_id: String,
    disk_id: String,
    stopped_unix: u64,
    flush: String,
    vz_retirement_proof: Proof,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    schema: u8,
    spawn_claim_id: String,
    helper_pid: u32,
    helper_proc_start: u64,
    terminal_sha256: String,
    stop_intent_sha256: String,
    flush_witness_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Terminal {
    schema: u8,
    name: String,
    generation: String,
    attempt_id: String,
    monotonic_ns: u64,
    stop_reason: String,
    spawn_claim_id: String,
    stop_control_claim_id: String,
    flush_outcome: String,
    provider_state: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    schema: u8,
    phase: String,
    name: String,
    generation: String,
    attempt_id: String,
    owner_run_id: String,
    disk_id: String,
    spawn_claim_id: String,
    helper_pid: u32,
    helper_proc_start: u64,
    guest_shutdown_request_id: String,
    control_scope: ControlScope,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StopHashes {
    pub(super) receipt: String,
    pub(super) terminal: String,
    pub(super) intent: String,
    pub(super) flush: String,
}

impl Witness {
    fn matches(&self, phase: &str, key: &Key, proof: &Proof) -> bool {
        self.schema == 1
            && self.phase == phase
            && self.name == key.name
            && self.generation == key.generation
            && self.attempt_id == key.attempt_id
            && self.owner_run_id == key.owner_run_id
            && self.disk_id == key.disk_id
            && self.spawn_claim_id == proof.spawn_claim_id
            && self.helper_pid == proof.helper_pid
            && self.helper_proc_start == proof.helper_proc_start
            && id(&self.guest_shutdown_request_id, 32)
    }
}

pub(super) fn verify_stop(
    key: &Key,
    receipt: &[u8],
    terminal: &[u8],
    intent: &[u8],
    flush: &[u8],
) -> Result<(StopHashes, ControlScope)> {
    let hashes = StopHashes {
        receipt: digest(receipt),
        terminal: digest(terminal),
        intent: digest(intent),
        flush: digest(flush),
    };
    let receipt: Receipt = serde_json::from_slice(receipt)?;
    let terminal: Terminal = serde_json::from_slice(terminal)?;
    let intent: Witness = serde_json::from_slice(intent)?;
    let flush: Witness = serde_json::from_slice(flush)?;
    let proof = &receipt.vz_retirement_proof;
    ensure!(
        receipt.schema == 1
            && receipt.name == key.name
            && receipt.generation == key.generation
            && receipt.attempt_id == key.attempt_id
            && receipt.owner_run_id == key.owner_run_id
            && receipt.disk_id == key.disk_id
            && receipt.flush == "confirmed"
            && receipt.stopped_unix > 0
            && proof.schema == 1
            && proof.helper_pid > 1
            && proof.helper_proc_start > 0
            && id(&proof.spawn_claim_id, 32)
            && proof.terminal_sha256 == hashes.terminal
            && proof.stop_intent_sha256 == hashes.intent
            && proof.flush_witness_sha256 == hashes.flush,
        "VZ purge requires exact confirmed D4 Stop receipt"
    );
    ensure!(
        terminal.schema == 1
            && terminal.name == key.name
            && terminal.generation == key.generation
            && terminal.attempt_id == key.attempt_id
            && terminal.monotonic_ns > 0
            && terminal.stop_reason == "requested"
            && terminal.provider_state == "stopped"
            && terminal.flush_outcome == "unknown"
            && terminal.spawn_claim_id == proof.spawn_claim_id
            && terminal.stop_control_claim_id == proof.spawn_claim_id,
        "VZ purge terminal identity mismatch"
    );
    ensure!(
        intent.matches("intent", key, proof)
            && flush.matches("confirmed", key, proof)
            && intent.guest_shutdown_request_id == flush.guest_shutdown_request_id
            && intent.control_scope == flush.control_scope,
        "VZ purge Stop witness mismatch"
    );
    let scope = intent.control_scope;
    ensure!(
        scope.instance != scope.control
            && scope.instance.inode != 0
            && scope.control.inode != 0
            && scope.instance.device == scope.control.device,
        "invalid VZ control scope"
    );
    Ok((hashes, scope))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Completion {
    schema: String,
    name: String,
    owner_run_id: String,
    generation: String,
    attempt_id: String,
    disk_id: String,
    prepared_sha256: String,
    completed_sha256: String,
    stop_receipt_sha256: String,
    terminal_sha256: String,
    stop_intent_sha256: String,
    flush_witness_sha256: String,
}

impl Completion {
    pub(super) fn parse(bytes: &[u8], key: &Key) -> Result<Self> {
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value.schema == "veltile.dev/vz-purge-completion/v1"
                && value.name == key.name
                && value.owner_run_id == key.owner_run_id
                && value.generation == key.generation
                && value.attempt_id == key.attempt_id
                && value.disk_id == key.disk_id,
            "VZ Purge completion binding mismatch"
        );
        Ok(value)
    }

    pub(super) fn verify(
        &self,
        prepared: &[u8],
        completed: &[u8],
        stop: &StopHashes,
    ) -> Result<()> {
        if self.prepared_sha256 != digest(prepared)
            || self.completed_sha256 != digest(completed)
            || self.stop_receipt_sha256 != stop.receipt
            || self.terminal_sha256 != stop.terminal
            || self.stop_intent_sha256 != stop.intent
            || self.flush_witness_sha256 != stop.flush
        {
            bail!("VZ Purge completion hashes differ from held evidence");
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotRecord {
    identity: (u64, u64),
    bytes: Vec<u8>,
}

impl SnapshotRecord {
    fn matches(&self, identity: Identity, bytes: &[u8]) -> bool {
        self.identity == (identity.device, identity.inode) && self.bytes == bytes
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StopSnapshot {
    root: (u64, u64),
    receipts: (u64, u64),
    scope: Option<(u64, u64)>,
    slot: Option<(u64, u64)>,
    reservation: Option<SnapshotRecord>,
    pointer: Option<SnapshotRecord>,
    stop: SnapshotRecord,
    disk: Option<SnapshotRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeafSnapshot {
    name: String,
    identity: Identity,
    size: u64,
    modified: (i64, i64),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Disk {
    disk_id: String,
    image_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pending {
    schema: u8,
    kind: String,
    context: Context,
    stamp: Stamp,
    before: StopSnapshot,
    leaves: Vec<LeafSnapshot>,
    flushed: bool,
}

impl Pending {
    pub(super) fn verify(
        &self,
        key: &Key,
        expected: &super::Expected,
        receipt: &super::custody::Record,
        pointer: &super::custody::Record,
    ) -> Result<()> {
        let context = expected.context;
        let control = expected.control;
        ensure!(
            self.schema == 2
                && self.kind == "pending_purge"
                && self.flushed
                && self.context == context
                && &self.stamp.binding == key
                && self.stamp.state_root == context.root
                && self.stamp.directory == control.instance,
            "VZ pending purge binding mismatch"
        );
        let pair = |i: Identity| (i.device, i.inode);
        let before = &self.before;
        ensure!(
            before.root == pair(context.root)
                && before.receipts == pair(context.receipts)
                && before.scope == Some(pair(context.machine))
                && before.slot == Some(pair(control.instance))
                && before.reservation.is_none()
                && before.stop.matches(receipt.file_identity()?, &receipt.raw),
            "VZ pending Stop snapshot mismatch"
        );
        let old_pointer = before
            .pointer
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("VZ pending pointer missing"))?;
        ensure!(
            old_pointer.matches(pointer.file_identity()?, &pointer.raw),
            "VZ pending pointer mismatch"
        );
        let disk = before
            .disk
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("VZ pending disk missing"))?;
        let document: Disk = serde_json::from_slice(&disk.bytes)?;
        ensure!(
            document.disk_id == key.disk_id
                && document.image_digest.starts_with("sha256:")
                && id(&document.image_digest[7..], 64),
            "VZ pending disk identity mismatch"
        );
        self.verify_leaves(disk)
    }

    fn verify_leaves(&self, disk: &SnapshotRecord) -> Result<()> {
        let mut names = std::collections::BTreeSet::new();
        let mut inodes = std::collections::BTreeSet::new();
        for leaf in &self.leaves {
            ensure!(
                matches!(
                    leaf.name.as_str(),
                    "instance.conf" | "overlay.img" | "disk.json"
                ) && names.insert(leaf.name.as_str())
                    && inodes.insert(leaf.identity.inode)
                    && leaf.identity.device == self.context.root.device
                    && leaf.identity.inode != 0
                    && leaf.size > 0
                    && (0..1_000_000_000).contains(&leaf.modified.1),
                "VZ pending payload identity invalid"
            );
            if leaf.name == "disk.json" {
                ensure!(
                    disk.identity == (leaf.identity.device, leaf.identity.inode)
                        && disk.bytes.len() as u64 == leaf.size,
                    "VZ pending disk leaf mismatch"
                );
            }
        }
        ensure!(names.len() == 3, "VZ pending payload plan incomplete");
        Ok(())
    }
}
