//! Validate held raw Linux terminal/retirement records; never mutate engine state.

use super::{ENGINE, Key, Record, children, directory, hash, hex, same_inode};
use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::File;
use std::os::fd::AsRawFd as _;

const LIMIT: u64 = 1024 * 1024;
const SCHEMA: &str = "veltile.dev/firecracker-purge-completion/v2";

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Provider {
    pid: u32,
    birth: u64,
    pidfs_device: u64,
    pidfs_inode: u64,
}
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    name: String,
    generation: String,
    attempt: String,
    owner: String,
    disk: String,
    image_digest: String,
    spec_sha256: String,
}
impl Binding {
    fn binds(&self, k: &Key) -> bool {
        self.name == k.name
            && self.generation == k.generation
            && self.attempt == k.attempt
            && self.owner == k.owner
            && self.disk == k.disk
            && self.image_digest == k.image_digest
            && self
                .image_digest
                .strip_prefix("sha256:")
                .is_some_and(|s| hex(s, 64))
            && hex(&self.spec_sha256, 64)
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    schema: String,
    binding: Binding,
    boot: String,
    cid: u32,
    provider: Provider,
    intent_sha256: String,
    marker_sha256: String,
    manifest_sha256: String,
    backing: serde_json::Value,
    jail: serde_json::Value,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchIntent {
    schema: String,
    binding: Binding,
    boot: String,
    cid: u32,
    ordinal: u32,
    shutdown_nonce: String,
    previous: Option<serde_json::Value>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StopRecord {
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
impl StopRecord {
    fn binds(&self, k: &Key, c: &Commit, commit_sha: &str) -> bool {
        self.name == k.name
            && self.generation == k.generation
            && self.attempt == k.attempt
            && self.owner == k.owner
            && self.disk == k.disk
            && self.provider == c.provider
            && self.launch_commit_sha256 == commit_sha
            && self.request_id.iter().any(|b| *b != 0)
            && self.guest_budget_ms == 8000
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChildWaitRecord {
    schema: String,
    name: String,
    generation: String,
    attempt: String,
    owner: String,
    disk: String,
    boot: String,
    launch_commit_sha256: String,
    provider: Provider,
    wait: WaitExit,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitExit {
    kind: String,
    status: u32,
}

fn read_lock(root: &File) -> Result<(File, File)> {
    let engine = directory(root, ENGINE)?.context("missing private engine root")?;
    let locks = directory(&engine, c"locks")?.context("missing immutable engine lock records")?;
    Ok((engine, locks))
}

#[derive(Debug)]
pub(super) struct Terminal {
    engine: File,
    locks: File,
    records: Vec<(CString, Record)>,
    pub(super) sha: String,
}

impl Terminal {
    pub(super) fn open(root: &File, k: &Key) -> Result<Self> {
        let (engine, locks) = read_lock(root)?;
        let leaves = [
            "firecracker-intent.json",
            "firecracker-commit.json",
            "firecracker-stop-intent.json",
            "firecracker-terminal.json",
            "firecracker-child-wait.json",
            "firecracker-qualified-terminal.json",
        ];
        let records = leaves
            .iter()
            .map(|suffix| {
                let leaf = CString::new(format!("{}.{}.{}", k.name, k.attempt, suffix))?;
                let r = Record::open(&locks, &leaf, LIMIT)?;
                Ok((leaf, r))
            })
            .collect::<Result<Vec<_>>>()?;
        check_terminal(k, &records)?;
        let sha = hash(&records[5].1.raw);
        let terminal = Self {
            engine,
            locks,
            records,
            sha,
        };
        terminal.revalidate(root, k)?;
        Ok(terminal)
    }
    pub(super) fn check_reply(&self, bytes: &[u8]) -> Result<()> {
        let raw = &self.records[5].1.raw;
        if bytes.strip_suffix(b"\n") != Some(raw.as_slice()) {
            bail!("managed Linux Stop reply differs from the held qualified terminal");
        }
        Ok(())
    }

    pub(super) fn revalidate(&self, root: &File, k: &Key) -> Result<()> {
        let (engine, locks) = read_lock(root)?;
        same_inode(&self.engine, &engine)?;
        same_inode(&self.locks, &locks)?;
        for (leaf, record) in &self.records {
            record.revalidate(&self.locks, leaf, LIMIT)?;
        }
        check_terminal(k, &self.records)
    }
}

fn ack_hash(k: &Key, nonce: &str, request: [u8; 16]) -> Result<String> {
    let id = |s: &str| -> Result<[u8; 16]> {
        if !hex(s, 32) {
            bail!("invalid shutdown attempt/nonce");
        }
        Ok(u128::from_str_radix(s, 16)?.to_be_bytes())
    };
    let mut bytes = vec![b'Q', 1];
    bytes.extend(id(&k.attempt)?);
    bytes.extend(id(nonce)?);
    bytes.extend(request);
    Ok(hash(&bytes))
}

fn check_terminal(k: &Key, records: &[(CString, Record)]) -> Result<()> {
    let raw = |i: usize| records[i].1.raw.as_slice();
    let launch: LaunchIntent = serde_json::from_slice(raw(0))?;
    let commit: Commit = serde_json::from_slice(raw(1))?;
    let intent: StopRecord = serde_json::from_slice(raw(2))?;
    let observation: StopRecord = serde_json::from_slice(raw(3))?;
    let wait: ChildWaitRecord = serde_json::from_slice(raw(4))?;
    let terminal: StopRecord = serde_json::from_slice(raw(5))?;
    let commit_sha = hash(raw(1));
    if launch.schema != "veltile.dev/firecracker-launch-intent/v1"
        || !launch.binding.binds(k)
        || launch.ordinal > 31
        || (launch.ordinal == 0) != launch.previous.is_none()
        || (launch.ordinal == 0 && k.disk != k.attempt)
        || launch.binding != commit.binding
        || commit.schema != "veltile.dev/firecracker-launch-commit/v1"
        || !commit.binding.binds(k)
        || launch.boot != commit.boot
        || launch.cid != commit.cid
        || commit.cid < 3
        || commit.provider.pid < 2
        || commit.provider.birth == 0
        || commit.provider.pidfs_inode == 0
        || commit.intent_sha256 != hash(raw(0))
        || !hex(&commit.marker_sha256, 64)
        || !hex(&commit.manifest_sha256, 64)
        || !commit.backing.is_object()
        || !commit.jail.is_object()
        || !intent.binds(k, &commit, &commit_sha)
        || intent.schema != "veltile.dev/firecracker-stop-intent/v2"
        || intent.flush != "requested"
        || intent.child_wait_sha256.is_some()
        || intent.stop_intent_sha256.is_some()
        || intent.guest_ack_sha256.is_some()
        || intent.evidence.is_some()
    {
        bail!("launch or Stop intent identity unverified");
    }
    let ack = ack_hash(k, &launch.shutdown_nonce, intent.request_id)?;
    let stop_digest = hash(raw(2));
    for record in [&observation, &terminal] {
        if !record.binds(k, &commit, &commit_sha)
            || record.flush != "confirmed"
            || record.request_id != intent.request_id
            || record.stop_intent_sha256.as_deref() != Some(stop_digest.as_str())
            || record.guest_ack_sha256.as_deref() != Some(ack.as_str())
        {
            bail!("qualified Stop ACK does not bind exact intent");
        }
    }
    if observation.schema != "veltile.dev/firecracker-terminal/v2"
        || observation.evidence.as_deref() != Some("guest-quiesce-sync-ack-plus-held-pidfd-exit")
        || observation.child_wait_sha256.is_some()
        || terminal.schema != "veltile.dev/firecracker-terminal/v3"
        || terminal.evidence.as_deref()
            != Some("guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero")
        || terminal.child_wait_sha256.as_deref() != Some(hash(raw(4)).as_str())
    {
        bail!("qualified terminal v3 is required");
    }
    validate_wait(&wait, k, &commit, &commit_sha)
}

fn validate_wait(wait: &ChildWaitRecord, k: &Key, commit: &Commit, commit_sha: &str) -> Result<()> {
    if wait.schema != "veltile.dev/firecracker-child-wait/v1"
        || wait.name != k.name
        || wait.owner != k.owner
        || wait.generation != k.generation
        || wait.attempt != k.attempt
        || wait.disk != k.disk
        || wait.boot != commit.boot
        || wait.provider != commit.provider
        || wait.launch_commit_sha256 != commit_sha
        || wait.wait.kind != "exited"
        || wait.wait.status != 0
    {
        bail!("real parent child-wait proof is missing or mismatched");
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CompletionRecord {
    schema: String,
    name: String,
    generation: String,
    attempt_id: String,
    owner_run_id: String,
    disk_id: String,
    terminal_sha256: String,
    plan_sha256: String,
    ledger_tip_sha256: String,
    completion_sha256: Option<String>,
}
impl CompletionRecord {
    fn binds(&self, k: &Key, terminal: &str) -> bool {
        self.schema == SCHEMA
            && self.name == k.name
            && self.generation == k.generation
            && self.attempt_id == k.attempt
            && self.owner_run_id == k.owner
            && self.disk_id == k.disk
            && self.terminal_sha256 == terminal
            && hex(&self.plan_sha256, 64)
            && hex(&self.ledger_tip_sha256, 64)
    }
}
#[derive(Debug)]
pub(super) struct Completion {
    value: CompletionRecord,
    pub(super) sha: String,
}
impl Completion {
    pub(super) fn check_reply(&self, stdout: &[u8]) -> Result<()> {
        if stdout.len() > 4096 {
            bail!("oversized Purge response");
        }
        let mut reply: CompletionRecord = serde_json::from_slice(stdout)?;
        if reply.completion_sha256.take().as_deref() != Some(self.sha.as_str())
            || reply != self.value
        {
            bail!("Purge response and held completion disagree");
        }
        Ok(())
    }
}
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    device: u64,
    inode: u64,
    mount: u64,
    birth_seconds: i64,
    birth_nanos: u32,
}
pub(super) fn identity(file: &File) -> Result<Identity> {
    const FLAGS: u32 = libc::STATX_BASIC_STATS | libc::STATX_BTIME | libc::STATX_MNT_ID;
    let mut value = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: held descriptor and initialized output slot; empty-path statx.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            FLAGS,
            value.as_mut_ptr(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: statx succeeded and initialized its buffer.
    let value = unsafe { value.assume_init() };
    if value.stx_mask & FLAGS != FLAGS
        || value.stx_ino == 0
        || value.stx_mnt_id == 0
        || value.stx_btime.tv_nsec >= 1_000_000_000
        || (value.stx_btime.tv_sec == 0 && value.stx_btime.tv_nsec == 0)
    {
        bail!("retirement directory lacks exact mount/birth identity");
    }
    Ok(Identity {
        device: libc::makedev(value.stx_dev_major, value.stx_dev_minor),
        inode: value.stx_ino,
        mount: value.stx_mnt_id,
        birth_seconds: value.stx_btime.tv_sec,
        birth_nanos: value.stx_btime.tv_nsec,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seal {
    leaf: String,
    identity: (u64, u64),
    sha256: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingBinding {
    name: String,
    generation: String,
    attempt_id: String,
    owner_run_id: String,
    disk_id: String,
    terminal_sha256: String,
    plan_sha256: String,
    proof: Vec<Seal>,
    parents: Vec<Option<String>>,
    directory: Identity,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeSeal {
    plan_sha256: String,
    sources: Vec<Identity>,
    escrow: Identity,
    ledger: Identity,
}

fn verify_binding(
    pending: &File,
    locks: &File,
    k: &Key,
    completion: &CompletionRecord,
    plan: &Plan,
) -> Result<()> {
    let binding: PendingBinding =
        serde_json::from_slice(&Record::open(pending, c"binding.json", LIMIT)?.raw)?;
    let same_attempt = binding.attempt_id == k.attempt;
    if binding.name != k.name
        || binding.generation != k.generation
        || !same_attempt
        || binding.owner_run_id != k.owner
        || binding.disk_id != k.disk
        || binding.terminal_sha256 != completion.terminal_sha256
        || binding.plan_sha256 != completion.plan_sha256
        || binding.directory != identity(pending)?
        || binding.parents.len() != plan.roots.len()
        || binding.proof.is_empty()
        || binding.proof.len() > 512
    {
        bail!("retirement binding differs from completion");
    }
    let final_leaf = format!(
        "{}.{}.firecracker-qualified-terminal.json",
        k.name, k.attempt
    );
    if binding
        .proof
        .last()
        .is_none_or(|seal| seal.leaf != final_leaf || seal.sha256 != completion.terminal_sha256)
    {
        bail!("completion does not anchor exact V3 terminal");
    }
    let mut seen = std::collections::BTreeSet::new();
    for seal in binding.proof {
        if !seal.leaf.starts_with(&format!("{}.", k.name))
            || seal.leaf.len() > 255
            || seal.leaf.contains('/')
            || !seal
                .leaf
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || !seen.insert(seal.leaf.clone())
            || !hex(&seal.sha256, 64)
        {
            bail!("unexpected retirement proof leaf");
        }
        let record = Record::open(locks, &CString::new(seal.leaf)?, LIMIT)?;
        if record.identity()? != seal.identity || hash(&record.raw) != seal.sha256 {
            bail!("retirement history changed");
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Properties {
    identity: Identity,
    mode: u32,
    user: u32,
    group: u32,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    relative: Vec<String>,
    properties: Properties,
    rdev: u64,
    links: String,
    sha256: Option<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Root {
    origin: String,
    leaf: String,
    nodes: Vec<Node>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    authority_sha256: String,
    roots: Vec<Root>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    plan_sha256: String,
    sequence: u32,
    previous_sha256: String,
    object: Identity,
    phase: String,
}

fn validate_plan(plan: &Plan) -> Result<()> {
    if !hex(&plan.authority_sha256, 64) || !(3..=34).contains(&plan.roots.len()) {
        bail!("invalid Purge plan");
    }
    let last = plan.roots.len() - 1;
    let mut leaves = std::collections::BTreeSet::new();
    for (index, root) in plan.roots.iter().enumerate() {
        let expected = if index == last {
            "workspace"
        } else if index == last - 1 {
            "slot"
        } else {
            "jail"
        };
        if root.origin != expected
            || root.leaf.is_empty()
            || root.leaf.contains('/')
            || !leaves.insert(&root.leaf)
            || root
                .nodes
                .last()
                .is_none_or(|node| !node.relative.is_empty())
        {
            bail!("Purge plan root shape");
        }
        for node in &root.nodes {
            if node.properties.identity.inode == 0
                || node.properties.identity.birth_nanos >= 1_000_000_000
                || node
                    .relative
                    .iter()
                    .any(|c| c.is_empty() || c == "." || c == ".." || c.contains('/'))
                || !matches!(
                    node.links.as_str(),
                    "directory" | "single" | "workspace" | "pinned"
                )
                || node.sha256.as_ref().is_some_and(|h| !hex(h, 64))
            {
                bail!("Purge plan node shape");
            }
            let _ = (
                node.rdev,
                node.properties.mode,
                node.properties.user,
                node.properties.group,
            );
        }
    }
    Ok(())
}

fn ledger_tip(ledger: &File, plan: &Plan, plan_sha: &str) -> Result<String> {
    let mut expected = Vec::new();
    for root in &plan.roots {
        let node = root.nodes.last().context("empty root")?;
        expected.push((&node.properties.identity, "stage_intent"));
        expected.push((&node.properties.identity, "stage_done"));
    }
    for root in &plan.roots {
        for node in &root.nodes {
            expected.push((&node.properties.identity, "delete_intent"));
            expected.push((&node.properties.identity, "delete_done"));
        }
    }
    if expected.len() > 20_000 {
        bail!("retirement ledger exceeds bound");
    }
    let names = children(ledger)?;
    if names.len() != expected.len() {
        bail!("retirement ledger incomplete or foreign");
    }
    let mut tip = "0".repeat(64);
    for (index, (identity, phase)) in expected.iter().enumerate() {
        let leaf = format!("{:05}.json", index + 1);
        if names[index] != leaf {
            bail!("retirement ledger sequence gap");
        }
        let record = Record::open(ledger, &CString::new(leaf)?, 4096)?;
        let row: Checkpoint = serde_json::from_slice(&record.raw)?;
        if row.plan_sha256 != plan_sha
            || row.sequence != u32::try_from(index + 1)?
            || row.previous_sha256 != tip
            || row.object != **identity
            || row.phase != *phase
        {
            bail!("retirement ledger checkpoint disagrees");
        }
        tip = hash(&record.raw);
    }
    Ok(tip)
}

fn verify_transaction(
    pending: &File,
    locks: &File,
    k: &Key,
    value: &CompletionRecord,
) -> Result<()> {
    let plan_record = Record::open(pending, c"plan.json", LIMIT)?;
    let plan: Plan = serde_json::from_slice(&plan_record.raw)?;
    validate_plan(&plan)?;
    if hash(&plan_record.raw) != value.plan_sha256 {
        bail!("Purge plan hash mismatch");
    }
    if children(pending)?
        != [
            "binding.json",
            "completion.json",
            "escrow",
            "ledger",
            "plan.json",
            "scope.json",
        ]
    {
        bail!("unexpected pending completion member");
    }
    verify_binding(pending, locks, k, value, &plan)?;
    let ledger = directory(pending, c"ledger")?.context("missing completion ledger")?;
    if ledger_tip(&ledger, &plan, &value.plan_sha256)? != value.ledger_tip_sha256 {
        bail!("Purge ledger tip mismatch");
    }
    let escrow = directory(pending, c"escrow")?.context("missing completion escrow")?;
    if !children(&escrow)?.is_empty() {
        bail!("Purge escrow not empty");
    }
    let seal: ScopeSeal =
        serde_json::from_slice(&Record::open(pending, c"scope.json", 64 * 1024)?.raw)?;
    let same_root_count = seal.sources.len() == plan.roots.len();
    if seal.plan_sha256 != value.plan_sha256
        || !same_root_count
        || seal.escrow != identity(&escrow)?
        || seal.ledger != identity(&ledger)?
    {
        bail!("held retirement scope seal disagrees");
    }
    Ok(())
}

pub(super) fn completion(root: &File, k: &Key, terminal: &str) -> Result<Option<Completion>> {
    let (engine, locks) = read_lock(root)?;
    let leaf = k.engine_leaf()?;
    let Some(pending) = directory(&locks, &leaf)? else {
        return Ok(None);
    };
    if !super::entry_exists(&pending, c"completion.json")? {
        return Ok(None);
    }
    let record = Record::open(&pending, c"completion.json", LIMIT)?;
    let value: CompletionRecord = serde_json::from_slice(&record.raw)?;
    if serde_json::from_slice::<serde_json::Value>(&record.raw)?
        .get("completion_sha256")
        .is_some()
    {
        bail!("raw completion must not contain its own digest");
    }

    if !value.binds(k, terminal) || value.completion_sha256.is_some() {
        bail!("foreign completion");
    }
    verify_transaction(&pending, &locks, k, &value)?;
    let (current_engine, current_locks) = read_lock(root)?;
    same_inode(&engine, &current_engine)?;
    same_inode(&locks, &current_locks)?;
    same_inode(
        &pending,
        &directory(&locks, &leaf)?.context("pending retirement disappeared")?,
    )?;
    record.revalidate(&pending, c"completion.json", LIMIT)?;
    verify_transaction(&pending, &locks, k, &value)?;
    Ok(Some(Completion {
        value,
        sha: hash(&record.raw),
    }))
}

pub(super) fn pending_exists(root: &File, k: &Key) -> Result<bool> {
    let (_, locks) = read_lock(root)?;
    Ok(directory(&locks, &k.engine_leaf()?)?.is_some())
}

pub(super) fn pending_plan(root: &File, k: &Key) -> Result<Option<String>> {
    let (_, locks) = read_lock(root)?;
    let Some(pending) = directory(&locks, &k.engine_leaf()?)? else {
        return Ok(None);
    };
    Ok(Some(hash(
        &Record::open(&pending, c"plan.json", LIMIT)?.raw,
    )))
}
