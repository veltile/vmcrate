//! Read-only verification of completed engine retirement. Root cache
//! retirement remains a separate native custody operation before refund.
mod filesystem;
mod ledger;
mod plan;
use super::super::custody::{HeldRootScope, Seal};
use super::outputs::OutputTerminal;
use super::{
    Evidence, Root, hash, hex,
    launch::{self, Launch},
    stopped,
};
use crate::{
    Decision, Refusal,
    ledger::Digest,
    v3::schema::{CidRelease, RetiredAttempt, StorageIdentity, Target, TerminalProof},
};
use filesystem::{Identity, lock_names, names, properties};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs::File};
const PLAN_LIMIT: u64 = 8 * 1024 * 1024;
fn digest(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn decode<T: serde::de::DeserializeOwned + Serialize>(raw: &[u8]) -> Decision<T> {
    let value: T = launch::decode(raw)?;
    if serde_json::to_vec(&value).map_err(|_| Refusal::Corrupt)? != raw {
        return Err(Refusal::Corrupt);
    }
    Ok(value)
}

#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Completion {
    schema: String,
    name: String,
    generation: String,
    attempt_id: String,
    owner_run_id: String,
    disk_id: String,
    terminal_sha256: String,
    plan_sha256: String,
    ledger_tip_sha256: String,
}
#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Completed {
    name: String,
    generation: String,
    attempt_id: String,
    owner_run_id: String,
    disk_id: String,
    completion_sha256: String,
}
#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct ProofSeal {
    leaf: String,
    identity: (u64, u64),
    sha256: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    name: String,
    generation: String,
    attempt_id: String,
    owner_run_id: String,
    disk_id: String,
    terminal_sha256: String,
    plan_sha256: String,
    proof: Vec<ProofSeal>,
    parents: Vec<Option<String>>,
    directory: Identity,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ScopeSeal {
    plan_sha256: String,
    sources: Vec<Identity>,
    escrow: Identity,
    ledger: Identity,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Generation {
    schema: String,
    name: String,
    generation: String,
    owner: String,
    disk: String,
    ordinal: u32,
    previous: Option<Completed>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Release {
    schema: String,
    completion: Completed,
    attempts: Vec<ReleaseAttempt>,
}
#[derive(Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct ReleaseAttempt {
    attempt: String,
    cid: u32,
    intent_sha256: String,
}
#[derive(Serialize)]
struct Authority<'a> {
    attempt: &'a str,
    commit_sha256: String,
    terminal_sha256: String,
    backing: StorageIdentity,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in super::super) struct PinnedAsset {
    seal: Seal,
    sha256: Digest,
}
impl PinnedAsset {
    pub(in super::super) const fn seal(&self) -> Seal {
        self.seal
    }
    pub(in super::super) const fn sha256(&self) -> Digest {
        self.sha256
    }
}
pub(in super::super) struct PurgeInput<'a> {
    pub(in super::super) scope: &'a HeldRootScope,
    pub(in super::super) target: &'a Target,
    pub(in super::super) prior: &'a TerminalProof,
    pub(in super::super) expected_completion: &'a str,
    pub(in super::super) jail_uid: u32,
    pub(in super::super) outputs: &'a OutputTerminal,
}
pub(in super::super) struct VerifiedPurgeEngine {
    target: Target,
    evidence: Evidence,
    terminal: TerminalProof,
    completion_sha256: Digest,
    plan_sha256: Digest,
    ledger_tip_sha256: Digest,
    cid_release_sha256: Digest,
    workspace: String,
    jail_id: String,
    pending: String,
    ledger_inventory: BTreeSet<Vec<u8>>,
    lock_inventory: BTreeSet<Vec<u8>>,
    pinned_assets: [PinnedAsset; 2],
}
impl VerifiedPurgeEngine {
    pub(in super::super) const fn pinned_assets(&self) -> &[PinnedAsset; 2] {
        &self.pinned_assets
    }
    pub(in super::super) const fn completion_sha256(&self) -> Digest {
        self.completion_sha256
    }
    pub(in super::super) const fn plan_sha256(&self) -> Digest {
        self.plan_sha256
    }
    pub(in super::super) const fn ledger_tip_sha256(&self) -> Digest {
        self.ledger_tip_sha256
    }
    pub(in super::super) const fn cid_release_sha256(&self) -> Digest {
        self.cid_release_sha256
    }
    pub(in super::super) fn retired(&self) -> RetiredAttempt {
        let p = &self.terminal.commit;
        RetiredAttempt {
            attempt: self.target.attempt.clone(),
            terminal_v3_sha256: self.terminal.terminal_v3_sha256,
            launch_commit_sha256: p.launch_commit_sha256,
            spec_sha256: p.spec_sha256,
            backing: p.backing,
            cid: p.cid,
        }
    }
    pub(in super::super) fn released(&self) -> CidRelease {
        CidRelease {
            attempt: self.target.attempt.clone(),
            cid: self.terminal.commit.cid,
            launch_intent_sha256: self.terminal.commit.launch_intent_sha256,
        }
    }
    pub(in super::super) fn revalidate(
        &self,
        scope: &HeldRootScope,
        target: &Target,
        prior: &TerminalProof,
    ) -> Decision<()> {
        if &self.target != target || &self.terminal != prior || !prior.valid(target, &prior.commit)
        {
            return Err(Refusal::Identity);
        }
        self.evidence.require(scope)?;
        exact_absence(scope, target, &self.workspace, &self.jail_id)?;
        // Exact inventory of a completed transaction, not a partial cleanup.
        inventory(scope, &self.pending)?;
        let ledger = root_dir(scope, &["locks", &self.pending, "ledger"])?;
        let locks = root_dir(scope, &["locks"])?;
        if names(&ledger, self.ledger_inventory.len())? != self.ledger_inventory
            || lock_names(&locks, self.lock_inventory.len())? != self.lock_inventory
        {
            return Err(Refusal::Identity);
        }
        self.evidence.require(scope)
    }
}
fn root_dir(scope: &HeldRootScope, names: &[&str]) -> Decision<File> {
    let mut file = scope.engine.file.try_clone()?;
    for name in names {
        let leaf = std::ffi::CString::new(*name).map_err(|_| Refusal::Identity)?;
        file =
            super::super::custody::open_child(&file, &leaf, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    }
    Ok(file)
}
fn inventory(scope: &HeldRootScope, pending: &str) -> Decision<()> {
    let tx = root_dir(scope, &["locks", pending])?;
    let escrow = root_dir(scope, &["locks", pending, "escrow"])?;
    let expected: BTreeSet<Vec<u8>> = [
        "binding.json",
        "completion.json",
        "escrow",
        "ledger",
        "plan.json",
        "scope.json",
    ]
    .into_iter()
    .map(|n| n.as_bytes().to_vec())
    .collect();
    if names(&tx, expected.len())? != expected || !names(&escrow, 0)?.is_empty() {
        return Err(Refusal::Identity);
    }
    Ok(())
}
fn exact_absence(
    scope: &HeldRootScope,
    target: &Target,
    workspace: &str,
    jail: &str,
) -> Decision<()> {
    let name = &target.binding.key.machine;
    let marker = format!("{name}.purge-pending");
    for path in [
        vec![name.as_str()],
        vec![workspace],
        vec!["firecracker", jail],
        vec!["locks", marker.as_str()],
    ] {
        super::files::absent(scope, Root::Engine, &path)?;
    }
    Ok(())
}
fn match_storage(a: Identity, b: StorageIdentity) -> bool {
    (a.device, a.inode, a.mount) == (b.device, b.inode, b.mount)
}
struct PlanContext<'a> {
    target: &'a Target,
    launch: &'a Launch,
    terminal: &'a TerminalProof,
    workspace: &'a str,
    jail_id: &'a str,
    outputs: &'a OutputTerminal,
}
fn check_plan(plan: &plan::GenerationPlan, c: &PlanContext<'_>) -> Decision<[PinnedAsset; 2]> {
    let PlanContext {
        target,
        launch: l,
        terminal,
        workspace,
        jail_id,
        outputs,
    } = c;
    plan.verify()?;
    let [jail, slot, disk] = plan.roots.as_slice() else {
        return Err(Refusal::Identity);
    };
    let authority = vec![Authority {
        attempt: &target.attempt,
        commit_sha256: hex(l.proof.launch_commit_sha256),
        terminal_sha256: hex(terminal.terminal_v3_sha256),
        backing: l.proof.backing,
    }];
    let expected = hex(hash(
        &serde_json::to_vec(&authority).map_err(|_| Refusal::Corrupt)?,
    ));
    if plan.authority_sha256 != expected
        || jail.leaf != *jail_id
        || slot.leaf != target.binding.key.machine
        || disk.leaf != *workspace
        || !match_storage(jail.root_node()?.properties.identity, l.proof.jail)
        || !match_storage(disk.root_node()?.properties.identity, l.proof.backing)
    {
        return Err(Refusal::Identity);
    }
    let path = vec!["attempts".to_owned(), target.attempt.clone()];
    let mut leaves = BTreeSet::from([
        vec![],
        vec!["attempts".into()],
        vec!["disk.json".into()],
        path.clone(),
    ]);
    let (marker, manifest) = l.slot_hashes();
    for (name, hash) in [("instance.json", marker), ("provider.json", manifest)] {
        let mut p = path.clone();
        p.push(name.into());
        if !slot
            .nodes
            .iter()
            .any(|n| n.relative == p && n.sha256.as_deref() == Some(hash))
        {
            return Err(Refusal::Identity);
        }
        leaves.insert(p);
    }
    if slot
        .nodes
        .iter()
        .map(|n| n.relative.clone())
        .collect::<BTreeSet<_>>()
        != leaves
    {
        return Err(Refusal::Identity);
    }
    check_output_nodes(jail, outputs)?;
    Ok([
        pinned_node(jail, "vmlinux")?,
        pinned_node(jail, "rootfs.ext4")?,
    ])
}
fn exact_node<'a>(
    root: &'a plan::Root,
    path: &[&str],
    links: plan::Links,
) -> Decision<&'a plan::Node> {
    let found = root
        .nodes
        .iter()
        .find(|n| {
            n.relative
                .iter()
                .map(String::as_str)
                .eq(path.iter().copied())
        })
        .ok_or(Refusal::Identity)?;
    if found.links != links {
        return Err(Refusal::Identity);
    }
    Ok(found)
}
fn node_seal(node: &plan::Node) -> Decision<Seal> {
    serde_json::from_value(
        serde_json::to_value(node.properties.identity).map_err(|_| Refusal::Corrupt)?,
    )
    .map_err(|_| Refusal::Corrupt)
}
fn decode_digest(text: Option<&str>) -> Decision<Digest> {
    let text = text
        .filter(|s| launch::valid_hex(s, 64))
        .ok_or(Refusal::Identity)?;
    let mut result = [0; 32];
    for (idx, slot) in result.iter_mut().enumerate() {
        *slot =
            u8::from_str_radix(&text[idx * 2..idx * 2 + 2], 16).map_err(|_| Refusal::Identity)?;
    }
    Ok(result)
}
fn pinned_node(root: &plan::Root, leaf: &str) -> Decision<PinnedAsset> {
    let n = exact_node(root, &["root", leaf], plan::Links::Pinned)?;
    if n.properties.mode & libc::S_IFMT != libc::S_IFREG {
        return Err(Refusal::Identity);
    }
    Ok(PinnedAsset {
        seal: node_seal(n)?,
        sha256: decode_digest(n.sha256.as_deref())?,
    })
}
fn check_output_nodes(root: &plan::Root, outputs: &OutputTerminal) -> Decision<()> {
    for (leaf, seal, digest, mode) in [
        ("jailer.log", outputs.seals.log, outputs.log_sha256, 0o600),
        (
            "jailer.log.audit.json",
            outputs.seals.audit,
            outputs.audit_sha256,
            0o400,
        ),
    ] {
        let n = exact_node(root, &[leaf], plan::Links::Single)?;
        if node_seal(n)? != seal
            || decode_digest(n.sha256.as_deref())? != digest
            || n.properties.user != 0
            || n.properties.mode != (libc::S_IFREG | mode)
        {
            return Err(Refusal::Identity);
        }
    }
    if outputs.log_bytes > 32 * 1024 * 1024 {
        return Err(Refusal::Identity);
    }
    Ok(())
}

fn check_history(
    e: &mut Evidence,
    scope: &HeldRootScope,
    target: &Target,
    prior: &TerminalProof,
) -> Decision<(Launch, Vec<ProofSeal>)> {
    let l = Launch::historical(e, scope, target)?;
    let t = stopped::verify(e, scope, target, &l)?;
    if &t != prior {
        return Err(Refusal::Identity);
    }
    let name = &target.binding.key.machine;
    let generation = &target.binding.key.generation;
    let locks = e.directory_file(scope, &["locks"])?;
    let current = lock_names(&locks, 20000)?;
    let gen_leaf = format!("{name}.{generation}.firecracker-generation.json");
    let intent_leaf = format!("{name}.{}.firecracker-intent.json", target.attempt);
    for leaf in current {
        let leaf = std::str::from_utf8(&leaf).map_err(|_| Refusal::Corrupt)?;
        if leaf.starts_with(&format!("{name}."))
            && ((leaf.ends_with(".firecracker-generation.json") && leaf != gen_leaf)
                || (leaf.ends_with(".firecracker-intent.json") && leaf != intent_leaf))
        {
            return Err(Refusal::Identity);
        }
    }
    let g: Generation = decode(&e.record(scope, Root::Engine, &["locks", &gen_leaf], 4096)?)?;
    if g.schema != "veltile.dev/firecracker-generation/v1"
        || g.name != *name
        || g.generation != *generation
        || g.owner != target.binding.key.owner
        || g.disk != target.binding.disk_id
        || g.ordinal != 0
        || g.previous.is_some()
    {
        return Err(Refusal::Identity);
    }
    let mut proof = Vec::new();
    for suffix in [
        "firecracker-intent.json",
        "firecracker-commit.json",
        "firecracker-stop-intent.json",
        "firecracker-terminal.json",
        "firecracker-child-wait.json",
        "firecracker-qualified-terminal.json",
    ] {
        let raw = launch::record(e, scope, target, suffix)?;
        proof.push(ProofSeal {
            leaf: format!("{name}.{}.{suffix}", target.attempt),
            identity: e.last_identity()?,
            sha256: hex(hash(&raw)),
        });
    }
    Ok((l, proof))
}
struct LedgerPlan<'a> {
    plan: &'a plan::GenerationPlan,
    hash: &'a str,
    ledger_file: &'a File,
}
fn check_ledger(
    e: &mut Evidence,
    scope: &HeldRootScope,
    pending: &str,
    witness: &LedgerPlan<'_>,
) -> Decision<Digest> {
    let LedgerPlan {
        plan,
        hash: plan_hash,
        ledger_file,
    } = witness;
    let expected = plan.expectations()?;
    if expected.is_empty()
        || expected.len() > 20000
        || names(ledger_file, expected.len())?.len() != expected.len()
    {
        return Err(Refusal::Identity);
    }
    let mut tip = [0; 32];
    for (i, expected) in expected.into_iter().enumerate() {
        let leaf = format!("{:05}.json", i + 1);
        let raw = e.record(
            scope,
            Root::Engine,
            &["locks", pending, "ledger", &leaf],
            4096,
        )?;
        let row: ledger::Record = decode(&raw)?;
        if row.plan_sha256 != *plan_hash
            || usize::try_from(row.sequence).ok() != Some(i + 1)
            || row.previous_sha256 != if i == 0 { "0".repeat(64) } else { hex(tip) }
            || row.object != expected.object
            || row.phase != expected.phase
        {
            return Err(Refusal::Identity);
        }
        tip = hash(&raw);
    }
    Ok(tip)
}
struct CompletionPlan {
    completion: Completion,
    completion_sha256: Digest,
    plan: plan::GenerationPlan,
    plan_sha256: Digest,
}
fn read_completion(
    e: &mut Evidence,
    input: &PurgeInput<'_>,
    pending: &str,
) -> Decision<CompletionPlan> {
    let PurgeInput {
        scope,
        target,
        prior,
        expected_completion,
        ..
    } = input;
    let name = &target.binding.key.machine;
    let generation = &target.binding.key.generation;
    let raw = e.record(
        scope,
        Root::Engine,
        &["locks", pending, "completion.json"],
        4096,
    )?;
    let completion: Completion = decode(&raw)?;
    let completion_sha256 = hash(&raw);
    if completion.schema != "veltile.dev/firecracker-purge-completion/v2"
        || completion.name != *name
        || completion.generation != *generation
        || completion.attempt_id != target.attempt
        || completion.owner_run_id != target.binding.key.owner
        || completion.disk_id != target.binding.disk_id
        || completion.terminal_sha256 != hex(prior.terminal_v3_sha256)
        || hex(completion_sha256) != *expected_completion
    {
        return Err(Refusal::Identity);
    }
    let raw_plan = e.record(
        scope,
        Root::Engine,
        &["locks", pending, "plan.json"],
        PLAN_LIMIT,
    )?;
    let plan: plan::GenerationPlan = decode(&raw_plan)?;
    let plan_sha256 = hash(&raw_plan);
    if completion.plan_sha256 != hex(plan_sha256) {
        return Err(Refusal::Identity);
    }
    Ok(CompletionPlan {
        completion,
        completion_sha256,
        plan,
        plan_sha256,
    })
}
struct TransactionDirs {
    tx: File,
    escrow: File,
    ledger: File,
    jail_parent: File,
}
impl TransactionDirs {
    fn open(e: &mut Evidence, scope: &HeldRootScope, pending: &str) -> Decision<Self> {
        let tx = e.directory_file(scope, &["locks", pending])?;
        let escrow = e.directory_file(scope, &["locks", pending, "escrow"])?;
        let ledger = e.directory_file(scope, &["locks", pending, "ledger"])?;
        let jail_parent = e.directory_file(scope, &["firecracker"])?;
        Ok(Self {
            tx,
            escrow,
            ledger,
            jail_parent,
        })
    }
}
struct BindingContext<'a> {
    pending: &'a str,
    completion: &'a Completion,
    seals: &'a [ProofSeal],
    dirs: &'a TransactionDirs,
}
fn check_binding_scope(
    e: &mut Evidence,
    scope: &HeldRootScope,
    c: &BindingContext<'_>,
) -> Decision<()> {
    let BindingContext {
        pending,
        completion,
        seals,
        dirs,
    } = c;
    let binding: Binding = decode(&e.record(
        scope,
        Root::Engine,
        &["locks", pending, "binding.json"],
        PLAN_LIMIT,
    )?)?;
    if binding.name != completion.name
        || binding.generation != completion.generation
        || binding.attempt_id != completion.attempt_id
        || binding.owner_run_id != completion.owner_run_id
        || binding.disk_id != completion.disk_id
        || binding.terminal_sha256 != completion.terminal_sha256
        || binding.plan_sha256 != completion.plan_sha256
        || binding.proof != *seals
        || binding.parents != [Some("firecracker".into()), None, None]
        || binding.directory != properties(&dirs.tx)?.identity
    {
        return Err(Refusal::Identity);
    }
    let ss: ScopeSeal = decode(&e.record(
        scope,
        Root::Engine,
        &["locks", pending, "scope.json"],
        65536,
    )?)?;
    let engine = properties(&scope.engine.file)?.identity;
    if ss.plan_sha256 != completion.plan_sha256
        || ss.sources != [properties(&dirs.jail_parent)?.identity, engine, engine]
        || ss.escrow != properties(&dirs.escrow)?.identity
        || ss.ledger != properties(&dirs.ledger)?.identity
        || ss.escrow == ss.ledger
        || !ss.escrow.same_mount(ss.ledger)
    {
        return Err(Refusal::Identity);
    }
    Ok(())
}
fn check_release(
    e: &mut Evidence,
    input: &PurgeInput<'_>,
    completion: Completion,
    completion_sha256: Digest,
) -> Decision<Digest> {
    let PurgeInput {
        scope,
        target,
        prior,
        ..
    } = input;
    let name = &target.binding.key.machine;
    let generation = &target.binding.key.generation;
    let raw_release = e.record(
        scope,
        Root::Engine,
        &[
            "locks",
            &format!("{name}.{generation}.firecracker-cid-release.json"),
        ],
        1024 * 1024,
    )?;
    let release: Release = decode(&raw_release)?;
    let completed = Completed {
        name: completion.name,
        generation: completion.generation,
        attempt_id: completion.attempt_id,
        owner_run_id: completion.owner_run_id,
        disk_id: completion.disk_id,
        completion_sha256: hex(completion_sha256),
    };
    if release.schema != "veltile.dev/firecracker-cid-release/v1"
        || release.completion != completed
        || release.attempts
            != [ReleaseAttempt {
                attempt: target.attempt.clone(),
                cid: prior.commit.cid,
                intent_sha256: hex(prior.commit.launch_intent_sha256),
            }]
    {
        return Err(Refusal::Identity);
    }
    Ok(hash(&raw_release))
}

/// Verify all immutable engine retirement evidence for the first catalog attempt.
/// Resource refund requires a separately verified cache retirement transaction.
pub(in super::super) fn verify_purged(input: PurgeInput<'_>) -> Decision<VerifiedPurgeEngine> {
    let PurgeInput {
        scope,
        target,
        prior,
        jail_uid,
        outputs,
        ..
    } = &input;
    let initial_locks = lock_names(&root_dir(scope, &["locks"])?, 20000)?;
    let mut e = Evidence::new(scope, *jail_uid)?;
    let (launch, seals) = check_history(&mut e, scope, target, prior)?;
    let name = &target.binding.key.machine;
    let generation = &target.binding.key.generation;
    let pending = format!("{name}.{generation}.firecracker-purge");
    let workspace = format!("workspace-{name}-{generation}.ext4");
    let jail_id = hex(hash(target.attempt.as_bytes()))[..16].to_owned();
    let dirs = TransactionDirs::open(&mut e, scope, &pending)?;
    let CompletionPlan {
        completion,
        completion_sha256,
        plan,
        plan_sha256,
    } = read_completion(&mut e, &input, &pending)?;
    let pinned_assets = check_plan(
        &plan,
        &PlanContext {
            target,
            launch: &launch,
            terminal: prior,
            workspace: &workspace,
            jail_id: &jail_id,
            outputs,
        },
    )?;
    check_binding_scope(
        &mut e,
        scope,
        &BindingContext {
            pending: &pending,
            completion: &completion,
            seals: &seals,
            dirs: &dirs,
        },
    )?;
    let ledger_tip_sha256 = check_ledger(
        &mut e,
        scope,
        &pending,
        &LedgerPlan {
            plan: &plan,
            hash: &completion.plan_sha256,
            ledger_file: &dirs.ledger,
        },
    )?;
    if hex(ledger_tip_sha256) != completion.ledger_tip_sha256 {
        return Err(Refusal::Identity);
    }
    let cid_release_sha256 = check_release(&mut e, &input, completion, completion_sha256)?;
    let ledger_inventory = names(&dirs.ledger, plan.expectations()?.len())?;
    let lock_inventory = lock_names(&root_dir(scope, &["locks"])?, initial_locks.len())?;
    if lock_inventory != initial_locks {
        return Err(Refusal::Identity);
    }
    let verified = VerifiedPurgeEngine {
        target: (**target).clone(),
        evidence: e,
        terminal: (**prior).clone(),
        completion_sha256,
        plan_sha256,
        ledger_tip_sha256,
        cid_release_sha256,
        workspace,
        jail_id,
        pending,
        ledger_inventory,
        lock_inventory,
        pinned_assets,
    };
    verified.revalidate(scope, target, prior)?;
    Ok(verified)
}
