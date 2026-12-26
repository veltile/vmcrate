//! Read-only app-side Stop/Purge evidence. Not a command, permit or recovery writer.
//! Caller must hold the project operation lock and pin the engine executable.
//! A future app retirement transaction must revalidate immediately before its
//! own durable move; proof here never authorizes mutation of engine state.

mod filesystem;
mod history;
mod ledger;
mod plan;

use super::super::{
    APP, MARKER, MAX_BYTES, Slot, directory, entry_exists, legacy_absent, same_inode,
};
use super::{Commit, Key, Record, Terminal, hash, hex, open_root, provider_directory, read_lock};
use crate::config::Config;
use anyhow::{Context as _, Result, bail};
use filesystem::{Identity, names, properties};
use history::{History, ProofSeal, Release};
use plan::{GenerationPlan, Root};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::fs::File;

const SMALL: u64 = 4096;
const PLAN_LIMIT: u64 = 8 * 1024 * 1024;
const SCOPE_LIMIT: u64 = 64 * 1024;
const SCHEMA: &str = "veltile.dev/firecracker-purge-completion/v2";
const ARCHIVE: &CStr = c"micro-meta-retired";

#[derive(Clone, Copy)]
pub(in crate::backends::micro) struct Reply<'a> {
    pub(in crate::backends::micro) code: i32,
    pub(in crate::backends::micro) stdout: &'a [u8],
}

fn digest(value: &str, len: usize) -> bool {
    // The ledger's initial previous digest is exactly zero.
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode<T: Serialize + for<'a> Deserialize<'a>>(raw: &[u8]) -> Result<T> {
    let value = serde_json::from_slice(raw)?;
    if serde_json::to_vec(&value)? != raw {
        bail!("retirement record is not canonical JSON");
    }
    Ok(value)
}

fn boot_id() -> Result<String> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let id = id.trim_end();
    if id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
    {
        bail!("Linux boot identity malformed");
    }
    Ok(id.into())
}

fn private_dir(parent: &File, leaf: &CStr) -> Result<File> {
    directory(parent, leaf)?.context("required private retirement directory absent")
}

fn engine_leaf(key: &Key, suffix: &str) -> Result<CString> {
    Ok(CString::new(format!(
        "{}.{}.firecracker-{suffix}",
        key.name, key.generation
    ))?)
}

fn workspace(key: &Key) -> String {
    format!("workspace-{}-{}.ext4", key.name, key.generation)
}

fn exact_root(cfg: &Config, key: &Key) -> Result<File> {
    key.verify()?;
    let root = open_root(&cfg.state_dir)?.context("missing private retirement root")?;
    legacy_absent(&root, &CString::new(key.name.as_str())?)?;
    Ok(root)
}

fn framed(raw: &[u8], received: &[u8]) -> bool {
    received.strip_suffix(b"\n") == Some(raw)
}

/// Verify the actual successful Stop stdout against the exact held v3 and
/// retained disk, and require a fresh exact typed stopped observation.
/// A caller must not replace a timeout with an invented successful Reply.
pub(in crate::backends::micro) fn checked_stop(
    cfg: &Config,
    key: &Key,
    stop: Reply<'_>,
    status: Reply<'_>,
) -> Result<String> {
    if stop.code != 0 || status.code != 0 || status.stdout.len() as u64 > SMALL {
        bail!("checked Stop did not return exact successful observations");
    }
    let root = exact_root(cfg, key)?;
    let terminal = Terminal::open(&root, key)?;
    let raw = &terminal.records[5].1.raw;
    if !framed(raw, stop.stdout) {
        bail!("Stop stdout and held v3 terminal differ");
    }
    let commit: Commit = serde_json::from_slice(&terminal.records[1].1.raw)?;
    if commit.boot != boot_id()? {
        bail!("qualified Stop does not bind this boot");
    }
    check_stopped_status(status.stdout, key, terminal.pid)?;
    let (digest, pid) = super::terminal(cfg, key)?;
    if digest != terminal.sha || pid != terminal.pid {
        bail!("qualified Stop changed during held verification");
    }
    terminal.revalidate(&root, key)?;
    same_inode(&root, &exact_root(cfg, key)?)?;
    Ok(terminal.sha)
}

fn check_stopped_status(raw: &[u8], key: &Key, pid: u32) -> Result<()> {
    let value: serde_json::Value = serde_json::from_slice(raw)?;
    let image = value["image"]
        .as_str()
        .is_some_and(|value| !value.is_empty());
    let expected = serde_json::json!({
        "schema_version":2,"name":key.name,"state":"stopped","generation":key.generation,
        "attempt_id":key.attempt,"owner_run_id":key.owner,"disk_id":key.disk,"pid":pid,
        "image":value["image"],"agent":{"peer":"unknown","exec2":false,"flush":false}
    });
    if !image || !framed(&serde_json::to_vec(&expected)?, raw) {
        bail!("provider observation is not exact stopped state");
    }
    Ok(())
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Completed {
    name: String,
    generation: String,
    attempt_id: String,
    owner_run_id: String,
    disk_id: String,
    completion_sha256: String,
}

impl Completion {
    fn validate(&self) -> Result<()> {
        super::managed_name(&self.name)?;
        if self.schema != SCHEMA
            || ![&self.generation, &self.attempt_id, &self.disk_id]
                .iter()
                .all(|id| hex(id, 32))
            || !self
                .owner_run_id
                .strip_prefix('p')
                .is_some_and(|id| hex(id, 64))
            || ![
                &self.terminal_sha256,
                &self.plan_sha256,
                &self.ledger_tip_sha256,
            ]
            .iter()
            .all(|digest| hex(digest, 64))
        {
            bail!("invalid retirement completion");
        }
        Ok(())
    }

    fn completed(&self, completion_sha256: String) -> Completed {
        Completed {
            name: self.name.clone(),
            generation: self.generation.clone(),
            attempt_id: self.attempt_id.clone(),
            owner_run_id: self.owner_run_id.clone(),
            disk_id: self.disk_id.clone(),
            completion_sha256,
        }
    }

    fn matches(&self, key: &Key) -> bool {
        let exact_attempt = self.attempt_id == key.attempt;
        self.name == key.name
            && self.generation == key.generation
            && exact_attempt
            && self.owner_run_id == key.owner
            && self.disk_id == key.disk
    }

    fn response(&self, sha: &str) -> Result<serde_json::Value> {
        let mut value = serde_json::to_value(self)?;
        value["completion_sha256"] = sha.into();
        Ok(value)
    }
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

fn check_binding(binding: &Binding, tx: &Transaction, history: &History) -> Result<()> {
    let c = &tx.result;
    let mut parents = vec![Some("firecracker".to_owned()); history.attempts.len()];
    parents.extend([None, None]);
    let exact_proof = binding.proof == history.seals;
    if binding.name != c.name
        || binding.generation != c.generation
        || binding.attempt_id != c.attempt_id
        || binding.owner_run_id != c.owner_run_id
        || binding.disk_id != c.disk_id
        || binding.terminal_sha256 != c.terminal_sha256
        || binding.plan_sha256 != c.plan_sha256
        || !exact_proof
        || binding.parents != parents
        || binding.directory != properties(&tx.pending)?.identity
    {
        bail!("retirement binding differs from complete immutable authority");
    }
    Ok(())
}

struct Transaction {
    engine: File,
    locks: File,
    pending: File,
    completion: Record,
    binding: Record,
    plan: Record,
    scope: Record,
    release: Record,
    ledger: File,
    escrow: File,
    jail_parent: File,
    result: Completion,
    completed: Completed,
}

impl Transaction {
    fn open(root: &File, key: &Key) -> Result<Self> {
        let (engine, locks) = read_lock(root)?;
        let pending = private_dir(&locks, &engine_leaf(key, "purge")?)?;
        let completion = Record::open(&pending, c"completion.json", SMALL)?;
        let result: Completion = decode(&completion.raw)?;
        result.validate()?;
        if !result.matches(key) {
            bail!("foreign exact retirement completion");
        }
        let completed = result.completed(hash(&completion.raw));
        let binding = Record::open(&pending, c"binding.json", PLAN_LIMIT)?;
        let plan = Record::open(&pending, c"plan.json", PLAN_LIMIT)?;
        let scope = Record::open(&pending, c"scope.json", SCOPE_LIMIT)?;
        let release = Record::open(&locks, &engine_leaf(key, "cid-release.json")?, super::LIMIT)?;
        let ledger = private_dir(&pending, c"ledger")?;
        let escrow = private_dir(&pending, c"escrow")?;
        let jail_parent = provider_directory(&engine, c"firecracker")?;
        Ok(Self {
            engine,
            locks,
            pending,
            completion,
            binding,
            plan,
            scope,
            release,
            ledger,
            escrow,
            jail_parent,
            result,
            completed,
        })
    }

    fn validate(&self, root: &File, key: &Key) -> Result<()> {
        let current = Self::open(root, key)?;
        for (held, named) in [
            (&self.engine, &current.engine),
            (&self.locks, &current.locks),
            (&self.pending, &current.pending),
            (&self.jail_parent, &current.jail_parent),
            (&self.ledger, &current.ledger),
            (&self.escrow, &current.escrow),
        ] {
            if properties(held)? != properties(named)? {
                bail!("retirement namespace was replaced");
            }
        }
        for (held, named) in [
            (&self.completion, &current.completion),
            (&self.binding, &current.binding),
            (&self.plan, &current.plan),
            (&self.scope, &current.scope),
            (&self.release, &current.release),
        ] {
            same_inode(&held.file, &named.file)?;
            if held.raw != named.raw {
                bail!("immutable retirement record was replaced");
            }
        }
        Ok(())
    }

    fn check_complete_inventory(&self) -> Result<()> {
        let expected = [
            b"binding.json".as_slice(),
            b"completion.json",
            b"escrow",
            b"ledger",
            b"plan.json",
            b"scope.json",
        ];
        if names(&self.pending, expected.len())?
            != expected.into_iter().map(<[u8]>::to_vec).collect()
            || !names(&self.escrow, 0)?.is_empty()
        {
            bail!("pending transaction has unknown objects or nonempty escrow");
        }
        Ok(())
    }

    fn verify_scope(&self, scope: &ScopeSeal, count: usize) -> Result<()> {
        let parent = properties(&self.jail_parent)?.identity;
        let engine = properties(&self.engine)?.identity;
        let escrow = properties(&self.escrow)?.identity;
        let ledger = properties(&self.ledger)?.identity;
        let mut sources = vec![parent; count];
        sources.extend([engine, engine]);
        if scope.plan_sha256 != self.result.plan_sha256
            || scope.sources != sources
            || scope.escrow != escrow
            || scope.ledger != ledger
            || escrow == ledger
            || !escrow.same_mount(ledger)
            || sources
                .iter()
                .any(|id| !id.same_mount(escrow) || *id == ledger || *id == escrow)
        {
            bail!("retirement scope seal differs from exact held namespaces");
        }
        Ok(())
    }

    fn verify_absence(&self, key: &Key, plan: &GenerationPlan) -> Result<()> {
        for item in &plan.roots {
            let parent = if item.origin == plan::Origin::Jail {
                &self.jail_parent
            } else {
                &self.engine
            };
            if entry_exists(parent, &CString::new(item.leaf.as_str())?)? {
                bail!("retired engine slot, workspace or jail still present");
            }
        }
        let marker = CString::new(format!("{}.purge-pending", key.name))?;
        if entry_exists(&self.locks, &marker)? {
            bail!("ambiguous legacy pending retirement");
        }
        Ok(())
    }
}

fn matches_storage(identity: Identity, storage: &super::StorageIdentity) -> bool {
    (identity.device, identity.inode, identity.mount)
        == (storage.device, storage.inode, storage.mount)
}

fn verify_anchors(
    plan: &GenerationPlan,
    key: &Key,
    history: &History,
    tx: &Transaction,
) -> Result<()> {
    let count = history.attempts.len();
    let [jails @ .., slot, workspace_root] = plan.roots.as_slice() else {
        bail!("retirement plan does not enumerate exact roots");
    };
    if jails.len() != count
        || slot.leaf != key.name
        || workspace_root.leaf != workspace(key)
        || plan.authority_sha256 != history.authority
    {
        bail!("retirement plan does not bind exact history");
    }
    let engine_mount = properties(&tx.engine)?.identity;
    let jail_mount = properties(&tx.jail_parent)?.identity;
    let backing = workspace_root.root_node()?.properties.identity;
    if !slot
        .root_node()?
        .properties
        .identity
        .same_mount(engine_mount)
        || !backing.same_mount(engine_mount)
    {
        bail!("retirement plan crossed engine mount");
    }
    let mut slot_leaves =
        BTreeSet::from([vec![], vec!["attempts".into()], vec!["disk.json".into()]]);
    for (jail, attempt) in jails.iter().zip(&history.attempts) {
        custody_of_attempt(jail, attempt, backing, jail_mount)?;
        record_slot_leaves(slot, attempt, &mut slot_leaves)?;
    }
    if slot
        .nodes
        .iter()
        .map(|n| n.relative.clone())
        .collect::<BTreeSet<_>>()
        != slot_leaves
    {
        bail!("retirement slot has unknown or missing attempt members");
    }
    Ok(())
}

fn custody_of_attempt(
    jail: &Root,
    attempt: &history::Attempt,
    backing: Identity,
    jail_mount: Identity,
) -> Result<()> {
    let commit = &attempt.commit;
    let id = jail.root_node()?.properties.identity;
    let short = hash(commit.binding.attempt.as_bytes());
    if Some(jail.leaf.as_str()) != short.get(..16)
        || !id.same_mount(jail_mount)
        || !matches_storage(id, &commit.jail)
        || !matches_storage(backing, &commit.backing)
    {
        bail!("retirement jail or workspace does not match committed attempt");
    }
    Ok(())
}

fn record_slot_leaves(
    slot: &Root,
    attempt: &history::Attempt,
    leaves: &mut BTreeSet<Vec<String>>,
) -> Result<()> {
    let commit = &attempt.commit;
    let root = vec!["attempts".to_owned(), commit.binding.attempt.clone()];
    leaves.insert(root.clone());
    for (name, sha) in [
        ("instance.json", &commit.marker_sha256),
        ("provider.json", &commit.manifest_sha256),
    ] {
        let mut relative = root.clone();
        relative.push(name.into());
        if !slot
            .nodes
            .iter()
            .any(|n| n.relative == relative && n.sha256.as_ref() == Some(sha))
        {
            bail!("retirement slot digest differs from immutable commit");
        }
        leaves.insert(relative);
    }
    Ok(())
}

fn check_retired_status(raw: &[u8], result: &Completion, sha: &str) -> Result<()> {
    let expected = serde_json::json!({
        "schema_version":2,"name":result.name,"state":"absent","pid":null,"image":null,
        "agent":{"peer":"unknown","exec2":false,"flush":false},
        "retired":{"schema_version":1,"name":result.name,"generation":result.generation,
            "attempt_id":result.attempt_id,"owner_run_id":result.owner_run_id,"disk_id":result.disk_id},
        "retirement_completion":result.response(sha)?
    });
    if !framed(&serde_json::to_vec(&expected)?, raw) {
        bail!("typed absence does not bind exact retirement completion");
    }
    Ok(())
}

fn verify_completion(root: &File, key: &Key, tx: &Transaction) -> Result<()> {
    let plan: GenerationPlan = decode(&tx.plan.raw)?;
    plan.verify()?;
    if hash(&tx.plan.raw) != tx.result.plan_sha256 {
        bail!("retirement plan hash mismatch");
    }
    let binding = decode(&tx.binding.raw)?;
    let scope = decode(&tx.scope.raw)?;
    let release: Release = decode(&tx.release.raw)?;
    release.check(&tx.completed, key)?;
    let history = History::open(root, &tx.locks, key, &release)?;
    if history
        .attempts
        .last()
        .is_none_or(|a| a.held.sha != tx.result.terminal_sha256)
    {
        bail!("retirement does not bind exact final qualified v3");
    }
    check_binding(&binding, tx, &history)?;
    verify_anchors(&plan, key, &history, tx)?;
    tx.check_complete_inventory()?;
    tx.verify_scope(&scope, history.attempts.len())?;
    if ledger::tip(&tx.ledger, &tx.result.plan_sha256, &plan.expectations()?)?
        != tx.result.ledger_tip_sha256
    {
        bail!("retirement checkpoint tip changed");
    }
    tx.verify_absence(key, &plan)?;
    tx.validate(root, key)
}

/// Purge completion may be verified after a successful reply or by its
/// independently observed typed absence after a crash. No retries, renames,
/// provider calls or disk opens occur here. A stale generation fails.
pub(in crate::backends::micro) fn plan_app_retirement<'a>(
    cfg: &'a Config,
    key: &Key,
    purge: Option<Reply<'_>>,
    status: Reply<'_>,
) -> Result<AppRetirement<'a>> {
    if status.code != 129 || status.stdout.len() as u64 > 2 * SMALL {
        bail!("provider status did not report typed retirement");
    }
    let root = exact_root(cfg, key)?;
    let tx = Transaction::open(&root, key)?;
    if let Some(reply) = purge {
        let expected = serde_json::to_vec(&tx.result.response(&tx.completed.completion_sha256)?)?;
        if reply.code != 0 || !framed(&expected, reply.stdout) {
            bail!("Purge stdout differs from held completion");
        }
    }
    check_retired_status(status.stdout, &tx.result, &tx.completed.completion_sha256)?;
    verify_completion(&root, key, &tx)?;
    let app = AppRetirement::open(cfg, key, &root, &tx)?;
    // Recheck after observing app custody; nothing here performs the move.
    verify_completion(&root, key, &tx)?;
    app.revalidate()?;
    Ok(app)
}

/// Descriptor-held source and canonical destination intent. This is not a
/// mutation capability: the caller still needs a separate durable transaction.
/// Archive-only/both-present/moved/pending states HOLD here; no recovery writes.
pub(in crate::backends::micro) struct AppRetirement<'a> {
    slot: Slot<'a>,
    key: Key,
    marker: Record,
    destination: CString,
    completed: Completed,
}

impl<'a> AppRetirement<'a> {
    fn open(cfg: &'a Config, key: &Key, root: &File, tx: &Transaction) -> Result<Self> {
        let slot = Slot::open(cfg, &key.name, false)?.context("missing active app marker")?;
        same_inode(&slot.root, root)?;
        let marker = Record::open(&slot.dir, MARKER, MAX_BYTES)?;
        let destination = CString::new(format!(
            "{}.{}.{}",
            key.name, key.generation, tx.completed.completion_sha256
        ))?;
        Ok(Self {
            slot,
            key: key.clone(),
            marker,
            destination,
            completed: tx.completed.clone(),
        })
    }

    /// Recheck held app-side custody only. A future caller must also obtain
    /// fresh full engine evidence via `plan_app_retirement` under the exact
    /// project operation lock immediately before any move;
    /// this app-only check cannot certify unchanged engine history.
    pub(in crate::backends::micro) fn revalidate(&self) -> Result<()> {
        self.slot.revalidate()?;
        if names(&self.slot.dir, 1)? != BTreeSet::from([MARKER.to_bytes().to_vec()]) {
            bail!("unknown or pending app retirement object");
        }
        self.marker.revalidate(&self.slot.dir, MARKER, MAX_BYTES)?;
        let text = std::str::from_utf8(&self.marker.raw)?;
        let fields = crate::state::parse_conf(text);
        if super::super::super::conf_text(&fields) != text
            || super::super::super::linux_key_from_record(&self.key.name, &fields)? != self.key
        {
            bail!("held app retirement metadata is stale or foreign");
        }
        let app = private_dir(&self.slot.root, APP)?;
        same_inode(&self.slot.app, &app)?;
        if let Some(retired) = directory(&self.slot.root, ARCHIVE)?
            && entry_exists(&retired, &self.destination)?
        {
            bail!("retirement destination already exists; recovery must use exact durable proof");
        }
        Ok(())
    }

    pub(in crate::backends::micro) fn destination(&self) -> &CStr {
        &self.destination
    }

    pub(in crate::backends::micro) fn completion_sha256(&self) -> &str {
        &self.completed.completion_sha256
    }
}

#[cfg(test)]
mod tests;
