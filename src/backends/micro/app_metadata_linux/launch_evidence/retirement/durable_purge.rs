//! Test-only durable Purge journal and app tombstone observation.
//! No provider dispatch, rename, unlink, registry mutation or automatic resend.
//! Future caller holds the exact project operation lock and independently
//! persists each returned seal before advancing to the next stage.

use super::super::super::{make_directory, open_at, private};
use super::{
    APP, ARCHIVE, Completed, Config, Identity, Key, MARKER, MAX_BYTES, Record, Reply, SMALL,
    Terminal, Transaction, boot_id, check_retired_status, check_stopped_status, decode, directory,
    entry_exists, exact_root, framed, hash, hex, names, properties, same_inode, verify_completion,
};
use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Write as _;

const JOURNAL: &CStr = c"micro-meta-operations";
const RECORD_LIMIT: u64 = 32 * 1024;
const DESTROY_SCHEMA: &str = "veltile.dev/app-destroy-intent/v1";
const READY_SCHEMA: &str = "veltile.dev/app-retirement-ready/v1";
const APPLIED_SCHEMA: &str = "veltile.dev/app-retirement-applied/v1";

/// Independently pinned receipt (same fields as durable Stop seal).
/// Future Stop integration supplies this from its persisted operation row,
/// after the shared durable Stop verifier qualifies that exact record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::backends::micro) struct Seal {
    pub(in crate::backends::micro) raw_sha256: String,
    intent: Identity,
}

impl Seal {
    fn observe(record: &Record) -> Result<Self> {
        Ok(Self {
            raw_sha256: hash(&record.raw),
            intent: properties(&record.file)?.identity,
        })
    }

    fn verify(&self, record: &Record) -> Result<()> {
        if !hex(&self.raw_sha256, 64) || *self != Self::observe(record)? {
            bail!("retirement receipt differs from independently persisted seal");
        }
        Ok(())
    }
}

/// Caller derives these fields from the exact managed Stopped row, held
/// canonical marker and independently verified durable Stop proof. The
/// original pin must also authenticate the actual executable; syntax is
/// not authentication.
#[derive(Clone, Debug)]
pub(in crate::backends::micro) struct Expected {
    pub(in crate::backends::micro) key: Key,
    pub(in crate::backends::micro) operation_id: String,
    pub(in crate::backends::micro) engine_pin: String,
    pub(in crate::backends::micro) boot: String,
    pub(in crate::backends::micro) terminal_sha256: String,
    pub(in crate::backends::micro) stop: Seal,
    pub(in crate::backends::micro) expected_plan_sha256: Option<String>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    name: String,
    owner: String,
    generation: String,
    attempt: String,
    disk: String,
    image_digest: String,
    operation_id: String,
    engine_pin: String,
    engine_sha256: String,
    boot: String,
    terminal_sha256: String,
    stop: Seal,
    expected_plan_sha256: Option<String>,
}

impl Expected {
    fn validate(&self) -> Result<()> {
        self.key.verify()?;
        if !hex(&self.operation_id, 32)
            || !hex(&self.stop.raw_sha256, 64)
            || !hex(&self.terminal_sha256, 64)
            || self.boot != boot_id()?
            || self
                .expected_plan_sha256
                .as_ref()
                .is_some_and(|sha| !hex(sha, 64))
        {
            bail!("invalid or stale durable Purge binding");
        }
        self.pin_sha()?;
        Ok(())
    }

    fn pin_sha(&self) -> Result<String> {
        let digest = self
            .engine_pin
            .strip_prefix("sha256:")
            .unwrap_or(&self.engine_pin)
            .to_ascii_lowercase();
        if !hex(&digest, 64) {
            bail!("invalid external engine pin");
        }
        Ok(digest)
    }

    fn binding(&self) -> Result<Binding> {
        Ok(Binding {
            name: self.key.name.clone(),
            owner: self.key.owner.clone(),
            generation: self.key.generation.clone(),
            attempt: self.key.attempt.clone(),
            disk: self.key.disk.clone(),
            image_digest: self.key.image_digest.clone(),
            operation_id: self.operation_id.clone(),
            engine_pin: self.engine_pin.clone(),
            engine_sha256: self.pin_sha()?,
            boot: self.boot.clone(),
            terminal_sha256: self.terminal_sha256.clone(),
            stop: self.stop.clone(),
            expected_plan_sha256: self.expected_plan_sha256.clone(),
        })
    }

    fn leaf(&self, role: &str) -> Result<CString> {
        Ok(CString::new(format!(
            "{}.{}.{}.{role}.json",
            self.key.name, self.key.generation, self.key.attempt
        ))?)
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Custody {
    root: Identity,
    app: Identity,
    journal: Identity,
    slot: Identity,
    marker: Identity,
    marker_sha256: String,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DestroyIntent {
    schema: String,
    binding: Binding,
    custody: Custody,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ReadyRecord {
    schema: String,
    destroy: Seal,
    completed: Completed,
    terminal_sha256: String,
    plan_sha256: String,
    ledger_tip_sha256: String,
    cid_release: Seal,
    engine_transaction: Identity,
    archive: Identity,
    destination: String,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct AppliedRecord {
    schema: String,
    destroy: Seal,
    ready: Seal,
    completion_sha256: String,
    destination: String,
    slot: Identity,
    marker: Identity,
}

struct Namespace {
    root: File,
    app: File,
    journal: File,
    stop: Record,
}

impl Namespace {
    fn open(cfg: &Config, expected: &Expected) -> Result<Self> {
        expected.validate()?;
        let root = exact_root(cfg, &expected.key)?;
        let app = directory(&root, APP)?.context("app metadata namespace missing")?;
        let journal = directory(&root, JOURNAL)?.context("durable Stop journal missing")?;
        let stop = Record::open(&journal, &expected.leaf("stop-intent")?, RECORD_LIMIT)?;
        let scope = Self {
            root,
            app,
            journal,
            stop,
        };
        scope.revalidate(cfg, expected)?;
        Ok(scope)
    }

    fn revalidate(&self, cfg: &Config, expected: &Expected) -> Result<()> {
        expected.validate()?;
        same_inode(&self.root, &exact_root(cfg, &expected.key)?)?;
        same_inode(
            &self.app,
            &directory(&self.root, APP)?.context("app namespace disappeared")?,
        )?;
        same_inode(
            &self.journal,
            &directory(&self.root, JOURNAL)?.context("operation journal disappeared")?,
        )?;
        self.stop
            .revalidate(&self.journal, &expected.leaf("stop-intent")?, RECORD_LIMIT)?;
        expected.stop.verify(&self.stop)
    }

    fn active(&self, expected: &Expected) -> Result<File> {
        directory(&self.app, &CString::new(expected.key.name.as_str())?)?
            .context("active app slot missing")
    }

    fn custody(&self, slot: &File, marker: &Record) -> Result<Custody> {
        Ok(Custody {
            root: properties(&self.root)?.identity,
            app: properties(&self.app)?.identity,
            journal: properties(&self.journal)?.identity,
            slot: properties(slot)?.identity,
            marker: properties(&marker.file)?.identity,
            marker_sha256: hash(&marker.raw),
        })
    }
}

fn exact_marker(slot: &File, key: &Key) -> Result<Record> {
    if names(slot, 1)? != BTreeSet::from([MARKER.to_bytes().to_vec()]) {
        bail!("Purge app slot inventory contains unknown or pending entries");
    }
    let marker = Record::open(slot, MARKER, MAX_BYTES)?;
    let text = std::str::from_utf8(&marker.raw)?;
    let fields = crate::state::parse_conf(text);
    if super::super::super::super::conf_text(&fields) != text
        || super::super::super::super::linux_key_from_record(&key.name, &fields)? != *key
    {
        bail!("durable Purge app marker is stale or foreign");
    }
    Ok(marker)
}

fn exclusive<T: Serialize>(journal: &File, name: &CStr, value: &T) -> Result<Seal> {
    let raw = serde_json::to_vec(value)?;
    if raw.is_empty() || raw.len() as u64 > RECORD_LIMIT {
        bail!("durable Purge record exceeds bound");
    }
    let mut file = open_at(
        journal,
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
        0o600,
    )?;
    private(&file, false)?;
    file.write_all(&raw)?;
    file.sync_all()?;
    journal.sync_all()?;
    // Receipt identity comes from the exclusively-created fd, not the
    // reopened name. Any failure after O_EXCL preserves the occupied leaf.
    let seal = Seal {
        raw_sha256: hash(&raw),
        intent: properties(&file)?.identity,
    };
    let observed = Record::open(journal, name, RECORD_LIMIT)?;
    same_inode(&file, &observed.file)?;
    seal.verify(&observed)?;
    Ok(seal)
}

fn observed<T: Serialize + for<'a> Deserialize<'a>>(
    journal: &File,
    name: &CStr,
    persisted: &Seal,
) -> Result<(Record, T)> {
    let record = Record::open(journal, name, RECORD_LIMIT)?;
    persisted.verify(&record)?;
    let value = decode(&record.raw)?;
    Ok((record, value))
}

fn verify_stopped(
    cfg: &Config,
    scope: &Namespace,
    expected: &Expected,
    status: Reply<'_>,
) -> Result<()> {
    if status.code != 0 || status.stdout.len() as u64 > SMALL {
        bail!("durable Purge needs pinned exact stopped status");
    }
    let proof = Terminal::open(&scope.root, &expected.key)?;
    let commit: super::Commit = serde_json::from_slice(&proof.records[1].1.raw)?;
    if proof.sha != expected.terminal_sha256 || commit.boot != expected.boot {
        bail!("durable Purge terminal differs from admitted Stop");
    }
    check_stopped_status(status.stdout, &expected.key, proof.pid)?;
    if super::super::terminal(cfg, &expected.key)? != (proof.sha.clone(), proof.pid) {
        bail!("stopped terminal changed before durable Purge admission");
    }
    proof.revalidate(&scope.root, &expected.key)?;
    scope.revalidate(cfg, expected)
}

/// Create the immutable Destroying admission before any provider call.
/// A valid existing intent is not Fresh and never authorizes re-dispatch.
pub(in crate::backends::micro) fn prepare_destroy(
    cfg: &Config,
    expected: &Expected,
    status: Reply<'_>,
) -> Result<Seal> {
    let scope = Namespace::open(cfg, expected)?;
    let slot = scope.active(expected)?;
    let marker = exact_marker(&slot, &expected.key)?;
    verify_stopped(cfg, &scope, expected, status)?;
    let intent = DestroyIntent {
        schema: DESTROY_SCHEMA.into(),
        binding: expected.binding()?,
        custody: scope.custody(&slot, &marker)?,
    };
    if entry_exists(&scope.journal, &expected.leaf("retirement-ready")?)?
        || entry_exists(&scope.journal, &expected.leaf("retirement-applied")?)?
    {
        bail!("retirement journal already has later records");
    }
    let seal = exclusive(&scope.journal, &expected.leaf("destroy-intent")?, &intent)?;
    marker.revalidate(&slot, MARKER, MAX_BYTES)?;
    same_inode(&slot, &scope.active(expected)?)?;
    verify_stopped(cfg, &scope, expected, status)?;
    let (_, record): (_, DestroyIntent) =
        observed(&scope.journal, &expected.leaf("destroy-intent")?, &seal)?;
    if record != intent {
        bail!("Destroying admission changed after sync");
    }
    revalidate_destroy(cfg, expected, &seal, status)?;
    Ok(seal)
}

fn checked_intent(
    scope: &Namespace,
    expected: &Expected,
    destroy: &Seal,
) -> Result<(Record, DestroyIntent)> {
    let (raw, intent): (_, DestroyIntent) =
        observed(&scope.journal, &expected.leaf("destroy-intent")?, destroy)?;
    if intent.schema != DESTROY_SCHEMA
        || intent.binding != expected.binding()?
        || intent.custody.root != properties(&scope.root)?.identity
        || intent.custody.app != properties(&scope.app)?.identity
        || intent.custody.journal != properties(&scope.journal)?.identity
    {
        bail!("Destroying intent is foreign to exact app or operation scope");
    }
    Ok((raw, intent))
}

/// Re-observe a persisted admission around the caller's pinned query.
/// No command is dispatched; an occupied intent remains non-replayable.
pub(in crate::backends::micro) fn revalidate_destroy(
    cfg: &Config,
    expected: &Expected,
    destroy: &Seal,
    status: Reply<'_>,
) -> Result<()> {
    let scope = Namespace::open(cfg, expected)?;
    let (raw, intent) = checked_intent(&scope, expected, destroy)?;
    if entry_exists(&scope.journal, &expected.leaf("retirement-ready")?)?
        || entry_exists(&scope.journal, &expected.leaf("retirement-applied")?)?
    {
        bail!("retirement already advanced; no fresh dispatch admission");
    }
    check_source(&scope, expected, &intent)?;
    verify_stopped(cfg, &scope, expected, status)?;
    raw.revalidate(
        &scope.journal,
        &expected.leaf("destroy-intent")?,
        RECORD_LIMIT,
    )?;
    destroy.verify(&raw)?;
    check_source(&scope, expected, &intent)
}

fn checked_engine(
    scope: &Namespace,
    expected: &Expected,
    purge: Option<Reply<'_>>,
    status: Reply<'_>,
) -> Result<Transaction> {
    if status.code != 129 || status.stdout.len() as u64 > 2 * SMALL {
        bail!("Purge retirement requires exact typed absent observation");
    }
    let tx = Transaction::open(&scope.root, &expected.key)?;
    if tx.result.terminal_sha256 != expected.terminal_sha256
        || expected
            .expected_plan_sha256
            .as_ref()
            .is_some_and(|sha| sha != &tx.result.plan_sha256)
    {
        bail!("Purge completion differs from admitted terminal or expected plan");
    }
    if let Some(reply) = purge {
        let raw = serde_json::to_vec(&tx.result.response(&tx.completed.completion_sha256)?)?;
        if reply.code != 0 || !framed(&raw, reply.stdout) {
            bail!("Purge reply differs from exact held v2 completion");
        }
    }
    check_retired_status(status.stdout, &tx.result, &tx.completed.completion_sha256)?;
    verify_completion(&scope.root, &expected.key, &tx)?;
    Ok(tx)
}

fn destination(expected: &Expected, tx: &Transaction) -> String {
    format!(
        "{}.{}.{}",
        expected.key.name, expected.key.generation, tx.completed.completion_sha256
    )
}

fn ready_record(
    expected: &Expected,
    destroy: &Seal,
    tx: &Transaction,
    archive: &File,
) -> Result<ReadyRecord> {
    Ok(ReadyRecord {
        schema: READY_SCHEMA.into(),
        destroy: destroy.clone(),
        completed: tx.completed.clone(),
        terminal_sha256: tx.result.terminal_sha256.clone(),
        plan_sha256: tx.result.plan_sha256.clone(),
        ledger_tip_sha256: tx.result.ledger_tip_sha256.clone(),
        cid_release: Seal::observe(&tx.release)?,
        engine_transaction: properties(&tx.pending)?.identity,
        archive: properties(archive)?.identity,
        destination: destination(expected, tx),
    })
}

fn check_source(scope: &Namespace, expected: &Expected, intent: &DestroyIntent) -> Result<()> {
    let slot = scope.active(expected)?;
    let marker = exact_marker(&slot, &expected.key)?;
    if scope.custody(&slot, &marker)? != intent.custody {
        bail!("active app custody differs from immutable Destroying intent");
    }
    Ok(())
}

/// Seal exact complete engine retirement while the app source is still
/// present. Does not move anything or allow reissuing Purge on recovery.
pub(in crate::backends::micro) fn seal_ready(
    cfg: &Config,
    expected: &Expected,
    destroy: &Seal,
    purge: Option<Reply<'_>>,
    status: Reply<'_>,
) -> Result<Seal> {
    let scope = Namespace::open(cfg, expected)?;
    let (intent_raw, intent) = checked_intent(&scope, expected, destroy)?;
    check_source(&scope, expected, &intent)?;
    let tx = checked_engine(&scope, expected, purge, status)?;
    let archive = make_directory(&scope.root, ARCHIVE, false)?;
    scope.root.sync_all()?;
    let record = ready_record(expected, destroy, &tx, &archive)?;
    let leaf = CString::new(record.destination.as_str())?;
    if entry_exists(&archive, &leaf)?
        || !record.archive.same_mount(intent.custody.slot)
        || entry_exists(&scope.journal, &expected.leaf("retirement-applied")?)?
    {
        bail!("tombstone destination is occupied or cross-mount");
    }
    let seal = exclusive(&scope.journal, &expected.leaf("retirement-ready")?, &record)?;
    scope.revalidate(cfg, expected)?;
    intent_raw.revalidate(
        &scope.journal,
        &expected.leaf("destroy-intent")?,
        RECORD_LIMIT,
    )?;
    destroy.verify(&intent_raw)?;
    check_source(&scope, expected, &intent)?;
    let (_, now): (_, ReadyRecord) =
        observed(&scope.journal, &expected.leaf("retirement-ready")?, &seal)?;
    if now != record || entry_exists(&archive, &leaf)? {
        bail!("retirement ready record or destination changed");
    }
    same_inode(
        &archive,
        &directory(&scope.root, ARCHIVE)?.context("archive disappeared")?,
    )?;
    verify_completion(&scope.root, &expected.key, &tx)?;
    Ok(seal)
}

/// The app-only path is never inferred from missing provider state.
/// Source-only is a future reviewed move candidate, not an instruction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::backends::micro) enum Location {
    SourceOnly,
    TombstoneOnly,
    Applied,
}

struct Observation {
    scope: Namespace,
    archive: File,
    intent: DestroyIntent,
    ready: ReadyRecord,
    location: Location,
}

fn location(
    scope: &Namespace,
    archive: &File,
    expected: &Expected,
    intent: &DestroyIntent,
    ready: &ReadyRecord,
) -> Result<Location> {
    let source = directory(&scope.app, &CString::new(expected.key.name.as_str())?)?;
    let tomb = directory(archive, &CString::new(ready.destination.as_str())?)?;
    let (slot, location) = match (source, tomb) {
        (Some(slot), None) => (slot, Location::SourceOnly),
        (None, Some(slot)) => (slot, Location::TombstoneOnly),
        _ => bail!("both-present or both-absent app retirement namespace; HOLD"),
    };
    let marker = exact_marker(&slot, &expected.key)?;
    if scope.custody(&slot, &marker)? != intent.custody {
        bail!("source or tombstone does not retain exact admitted app inode and marker");
    }
    Ok(location)
}

fn applied_record(
    destroy: &Seal,
    ready_seal: &Seal,
    intent: &DestroyIntent,
    ready: &ReadyRecord,
) -> AppliedRecord {
    AppliedRecord {
        schema: APPLIED_SCHEMA.into(),
        destroy: destroy.clone(),
        ready: ready_seal.clone(),
        completion_sha256: ready.completed.completion_sha256.clone(),
        destination: ready.destination.clone(),
        slot: intent.custody.slot,
        marker: intent.custody.marker,
    }
}

#[derive(Clone, Copy)]
pub(in crate::backends::micro) struct Persisted<'a> {
    pub(in crate::backends::micro) destroy: &'a Seal,
    pub(in crate::backends::micro) ready: &'a Seal,
    pub(in crate::backends::micro) applied: Option<&'a Seal>,
}

fn classify_applied<'a>(
    scope: &Namespace,
    leaf: &CStr,
    applied: Option<&'a Seal>,
    location_now: Location,
    expected: &AppliedRecord,
) -> Result<(Location, Option<(Record, &'a Seal)>)> {
    match (applied, entry_exists(&scope.journal, leaf)?, &location_now) {
        (None, false, _) => Ok((location_now, None)),
        (Some(seal), true, Location::TombstoneOnly) => {
            let (raw, current): (_, AppliedRecord) = observed(&scope.journal, leaf, seal)?;
            if &current != expected {
                bail!("applied receipt differs from held tombstone");
            }
            Ok((Location::Applied, Some((raw, seal))))
        }
        _ => bail!("partial, missing or unpersisted applied receipt; HOLD"),
    }
}

fn revalidate_intent_ready(
    scope: &Namespace,
    expected: &Expected,
    seals: Persisted<'_>,
    intent_raw: &Record,
    ready_raw: &Record,
) -> Result<()> {
    intent_raw.revalidate(
        &scope.journal,
        &expected.leaf("destroy-intent")?,
        RECORD_LIMIT,
    )?;
    ready_raw.revalidate(
        &scope.journal,
        &expected.leaf("retirement-ready")?,
        RECORD_LIMIT,
    )?;
    seals.destroy.verify(intent_raw)?;
    seals.ready.verify(ready_raw)
}

fn revalidate_applied(scope: &Namespace, leaf: &CStr, held: Option<(Record, &Seal)>) -> Result<()> {
    if let Some((raw, seal)) = held {
        raw.revalidate(&scope.journal, leaf, RECORD_LIMIT)?;
        seal.verify(&raw)?;
    } else if entry_exists(&scope.journal, leaf)? {
        bail!("applied receipt appeared during observation");
    }
    Ok(())
}

fn inspect(
    cfg: &Config,
    expected: &Expected,
    seals: Persisted<'_>,
    status: Reply<'_>,
) -> Result<Observation> {
    let Persisted {
        destroy,
        ready: ready_seal,
        applied,
    } = seals;
    let scope = Namespace::open(cfg, expected)?;
    let (intent_raw, intent) = checked_intent(&scope, expected, destroy)?;
    let (ready_raw, ready): (_, ReadyRecord) = observed(
        &scope.journal,
        &expected.leaf("retirement-ready")?,
        ready_seal,
    )?;
    let archive = directory(&scope.root, ARCHIVE)?.context("retirement archive missing")?;
    let tx = checked_engine(&scope, expected, None, status)?;
    if ready != ready_record(expected, destroy, &tx, &archive)? {
        bail!("retirement ready seal differs from fresh complete engine evidence");
    }
    let location_now = location(&scope, &archive, expected, &intent, &ready)?;
    let applied_leaf = expected.leaf("retirement-applied")?;
    let (location_now, held_applied) = classify_applied(
        &scope,
        &applied_leaf,
        applied,
        location_now,
        &applied_record(destroy, ready_seal, &intent, &ready),
    )?;
    scope.revalidate(cfg, expected)?;
    same_inode(
        &archive,
        &directory(&scope.root, ARCHIVE)?.context("archive disappeared")?,
    )?;
    revalidate_intent_ready(&scope, expected, seals, &intent_raw, &ready_raw)?;
    verify_completion(&scope.root, &expected.key, &tx)?;
    revalidate_applied(&scope, &applied_leaf, held_applied)?;
    let latest = location(&scope, &archive, expected, &intent, &ready)?;
    if latest != location_now
        && !(location_now == Location::Applied && latest == Location::TombstoneOnly)
    {
        bail!("app retirement namespace changed during observation");
    }
    Ok(Observation {
        scope,
        archive,
        intent,
        ready,
        location: location_now,
    })
}

/// Read-only restart classification. No rename, deletion or resend.
pub(in crate::backends::micro) fn classify(
    cfg: &Config,
    expected: &Expected,
    seals: Persisted<'_>,
    status: Reply<'_>,
) -> Result<Location> {
    Ok(inspect(cfg, expected, seals, status)?.location)
}

/// Record an already-observed exact app tombstone, after independently
/// reviewed future app-only move. This function performs no move itself.
/// Before the caller changes its project registry it must persist the
/// returned receipt and freshly classify Applied under its exact lock.
pub(in crate::backends::micro) fn seal_applied(
    cfg: &Config,
    expected: &Expected,
    destroy: &Seal,
    ready: &Seal,
    status: Reply<'_>,
) -> Result<Seal> {
    let seals = Persisted {
        destroy,
        ready,
        applied: None,
    };
    let observed = inspect(cfg, expected, seals, status)?;
    if observed.location != Location::TombstoneOnly {
        bail!("cannot seal applied retirement without exact tombstone-only observation");
    }
    observed.scope.app.sync_all()?;
    observed.archive.sync_all()?;
    let recheck = inspect(cfg, expected, seals, status)?;
    if recheck.location != Location::TombstoneOnly
        || recheck.ready != observed.ready
        || recheck.intent != observed.intent
    {
        bail!("tombstone changed before applied receipt");
    }
    same_inode(&observed.scope.journal, &recheck.scope.journal)?;
    let record = applied_record(destroy, ready, &recheck.intent, &recheck.ready);
    let seal = exclusive(
        &recheck.scope.journal,
        &expected.leaf("retirement-applied")?,
        &record,
    )?;
    let seals = Persisted {
        applied: Some(&seal),
        ..seals
    };
    if classify(cfg, expected, seals, status)? != Location::Applied {
        bail!("applied receipt could not be re-observed; preserving uncertainty");
    }
    Ok(seal)
}
