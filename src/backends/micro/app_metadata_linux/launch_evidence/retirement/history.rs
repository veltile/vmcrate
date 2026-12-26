//! Bind retirement to the latest generation and its complete qualified attempt chain.

use super::super::{
    Commit, Key, LIMIT, LaunchIntent, Record, StorageIdentity, Terminal, hash, hex,
};
use super::filesystem::lock_names;
use super::{Completed, Completion, decode};
use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::File;
use std::os::unix::fs::MetadataExt as _;

const LOCK_LIMIT: usize = 20_000;
const GENERATION_SUFFIX: &str = ".firecracker-generation.json";
const INTENT_SUFFIX: &str = ".firecracker-intent.json";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GenerationClaim {
    schema: String,
    name: String,
    generation: String,
    owner: String,
    disk: String,
    ordinal: u32,
    previous: Option<Completed>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Release {
    schema: String,
    pub(super) completion: Completed,
    pub(super) attempts: Vec<ReleaseAttempt>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReleaseAttempt {
    pub(super) attempt: String,
    pub(super) cid: u32,
    pub(super) intent_sha256: String,
}

impl Release {
    pub(super) fn check(&self, completed: &Completed, key: &Key) -> Result<()> {
        if self.schema != "veltile.dev/firecracker-cid-release/v1"
            || &self.completion != completed
            || !(1..=32).contains(&self.attempts.len())
            || self
                .attempts
                .last()
                .is_none_or(|a| a.attempt != key.attempt)
        {
            bail!("CID release does not bind exact final retirement");
        }
        let mut unique = BTreeSet::new();
        for a in &self.attempts {
            if !hex(&a.attempt, 32)
                || a.cid < 3
                || !hex(&a.intent_sha256, 64)
                || !unique.insert(&a.attempt)
            {
                bail!("CID release has ambiguous, foreign or repeated attempt");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProofSeal {
    leaf: String,
    identity: (u64, u64),
    sha256: String,
}

// Field order is the engine's serialized PreviousAttempt wire layout.
#[derive(Serialize)]
struct Authority<'a> {
    attempt: &'a str,
    commit_sha256: String,
    terminal_sha256: &'a str,
    backing: Storage<'a>,
}

struct Storage<'a>(&'a StorageIdentity);

impl Serialize for Storage<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let mut out = serializer.serialize_struct("StorageIdentity", 3)?;
        out.serialize_field("device", &self.0.device)?;
        out.serialize_field("inode", &self.0.inode)?;
        out.serialize_field("mount", &self.0.mount)?;
        out.end()
    }
}

pub(super) struct Attempt {
    pub(super) held: Terminal,
    pub(super) commit: Commit,
}

pub(super) struct History {
    pub(super) attempts: Vec<Attempt>,
    pub(super) seals: Vec<ProofSeal>,
    pub(super) authority: String,
}

fn exact_suffix<'a>(leaf: &'a str, name: &str, suffix: &str) -> Result<Option<&'a str>> {
    let Some(id) = leaf
        .strip_suffix(suffix)
        .and_then(|s| s.strip_prefix(name))
        .and_then(|s| s.strip_prefix('.'))
    else {
        return Ok(None);
    };
    if id.contains('.') {
        return Ok(None); // a separate dotted instance name
    }
    if !hex(id, 32) {
        bail!("malformed exact-name retirement history");
    }
    Ok(Some(id))
}

type Inventory = BTreeSet<Vec<u8>>;

fn scan_locks(locks: &File) -> Result<Inventory> {
    lock_names(locks, LOCK_LIMIT).map_err(Into::into)
}

fn read_generations(locks: &File, entries: &Inventory, name: &str) -> Result<Vec<GenerationClaim>> {
    let mut generations = Vec::new();
    for leaf in entries {
        let leaf = std::str::from_utf8(leaf)?;
        if let Some(id) = exact_suffix(leaf, name, GENERATION_SUFFIX)? {
            let record = Record::open(locks, &CString::new(leaf)?, LIMIT)?;
            let g: GenerationClaim = decode(&record.raw)?;
            if generations.len() >= 64
                || g.schema != "veltile.dev/firecracker-generation/v1"
                || g.name != name
                || g.generation != id
                || !g.owner.strip_prefix('p').is_some_and(|s| hex(s, 64))
                || !hex(&g.disk, 32)
            {
                bail!("invalid generation claim");
            }
            generations.push(g);
        }
    }
    generations.sort_unstable_by_key(|g| g.ordinal);
    Ok(generations)
}

fn verify_generations(locks: &File, generations: &[GenerationClaim], key: &Key) -> Result<()> {
    let last = generations.last().context("generation claim missing")?;
    if last.generation != key.generation || last.owner != key.owner || last.disk != key.disk {
        bail!("retirement is historical or foreign to latest generation");
    }
    for (index, generation) in generations.iter().enumerate() {
        if usize::try_from(generation.ordinal)? != index {
            bail!("ambiguous generation ordinal");
        }
        if let Some(earlier) = index.checked_sub(1).map(|i| &generations[i]) {
            verify_generation_link(locks, earlier, generation)?;
        } else if generation.previous.is_some() {
            bail!("unexpected predecessor of first generation");
        }
    }
    Ok(())
}

fn verify_generation_link(
    locks: &File,
    earlier: &GenerationClaim,
    next: &GenerationClaim,
) -> Result<()> {
    let prior = next
        .previous
        .as_ref()
        .context("generation predecessor absent")?;
    let leaf = CString::new(format!(
        "{}.{}.firecracker-purge",
        earlier.name, earlier.generation
    ))?;
    let dir = super::private_dir(locks, &leaf)?;
    let raw = Record::open(&dir, c"completion.json", super::SMALL)?;
    let completion: Completion = decode(&raw.raw)?;
    completion.validate()?;
    if prior != &completion.completed(hash(&raw.raw))
        || prior.name != earlier.name
        || prior.generation != earlier.generation
        || prior.owner_run_id != earlier.owner
        || prior.disk_id != earlier.disk
        || next.owner != earlier.owner
    {
        bail!("generation predecessor differs from exact on-disk completion");
    }
    Ok(())
}

fn verify_current_intents(
    locks: &File,
    entries: &Inventory,
    generations: &[GenerationClaim],
    key: &Key,
    release: &Release,
) -> Result<()> {
    let mut current = BTreeSet::new();
    for leaf in entries {
        let leaf = std::str::from_utf8(leaf)?;
        if let Some(id) = exact_suffix(leaf, &key.name, INTENT_SUFFIX)? {
            let file = Record::open(locks, &CString::new(leaf)?, LIMIT)?;
            let intent: LaunchIntent = serde_json::from_slice(&file.raw)?;
            let binding = intent.binding;
            if intent.schema != "veltile.dev/firecracker-launch-intent/v1"
                || binding.name != key.name
                || binding.attempt != id
                || !generations.iter().any(|g| {
                    g.generation == binding.generation
                        && g.owner == binding.owner
                        && g.disk == binding.disk
                })
            {
                bail!("unknown or foreign launch intent in retirement scope");
            }
            if binding.generation == key.generation {
                current.insert(id);
            }
        }
    }
    if current
        != release
            .attempts
            .iter()
            .map(|a| a.attempt.as_str())
            .collect()
    {
        bail!("CID release omits or adds a current generation intent");
    }
    Ok(())
}

fn verify_predecessor(
    earlier: Option<&Attempt>,
    intent: &LaunchIntent,
    commit: &Commit,
) -> Result<()> {
    match (earlier, &intent.previous) {
        (None, None) => Ok(()), // Terminal::open already binds Create attempt to disk
        (Some(earlier), Some(prior))
            if prior.attempt == earlier.commit.binding.attempt
                && prior.commit_sha256 == hash(&earlier.held.records[1].1.raw)
                && prior.terminal_sha256 == earlier.held.sha
                && prior.backing == earlier.commit.backing
                && prior.backing == commit.backing =>
        {
            Ok(())
        }
        _ => bail!("retirement Resume predecessor or backing changed"),
    }
}

struct AttemptContext<'a> {
    ordinal: usize,
    boot: &'a str,
    earlier: Option<&'a Attempt>,
}

fn qualify_attempt(
    root: &File,
    key: &Key,
    entry: &ReleaseAttempt,
    context: &AttemptContext<'_>,
) -> Result<Attempt> {
    let mut key = key.clone();
    key.attempt.clone_from(&entry.attempt);
    let held = Terminal::open(root, &key)?;
    let intent_raw = &held.records[0].1.raw;
    let intent: LaunchIntent = serde_json::from_slice(intent_raw)?;
    let commit: Commit = serde_json::from_slice(&held.records[1].1.raw)?;
    if usize::try_from(intent.ordinal)? != context.ordinal
        || intent.boot != context.boot
        || intent.cid != entry.cid
        || hash(intent_raw) != entry.intent_sha256
    {
        bail!("CID release differs from actual same-boot intent");
    }
    verify_predecessor(context.earlier, &intent, &commit)?;
    Ok(Attempt { held, commit })
}

impl History {
    pub(super) fn open(root: &File, locks: &File, key: &Key, release: &Release) -> Result<Self> {
        let entries = scan_locks(locks)?;
        let generations = read_generations(locks, &entries, &key.name)?;
        verify_generations(locks, &generations, key)?;
        verify_current_intents(locks, &entries, &generations, key, release)?;
        let boot = super::boot_id()?;
        let mut attempts = Vec::with_capacity(release.attempts.len());
        for (ordinal, entry) in release.attempts.iter().enumerate() {
            let context = AttemptContext {
                ordinal,
                boot: &boot,
                earlier: attempts.last(),
            };
            let attempt = qualify_attempt(root, key, entry, &context)?;
            attempts.push(attempt);
        }
        if scan_locks(locks)? != entries {
            bail!("retirement history inventory changed during proof");
        }
        let authority = authority_hash(&attempts)?;
        let seals = proof_seals(&attempts)?;
        Ok(Self {
            attempts,
            seals,
            authority,
        })
    }
}

fn authority_hash(attempts: &[Attempt]) -> Result<String> {
    let authority = attempts
        .iter()
        .map(|a| Authority {
            attempt: &a.commit.binding.attempt,
            commit_sha256: hash(&a.held.records[1].1.raw),
            terminal_sha256: &a.held.sha,
            backing: Storage(&a.commit.backing),
        })
        .collect::<Vec<_>>();
    Ok(hash(&serde_json::to_vec(&authority)?))
}

fn proof_seals(attempts: &[Attempt]) -> Result<Vec<ProofSeal>> {
    let mut seals = Vec::new();
    for attempt in attempts {
        for (leaf, file) in &attempt.held.records {
            let stat = file.file.metadata()?;
            seals.push(ProofSeal {
                leaf: leaf.to_str()?.into(),
                identity: (stat.dev(), stat.ino()),
                sha256: hash(&file.raw),
            });
        }
    }
    Ok(seals)
}
