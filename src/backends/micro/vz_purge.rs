//! Mac managed-Purge source and completion proof. The app never deletes the
//! engine slot; only a checked exact completion permits registry retirement.
mod custody;
mod wire;

use anyhow::{Result, ensure};
use custody::{Record, Scope};
use std::path::Path;
use wire::{
    Completion, Context, ControlScope, Identity, Journal, Key, Pending, Pointer, StopHashes,
};

struct StopEvidence {
    pointer: Record,
    receipt: Record,
    terminal: Record,
    intent: Record,
    flush: Record,
    expected: Expected,
}

#[derive(Debug, PartialEq, Eq)]
struct Expected {
    context: Context,
    control: ControlScope,
    hashes: StopHashes,
    objects: [Identity; 5],
    auxiliary: [Identity; 4],
}

impl StopEvidence {
    fn read(scope: &Scope, key: &Key) -> Result<Self> {
        let pointer = scope.receipt("resume.json")?;
        let pointer_doc: Pointer = serde_json::from_slice(&pointer.raw)?;
        ensure!(
            pointer_doc.attempt_id == key.attempt_id,
            "VZ Purge attempt is not current"
        );
        let leaf = format!("{}.json", key.attempt_id);
        let receipt = scope.receipt(&leaf)?;
        let terminal = scope.terminal(&leaf)?;
        let intent = scope.witness(&format!("{}.intent.json", key.attempt_id))?;
        let flush = scope.witness(&format!("{}.flush.json", key.attempt_id))?;
        let (hashes, control) =
            wire::verify_stop(key, &receipt.raw, &terminal.raw, &intent.raw, &flush.raw)?;
        let objects = [
            pointer.file_identity()?,
            receipt.file_identity()?,
            terminal.file_identity()?,
            intent.file_identity()?,
            flush.file_identity()?,
        ];
        let evidence = Self {
            pointer,
            receipt,
            terminal,
            intent,
            flush,
            expected: Expected {
                context: scope.context,
                control,
                hashes,
                objects,
                auxiliary: scope.auxiliary_ids()?,
            },
        };
        evidence.recheck()?;
        Ok(evidence)
    }

    fn recheck(&self) -> Result<()> {
        for proof in [
            &self.pointer,
            &self.receipt,
            &self.terminal,
            &self.intent,
            &self.flush,
        ] {
            proof.recheck()?;
        }
        Ok(())
    }
}

struct Source {
    scope: Scope,
    evidence: StopEvidence,
}

impl Source {
    fn read(root: &Path, key: &Key) -> Result<Self> {
        let scope = Scope::open(root, key)?;
        let evidence = StopEvidence::read(&scope, key)?;
        scope.recheck()?;
        Ok(Self { scope, evidence })
    }

    fn journal(&self, key: &Key, phase: &str) -> Result<Option<Record>> {
        let name = format!("purge.{}.{phase}.json", key.generation);
        let record = self.scope.optional_receipt(&name)?;
        if let Some(record) = &record {
            let journal: Journal = serde_json::from_slice(&record.raw)?;
            journal.verify(
                phase,
                key,
                self.scope.context,
                self.evidence.expected.control,
            )?;
        }
        Ok(record)
    }

    /// The first attempt is ordinary Stopped+owned disk. Recovery is only
    /// enabled by an exact pending or completed transaction, not by absence.
    fn recovery(&self, key: &Key) -> Result<bool> {
        let present = self.scope.source_slot(self.evidence.expected.control)?;
        let pending = self.scope.pending()?;
        let prepared = self.journal(key, "prepared")?;
        let completed = self.journal(key, "completed")?;
        if let Some(pending) = pending {
            let proof: Pending = serde_json::from_slice(&pending.raw)?;
            proof.verify(
                key,
                &self.evidence.expected,
                &self.evidence.receipt,
                &self.evidence.pointer,
            )?;
            ensure!(
                present || prepared.is_some(),
                "VZ pending purge lost its preparation"
            );
            ensure!(
                completed.is_none() || (prepared.is_some() && !present),
                "VZ pending completion inconsistent"
            );
            pending.recheck()?;
        } else {
            match (&prepared, &completed) {
                (None, None) => {
                    ensure!(present, "VZ purge source absent without completion");
                    self.evidence.recheck()?;
                    self.scope.recheck()?;
                    return Ok(false);
                }
                (Some(_), Some(_)) => self.scope.complete_absence()?,
                _ => anyhow::bail!("VZ purge checkpoint chain incomplete"),
            }
        }
        if let Some(record) = prepared {
            record.recheck()?;
        }
        if let Some(record) = completed {
            record.recheck()?;
        }
        self.evidence.recheck()?;
        self.scope.recheck()?;
        Ok(true)
    }
}

pub(super) fn recovery(root: &Path, key: &Key) -> Result<bool> {
    Source::read(root, key)?.recovery(key)
}

/// Holds the pre-command immutable evidence identity across the subprocess.
/// The engine lifecycle lock is released before calling the engine.
pub(super) struct Prepared(Expected);

pub(super) fn prepare(root: &Path, key: &Key) -> Result<Prepared> {
    let source = Source::read(root, key)?;
    source.recovery(key)?;
    Ok(Prepared(source.evidence.expected))
}

/// This guard keeps the existing engine lifecycle shared lock through the
/// app's final registry write. No engine process is invoked while it is held.
pub(crate) struct Verified {
    source: Source,
    prepared: Record,
    completed: Record,
    completion: Completion,
}

impl Verified {
    pub(crate) fn recheck(&self) -> Result<()> {
        self.source.scope.recheck()?;
        self.source.scope.complete_absence()?;
        self.source.evidence.recheck()?;
        self.prepared.recheck()?;
        self.completed.recheck()?;
        self.completion.verify(
            &self.prepared.raw,
            &self.completed.raw,
            &self.source.evidence.expected.hashes,
        )?;
        self.source.scope.complete_absence()?;
        self.source.scope.recheck()
    }
}

pub(super) fn verify(root: &Path, key: &Key, prior: Prepared, stdout: &[u8]) -> Result<Verified> {
    let completion = Completion::parse(stdout, key)?;
    let source = Source::read(root, key)?;
    let Prepared(expected) = prior;
    ensure!(
        source.evidence.expected == expected,
        "VZ Stop source changed during Purge"
    );
    drop(expected);
    source.scope.complete_absence()?;
    let prepared = source
        .journal(key, "prepared")?
        .ok_or_else(|| anyhow::anyhow!("VZ prepared purge journal missing"))?;
    let completed = source
        .journal(key, "completed")?
        .ok_or_else(|| anyhow::anyhow!("VZ completed purge journal missing"))?;
    let result = Verified {
        source,
        prepared,
        completed,
        completion,
    };
    result.recheck()?;
    Ok(result)
}

pub(super) use wire::Key as Binding;

#[cfg(test)]
mod tests;
#[cfg(all(test, target_os = "macos"))]
pub(crate) use tests::seed_preview_stop;
