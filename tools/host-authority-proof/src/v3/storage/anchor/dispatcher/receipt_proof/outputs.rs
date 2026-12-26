//! Original provider stderr and final drain audit custody. Mutable log
//! descriptors are short-lived; only exact inode seals survive Ready/Stop.
use super::super::custody::{HeldRootScope, Seal};
use super::{files::open_output, hash, hex, launch};
use crate::{Decision, Refusal, ledger::Digest, v3::schema::Target};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    os::unix::fs::{FileExt as _, MetadataExt as _},
};
const MAX_LOG: u64 = 32 * 1024 * 1024;
const MAX_AUDIT: u64 = 1024;
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in super::super) struct OutputSeals {
    pub(super) log: Seal,
    pub(super) audit: Seal,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in super::super) struct OutputTerminal {
    pub(super) seals: OutputSeals,
    pub(super) log_sha256: Digest,
    pub(super) audit_sha256: Digest,
    pub(super) log_bytes: u64,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Audit {
    schema: String,
    bytes_seen: u64,
    bytes_written: u64,
    truncated: bool,
    write_failed: bool,
    drained_to_eof: bool,
}
impl Audit {
    fn valid(&self, log_bytes: u64) -> bool {
        self.schema == "veltile.dev/firecracker-stderr-audit/v1"
            && self.drained_to_eof
            && !self.write_failed
            && self.bytes_written == log_bytes
            && self.bytes_written == self.bytes_seen.min(MAX_LOG)
            && self.truncated == (self.bytes_seen > MAX_LOG)
    }
}
struct OpenOutputs {
    log: File,
    audit: File,
    seals: OutputSeals,
}
impl OpenOutputs {
    fn open(scope: &HeldRootScope, target: &Target, jail_uid: u32) -> Decision<Self> {
        let jail = hex(hash(target.attempt.as_bytes()));
        let jail = &jail[..16];
        let (log, log_seal) = open_output(scope, &["firecracker", jail, "jailer.log"], jail_uid)?;
        let (audit, audit_seal) = open_output(
            scope,
            &["firecracker", jail, "jailer.log.audit.json"],
            jail_uid,
        )?;
        let lm = log.metadata()?;
        let am = audit.metadata()?;
        if log_seal == audit_seal
            || lm.mode() & 0o7777 != 0o600
            || lm.len() > MAX_LOG
            || am.len() > MAX_AUDIT
            || !matches!(am.mode() & 0o7777, 0o600 | 0o400)
            || am.mode() & 0o7777 == 0o600 && am.len() != 0
        {
            return Err(Refusal::Identity);
        }
        Ok(Self {
            log,
            audit,
            seals: OutputSeals {
                log: log_seal,
                audit: audit_seal,
            },
        })
    }
}
fn require_live_pair(
    expected: &OutputSeals,
    actual: Option<(&OutputSeals, u32, u64)>,
) -> Decision<()> {
    if actual.is_some_and(|(seals, mode, bytes)| seals == expected && mode == 0o600 && bytes == 0) {
        return Ok(());
    }
    Err(Refusal::Identity)
}
impl OutputSeals {
    pub(super) fn capture(scope: &HeldRootScope, target: &Target, jail_uid: u32) -> Decision<Self> {
        Ok(OpenOutputs::open(scope, target, jail_uid)?.seals)
    }
    pub(super) fn require(
        &self,
        scope: &HeldRootScope,
        target: &Target,
        jail_uid: u32,
    ) -> Decision<()> {
        if OpenOutputs::open(scope, target, jail_uid)?.seals != *self {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    pub(super) fn require_live(
        &self,
        scope: &HeldRootScope,
        target: &Target,
        jail_uid: u32,
    ) -> Decision<()> {
        let actual = OpenOutputs::open(scope, target, jail_uid).map_err(|_| Refusal::Identity)?;
        let meta = actual.audit.metadata().map_err(|_| Refusal::Identity)?;
        require_live_pair(
            self,
            Some((&actual.seals, meta.mode() & 0o7777, meta.len())),
        )?;
        scope.require()
    }
    pub(super) fn terminal(
        &self,
        scope: &HeldRootScope,
        target: &Target,
        jail_uid: u32,
    ) -> Decision<OutputTerminal> {
        let opened = OpenOutputs::open(scope, target, jail_uid)?;
        if opened.seals != *self || opened.audit.metadata()?.mode() & 0o7777 != 0o400 {
            return Err(Refusal::Identity);
        }
        let log = read_stable(&opened.log, MAX_LOG)?;
        let raw = read_stable(&opened.audit, MAX_AUDIT)?;
        let audit: Audit = launch::decode(&raw)?;
        if serde_json::to_vec(&audit).map_err(|_| Refusal::Corrupt)? != raw
            || !audit.valid(log.len() as u64)
        {
            return Err(Refusal::Identity);
        }
        self.require(scope, target, jail_uid)?;
        Ok(OutputTerminal {
            seals: self.clone(),
            log_sha256: hash(&log),
            audit_sha256: hash(&raw),
            log_bytes: log.len() as u64,
        })
    }
}
fn read_stable(file: &File, limit: u64) -> Decision<Vec<u8>> {
    let before = file.metadata()?;
    if before.len() > limit {
        return Err(Refusal::Capacity);
    }
    let mut raw = vec![0; usize::try_from(before.len()).map_err(|_| Refusal::Capacity)?];
    file.read_exact_at(&mut raw, 0)?;
    let after = file.metadata()?;
    if before.len() != after.len()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
    {
        return Err(Refusal::Identity);
    }
    Ok(raw)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_provider_output_requires_original_pair_and_empty_audit() {
        let original = OutputSeals {
            log: Seal::fixture(8),
            audit: Seal::fixture(9),
        };
        let changed = OutputSeals {
            log: Seal::fixture(10),
            audit: original.audit,
        };
        assert_eq!(require_live_pair(&original, None), Err(Refusal::Identity));
        assert_eq!(
            require_live_pair(&original, Some((&changed, 0o600, 0))),
            Err(Refusal::Identity)
        );
        assert_eq!(
            require_live_pair(&original, Some((&original, 0o400, 0))),
            Err(Refusal::Identity)
        );
        assert_eq!(
            require_live_pair(&original, Some((&original, 0o600, 1))),
            Err(Refusal::Identity)
        );
        assert_eq!(
            require_live_pair(&original, Some((&original, 0o600, 0))),
            Ok(())
        );
    }
    #[test]
    fn stderr_audit_requires_exact_drained_complete_bounded_output() {
        let mut audit = Audit {
            schema: "veltile.dev/firecracker-stderr-audit/v1".into(),
            bytes_seen: MAX_LOG + 1,
            bytes_written: MAX_LOG,
            truncated: true,
            write_failed: false,
            drained_to_eof: true,
        };
        assert!(audit.valid(MAX_LOG));
        audit.drained_to_eof = false;
        assert!(!audit.valid(MAX_LOG));
        audit.drained_to_eof = true;
        audit.write_failed = true;
        assert!(!audit.valid(MAX_LOG));
        audit.write_failed = false;
        audit.truncated = false;
        assert!(!audit.valid(MAX_LOG));
        audit.truncated = true;
        assert!(!audit.valid(MAX_LOG - 1));
    }
}
