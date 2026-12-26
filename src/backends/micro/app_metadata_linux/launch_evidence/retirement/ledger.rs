//! Read-only verification of the exact ordered retirement checkpoint chain.

use super::super::{Record as HeldRecord, hash};
use super::filesystem::{Identity, names};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::File;

const MAX_RECORDS: usize = 20_000;
const RECORD_LIMIT: u64 = 4096;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    StageIntent,
    StageDone,
    DeleteIntent,
    DeleteDone,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) plan_sha256: String,
    pub(super) sequence: u32,
    pub(super) previous_sha256: String,
    pub(super) object: Identity,
    pub(super) phase: Phase,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ExpectedCheckpoint {
    pub(super) object: Identity,
    pub(super) phase: Phase,
}

impl ExpectedCheckpoint {
    pub(super) const fn new(object: Identity, phase: Phase) -> Self {
        Self { object, phase }
    }
}

pub(super) fn tip(directory: &File, plan: &str, expected: &[ExpectedCheckpoint]) -> Result<String> {
    if expected.is_empty() || expected.len() > MAX_RECORDS {
        bail!("retirement checkpoint count out of bounds");
    }
    let entries = names(directory, expected.len())?;
    if entries.len() != expected.len() {
        bail!("retirement ledger is incomplete");
    }
    let mut tip = "0".repeat(64);
    for (index, expected) in expected.iter().enumerate() {
        let number = index + 1;
        let leaf = CString::new(format!("{number:05}.json"))?;
        if !entries.contains(leaf.to_bytes()) {
            bail!("retirement ledger contains a sequence gap");
        }
        let file = HeldRecord::open(directory, &leaf, RECORD_LIMIT)?;
        let row: Record = super::decode(&file.raw)?;
        if row.plan_sha256 != plan
            || usize::try_from(row.sequence)? != number
            || row.previous_sha256 != tip
            || row.object != expected.object
            || row.phase != expected.phase
        {
            bail!("retirement checkpoint differs from the ordered plan");
        }
        file.revalidate(directory, &leaf, RECORD_LIMIT)?;
        tip = hash(&file.raw);
    }
    if names(directory, expected.len())? != entries {
        bail!("retirement ledger inventory changed");
    }
    Ok(tip)
}
