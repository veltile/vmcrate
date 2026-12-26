//! Read-only verification of the exact ordered retirement checkpoint chain.

use super::filesystem::Identity;
use serde::{Deserialize, Serialize};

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
