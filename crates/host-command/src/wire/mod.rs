//! Closed, canonical wire grammar.
mod grammar;
mod response;
mod types;

pub use grammar::{
    MAX_AUTH_MS, MAX_FRAME, MAX_MANIFEST, MAX_OPERATION_MS, MAX_OUTPUT_BYTES, SCHEMA, WireError,
    canonical, digest, hex,
};
pub use response::{check_completed, check_opened};
pub use types::{
    GuestCapabilities, GuestExit, GuestSample, HoldReason, LogKind, Observation, Operation,
    Outcome, ReadyReceipt, Reply, Request, SessionBinding, StoppedReceipt, TargetKey, WaitKind,
};

#[cfg(test)]
mod tests;
