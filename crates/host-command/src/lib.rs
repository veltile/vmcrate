//! Canonical host command wire shared by the app and root broker.
//! Bytes authenticate neither a peer nor an effect. The native session and
//! the broker's durable authority must independently establish both.
#![forbid(unsafe_code)]

mod wire;

pub use wire::{
    GuestCapabilities, GuestExit, GuestSample, HoldReason, LogKind, MAX_AUTH_MS, MAX_FRAME,
    MAX_MANIFEST, MAX_OPERATION_MS, MAX_OUTPUT_BYTES, Observation, Operation, Outcome,
    ReadyReceipt, Reply, Request, SCHEMA, SessionBinding, StoppedReceipt, TargetKey, WaitKind,
    WireError, canonical, check_completed, check_opened, digest, hex,
};
