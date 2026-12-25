//! Compute admission. The production account scope is separate from an
//! unenrolled preview; a pending/invalid enrolled authority never falls back.

#[allow(clippy::redundant_pub_crate)]
pub(crate) mod authority;
mod journal;

#[cfg(any(target_os = "macos", test))]
mod darwin_acl;
