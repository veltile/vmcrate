//! Host-only route authority and bounded session policy.
//!
//! No provider has implemented/qualified the authenticated transport port.
//! Keep the existing public route refusal until that happens.
#![allow(
    dead_code,
    reason = "the route transport port has no qualified provider yet"
)]

mod broker;
mod policy;
mod projection;

#[cfg(target_os = "linux")]
mod custody;
#[cfg(target_os = "linux")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) use custody::{read_route_manifest, read_route_registry};
