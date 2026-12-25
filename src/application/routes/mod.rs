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
