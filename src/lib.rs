//! vmcrate — declarative VM projects for AI agent work (public API root).
//!
//! Layering follows the gogpu/wgpu principle: "If implementation CAN be
//! hidden — it MUST be hidden." This crate root is the public API surface:
//! `api` (backend-agnostic VM operations) and the command-plane modules the
//! binary drives. The `backends` HAL trait and its implementations are
//! crate-internal. Implementation details live in `pub(crate)` modules and
//! stay out of the public API.
//!
//! The release candidate ships ONE product surface: the declarative `project`
//! subcommands (`project validate|plan|apply|status|exec|stats|logs|tui|stop|
//! destroy`) over the `bewray.dev/v1alpha1` `Project` schema. The legacy
//! Docker/Compose-compatible VM manager was removed with the rc branch.

pub mod api;
// Temporarily carries unused imports and never-constructed external-inventory
// types after the legacy `ps`/UTM surface was removed (rc task WS2); the lead
// reworks this module with the new Tart provider. The allowance keeps clippy
// green until then.
#[allow(dead_code, unused_imports)]
pub(crate) mod application;
// Same temporary situation as `application`: lead-owned adapters keep their
// full implementation surface (and `application::machines` DTOs) while the
// legacy-only callers are gone; the lead re-wires them next.
#[allow(dead_code)]
pub(crate) mod backends;
pub mod cli;
pub mod commands;
pub mod config;
pub mod ctx;
pub(crate) mod fsx;
// Temporarily unused by the binary: the lead wires both into the new Tart
// provider next (rc task WS2). The allowance keeps clippy green until then.
#[allow(dead_code, unused_imports)]
pub(crate) mod guest_transport;
// Temporarily unused by the binary: the lead wires both into the new Tart
// provider next (rc task WS2). The allowance keeps clippy green until then.
pub mod i18n;
#[allow(dead_code, unused_imports)]
pub(crate) mod isolated_network;
pub mod logging;
pub mod metrics;
#[doc(hidden)]
pub mod operation_lock;
pub mod platform;
pub(crate) mod project;
pub(crate) mod secrets;
pub(crate) mod security;
// `ssh::remove_host_key` (and friends) serve the removed imperative
// lifecycle until the lead's provider rewrite lands.
#[allow(dead_code)]
pub(crate) mod ssh;
pub mod state;
pub mod ui;

#[cfg(test)]
pub(crate) mod testutil;
