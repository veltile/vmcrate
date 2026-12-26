//! vmcrate — declarative VM projects for AI agent work (public API root).
//!
//! Layering follows the gogpu/wgpu principle: "If implementation CAN be
//! hidden — it MUST be hidden." This crate root is the public API surface:
//! `api` (backend-agnostic VM operations) and the command-plane modules the
//! binary drives. The `backends` HAL trait and its implementations are
//! crate-internal. Implementation details live in `pub(crate)` modules and
//! stay out of the public API.
//!
//! The release ships ONE product surface: the declarative `project`
//! subcommands (`project validate|plan|apply|status|exec|stats|logs|tui|stop|
//! destroy`) over the `veltile.dev/v1alpha1` `Project` schema. The legacy
//! Docker/Compose-compatible VM manager was removed with the rc branch.

pub mod api;
pub(crate) mod application;
pub(crate) mod backends;
pub mod cli;
pub mod commands;
pub mod config;
pub mod ctx;
pub(crate) mod fsx;
pub(crate) mod guest_transport;
pub mod i18n;
pub(crate) mod isolated_network;
pub mod logging;
pub mod metrics;
#[doc(hidden)]
pub mod operation_lock;
pub mod platform;
pub(crate) mod project;
pub(crate) mod secrets;
pub(crate) mod security;
pub mod state;
pub mod ui;

#[cfg(test)]
pub(crate) mod testutil;

/// Feature-only native root-HOLD proof coordinator, never a provider command.
/// # Errors
/// Rejects any malformed fixture or unverified broker response.
#[cfg(all(target_os = "linux", feature = "root-hold-qualification"))]
#[doc(hidden)]
pub fn root_hold_qualification() -> anyhow::Result<()> {
    application::qualification::run()
}
