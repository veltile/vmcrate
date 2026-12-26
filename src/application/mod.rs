//! Application layer shared by the CLI, TUI, and future frontends.
//! It owns ports and frontend-neutral read models.

// The children form the crate-internal contract layer: they are reached from
// the exported `commands` tree and from `backends`, so they need crate-wide
// reachability. `pub` here trips rustc's `unreachable_pub` (the `application`
// chain is not exported) while clippy's `redundant_pub_crate` rejects exactly
// the `pub(crate)` that reachability needs — the strict-lint ping-pong pair,
// resolved with a narrow per-item allow.
#[allow(clippy::redundant_pub_crate)]
pub(crate) mod exec;
#[allow(clippy::redundant_pub_crate)]
pub(crate) mod exit;
#[allow(clippy::redundant_pub_crate)]
pub(crate) mod out;
#[allow(clippy::redundant_pub_crate)]
pub(crate) mod profile;
#[allow(clippy::redundant_pub_crate)]
pub(crate) mod project;

// Linux-only, non-authorizing transport; no application command calls it.
#[cfg(target_os = "linux")]
mod host_session;

// Exact typed V3 session; root independently authenticates every effect.
#[cfg(target_os = "linux")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) mod host_session_v3;
