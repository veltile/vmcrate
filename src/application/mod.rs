//! Application layer shared by the CLI, TUI, and future frontends.
//! It owns ports and frontend-neutral read models.

pub(crate) mod exec;
pub(crate) mod exit;
pub(crate) mod out;
pub(crate) mod profile;
pub(crate) mod project;
