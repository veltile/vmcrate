//! Command implementations. Every command returns an exit code.
//!
//! The release candidate ships one product surface: the declarative `project`
//! subcommands. `remote` and `tui` are the shared plumbing the project path
//! drives (guest exec and the project dashboard).

pub mod project;
pub mod remote;
pub mod tui;

use crate::cli::ProjectAction;
use crate::ctx::Ctx;
use anyhow::Result;

/// Dispatch a project action. Every subcommand of the single product surface
/// is already parsed and validated by clap before this runs.
pub fn dispatch(ctx: &Ctx, action: ProjectAction) -> Result<i32> {
    project::dispatch(ctx, action)
}
