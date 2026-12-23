//! Command implementations. Every command returns an exit code.
//!
//! The release ships one product surface: the declarative `project`
//! subcommands. `remote` and `tui` are the shared plumbing the project path
//! drives (guest exec and the project dashboard).

pub mod project;
pub mod remote;
pub mod tui;

use crate::cli::ProjectAction;
use crate::ctx::Ctx;
use anyhow::Result;

/// The process exit status for a failed command: the typed project
/// exit-code contract (`application::exit`), for the binary's single
/// error printer.
#[must_use]
pub fn exit_code(error: &anyhow::Error) -> i32 {
    crate::application::exit::exit_code(error)
}

/// Dispatch a project action. Every subcommand of the single product surface
/// is already parsed and validated by clap before this runs.
///
/// # Errors
///
/// Returns an error when a subcommand fails outside the JSON/exec reporting
/// paths, or when the JSON error document cannot be emitted.
pub fn dispatch(ctx: &Ctx, action: ProjectAction) -> Result<i32> {
    project::dispatch(ctx, action)
}
