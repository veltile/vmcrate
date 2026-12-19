//! vmcrate — declarative VM projects (thin binary over the library).
//!
//! The library root (`vmcrate::`) is the public API surface; implementation
//! details live in `pub(crate)` modules — the gogpu/wgpu layering.
//!
//! Every subcommand other than `project` is rejected by clap before this
//! binary touches any state directory, log file or provider binary.

use clap::Parser;
use vmcrate::{cli, commands, ctx, i18n};

fn main() {
    std::process::exit(run());
}

/// Returns the process exit code; errors are printed in exactly one place.
fn run() -> i32 {
    let cli = cli::Cli::parse();
    match execute_command(cli.cmd) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("ERROR: {e:#}");
            1
        }
    }
}

/// The read-only project surface: inspect the manifest, probe the admitted
/// runtimes, and drive the declarative lifecycle. Like the previous
/// read-only dispatch, this path never initializes operator file logging.
fn execute_command(cmd: cli::Cmd) -> anyhow::Result<i32> {
    let cli::Cmd::Project { action } = cmd;
    let ctx = ctx::Ctx::from_env_read_only()?;
    // the interface locale is fixed once — every later message looks it up
    i18n::init(ctx.cfg.locale);
    commands::dispatch(&ctx, action)
}
