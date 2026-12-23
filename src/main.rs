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
/// Rust ignores `SIGPIPE`, so a closed pipe is a write error the project
/// commands handle themselves (`application::out`); nothing resets it.
// CLI console contract: this function writes the pinned stderr protocol line.
#[allow(clippy::print_stderr)]
fn run() -> i32 {
    let cli = cli::Cli::parse();
    match execute_command(cli.cmd) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("ERROR: {e:#}");
            commands::exit_code(&e)
        }
    }
}

fn execute_command(cmd: cli::Cmd) -> anyhow::Result<i32> {
    match cmd {
        // Served before any context exists: the holder of an isolated
        // machine's network socket must not touch the state directory, the
        // logs or the configuration.
        cli::Cmd::NetHolder { config } => commands::project::run_net_holder(&config),
        // The read-only project surface: inspect the manifest, observe the
        // admitted runtimes, drive the declarative lifecycle. This path
        // never initializes operator file logging.
        cli::Cmd::Project { action } => {
            let ctx = ctx::Ctx::from_env_read_only()?;
            // the interface locale is fixed once — every later message looks it up
            i18n::init(ctx.cfg.locale);
            commands::dispatch(&ctx, action)
        }
    }
}
