//! CLI definition: the vmcrate command surface.
//!
//! The release candidate ships ONE product surface: the declarative `project`
//! subcommands. Every other subcommand is rejected by the argument parser
//! itself (`unrecognized subcommand`) before any state directory, log or
//! provider binary is touched.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "vmcrate",
    version,
    about = "vmcrate — operate declarative VM projects for safe AI agent work"
)]
/// Top-level vmcrate flags and selected command.
pub struct Cli {
    /// -v: debug logs on stderr, -vv: trace (the file log is always full)
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    pub verbose: u8,
    /// -q: errors only on stderr
    #[arg(short = 'q', long)]
    pub quiet: bool,
    #[command(subcommand)]
    /// Command to execute after global logging options are applied.
    pub cmd: Cmd,
}

#[derive(Subcommand)]
/// Commands accepted by the vmcrate CLI.
pub enum Cmd {
    /// Operate a native project defined in bewray.yaml.
    Project {
        /// Subcommand to run.
        #[command(subcommand)]
        action: ProjectAction,
    },
}

#[derive(Subcommand)]
/// Actions for a native Bewray project.
pub enum ProjectAction {
    /// validate `apiVersion: bewray.dev/v1alpha1` / `kind: Project`
    Validate {
        /// path to the project document
        file: String,
        /// machine-readable diagnostics (field, code, layer)
        #[arg(long)]
        json: bool,
    },
    /// Show the actions a local apply would take, without writing state.
    Plan {
        /// Path to the native project manifest.
        #[arg(short, long, default_value = "bewray.yaml")]
        file: String,
        /// Emit the plan in the legacy JSON schema.
        #[arg(long)]
        json: bool,
        /// Rich project report; conflicts with --json (legacy JSON remains unchanged).
        #[arg(short = 'o', long = "output", value_enum, conflicts_with = "json")]
        output: Option<ProjectOutput>,
    },
    /// Start the project's admitted machines; no implicit replacement.
    Apply {
        /// Path to the native project manifest.
        #[arg(short, long, default_value = "bewray.yaml")]
        file: String,
    },
    /// Show observed guest readiness for the project's machines.
    Status {
        /// Path to the native project manifest.
        #[arg(short, long, default_value = "bewray.yaml")]
        file: String,
        /// Emit lifecycle observations in the legacy JSON schema.
        #[arg(long)]
        json: bool,
        /// Rich project report; conflicts with --json (legacy JSON remains unchanged).
        #[arg(short = 'o', long = "output", value_enum, conflicts_with = "json")]
        output: Option<ProjectOutput>,
    },
    /// Run argv inside an admitted guest (no shell interpolation).
    Exec {
        /// Path to the native project manifest.
        #[arg(short, long, default_value = "bewray.yaml")]
        file: String,
        /// Name of the admitted machine.
        machine: String,
        /// Guest command time limit in seconds.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=300))]
        timeout: u64,
        /// Literal command arguments after --.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Read guest-agent metrics for one machine.
    Stats {
        /// Path to the native project manifest.
        #[arg(short, long, default_value = "bewray.yaml")]
        file: String,
        /// Name of the admitted machine.
        machine: String,
    },
    /// Open the project's live status and guest metrics dashboard.
    Tui {
        /// Path to the native project manifest.
        #[arg(short, long, default_value = "bewray.yaml")]
        file: String,
    },
    /// Show a bounded tail of one machine's boot log.
    Logs {
        /// Path to the native project manifest.
        #[arg(short, long, default_value = "bewray.yaml")]
        file: String,
        /// Name of the admitted machine.
        machine: String,
    },
    /// Stop this project's owned machines and retain their disks.
    Stop {
        /// Path to the native project manifest.
        #[arg(short, long, default_value = "bewray.yaml")]
        file: String,
        /// Stop an unresponsive guest without flushing; buffered writes can be lost.
        #[arg(long)]
        force: bool,
    },
    /// List the owned disks to remove; --confirm removes stopped disks.
    Destroy {
        /// Path to the native project manifest.
        #[arg(short, long, default_value = "bewray.yaml")]
        file: String,
        /// Delete the listed stopped disks; otherwise only preview.
        #[arg(long)]
        confirm: bool,
    },
}

/// Rich output formats for read-only project reports.
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum ProjectOutput {
    /// Render a compact terminal table.
    Human,
    /// Serialize the application report as JSON.
    Json,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_surface_parses_and_everything_else_is_rejected() {
        assert!(Cli::try_parse_from(["vmcrate", "project", "validate", "bewray.yaml"]).is_ok());
        assert!(Cli::try_parse_from(["vmcrate", "project", "plan", "-f", "bewray.yaml"]).is_ok());
        assert!(Cli::try_parse_from(["vmcrate", "project", "tui", "-f", "bewray.yaml"]).is_ok());
        // the legacy surface is gone at the parser level — no aliases, no
        // deprecated modes, no hidden entry points
        for legacy in [
            "run",
            "attach",
            "create",
            "start",
            "exec",
            "ssh",
            "delegate",
            "ps",
            "utm",
            "docker",
            "build",
            "init",
            "info",
            "stats",
            "sandboxes",
            "__sandbox-runtime",
            "tui",
        ] {
            assert!(
                Cli::try_parse_from(["vmcrate", legacy]).is_err(),
                "'{legacy}' must no longer parse"
            );
        }
    }
}
