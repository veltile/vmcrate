//! CLI definition: the vmcrate command surface.
//!
//! The release ships ONE product surface: the declarative `project`
//! subcommands. Every other subcommand is rejected by the argument parser
//! itself (`unrecognized subcommand`) before any state directory, log or
//! provider binary is touched.

use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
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

#[derive(Subcommand, Debug)]
/// Commands accepted by the vmcrate CLI.
pub enum Cmd {
    /// Internal: the detached holder of one isolated Tart machine's network
    /// socket. Started only by `project apply`; never run by hand.
    #[command(name = "__net-holder", hide = true)]
    NetHolder {
        /// Private 0600 JSON file written by the parent.
        #[arg(long)]
        config: std::path::PathBuf,
    },
    /// Operate a native project defined in veltile.yaml.
    Project {
        /// Subcommand to run.
        #[command(subcommand)]
        action: ProjectAction,
    },
}

#[derive(Subcommand, Debug)]
/// Actions for a native Veltile project.
///
/// Read-only actions take no operation lock and write nothing; with `-o json`
/// stdout carries exactly one versioned document and a failure is reported as
/// `veltile.dev/error/v1`.
pub enum ProjectAction {
    /// Validate `apiVersion: veltile.dev/v1alpha1` / `kind: Project`; no provider is contacted.
    Validate {
        /// Path to the project document.
        file: String,
        /// `human` (default): one line per violation; `json`: one `veltile.dev/validate/v1` document.
        #[arg(short = 'o', long, value_enum)]
        output: Option<ProjectOutput>,
    },
    /// Show the actions a local apply would take. Static: no provider is
    /// contacted and nothing is written; apply repeats every check.
    Plan {
        /// Path to the project manifest.
        #[arg(short, long, default_value = "veltile.yaml")]
        file: String,
        /// Default: `machine<TAB>action` rows; `human`: the same with a header; `json`: one `veltile.dev/plan/v1` document.
        #[arg(short = 'o', long, value_enum)]
        output: Option<ProjectOutput>,
    },
    /// Register one reviewed UTM diskless bundle, stopped. Never boots it.
    Prepare {
        /// Path to the project manifest.
        #[arg(short, long, default_value = "veltile.yaml")]
        file: String,
        /// Confirm adding one new stopped UTM entry.
        #[arg(long)]
        confirm: bool,
    },
    /// Private host-authority read-only inspection.
    #[command(hide = true)]
    AdmissionStatus,
    /// Initialize the opt-in account compute ledger under an administrator's Installing policy.
    AdmissionInit {
        /// Confirm this fresh installation. An existing ledger is never replaced.
        #[arg(long)]
        confirm: bool,
    },
    /// Start the project's admitted machines in dependency order; no implicit replacement.
    Apply {
        /// Path to the project manifest.
        #[arg(short, long, default_value = "veltile.yaml")]
        file: String,
    },
    /// Show the observed state of the project's machines.
    Status {
        /// Path to the project manifest.
        #[arg(short, long, default_value = "veltile.yaml")]
        file: String,
        /// Default: `machine<TAB>state<TAB>phase` rows; `human`: a table with conditions; `json`: one `veltile.dev/status/v1` document.
        #[arg(short = 'o', long, value_enum)]
        output: Option<ProjectOutput>,
    },
    /// Run argv inside an admitted guest (no shell interpolation). By default
    /// the guest command's exit status is passed through; a management
    /// failure exits 200 with the failure on stderr. Use -o json to distinguish
    /// a guest exit of 200 from a management failure.
    Exec {
        /// Path to the project manifest.
        #[arg(short, long, default_value = "veltile.yaml")]
        file: String,
        /// Name of the admitted machine.
        machine: String,
        /// Guest command time limit in seconds.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=300))]
        timeout: u64,
        /// `json`: guest streams and status in one `veltile.dev/exec/v2` document; the exit status is still the guest command's own status.
        #[arg(short = 'o', long, value_enum)]
        output: Option<ProjectOutput>,
        /// Literal command arguments after --.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Read guest-agent metrics for one machine (one `veltile.dev/stats/v1` document).
    Stats {
        /// Path to the project manifest.
        #[arg(short, long, default_value = "veltile.yaml")]
        file: String,
        /// Name of the admitted machine.
        machine: String,
        /// Default and `json`: one document — `veltile.dev/stats/v1`, or `veltile.dev/error/v1` when the command is refused; `human`: the same sample as text.
        #[arg(short = 'o', long, value_enum)]
        output: Option<ProjectOutput>,
    },
    /// Open the project's live status and guest metrics dashboard.
    Tui {
        /// Path to the project manifest.
        #[arg(short, long, default_value = "veltile.yaml")]
        file: String,
        /// Seconds between two observations (1-60).
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u64).range(1..=60))]
        refresh: u64,
    },
    /// Show a bounded provider log tail and report unavailable guest log sources.
    Logs {
        /// Path to the project manifest.
        #[arg(short, long, default_value = "veltile.yaml")]
        file: String,
        /// Name of the admitted machine.
        machine: String,
    },
    /// Stop this project's owned machines and retain their disks.
    Stop {
        /// Path to the project manifest.
        #[arg(short, long, default_value = "veltile.yaml")]
        file: String,
        /// Stop an unresponsive guest without flushing; buffered writes can be lost.
        #[arg(long)]
        force: bool,
    },
    /// List the owned disks to remove; --confirm removes stopped disks.
    Destroy {
        /// Path to the project manifest.
        #[arg(short, long, default_value = "veltile.yaml")]
        file: String,
        /// Delete the listed stopped disks; otherwise only preview.
        #[arg(long)]
        confirm: bool,
    },
}

/// Output formats of the project commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum ProjectOutput {
    /// Text for a terminal (the default rendering of every command).
    Human,
    /// One versioned JSON document on stdout.
    Json,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_surface_parses_and_everything_else_is_rejected() {
        assert!(Cli::try_parse_from(["vmcrate", "project", "validate", "veltile.yaml"]).is_ok());
        assert!(Cli::try_parse_from(["vmcrate", "project", "plan", "-f", "veltile.yaml"]).is_ok());
        assert!(Cli::try_parse_from(["vmcrate", "project", "tui", "-f", "veltile.yaml"]).is_ok());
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
