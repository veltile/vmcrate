//! CLI definition: the vmcrate command surface.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "vmcrate",
    version,
    about = "vmcrate — manage VM sandboxes for safe AI agent work"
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
    /// Internal owner process for an isolated agent VM.
    #[command(name = "__sandbox-runtime", hide = true)]
    SandboxRuntime {
        /// Config argument value.

        #[arg(long, value_name = "PATH")]
        config: std::path::PathBuf,
    },
    /// verify the selected backend and generate the sandbox SSH key
    Init {
        /// Select and persist the default driver (tart, vetu, hyperv, or micro)
        #[arg(long, value_name = "DRIVER")]
        driver: Option<String>,
        /// Deprecated alias of --driver (tart, vetu, hyperv, or micro)
        #[arg(long, value_name = "DRIVER", conflicts_with = "driver")]
        backend: Option<String>,
    },
    /// clone the base image into a new VM
    #[command(visible_alias = "new")]
    Create {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Driver for this VM (tart, vetu, hyperv, or micro)
        #[arg(long, value_name = "DRIVER")]
        driver: Option<String>,
        /// Deprecated alias of --driver (tart, vetu, hyperv, or micro)
        #[arg(long, value_name = "DRIVER", conflicts_with = "driver")]
        backend: Option<String>,
        /// Select a named capability-aware sandbox profile
        #[arg(long, value_name = "NAME", conflicts_with_all = ["backend", "os"])]
        sandbox: Option<String>,
        /// OCI image or local name (default comes from config)
        #[arg(long, help = "Base image (default follows the selected OS and config)")]
        image: Option<String>,
        /// macos | linux (windows is reserved)
        #[arg(
            long,
            help = "Guest OS (config default_os; defaults to macos on Tart, linux on vetu)"
        )]
        /// Os argument value.
        os: Option<String>,
        /// Guest SSH user (default: admin)
        #[arg(long)]
        user: Option<String>,
        /// Guest SSH password (default: admin); visible in shell history and ps — prefer the default or config
        #[arg(long)]
        pass: Option<String>,
        /// Cpu argument value.

        #[arg(long, help = "vCPU count (config default_cpu; built-in default: 4)")]
        cpu: Option<String>,
        #[arg(
            long,
            help = "Memory in MiB (config default_memory_mb; built-in default: 4096)"
        )]
        /// Memory argument value.
        memory: Option<String>,
        /// new VM disk size in GB (tart can only grow a disk)
        #[arg(
            long,
            help = "Disk size in GB (config default_disk_gb; built-in default: 60)"
        )]
        /// Disk argument value.
        disk: Option<String>,
        /// Rosetta for Linux guests (x86_64 binaries on ARM)
        #[arg(long)]
        rosetta: bool,
        /// Prefer opening a graphics window when this VM is started
        #[arg(long)]
        gui: bool,
        /// mount `PATH[:ALIAS][:ro][:force][:sanitize]`, repeatable
        #[arg(long = "mount")]
        mounts: Vec<String>,
    },
    /// start the VM in the background (headless; --gui opens a window) and wait for an IP (docker start)
    Start {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Start with a graphics window
        #[arg(long, conflicts_with = "headless")]
        gui: bool,
        /// Start without a graphics window, overriding the VM preference
        #[arg(long, conflicts_with = "gui")]
        headless: bool,
    },
    /// Start an isolated Codex/OpenCode agent session in a private guest workspace
    Run {
        /// Agent runtime (codex or opencode)
        #[arg(long, conflicts_with = "kit", required_unless_present = "kit")]
        agent: Option<String>,
        /// Resolve agent and profile from a built-in versioned kit
        #[arg(long, conflicts_with_all = ["agent", "profile"])]
        kit: Option<String>,
        /// Host-side provider configuration (required for Codex)
        #[arg(long)]
        provider: Option<String>,
        /// Git repository root; staged, unstaged, and nonignored untracked files are captured
        #[arg(long, value_name = "PATH")]
        workspace: std::path::PathBuf,
        /// Unique vmcrate sandbox name
        #[arg(long)]
        name: String,
        /// Reuse an existing run only when its complete run identity matches
        #[arg(long)]
        reuse: bool,
        /// Leave the session running after setup and print its attach hint
        #[arg(long)]
        detach: bool,
        /// Pinned guest profile manifest (defaults to the bundled profile)
        #[arg(long, value_name = "PATH")]
        profile: Option<std::path::PathBuf>,
        /// Host-enforced provider route policy (JSON)
        #[arg(long, value_name = "FILE")]
        policy: Option<std::path::PathBuf>,
        /// Request trusted-direct alpha mode (currently unavailable in the host-mediated runtime)
        #[arg(long)]
        trusted: bool,
        /// Built-in skill bundle to attach (repeatable, at most 8)
        #[arg(long = "skill", value_name = "NAME", action = clap::ArgAction::Append, num_args = 1, value_parser = clap::builder::ValueParser::string())]
        skills: Vec<String>,
        /// Resolve and print the run configuration without starting a VM
        #[arg(long, conflicts_with_all = ["detach", "reuse"])]
        plan: bool,
        /// Print the resolved plan as stable JSON (requires --plan)
        #[arg(long, requires = "plan")]
        json: bool,
    },
    /// Attach to a live, vmcrate-owned agent session
    Attach {
        /// Target VM, run, or resource name, depending on the command.
        name: String,
    },
    /// interactive SSH session into the VM
    Ssh {
        /// Target VM, run, or resource name, depending on the command.
        name: String,
    },
    /// run a command in a guest (full VMs over SSH, microVMs over the
    /// vmagent control channel); trailing arguments are literal (use `sh -c` for shell syntax)
    Exec {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Bound the whole operation to this many seconds: one budget
        /// covers the status probe, the spawn, and the command itself; on
        /// expiry the child is killed and the exit code is 124 (timeout
        /// convention). A guest-side timeout maps to the guest's own exit
        /// code. Without the flag the wait stays unbounded, as before.
        #[arg(long)]
        timeout: Option<u64>,
        /// Command and trailing arguments to pass literally to the guest; use `sh -c` for shell syntax.

        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// install the SSH key into the guest (once, after create+start)
    Keyinstall {
        /// Target VM, run, or resource name, depending on the command.
        name: String,
    },
    /// VM mounts (defaults to list)
    Mount {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Subcommand to run; available actions depend on the command.

        #[command(subcommand)]
        action: Option<MountAction>,
    },
    /// show the VM IP
    Ip {
        /// Target VM, run, or resource name, depending on the command.
        name: String,
    },
    /// stop the VM
    Stop {
        /// Target VM, run, or resource name, depending on the command.
        name: String,
    },
    /// Run an allowlisted digest as a delegated micro VM owned by a run.
    Delegate {
        /// Name of the VM to inspect or act on.
        vm: String,
        /// Allowed image digest (sha256:<64 hex>) from the delegation
        /// policy allowlist; the bytes are verified against it before
        /// anything is cloned.

        #[arg(long)]
        digest: String,
        /// Local bundle directory (vmlinux + rootfs.ext4) to materialize the
        /// digest from; without it the digest is resolved through the
        /// vmicro image manifest and an unknown digest is rejected.

        #[arg(long)]
        image: Option<String>,
        /// The delegated command INTENT: host-side authorization and audit
        /// metadata only — it does not execute inside the guest (the
        /// delegated workload is defined by the image itself until the
        /// separate delegate-exec surface lands).

        #[arg(long, required = true)]
        cmd: String,
        /// Number of virtual CPUs; subject to the parent profile limit.

        #[arg(long)]
        cpu: u32,
        /// Guest memory in MiB; subject to the parent profile limit.

        #[arg(long)]
        memory: u32,
        /// Idempotency key for this delegation; retries must keep the same
        /// request (digest, cmd, cpu, memory) or the replay is refused.

        #[arg(long = "idem")]
        idem: String,
    },
    /// stop a running VM and start it again (docker restart); a stopped VM is
    /// simply started, the window mode is preserved; --gui/--headless switch
    /// the display mode on the way
    Restart {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// restart with the graphics window open
        #[arg(long)]
        gui: bool,
        /// restart in the windowless background mode
        #[arg(long)]
        headless: bool,
    },
    /// remove the VM and its metadata (docker rm)
    Rm {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// skip the confirmation prompt
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// list every sandbox (docker ps)
    Ps {
        /// Explicitly discover external machines in UTM; omit for the managed registry.
        #[arg(long, value_enum)]
        driver: Option<MachineInventoryDriver>,
        /// Print UTM inventory as versioned JSON.
        #[arg(long, requires = "driver")]
        json: bool,
    },
    /// list sandbox profiles and their host capabilities
    Sandboxes {
        /// Json argument value.

        #[arg(long)]
        json: bool,
    },
    /// List or inspect built-in agent kits
    Kits {
        /// Subcommand to run; available actions depend on the command.

        #[command(subcommand)]
        action: KitsAction,
    },
    /// List or inspect built-in skill bundles
    Skills {
        /// Subcommand to run; available actions depend on the command.

        #[command(subcommand)]
        action: SkillsAction,
    },
    /// Inspect and manage persisted agent run sessions
    Runs {
        /// Subcommand to run; available actions depend on the command.

        #[command(subcommand)]
        action: RunsAction,
    },
    /// download a base image into the local cache
    Pull {
        /// Optional image to download; omitted to use the configured default.
        image: Option<String>,
    },
    /// configure host-side provider credentials without sending keys to the guest
    Provider {
        /// Subcommand to run; available actions depend on the command.

        #[command(subcommand)]
        action: ProviderAction,
    },
    /// Manage explicit host-mediated egress grants for an owned agent run
    Policy {
        /// Subcommand to run; available actions depend on the command.

        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Operate a native project defined in bewray.yaml.
    Project {
        /// Subcommand to run.
        #[command(subcommand)]
        action: ProjectAction,
    },
    /// configure opt-in Docker access from a Linux guest (grants host-daemon authority)
    Docker {
        /// Subcommand to run; available actions depend on the command.

        #[command(subcommand)]
        action: DockerAction,
    },
    /// tail a VM's run log (docker logs)
    Logs {
        /// Target VM, run, or resource name, depending on the command.
        name: String,
    },
    /// open an interactive dashboard over VMs, events and logs
    Tui {
        /// Open the same dashboard on an explicit external inventory source.
        #[arg(long, value_enum, conflicts_with_all = ["file", "vm"])]
        driver: Option<MachineInventoryDriver>,
        /// Open a project manifest instead of the machine inventory.
        #[arg(short, long, value_name = "FILE", conflicts_with = "vm")]
        file: Option<std::path::PathBuf>,
        /// refresh interval in seconds (1-60; default 3)
        #[arg(long, value_name = "SECONDS")]
        refresh: Option<u64>,
        /// start on this VM's run log
        #[arg(long, value_name = "NAME")]
        vm: Option<String>,
        /// disable reverse-video highlighting (a '>' marker is used instead)
        #[arg(long)]
        no_color: bool,
    },
    /// search the structured guest/egress event stream
    Events {
        /// only events whose subject or vm field mentions this VM
        #[arg(long)]
        vm: Option<String>,
        /// only events whose kind contains this text
        #[arg(long)]
        kind: Option<String>,
        /// case-insensitive substring search over the raw event
        #[arg(long)]
        grep: Option<String>,
        /// only events newer than this window (e.g. 15m, 2h, 1d)
        #[arg(long, value_name = "DURATION")]
        since: Option<String>,
        /// show at most the last N matching events
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// print the raw JSONL lines
        #[arg(long)]
        json: bool,
    },
    /// show one VM's facts: os, image, state, ip, resources, mounts, secrets
    Info {
        /// Registered machine name, or exact UTM UUID with --driver utm.
        name: String,
        /// Explicitly inspect one external UTM profile on macOS.
        #[arg(long, value_enum)]
        driver: Option<MachineInventoryDriver>,
        /// Print the versioned machine-readable report.
        #[arg(long)]
        json: bool,
    },
    /// show a point-in-time guest metrics sample (when the runtime supports it)
    Stats {
        /// VM name to inspect.
        name: String,
        /// Explicitly sample a registered Linux full VM using its pinned SSH key.
        #[arg(long)]
        via_ssh: bool,
        /// Print the versioned JSON observation.
        #[arg(long)]
        json: bool,
    },
    /// Inspect and plan UTM virtual machines.
    Utm {
        /// UTM action to request.
        #[command(subcommand)]
        action: UtmAction,
    },
    /// perform bounded, read-only backend and operation-journal checks for one VM
    Doctor {
        /// VM name to inspect
        #[arg(long, value_name = "NAME")]
        name: String,
    },
    /// copy files between the host and the VM (docker cp syntax: vm:path)
    Cp {
        /// host path, or `vm:guest path` to read from the guest
        source: String,
        /// host path, or `vm:guest path` to write into the guest
        destination: String,
    },
    /// refresh the sanitized mount copies of a VM
    Sync {
        /// Target VM, run, or resource name, depending on the command.
        name: String,
    },
    /// guest OS catalog (defaults to list)
    Os {
        /// Subcommand to run; available actions depend on the command.

        #[command(subcommand)]
        action: Option<OsAction>,
    },
    /// VM secrets (defaults to list)
    Secret {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Subcommand to run; available actions depend on the command.

        #[command(subcommand)]
        action: Option<SecretAction>,
    },
    /// OAuth2 authorizations for a VM (tokens live on the host; the guest
    /// gets short-lived access tokens only)
    Oauth {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Subcommand to run; available actions depend on the command.

        #[command(subcommand)]
        action: Option<OauthAction>,
    },
    /// run bootstrap steps inside the guest (idempotent)
    Provision {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// script to run inside the guest, repeatable (order preserved)
        #[arg(long = "script")]
        scripts: Vec<String>,
        /// re-run even if the step already completed with the same content
        #[arg(long)]
        force: bool,
        /// run only the step matching this slug (or 1-based index)
        #[arg(long)]
        only: Option<String>,
    },
    /// guest-to-guest trust pairing (name resolution lives in compose net)
    Net {
        /// Subcommand to run; available actions depend on the command.

        #[command(subcommand)]
        action: NetPairAction,
    },
    /// build a reusable VM image from a Sandboxfile recipe
    Build {
        /// path to the recipe (default: ./Sandboxfile.yaml)
        #[arg(short = 'f', long)]
        file: Option<String>,
        /// override the image tag from the recipe
        #[arg(long)]
        tag: Option<String>,
        /// .env file for ${VAR} interpolation of from/tag/os (default: .env
        /// next to the recipe; run: steps stay guest-side)
        #[arg(long)]
        env_file: Option<String>,
    },
}

#[derive(Subcommand)]
/// Actions for listing and inspecting built-in agent kits.
pub enum KitsAction {
    /// List built-in kits
    List {
        /// Json argument value.

        #[arg(long)]
        json: bool,
    },
    /// Show one built-in kit
    Show {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Json argument value.

        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
/// Actions for listing, inspecting, exporting, archiving, and deleting run records.
pub enum RunsAction {
    /// List persisted agent runs
    List {
        /// Json argument value.

        #[arg(long)]
        json: bool,
        /// All argument value.

        #[arg(long)]
        all: bool,
    },
    /// Inspect one persisted agent run
    Inspect {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Json argument value.

        #[arg(long)]
        json: bool,
    },
    /// Export a redacted run record
    Export {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// File path where the redacted run record is written.

        #[arg(long, value_name = "FILE")]
        out: std::path::PathBuf,
        /// Overwrite an existing output file or skip a confirmation prompt, as applicable.

        #[arg(long)]
        force: bool,
    },
    /// Archive a stopped or failed run record
    Archive {
        /// Target VM, run, or resource name, depending on the command.
        name: String,
    },
    /// Delete only the persisted run record
    Delete {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Overwrite an existing output file or skip a confirmation prompt, as applicable.

        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
/// Actions for browsing the supported guest operating system catalog.
pub enum OsAction {
    /// show the catalog of guest OSes and their default images
    List,
}

#[derive(Subcommand)]
/// Actions for enabling or disabling guest access to the host Docker daemon.
pub enum DockerAction {
    /// enable Docker access (guest processes gain host-root-equivalent authority)
    Enable {
        /// Name of the VM to inspect or act on.
        vm: String,
    },
    /// disable Docker access for a VM
    Disable {
        /// Name of the VM to inspect or act on.
        vm: String,
    },
}

#[derive(Subcommand)]
/// Actions for configuring and inspecting host-side provider connections.
pub enum ProviderAction {
    /// configure a named provider (OpenAI keys are read from non-TTY stdin)
    Set {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Kind argument value.

        #[arg(long, value_name = "KIND", help = "openai or local")]
        kind: String,
        /// Model argument value.

        #[arg(long, value_name = "MODEL")]
        model: String,
        /// Port of an explicitly chosen local Responses fixture/provider
        #[arg(long, requires = "kind")]
        port: Option<u16>,
    },
    /// list provider IDs and non-secret settings
    List,
    /// remove a provider and its host-only credential
    Rm {
        /// Target VM, run, or resource name, depending on the command.
        name: String,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
/// Explicit external inventory sources for read-only machine views.
pub enum MachineInventoryDriver {
    /// UTM virtual machines on a macOS host.
    Utm,
}

#[derive(Subcommand)]
/// Commands for the opt-in UTM adapter.
pub enum UtmAction {
    /// Preview creation of an ARM64 QEMU VM without contacting UTM.
    Create {
        /// Display name for the planned VM.
        name: String,
        /// Absolute path to an ARM64 installer ISO on macOS.
        #[arg(long, value_name = "PATH")]
        iso: std::path::PathBuf,
        /// Number of virtual CPUs.
        #[arg(long, default_value_t = 2)]
        cpus: u16,
        /// Guest memory in MiB.
        #[arg(long, default_value_t = 4096)]
        memory_mib: u32,
        /// Virtual disk capacity in GiB.
        #[arg(long, default_value_t = 32)]
        disk_gib: u32,
        /// Print a plan; execution is not available yet.
        #[arg(long)]
        dry_run: bool,
        /// Print the versioned JSON plan.
        #[arg(long)]
        json: bool,
    },

    /// List VM UUIDs visible to UTM scripting, without names.
    List {
        /// Print the versioned JSON observation.
        #[arg(long)]
        json: bool,
    },
    /// Query one registered VM by its exact UTM UUID, not its name.
    Status {
        /// UTM virtual machine UUID.
        #[arg(long, value_name = "UUID")]
        uuid: String,
        /// Print the versioned JSON observation.
        #[arg(long)]
        json: bool,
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

#[derive(Subcommand)]
/// Actions for granting or revoking bounded host-mediated network access.
pub enum PolicyAction {
    /// Validate a local HTTP policy without starting a VM.
    Validate {
        /// Path to the version 1 JSON policy.
        #[arg(long)]
        file: std::path::PathBuf,
        /// Print the structured validation result.
        #[arg(long)]
        json: bool,
    },
    /// Explain how the HTTP policy would decide one request (no network request).
    Explain {
        /// Path to the version 1 JSON policy.
        #[arg(long)]
        file: std::path::PathBuf,
        /// Canonical hostname, without a port.
        #[arg(long)]
        host: String,
        /// Uppercase HTTP method.
        #[arg(long)]
        method: String,
        /// Absolute request path, without query or fragment.
        #[arg(long)]
        path: String,
        /// Print the structured decision.
        #[arg(long)]
        json: bool,
    },
    /// Grant one hostname and port for a bounded number of seconds
    Allow {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Host argument value.

        #[arg(long)]
        host: String,
        /// Port argument value.

        #[arg(long)]
        port: u16,
        /// Ttl argument value.

        #[arg(long, value_name = "SECONDS")]
        ttl: u64,
    },
    /// Revoke a grant by its returned ID
    Revoke {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Id argument value.

        #[arg(long)]
        id: String,
    },
}

#[derive(Subcommand)]
/// Actions for storing, listing, delivering, and removing VM secrets.
pub enum SecretAction {
    /// store a secret read from stdin (the value never goes through argv)
    Set {
        /// Value for key.
        key: String,
    },
    /// store a secret from a file (keys, *.pem, *.npmrc, ...)
    Setf {
        /// Value for key.
        key: String,
        /// Value for file.
        file: String,
    },
    /// list secret names and sizes (never values)
    List,
    /// remove a secret from the host (and from the guest, best effort)
    Rm {
        /// Value for key.
        key: String,
    },
    /// deliver secrets into the guest over scp (chmod 600); all or --key NAME
    Push {
        /// Secret name to select; when omitted, push all stored secrets.

        #[arg(long)]
        key: Option<String>,
    },
    /// remove every delivered secret from the guest
    Wipe,
}

#[derive(Subcommand)]
/// Actions for managing host-held OAuth authorizations and guest access tokens.
pub enum OauthAction {
    /// authorize in the host browser (Authorization Code + PKCE, a one-shot
    /// loopback redirect); refresh tokens are stored on the host only
    Login {
        /// Value for provider.
        provider: String,
    },
    /// stored authorizations: provider, scopes, expiry — never token values
    List,
    /// remove the stored tokens (best-effort RFC 7009 revoke first)
    Logout {
        /// Value for provider.
        provider: String,
    },
    /// deliver a fresh short-lived access token into the guest
    /// (~/vmcrate-secrets/`OAUTH_<PROVIDER>_TOKEN`, chmod 600); the refresh
    /// token never leaves the host
    Push {
        /// Value for provider.
        provider: String,
    },
    /// remove the delivered access token from the guest (and the host copy)
    Wipe {
        /// Value for provider.
        provider: String,
    },
}

#[derive(Subcommand)]
/// Actions for creating or removing guest-to-guest trust pairings.
pub enum NetPairAction {
    /// authorize a on b: a dedicated keypair is generated, b trusts it
    Pair {
        /// Source VM name for the guest-to-guest pairing.
        a: String,
        /// Peer VM name that will trust the source VM.
        b: String,
        /// also copy the private key into a's guest (an informed risk)
        #[arg(long)]
        push_key: bool,
    },
    /// remove the pairing
    Unpair {
        /// Source VM name for the pairing.
        a: String,
        /// Peer VM name that will trust the source VM.
        b: String,
    },
}

#[derive(Subcommand)]
/// Actions for adding, listing, and removing VM host-path mounts.
pub enum MountAction {
    /// add a mount (applied on the next VM start); several paths at once via
    /// repeatable `--path PATH[:ALIAS][:ro][:sanitize]`
    Add {
        /// host path (legacy single form; empty when only --path is used)
        host: Option<String>,
        /// mount name in the guest for the host path (defaults to the directory name)
        alias: Option<String>,
        /// extra path in the `PATH[:ALIAS][:ro][:sanitize]` syntax, repeatable
        #[arg(long = "path")]
        extra_paths: Vec<String>,
        /// read-only (a native tart option)
        #[arg(long)]
        ro: bool,
        /// knowingly bypass the secret ban
        #[arg(long)]
        force: bool,
        /// rsync a secret-free copy instead of mounting the original (the guest sees :ro)
        #[arg(long)]
        sanitize: bool,
    },
    /// show mounts
    List,
    /// remove a mount by host path or by alias (--alias)
    Remove {
        /// host path (canonicalized as when it was added)
        host: Option<String>,
        /// remove by mount alias instead of the host path
        #[arg(long)]
        alias: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_cli_json_and_conflicts_parse() {
        assert!(Cli::try_parse_from(["vmcrate", "sandboxes", "--json"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "vmcrate",
                "create",
                "worker",
                "--sandbox",
                "tart-linux",
                "--backend",
                "tart"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "vmcrate",
                "create",
                "worker",
                "--sandbox",
                "tart-linux",
                "--os",
                "linux"
            ])
            .is_err()
        );
        // M1.4: --driver and --backend are the same axis — both given is a
        // parse-time conflict on create and init
        assert!(
            Cli::try_parse_from([
                "vmcrate",
                "create",
                "worker",
                "--driver",
                "tart",
                "--backend",
                "vetu"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["vmcrate", "init", "--driver", "tart", "--backend", "vetu"])
                .is_err()
        );
        // a consistent driver+profile pair parses; create validates the values
        assert!(
            Cli::try_parse_from([
                "vmcrate",
                "create",
                "worker",
                "--driver",
                "micro",
                "--sandbox",
                "micro-linux"
            ])
            .is_ok()
        );
    }
}

#[derive(Subcommand)]
/// Actions for listing and inspecting built-in skill bundles.
pub enum SkillsAction {
    /// List built-in skills
    List {
        /// Json argument value.

        #[arg(long)]
        json: bool,
    },
    /// Show one built-in skill
    Show {
        /// Name of the target VM or persisted agent run.
        name: String,
        /// Json argument value.

        #[arg(long)]
        json: bool,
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
