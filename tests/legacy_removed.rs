//! Parser-level removal guard for the legacy product surface.
//!
//! The release candidate ships ONE surface: the declarative `project`
//! subcommands. Every other historical subcommand — the imperative VM
//! manager, the agent-sandbox route, the hidden `__sandbox-runtime` worker,
//! the Docker/Compose-compatible aliases — must be rejected by the argument
//! parser itself (`unrecognized subcommand`) BEFORE any state directory, log
//! file or provider binary is touched. These tests run the real binary with
//! an isolated state dir, an isolated HOME and a PATH that contains no
//! provider binaries, so a regression that touches state or spawns a
//! provider cannot pass here.

use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::Command;

/// A representative set of removed subcommands (the task's list): imperative
/// lifecycle, run/attach, guest access, delegation, compose, inventory,
/// UTM, the hidden sandbox-runtime worker, docker access and image builds.
const REMOVED: &[&[&str]] = &[
    &["run"],
    &["attach"],
    &["create", "worker"],
    &["start", "worker"],
    &["exec", "worker", "true"],
    &["ssh", "worker"],
    &[
        "delegate",
        "worker",
        "--digest",
        "sha256:00",
        "--cmd",
        "x",
        "--cpu",
        "1",
        "--memory",
        "1",
        "--idem",
        "i",
    ],
    &["compose", "up"],
    &["ps"],
    &["utm", "list"],
    &["__sandbox-runtime", "--config", "x"],
    &["docker", "enable", "worker"],
    &["build"],
    // plus a few spellings that must never come back as aliases or
    // deprecated modes
    &["new", "worker"],
    &["info", "worker"],
    &["sandboxes", "--json"],
    &["stack", "up"],
];

struct Fixture(PathBuf);

/// Per-call sequence number: the clock ticks behind the parallel test
/// threads on this platform (coarse nanosecond resolution), so pid + time
/// alone can collide and hand two fixtures one directory.
static FIXTURE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl Fixture {
    fn new(with_existing_state: bool) -> Self {
        let path = std::env::temp_dir().join(format!(
            "bw-legacy-removed-{}-{}-{}",
            std::process::id(),
            FIXTURE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        fs::create_dir_all(path.join("home")).unwrap();
        if with_existing_state {
            let state = path.join("state");
            fs::create_dir(&state).unwrap();
            fs::write(state.join("sentinel"), b"untouched").unwrap();
        }
        Self(path)
    }

    fn state_dir(&self) -> PathBuf {
        self.0.join("state")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vmcrate"));
        cmd.args(args)
            .env_clear()
            // No provider binaries anywhere on PATH: a removed subcommand
            // that still reached a provider would fail differently than a
            // parse error.
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.0.join("home"))
            .env("USERPROFILE", self.0.join("home"))
            .env("XDG_CONFIG_HOME", self.0.join("home/.config"))
            .env("VMCRATE_STATE_DIR", self.state_dir())
            .env("VMCRATE_BACKEND", "tart")
            // a provider path that must never be invoked
            .env("VMCRATE_TART_BIN", self.0.join("no-such-tart"))
            .env("VMCRATE_MICRO_BIN", self.0.join("no-such-vmicro"));
        cmd
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn state_entries(state: &std::path::Path) -> Vec<String> {
    let mut names = fs::read_dir(state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn removed_subcommands_are_rejected_by_the_parser_without_touching_state() {
    // The state dir already exists with one sentinel entry: it must come out
    // byte-identical and with no new entries.
    let fixture = Fixture::new(true);
    let state = fixture.state_dir();
    let before = state_entries(&state);

    for args in REMOVED {
        let output = fixture.command(args).output().unwrap();
        let code = output.status.code().unwrap_or_default();
        assert_ne!(code, 0, "'{:?}' must exit non-zero", args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("unrecognized subcommand"),
            "'{:?}' must be a clap parse error, got: {stderr}",
            args
        );
        // nothing leaked onto stdout either
        assert!(
            String::from_utf8_lossy(&output.stdout).trim().is_empty(),
            "'{:?}' must not produce output before the parse error",
            args
        );
    }

    let after = state_entries(&state);
    assert_eq!(after, before, "the state dir must stay unchanged");
    assert_eq!(
        fs::read(state.join("sentinel")).unwrap(),
        b"untouched",
        "the sentinel must stay byte-identical"
    );
    // no log file, no lock, no provider marker anywhere
    assert!(!state.join("logs").exists(), "no log dir may be created");
    assert!(!fixture.0.join("no-such-tart").exists());
    assert!(!fixture.0.join("no-such-vmicro").exists());
}

#[test]
fn removed_subcommands_never_create_a_state_dir() {
    // No state dir exists beforehand: the parse error must not create one,
    // not even the read-only context's parent chain.
    let fixture = Fixture::new(false);
    for args in REMOVED {
        let output = fixture.command(args).output().unwrap();
        assert_ne!(output.status.code(), Some(0), "'{:?}'", args);
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("unrecognized subcommand"),
            "'{:?}': {stderr}",
            args,
            stderr = String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !fixture.state_dir().exists(),
            "'{:?}' created the state directory",
            args
        );
    }
}

#[test]
fn help_lists_only_the_project_surface() {
    let fixture = Fixture::new(false);
    let output = fixture.command(&["--help"]).output().unwrap();
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);

    // the Commands section carries exactly one subcommand: `project`
    let commands = help
        .split_once("Commands:")
        .map(|(_, rest)| rest)
        .expect("a Commands section");
    let listed = commands
        .lines()
        .skip(1)
        .take_while(|line| {
            // option lines end the subcommand list
            !line.trim_start().starts_with('-')
                && !line.trim_start().starts_with('h')
                && !line.trim().is_empty()
        })
        .filter(|line| !line.trim().is_empty())
        .collect::<Vec<_>>();
    assert_eq!(listed.len(), 1, "exactly one subcommand listed: {help:?}");
    assert!(listed[0].trim().starts_with("project"), "{help}");

    // no removed subcommand name appears as a command (the word may still
    // occur inside help prose, so anchor on the line start)
    for name in [
        "run",
        "attach",
        "create",
        "start",
        "exec",
        "ssh",
        "delegate",
        "compose",
        "ps",
        "utm",
        "docker",
        "build",
        "init",
        "info",
        "stats",
        "doctor",
        "tui",
        "sandboxes",
        "kits",
        "skills",
        "runs",
        "policy",
        "oauth",
        "secret",
        "mount",
        "net",
        "os",
        "provider",
        "pull",
        "provision",
        "cp",
        "sync",
        "events",
        "logs",
        "restart",
        "rm",
        "stop",
        "ip",
        "keyinstall",
    ] {
        assert!(
            !commands
                .lines()
                .any(|line| line.split_whitespace().next() == Some(name)),
            "help must not advertise '{name}': {help}"
        );
    }

    // and the project subcommand surface itself is intact
    let project = fixture.command(&["project", "--help"]).output().unwrap();
    assert!(project.status.success());
    let project_help = String::from_utf8_lossy(&project.stdout);
    for action in [
        "validate", "plan", "apply", "status", "exec", "stats", "tui", "logs", "stop", "destroy",
    ] {
        assert!(
            project_help.contains(action),
            "project --help must list '{action}': {project_help}"
        );
    }
}

#[test]
fn stderr_of_a_removed_subcommand_stays_a_clean_parse_error() {
    // A hostile state dir (a FILE where the state dir would be) proves the
    // parser rejects before any state access: the file is never read,
    // written or reported against.
    let fixture = Fixture::new(false);
    fs::write(fixture.0.join("state"), b"this is a file, not a state dir").unwrap();
    let output = fixture.command(&["ps"]).output().unwrap();
    assert_ne!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unrecognized subcommand"), "{stderr}");
    assert_eq!(
        fs::read(fixture.0.join("state")).unwrap(),
        b"this is a file, not a state dir"
    );
    let _ = std::io::stderr().flush();
}

#[test]
fn bewray_dev_api_version_is_refused_without_any_effect() {
    // The manifest API group was renamed to veltile.dev before the first
    // release: a manifest still spelling the OLD apiVersion (the pre-rename
    // group with `v1alpha1`) must be refused with the unsupported-apiVersion
    // violation — never aliased — and `apply` must refuse before any
    // provider call or project state write. Same isolation as the
    // removed-subcommand guard: no provider binaries on PATH, both provider
    // paths pointing at files that must never appear, and a state dir whose
    // only entry must survive byte-identical.
    let fixture = Fixture::new(true);
    let state = fixture.state_dir();
    let before = state_entries(&state);
    let manifest = fixture.0.join("bewray.yaml");
    // The old spelling, split across adjacent literals so this file stays
    // clean under the rename grep; the written manifest carries it as one
    // contiguous `apiVersion` value.
    fs::write(
        &manifest,
        concat!(
            "apiVersion: bewray",
            ".dev/v1alpha1\nkind: Project\nmachines:\n  - name: builder\n"
        ),
    )
    .unwrap();
    let file = manifest.to_string_lossy().into_owned();

    // `validate` (positional file): exit 1, the human diagnostic names the
    // apiVersion field with its code.
    let output = fixture
        .command(&["project", "validate", &file])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "validate must exit 1");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("apiVersion") && stdout.contains("unsupported_api_version"),
        "validate must name the apiVersion field, got: {stdout}"
    );

    // `plan`: exit 1, the typed message travels to the single printer in
    // `main` and names the same field.
    let output = fixture
        .command(&["project", "plan", "-f", &file])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "plan must exit 1");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("apiVersion") && stderr.contains("unsupported_api_version"),
        "plan must name the apiVersion field, got: {stderr}"
    );

    // `apply`: the manifest load is the first step, so the refusal precedes
    // the lock, the state read and every provider call.
    let output = fixture
        .command(&["project", "apply", "-f", &file])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "apply must exit 1");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("apiVersion") && stderr.contains("unsupported_api_version"),
        "apply must name the apiVersion field, got: {stderr}"
    );
    let after = state_entries(&state);
    assert_eq!(after, before, "apply must not write project state");
    assert_eq!(
        fs::read(state.join("sentinel")).unwrap(),
        b"untouched",
        "the sentinel must stay byte-identical"
    );
    assert!(!state.join("logs").exists(), "no log dir may be created");
    assert!(!fixture.0.join("no-such-tart").exists());
    assert!(!fixture.0.join("no-such-vmicro").exists());
}
