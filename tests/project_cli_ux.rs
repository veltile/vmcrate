//! Golden coverage for the project CLI contract: one `-o human|json` switch,
//! one versioned JSON document per command, typed exit codes, and output
//! that survives a closed reader.

#![cfg(unix)]

mod common;

use common::{Env, assert_success, out_str, setup};
use std::fs;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use std::process::Stdio;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

fn manifest(env: &Env, body: &str) -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let path = env.tmp.join(format!(
        "veltile-{}.yaml",
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&path, body).unwrap();
    path.to_string_lossy().into_owned()
}

fn snapshot(name: &str, output: &Output, root: &std::path::Path) {
    // What a golden must not depend on: the fixture's file name, the wall
    // clock of an observation, and the content hash of the manifest.
    fn normalize(mut text: String) -> String {
        while let Some(start) = text.find("veltile-") {
            let Some(offset) = text[start..].find(".yaml") else {
                break;
            };
            let end = start + offset + ".yaml".len();
            text.replace_range(start..end, "<MANIFEST>");
        }
        text = text.replace("\"fingerprint\": \"sha256:", "\"fingerprint\": \"");
        let mut rest = text.as_str();
        let mut out = String::new();
        while let Some(at) = rest.find("20") {
            let tail = &rest[at..];
            let is_time = tail.len() > 10 && tail.as_bytes()[4] == b'-';
            let end = if is_time {
                tail.find('Z').map_or(rest.len(), |offset| at + offset + 1)
            } else {
                at + 2
            };
            out.push_str(&rest[..at]);
            out.push_str(if is_time { "<TIMESTAMP>" } else { "20" });
            rest = &rest[end..];
        }
        out.push_str(rest);
        out
    }
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout)
        .replace('\r', "")
        .replace(&root.to_string_lossy().to_string(), "<TMP>");
    let stderr = String::from_utf8_lossy(&output.stderr)
        .replace('\r', "")
        .replace(&root.to_string_lossy().to_string(), "<TMP>");
    let stdout = normalize(stdout);
    let stderr = normalize(stderr);
    let actual = format!("exit: {code}\nstdout:\n{stdout}stderr:\n{stderr}");
    assert!(!actual.contains('\u{1b}'), "ANSI in {name}");
    assert!(actual.ends_with('\n'), "snapshot must end in LF");
    let path = std::path::Path::new("tests/project_cli_ux_snapshots").join(name);
    if std::env::var_os("UPDATE_PROJECT_CLI_GOLDENS").is_some() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &actual).unwrap();
    }
    let expected = fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(actual, expected, "snapshot {name}");
}

const EMPTY: &str = "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines: []\n";
fn one_machine(env: &Env) -> String {
    let bundle = env.tmp.join("image");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"disk").unwrap();
    let digest = common::canonical_bundle_digest(&bundle);
    format!(
        "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: builder\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"
    )
}

/// Run vmcrate in the test environment with a stdout nobody reads: the read
/// end of the pipe is closed before the process starts, so every write
/// fails with EPIPE.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn run_with_closed_stdout(env: &Env, args: &[&str], vars: &[(&str, &str)]) -> Output {
    use std::os::fd::FromRawFd as _;
    let mut fds = [0; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    assert_eq!(unsafe { libc::close(fds[0]) }, 0);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vmcrate"));
    cmd.args(args)
        .env("HOME", env.tmp.join("home"))
        .env("XDG_CONFIG_HOME", env.tmp.join("home/.config"))
        .env("VMCRATE_STATE_DIR", env.state_dir())
        .env("VMCRATE_BACKEND", "tart")
        .env("VMCRATE_LOCALE", "en")
        .env("VMCRATE_TART_BIN", &env.shim)
        .env("VMCRATE_FAKE_DIR", env.tmp.join("fake"));
    for (key, value) in vars {
        cmd.env(key, value);
    }
    // SAFETY: the write end is a fresh pipe descriptor owned from here on.
    cmd.stdout(unsafe { Stdio::from_raw_fd(fds[1]) });
    cmd.output().expect("vmcrate invocation")
}

/// The golden cases: each names its snapshot file and the exact argv. The
/// manifest paths differ per fixture, so they are threaded in.
#[allow(clippy::too_many_lines)] // Structural debt (r11-s4d inventory): the golden-case argv data table
fn golden_cases(
    valid: &str,
    empty: &str,
    missing: &str,
    invalid: &str,
    violations: &str,
) -> Vec<(&'static str, Vec<String>)> {
    let mut cases: Vec<(&str, Vec<String>)> = vec![
        (
            "plan-invalid.txt",
            vec![
                "project".into(),
                "plan".into(),
                "-f".into(),
                invalid.to_owned(),
            ],
        ),
        (
            "plan-invalid-json.txt",
            vec![
                "project".into(),
                "plan".into(),
                "-f".into(),
                invalid.to_owned(),
                "-o".into(),
                "json".into(),
            ],
        ),
        (
            "status-empty.txt",
            vec![
                "project".into(),
                "status".into(),
                "-f".into(),
                empty.to_owned(),
            ],
        ),
        (
            "status-empty-json.txt",
            vec![
                "project".into(),
                "status".into(),
                "-f".into(),
                empty.to_owned(),
                "-o".into(),
                "json".into(),
            ],
        ),
        (
            "status-missing-project.txt",
            vec![
                "project".into(),
                "status".into(),
                "-f".into(),
                missing.to_owned(),
            ],
        ),
        (
            "validate-violations-json.txt",
            vec![
                "project".into(),
                "validate".into(),
                violations.to_owned(),
                "-o".into(),
                "json".into(),
            ],
        ),
        (
            "logs-missing-machine.txt",
            vec![
                "project".into(),
                "logs".into(),
                "-f".into(),
                valid.to_owned(),
                "ghost".into(),
            ],
        ),
        (
            "stats-refusal.txt",
            vec![
                "project".into(),
                "stats".into(),
                "-f".into(),
                valid.to_owned(),
                "ghost".into(),
            ],
        ),
    ];
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        for (name, format) in [
            ("plan-valid.txt", None),
            ("plan-valid-json.txt", Some("json")),
        ] {
            let mut args = vec![
                "project".into(),
                "plan".into(),
                "-f".into(),
                valid.to_owned(),
            ];
            if let Some(format) = format {
                args.extend(["-o".into(), format.into()]);
            }
            cases.push((name, args));
        }
    }
    cases
}

#[test]
fn golden_project_cases_and_exit_codes() {
    // Keep tags short: the 25-hex owner hash extends the socket path toward the
    // 104-byte limit; production path-length changes are a separate decision.
    let env = setup("uxg");
    let valid = manifest(&env, &one_machine(&env));
    let micro = env.micro_shim.to_string_lossy().into_owned();
    let empty = manifest(&env, EMPTY);
    let missing = env.tmp.join("missing.yaml").to_string_lossy().into_owned();
    let invalid = manifest(&env, "not: [valid");
    let violations = manifest(
        &env,
        "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: terminals\n",
    );
    let cases = golden_cases(&valid, &empty, &missing, &invalid, &violations);
    for (name, args) in cases {
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = env.run(&argv, &[("VMCRATE_MICRO_BIN", &micro)]);
        let code = output.status.code();
        if name.starts_with("plan-valid") || name.starts_with("status-empty") {
            assert_eq!(code, Some(0), "{}", out_str(&output));
        }
        // An unreadable spec is an invalid spec, in every output mode.
        if name.starts_with("plan-invalid") || name.starts_with("validate-") {
            assert_eq!(code, Some(1), "{}", out_str(&output));
        }
        snapshot(name, &output, &env.tmp);
    }
    let usage = env.run(&["project", "status", "--unknown-flag"], &[]);
    assert_eq!(usage.status.code(), Some(2));
    snapshot("usage-unknown-flag.txt", &usage, &env.tmp);
}

/// A tuple that is not a claimed profile is refused before any provider is
/// contacted, with the typed `unsupported` status and its document in JSON.
#[test]
fn unsupported_profile_is_exit_3_without_a_provider_call() {
    let env = setup("uxu");
    let bundle = env.tmp.join("image");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"disk").unwrap();
    let digest = common::canonical_bundle_digest(&bundle);
    let micro = env.micro_shim.to_string_lossy().into_owned();
    let apple = cfg!(all(target_os = "macos", target_arch = "aarch64"));
    for (mode, driver, tail, refused) in [
        // An explicit target outside the claimed set, on any host.
        (
            "micro",
            "micro",
            "    target: {os: windows, arch: arm64}\n",
            true,
        ),
        (
            "micro",
            "micro",
            "    target: {os: linux, arch: x86_64}\n",
            true,
        ),
        // The Tart profile exists on macOS/arm64 only.
        ("full", "tart", "", !apple),
    ] {
        let file = manifest(
            &env,
            &format!(
                "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: builder\n    mode: {mode}\n    driver: {driver}\n    image: ./image\n    imageDigest: {digest}\n{tail}"
            ),
        );
        if !refused {
            continue;
        }
        for format in [None, Some("json")] {
            let mut args = vec!["project", "plan", "-f", &file];
            args.extend(format.into_iter().flat_map(|f| ["-o", f]));
            let output = env.run(&args, &[("VMCRATE_MICRO_BIN", &micro)]);
            assert_eq!(output.status.code(), Some(3), "{}", out_str(&output));
            if format.is_some() {
                let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(document["schema"], "veltile.dev/error/v1");
                assert_eq!(document["error"]["kind"], "unsupported");
                assert_eq!(document["error"]["exit_code"], 3);
            } else {
                assert!(output.stdout.is_empty(), "{}", out_str(&output));
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("unsupported target"),
                    "{}",
                    out_str(&output)
                );
            }
        }
        assert!(env.micro_calls_log().is_empty(), "provider was contacted");
        assert!(env.calls_log().is_empty(), "provider was contacted");
        assert!(!env.state_dir().join("p").exists(), "state was written");
    }
}

/// There is one JSON surface: `-o json` prints one versioned document, the
/// legacy `--json` switches are gone, and a document names a machine without
/// any host path or debug rendering.
#[test]
fn json_documents_are_versioned_and_legacy_json_is_gone() {
    let env = setup("uxr");
    let file = manifest(&env, &one_machine(&env));
    let micro = env.micro_shim.to_string_lossy().into_owned();
    for verb in ["plan", "status", "validate"] {
        let legacy = env.run(&["project", verb, "-f", &file, "--json"], &[]);
        assert_eq!(
            legacy.status.code(),
            Some(2),
            "{verb}: {}",
            out_str(&legacy)
        );
        assert!(legacy.stdout.is_empty(), "{verb}: {}", out_str(&legacy));
    }
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        return;
    }
    let plan = env.run(
        &["project", "plan", "-f", &file, "-o", "json"],
        &[("VMCRATE_MICRO_BIN", &micro)],
    );
    assert_success(&plan, "JSON plan");
    let plan: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(plan["schema"], "veltile.dev/plan/v1");
    assert_eq!(plan["static"], true);
    assert_eq!(
        plan["project"].as_str().unwrap(),
        std::path::Path::new(&file)
            .file_name()
            .unwrap()
            .to_string_lossy()
    );
    assert_eq!(plan["machines"][0]["machine_id"], "builder");
    assert_eq!(plan["machines"][0]["action"], "create");
    assert_eq!(plan["machines"][0]["runtime_evidence"], false);
    let text = plan.to_string();
    assert!(
        !text.contains(&env.tmp.to_string_lossy().to_string()),
        "{text}"
    );
}

#[test]
fn project_help_documents_the_output_switch() {
    let help = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
        .args(["project", "status", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--output") && text.contains("json"));
    assert!(!text.contains("--json"), "{text}");
    let env = setup("uxe");
    let file = manifest(&env, EMPTY);
    let status = env.run(&["project", "status", "-f", &file], &[]);
    assert_eq!(status.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&status.stdout),
        "no machines applied\n"
    );
}

/// A closed reader is the reader's decision: a read-only command ends
/// quietly instead of panicking inside `println!`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn broken_pipe_is_not_a_failure_for_a_read_only_command() {
    let env = setup("uxb");
    let file = manifest(&env, &one_machine(&env));
    let micro = env.micro_shim.to_string_lossy().into_owned();
    for args in [
        vec!["project", "plan", "-f", &file],
        vec!["project", "plan", "-f", &file, "-o", "json"],
    ] {
        let output = run_with_closed_stdout(&env, &args, &[("VMCRATE_MICRO_BIN", &micro)]);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
        assert!(
            output.stderr.is_empty(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// A mutating command is never interrupted by a closed reader: the effect
/// finishes and the outcome is reported on stderr instead of being lost.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn closed_reader_does_not_interrupt_apply_and_reports_on_stderr() {
    let env = setup("uxm");
    let file = manifest(&env, &one_machine(&env));
    let micro = env.micro_shim.to_string_lossy().into_owned();
    let output = run_with_closed_stdout(
        &env,
        &["project", "apply", "-f", &file],
        &[("VMCRATE_MICRO_BIN", &micro)],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("apply: 1 machine(s) completed"), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
    let status = env.run(
        &["project", "status", "-f", &file],
        &[("VMCRATE_MICRO_BIN", &micro)],
    );
    assert_success(&status, "the machine was applied");
    assert!(out_str(&status).contains("builder\trunning\tready"));
}

/// `project exec` separates the guest status from a management failure: an
/// unknown machine is `200` by default and a typed document with `-o json`.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn exec_management_failure_is_200_or_a_typed_document() {
    let env = setup("uxx");
    let file = manifest(&env, &one_machine(&env));
    let micro = env.micro_shim.to_string_lossy().into_owned();
    let plain = env.run(
        &[
            "project",
            "exec",
            "-f",
            &file,
            "ghost",
            "--",
            "/usr/bin/true",
        ],
        &[("VMCRATE_MICRO_BIN", &micro)],
    );
    assert_eq!(plain.status.code(), Some(200), "{}", out_str(&plain));
    assert!(
        String::from_utf8_lossy(&plain.stderr).contains("ghost: machine is not admitted"),
        "{}",
        out_str(&plain)
    );
    let json = env.run(
        &[
            "project",
            "exec",
            "-f",
            &file,
            "ghost",
            "-o",
            "json",
            "--",
            "/usr/bin/true",
        ],
        &[("VMCRATE_MICRO_BIN", &micro)],
    );
    assert_eq!(json.status.code(), Some(1), "{}", out_str(&json));
    let document: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(document["schema"], "veltile.dev/error/v1");
    assert_eq!(document["error"]["kind"], "invalid");
    assert_eq!(document["error"]["exit_code"], 1);
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn explicit_human_plan_shows_ordered_proposed_actions_without_writes() {
    let env = setup("uxp");
    let config = one_machine(&env);
    let (header, row) = config.split_once("machines:\n").unwrap();
    let body = format!(
        "{header}machines:\n{}{}",
        row.replace("builder", "zeta"),
        row.replace("builder", "alpha"),
    );
    let path = manifest(&env, &body);
    let vars = [("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap())];
    let plan = |format: &[&str]| {
        let mut args = vec!["project", "plan", "-f", &path];
        args.extend_from_slice(format);
        env.run(&args, &vars)
    };

    let human = plan(&["--output", "human"]);
    assert_success(&human, "explicit human plan");
    assert_eq!(human.stderr, [] as [u8; 0]);
    assert_eq!(
        String::from_utf8_lossy(&human.stdout),
        "MACHINE\tACTION\nalpha\tcreate\nzeta\tcreate\n"
    );

    // The default is the same without the header, for `read`.
    let rows = plan(&[]);
    assert_success(&rows, "default plan");
    assert!(rows.stderr.is_empty(), "{}", out_str(&rows));
    assert_eq!(
        String::from_utf8_lossy(&rows.stdout),
        "alpha\tcreate\nzeta\tcreate\n"
    );

    let json = plan(&["-o", "json"]);
    assert_success(&json, "explicit JSON plan");
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let actions = json["machines"].as_array().unwrap();
    assert_eq!(actions.len(), 2);
    assert_eq!(actions[0]["machine_id"], "alpha");
    assert_eq!(actions[1]["machine_id"], "zeta");
    assert!(actions.iter().all(|action| action["action"] == "create"));
    assert!(!env.state_dir().join("p").exists());
}

#[test]
fn invalid_explicit_human_plan_does_not_print_actions_or_touch_state() {
    let env = setup("uxi");
    let path = manifest(&env, "not: [valid");
    let vars = [("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap())];
    let output = env.run(&["project", "plan", "-f", &path, "-o", "human"], &vars);
    assert!(!output.status.success());
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert_ne!(output.stderr, [] as [u8; 0]);
    assert_eq!(env.micro_calls_log(), "");
    assert_eq!(env.calls_log(), "");
    assert!(!env.state_dir().join("p").exists());
}

/// A project with one admitted micro machine, whose registry the test
/// writes directly: `project logs` reads only the registry and the log
/// file, so no provider step is needed to place the machine.
fn logs_fixture(tag: &str, machine: &str) -> (Env, String, std::path::PathBuf) {
    use sha2::Digest as _;
    let env = setup(tag);
    let bundle = env.tmp.join("image");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"disk").unwrap();
    let digest = common::canonical_bundle_digest(&bundle);
    let manifest = env.tmp.join(format!("{tag}.yaml"));
    fs::write(
        &manifest,
        format!(
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: {machine}\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"
        ),
    )
    .unwrap();
    let owner = format!(
        "p{:x}",
        sha2::Sha256::digest(
            manifest
                .canonicalize()
                .unwrap()
                .as_os_str()
                .as_encoded_bytes()
        )
    );
    let scope = env.state_dir().join("p").join(&owner[..25]);
    fs::create_dir_all(&scope).unwrap();
    let state = serde_json::json!({"owner": owner, "machines": {machine: {
        "phase": "ready",
        "generation": "abababababababababababababababab",
        "attempt_id": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        "desired": {"image": "fixture", "digest": "fixture", "cpu": 1, "memory": 384, "exec": false}
    }}});
    fs::write(scope.join("project.json"), state.to_string()).unwrap();
    (env, manifest.to_string_lossy().into_owned(), scope)
}

/// A source that has not logged yet is legitimate: exit 0 with the explicit
/// marker, never a silent empty `[provider]` section.
#[test]
fn logs_marks_a_missing_provider_log_instead_of_silent_emptiness() {
    let (env, file, _scope) = logs_fixture("ulg1", "probe");
    let output = env.run(&["project", "logs", "-f", &file, "probe"], &[]);
    assert_success(&output, "a missing log is exit 0");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[provider]"), "{stdout}");
    assert!(stdout.contains("(no provider log yet)"), "{stdout}");
    assert!(stdout.contains("[boot] unavailable"), "{stdout}");
}

/// Any read failure other than `NotFound` is a typed `uncertain` refusal:
/// a directory named `probe.log` cannot be read, so the command exits 6
/// with the typed message instead of an empty successful log.
#[test]
fn logs_refuses_an_unreadable_provider_log_instead_of_exit_0() {
    let (env, file, scope) = logs_fixture("ulg2", "probe");
    fs::create_dir_all(scope.join("logs").join("probe.log")).unwrap();
    let output = env.run(&["project", "logs", "-f", &file, "probe"], &[]);
    assert_eq!(output.status.code(), Some(6), "{}", out_str(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot read the provider log for 'probe'"),
        "{stderr}"
    );
    assert!(output.stdout.is_empty(), "{}", out_str(&output));
}

/// A readable tail renders exactly as before: `[provider]`, the redacted
/// content, and no missing-source marker.
#[test]
fn logs_prints_a_normal_tail_unchanged() {
    let (env, file, scope) = logs_fixture("ulg3", "probe");
    let log_dir = scope.join("logs");
    fs::create_dir_all(&log_dir).unwrap();
    fs::write(
        log_dir.join("probe.log"),
        "provider boot line\nsecond line\n",
    )
    .unwrap();
    let output = env.run(&["project", "logs", "-f", &file, "probe"], &[]);
    assert_success(&output, "a normal tail");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("[provider]\nprovider boot line\nsecond line\n"),
        "{stdout}"
    );
    assert!(!stdout.contains("(no provider log yet)"), "{stdout}");
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct MacJournalFixture {
    env: Env,
    file: String,
    registry_path: std::path::PathBuf,
    registry: Vec<u8>,
    digest: String,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn mac_journal_fixture() -> MacJournalFixture {
    use sha2::{Digest as _, Sha256};
    use std::os::unix::fs::PermissionsExt as _;
    let (env, file, scope) = logs_fixture("ulgmac", "probe");
    let registry_path = scope.join("project.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&registry_path).unwrap()).unwrap();
    let owner = state["owner"].as_str().unwrap().to_owned();
    let generation = state["machines"]["probe"]["generation"]
        .as_str()
        .unwrap()
        .to_owned();
    let attempt = state["machines"]["probe"]["attempt_id"]
        .as_str()
        .unwrap()
        .to_owned();
    state["machines"]["probe"]["disk_id"] = "bound-disk".into();
    let registry = serde_json::to_vec(&state).unwrap();
    fs::write(&registry_path, &registry).unwrap();
    fs::write(
        scope.join("probe.conf"),
        "BACKEND=micro
",
    )
    .unwrap();
    fs::create_dir_all(scope.join("logs")).unwrap();
    fs::write(
        scope.join("logs/probe.log"),
        "provider boot line
",
    )
    .unwrap();
    let script = mac_journal_fixture_shim(&owner, &generation, &attempt);
    fs::write(&env.micro_shim, &script).unwrap();
    fs::set_permissions(&env.micro_shim, fs::Permissions::from_mode(0o700)).unwrap();
    let digest = format!("sha256:{:x}", Sha256::digest(script.as_bytes()));
    MacJournalFixture {
        env,
        file,
        registry_path,
        registry,
        digest,
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn mac_journal_fixture_shim(owner: &str, generation: &str, attempt: &str) -> String {
    let status = serde_json::json!({"schema_version":2,"name":"probe","state":"running","pid":4242,"image":null,"generation":generation,"attempt_id":attempt,"owner_run_id":owner,"agent":{"peer":"v2","exec2":true,"flush":true}});
    let page = serde_json::json!({"schema_version":1,"name":"probe","owner_run_id":owner,"generation":generation,"attempt_id":attempt,"source":"live_agent","oldest":0,"next":2,"events":[{"sequence":0,"millis":1,"kind":"agent_initialized"},{"sequence":1,"millis":2,"kind":"exec_replied"}]});
    let mut foreign = page.clone();
    foreign["owner_run_id"] = "foreign".into();
    format!(
        r#"#!/bin/sh
printf '%s
' "$*" >> "$VMCRATE_FAKE_DIR/guest-journal.calls"
case "$1" in
 status) [ "$*" = 'status --name probe --read-only' ] || exit 2
 printf '%s
' '{status}' ;;
 guest-logs) [ "$*" = 'guest-logs --name probe --owner {owner} --generation {generation} --attempt {attempt} --cursor 0' ] || exit 2
 case "$JOURNAL_CASE" in
 unsupported) exit 131 ;;
 foreign) printf '%s
' '{foreign}' ;;
 *) printf '%s
' '{page}' ;;
 esac ;;
 *) exit 2 ;;
esac
"#
    )
}

/// The native VZ route uses the pinned engine and exact full scope/attempt.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn logs_mac_bound_guest_journal_is_scoped_and_refuses_foreign_reply() {
    let MacJournalFixture {
        env,
        file,
        registry_path,
        registry,
        digest,
    } = mac_journal_fixture();
    let invoke = |case| {
        env.run(
            &["project", "logs", "-f", &file, "probe"],
            &[
                ("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap()),
                ("VMCRATE_MICRO_SHA256", &digest),
                ("JOURNAL_CASE", case),
            ],
        )
    };
    let positive = invoke("good");
    assert_success(&positive, "exact Mac journal");
    let rendered = out_str(&positive);
    assert!(rendered.contains("provider boot line"));
    assert!(rendered.contains("[agent]"));
    assert!(rendered.contains("1 +2ms exec_replied"));
    let unsupported = invoke("unsupported");
    assert_success(&unsupported, "explicit old agent unsupported");
    let rendered = out_str(&unsupported);
    assert!(rendered.contains("provider boot line"));
    assert!(rendered.contains("[agent] unavailable"));
    let denied = invoke("foreign");
    assert_eq!(denied.status.code(), Some(6), "{}", out_str(&denied));
    assert_eq!(denied.stdout, [] as [u8; 0]);
    assert_eq!(fs::read(&registry_path).unwrap(), registry);
    let calls = fs::read_to_string(env.tmp.join("fake/guest-journal.calls")).unwrap();
    assert_eq!(
        calls
            .lines()
            .filter(|line| line.starts_with("guest-logs "))
            .count(),
        3
    );
    assert!(
        calls.lines().all(
            |line| line.starts_with("guest-logs ") || line == "status --name probe --read-only"
        )
    );
}
