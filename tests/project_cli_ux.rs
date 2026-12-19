//! Golden coverage for stable project CLI output.

#![cfg(unix)]

mod common;

use common::{Env, out_str, setup};
use std::process::{Command, Output};

fn manifest(env: &Env, body: &str) -> String {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let path = env.tmp.join(format!(
        "bewray-{}.yaml",
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&path, body).unwrap();
    path.to_string_lossy().into_owned()
}

fn snapshot(name: &str, output: &Output, root: &std::path::Path) {
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout)
        .replace('\r', "")
        .replace(&root.to_string_lossy().to_string(), "<TMP>");
    let stderr = String::from_utf8_lossy(&output.stderr)
        .replace('\r', "")
        .replace(&root.to_string_lossy().to_string(), "<TMP>");
    let actual = format!("exit: {code}\nstdout:\n{stdout}stderr:\n{stderr}");
    assert!(!actual.contains('\u{1b}'), "ANSI in {name}");
    assert!(actual.ends_with('\n'), "snapshot must end in LF");
    let path = std::path::Path::new("tests/project_cli_ux_snapshots").join(name);
    if std::env::var_os("UPDATE_PROJECT_CLI_GOLDENS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &actual).unwrap();
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(actual, expected, "snapshot {name}");
}

const EMPTY: &str = "apiVersion: bewray.dev/v1alpha1\nkind: Project\nmachines: []\n";
fn one_machine(env: &Env) -> String {
    let bundle = env.tmp.join("image");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    std::fs::write(bundle.join("rootfs.ext4"), b"disk").unwrap();
    let digest = common::canonical_bundle_digest(&bundle);
    format!(
        "apiVersion: bewray.dev/v1alpha1\nkind: Project\nmachines:\n  - name: builder\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"
    )
}

#[test]
fn golden_project_cases_and_exit_codes() {
    // Keep tags short: the 25-hex owner hash extends the socket path toward the
    // 104-byte limit; production path-length changes are a separate decision.
    let env = setup("uxg");
    let valid = manifest(&env, &one_machine(&env));
    let micro = env.micro_shim.to_string_lossy().into_owned();
    let empty = manifest(&env, EMPTY);
    let invalid = manifest(&env, "not: [valid");
    let mut cases: Vec<(&str, Vec<String>)> = vec![
        (
            "plan-invalid.txt",
            vec!["project".into(), "plan".into(), "-f".into(), invalid],
        ),
        (
            "status-empty.txt",
            vec!["project".into(), "status".into(), "-f".into(), empty],
        ),
        (
            "status-missing-project.txt",
            vec![
                "project".into(),
                "status".into(),
                "-f".into(),
                env.tmp.join("missing.yaml").to_string_lossy().into_owned(),
            ],
        ),
        (
            "logs-missing-machine.txt",
            vec![
                "project".into(),
                "logs".into(),
                "-f".into(),
                valid.clone(),
                "ghost".into(),
            ],
        ),
        (
            "stats-refusal.txt",
            vec![
                "project".into(),
                "stats".into(),
                "-f".into(),
                valid.clone(),
                "ghost".into(),
            ],
        ),
    ];
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        cases.push((
            "plan-valid.txt",
            vec!["project".into(), "plan".into(), "-f".into(), valid.clone()],
        ));
    }
    for (name, args) in cases {
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = env.run(&argv, &[("VMCRATE_MICRO_BIN", &micro)]);
        let code = output.status.code();
        if name == "plan-valid.txt" {
            assert_eq!(code, Some(0), "{}", out_str(&output));
        }
        if name == "plan-invalid.txt" {
            assert!(matches!(code, Some(1) | Some(2)));
        }
        snapshot(name, &output, &env.tmp);
    }
    let usage = env.run(&["project", "status", "--unknown-flag"], &[]);
    assert_eq!(usage.status.code(), Some(2));
    snapshot("usage-unknown-flag.txt", &usage, &env.tmp);
}

#[test]
fn apple_only_plan_is_refused_on_other_hosts() {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        return;
    }
    let env = setup("uxu");
    let file = manifest(&env, &one_machine(&env));
    let micro = env.micro_shim.to_string_lossy().into_owned();
    let output = env.run(
        &["project", "plan", "-f", &file],
        &[("VMCRATE_MICRO_BIN", &micro)],
    );
    assert_ne!(output.status.code(), Some(0), "Apple-only plan succeeded");
    assert!(out_str(&output).contains("requires Apple Silicon macOS"));
}

#[test]
fn rich_json_contains_legacy_top_level_fields_and_uses_binding_name() {
    let env = setup("uxr");
    let file = manifest(&env, &one_machine(&env));
    let micro = env.micro_shim.to_string_lossy().into_owned();
    for verb in ["plan", "status"] {
        let legacy = env.run(
            &["project", verb, "-f", &file, "--json"],
            &[("VMCRATE_MICRO_BIN", &micro)],
        );
        let rich = env.run(
            &["project", verb, "-f", &file, "-o", "json"],
            &[("VMCRATE_MICRO_BIN", &micro)],
        );
        assert_eq!(legacy.status.code(), Some(0), "{}", out_str(&legacy));
        assert_eq!(rich.status.code(), Some(0), "{}", out_str(&rich));
        let legacy_json: serde_json::Value = serde_json::from_slice(&legacy.stdout).unwrap();
        let rich_json: serde_json::Value = serde_json::from_slice(&rich.stdout).unwrap();
        // Rich JSON is a new schema generation; its version is independent of legacy v1.
        if verb == "status" {
            assert_eq!(legacy_json.get("version"), Some(&serde_json::json!(1)));
        } else {
            assert!(legacy_json.get("version").is_none());
        }
        assert_eq!(rich_json.get("version"), Some(&serde_json::json!(2)));
        for key in legacy_json.as_object().unwrap().keys() {
            if key == "version" {
                continue;
            }
            assert!(
                rich_json.get(key).is_some(),
                "{verb} rich JSON missing legacy field {key}; legacy={legacy_json}; rich={rich_json}"
            );
        }
        let legacy_machines = legacy_json["machines"].as_array().unwrap();
        let rich_machines = rich_json["machines"].as_array().unwrap();
        for legacy_machine in legacy_machines {
            let machine_id = &legacy_machine["machine_id"];
            let rich_machine = rich_machines
                .iter()
                .find(|machine| machine.get("machine_id") == Some(machine_id))
                .unwrap_or_else(|| panic!("{verb} rich JSON missing machine {machine_id}"));
            for (key, value) in legacy_machine.as_object().unwrap() {
                assert_eq!(
                    rich_machine.get(key),
                    Some(value),
                    "{verb} rich machine data differs for {key}; legacy={legacy_machine}; rich={rich_machine}"
                );
            }
        }
    }
}

#[test]
fn project_help_documents_conflict_and_legacy_empty_status_is_unchanged() {
    let help = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
        .args(["project", "status", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--output") && text.contains("--json") && text.contains("conflicts"));
    let env = setup("uxe");
    let file = manifest(&env, EMPTY);
    let legacy = env.run(&["project", "status", "-f", &file, "--json"], &[]);
    assert_eq!(legacy.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&legacy.stdout).unwrap(),
        serde_json::json!({"version":1,"machines":[]})
    );
    let conflict = env.run(&["project", "status", "--json", "-o", "human"], &[]);
    assert_eq!(conflict.status.code(), Some(2));
    assert!(conflict.stdout.is_empty());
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
    common::assert_success(&human, "explicit human plan");
    assert!(human.stderr.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&human.stdout),
        "MACHINE\tACTION\nalpha\tcreate\nzeta\tcreate\n"
    );

    let json = plan(&["-o", "json"]);
    common::assert_success(&json, "explicit JSON plan");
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
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
    assert!(env.micro_calls_log().is_empty());
    assert!(env.calls_log().is_empty());
    assert!(!env.state_dir().join("p").exists());
}
