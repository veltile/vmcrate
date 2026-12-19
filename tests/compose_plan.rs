//! Lifecycle preview uses local inventory shims only; no real VM or guest.
#![cfg(unix)]
mod common;

use common::{Env, assert_fail, assert_success, setup};
use serde_json::Value;
use std::fs;

fn plan(env: &Env, manifest: &str) -> Value {
    let file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(&file, manifest).unwrap();
    let out = env.run(
        &["compose", "-f", file.to_str().unwrap(), "plan", "--json"],
        &[("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap())],
    );
    assert_success(&out, "compose plan --json");
    assert!(env.calls_log().lines().all(|l| l == "list"));
    assert!(env.micro_calls_log().is_empty());
    assert!(!env.tmp.join("fake/ssh.log").exists());
    assert!(!env.tmp.join("fake/expect.script").exists());
    assert!(!env.tmp.join("home/.ssh").exists());
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn preview_orders_default_services_without_initializing_state() {
    let env = setup("plan-new");
    fs::remove_dir(env.state_dir()).unwrap();
    let image = env.tmp.join("bundle");
    fs::create_dir(&image).unwrap();
    for file in ["vmlinux", "rootfs.ext4"] {
        fs::write(image.join(file), b"fixture").unwrap();
    }
    fs::write(env.tmp.join(".env"), "PREFIX=demo-\n").unwrap();
    let manifest = format!(
        "settings:\n  prefix: ${{PREFIX}}\nvm:\n  - name: worker\n    backend: micro\n    image: {}\n    depends_on: [db]\n  - name: db\n    image: registry/image:latest\n  - name: debug\n    profiles: [extra]\n",
        image.display()
    );
    let result = plan(&env, &manifest);
    assert_eq!(result["schema_version"], 1);
    assert_eq!(result["blocked"], false);
    let rows = result["services"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["name"], "demo-db");
    assert_eq!(rows[0]["level"], 1);
    assert_eq!(rows[0]["action"], "create");
    assert_eq!(rows[0]["readiness"], "ip");
    assert_eq!(rows[1]["name"], "demo-worker");
    assert_eq!(rows[1]["level"], 2);
    assert_eq!(rows[1]["backend"], "micro");
    assert_eq!(rows[1]["mode"], "micro");
    assert_eq!(rows[1]["os"], "linux");
    assert_eq!(rows[1]["readiness"], "guest_agent");
    assert_eq!(rows[1]["action"], "create");
    assert!(!env.state_dir().exists());
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn only_checked_status_and_matching_metadata_can_recommend_reuse() {
    let env = setup("plan-existing");
    let names = [
        "stopped", "running", "foreign", "owned", "changed", "unknown",
    ];
    let mut inventory = String::new();
    let mut manifest = String::from("settings:\n  prefix: p-\nvm:\n");
    let conf = "CREATED=2026-01-01 00:00:00\nBACKEND=tart\nMODE=full\nOS=linux\nBASE_IMAGE=base\nCPU=2\nMEMORY_MB=4096\nDISK_GB=60\nSSH_PASSWORD=never-print-this\n";
    for name in names.into_iter().chain(["orphan", "dependent"]) {
        manifest.push_str(&format!(
            "  - name: {name}\n    os: linux\n    image: base\n    cpu: 2\n    memory_mb: 4096\n    disk_gb: 60\n"
        ));
        if name == "dependent" {
            manifest.push_str("    depends_on: [foreign]\n");
            continue;
        }
        if name != "orphan" {
            inventory.push_str(&format!("p-{name}\n"));
        }
        if name == "foreign" {
            continue;
        }
        let record = match name {
            "owned" => format!("{conf}RUN_ID=sandbox-id\n"),
            "changed" => conf.replace("CPU=2", "CPU=3"),
            _ => conf.to_owned(),
        };
        fs::write(env.state_dir().join(format!("p-{name}.conf")), record).unwrap();
        fs::write(env.state_dir().join(format!("p-{name}.mounts")), "").unwrap();
    }
    fs::write(env.tmp.join("fake/names"), inventory).unwrap();
    fs::write(env.tmp.join("fake/state.p-running"), "running").unwrap();
    fs::write(env.tmp.join("fake/state.p-unknown"), "unresponsive").unwrap();
    let result = plan(&env, &manifest);
    assert!(!result.to_string().contains("never-print-this"));
    assert_eq!(result["blocked"], true);
    let rows = result["services"].as_array().unwrap();
    assert_eq!(rows[0]["action"], "start");
    assert_eq!(rows[1]["action"], "noop");
    assert_eq!(rows.len(), 8);
    assert!(rows[2..].iter().all(|r| r["action"] == "blocked"));
    assert_eq!(rows[7]["reason"], "dependency_blocked_or_excluded");
    assert_eq!(fs::read_dir(env.state_dir()).unwrap().count(), 12);
    assert_eq!(
        fs::read_to_string(env.state_dir().join("p-running.conf")).unwrap(),
        conf
    );
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn preview_never_invokes_writing_micro_status_or_guesses_on_provider_failure() {
    let env = setup("plan-unknown");
    let dir = env.state_dir().join("micro/p-worker");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("instance.conf"), "IMAGE=base\n").unwrap();
    fs::remove_file(&env.shim).unwrap();
    let result = plan(
        &env,
        "settings:\n  prefix: p-\nvm:\n  - name: worker\n    backend: micro\n  - name: db\n",
    );
    assert_eq!(result["services"][0]["action"], "blocked");
    assert_eq!(result["services"][1]["action"], "blocked");
    assert_eq!(
        result["services"][1]["reason"],
        "read_only_status_unavailable"
    );
    assert!(!env.state_dir().join("micro/vmicro.log").exists());
    assert_eq!(fs::read_dir(env.state_dir()).unwrap().count(), 1);
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn unsupported_micro_inputs_fail_closed_without_creating_state() {
    let env = setup("plan-invalid-micro");
    fs::remove_dir(env.state_dir()).unwrap();
    let image = env.tmp.join("base.img");
    fs::write(&image, b"not a bundle").unwrap();
    let manifest = format!(
        "vm:\n  - name: worker\n    backend: micro\n    image: {}\n  - name: builder\n    backend: micro\n    build: missing.yaml\n",
        image.display()
    );
    let result = plan(&env, &manifest);
    assert_eq!(result["blocked"], true);
    assert_eq!(
        result["services"][0]["reason"],
        "local_micro_image_or_host_unavailable"
    );
    assert_eq!(result["services"][1]["reason"], "preflight_failed");
    assert!(!env.state_dir().exists());
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn preview_rejects_colliding_names_before_any_probe() {
    let env = setup("plan-collision");
    let path = env.tmp.join("compose.yaml");
    fs::write(
        &path,
        "settings:\n  prefix: p-\nvm:\n  - name: app\n  - name: p-app\n",
    )
    .unwrap();
    let out = env.run(&["compose", "-f", path.to_str().unwrap(), "plan"], &[]);
    assert_fail(&out, "duplicate resolved names");
    assert!(env.calls_log().is_empty());
    assert_eq!(fs::read_dir(env.state_dir()).unwrap().count(), 0);
}

fn snapshot(env: &Env) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    walkdir::WalkDir::new(env.state_dir())
        .into_iter()
        .map(|e| {
            let p = e.unwrap().into_path();
            let bytes = if p.is_dir() {
                vec![]
            } else {
                fs::read(&p).unwrap()
            };
            (p, bytes)
        })
        .collect()
}

fn check_micro(case: &str, expected: &str, should_probe: bool) {
    use serde_json::json;
    use sha2::{Digest, Sha256};
    let env = setup("micro-plan");
    let dir = env.state_dir().join("micro/p-worker");
    fs::create_dir_all(&dir).unwrap();
    let image = env.tmp.join("bundle");
    fs::create_dir(&image).unwrap();
    for file in ["vmlinux", "rootfs.ext4"] {
        fs::write(image.join(file), b"fixture").unwrap();
    }
    let file = env.tmp.join("compose.yaml");
    fs::write(&file, format!(
        "settings:\n  prefix: p-\nvm:\n  - name: worker\n    backend: micro\n    image: {}\n    cpu: 2\n    memory_mb: 4096\n    disk_gb: 60\n",
        image.display()
    )).unwrap();
    fs::write(env.state_dir().join("p-worker.conf"), format!(
        "CREATED=2026-01-01 00:00:00\nBACKEND=micro\nMODE=micro\nOS=linux\nBASE_IMAGE={}\nCPU=2\nMEMORY_MB=4096\nDISK_GB=60\n",
        image.display()
    )).unwrap();
    fs::write(env.state_dir().join("p-worker.mounts"), "").unwrap();
    let marker = format!(
        "BINARY={}\nCPU=2\nMEMORY_MB=4096\nIMAGE={}\n",
        env.micro_shim.display(),
        image.display()
    );
    let marker = match case {
        "wrong_cpu" => marker.replace("CPU=2", "CPU=3"),
        "delegated" => format!("{marker}OWNER_RUN_ID=foreign\n"),
        _ => marker,
    };
    fs::write(dir.join("instance.conf"), marker).unwrap();
    let boot = dir.join("overlay.img");
    let mut record =
        json!({"pid":4242,"image":boot,"created_unix":1,"socket_path":dir.join("rpc.sock")});
    let mut response =
        json!({"schema_version":2,"name":"p-worker","pid":4242,"image":boot,"state":"stopped"});
    let mut code = 0;
    match case {
        "absent" | "bad_absence" => {
            response = json!({"schema_version":2,"name":"p-worker","pid":null,"image":null,"state":"absent"});
            if case == "absent" {
                code = 129;
            }
        }
        "legacy" => {
            response["schema_version"] = json!(1);
        }
        "unsupported" => {
            code = 2;
        }
        "wrong_pid" => {
            response["pid"] = json!(9876);
        }
        "wrong_name" => {
            response["name"] = json!("another");
        }
        "foreign_socket" => {
            record["socket_path"] = json!(env.tmp.join("not-ours"));
        }
        "running" | "agent_unreachable" | "process_unknown" | "unknown" => {
            response["state"] = json!(case);
        }
        _ => {}
    }
    if !matches!(case, "absent" | "bad_absence" | "wrong_cpu" | "delegated") {
        fs::write(dir.join("instance.json"), record.to_string()).unwrap();
    }
    if case == "linked_marker" || case == "linked_record" {
        let file = if case == "linked_marker" {
            "instance.conf"
        } else {
            "instance.json"
        };
        fs::hard_link(dir.join(file), env.tmp.join("linked-metadata")).unwrap();
    }
    fs::write(
        env.tmp.join("fake/response"),
        if case == "corrupt" {
            "{".to_owned()
        } else {
            response.to_string()
        },
    )
    .unwrap();
    let script = r#"#!/bin/bash
printf '%s\n' "$*" >> "$VMCRATE_FAKE_DIR/vmicro-calls.log"
[ "$*" = "status --name p-worker --read-only" ] || { echo bad >> "$VMICRO_STATE_DIR/vmicro.log"; exit 1; }
[ "$FAKE_CASE" != "timeout" ] || sleep 15
cat "$VMCRATE_FAKE_DIR/response"
exit "$FAKE_CODE"
"#;
    fs::write(&env.micro_shim, script).unwrap();
    let digest = if case == "wrong_digest" {
        "00".repeat(32)
    } else {
        format!("{:x}", Sha256::digest(script.as_bytes()))
    };
    let before = snapshot(&env);
    let started = std::time::Instant::now();
    let run = || {
        env.run(
            &["compose", "-f", file.to_str().unwrap(), "plan", "--json"],
            &[
                ("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap()),
                ("VMCRATE_MICRO_SHA256", &digest),
                ("VMCRATE_BACKEND_QUERY_TIMEOUT_SECONDS", "1"),
                ("FAKE_CASE", case),
                ("FAKE_CODE", &code.to_string()),
            ],
        )
    };
    let out = run();
    assert!(started.elapsed().as_secs() < 8, "unbounded probe: {case}");
    assert_success(&out, case);
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        result["services"][0]["action"], expected,
        "{case}: {result}"
    );
    assert_eq!(snapshot(&env), before, "vmcrate state changed: {case}");
    assert_eq!(
        env.micro_calls_log(),
        if should_probe {
            "status --name p-worker --read-only\n"
        } else {
            ""
        },
        "{case}"
    );
    if case == "running" {
        // A replacement process can have the same name, PID and state.
        record["created_unix"] = json!(2);
        fs::write(dir.join("instance.json"), record.to_string()).unwrap();
        let before = snapshot(&env);
        let out = run();
        assert_success(&out, "replacement microVM");
        let replaced: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(replaced["services"], result["services"]);
        assert_ne!(replaced["plan_id"], result["plan_id"]);
        assert_eq!(snapshot(&env), before);
    }
    assert!(!env.tmp.join("home/.ssh").exists());
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn read_only_micro_observations_require_v2_identity_and_consistent_exit() {
    check_micro("running", "noop", true);
    for case in ["stopped", "absent"] {
        check_micro(case, "start", true);
    }
    for case in [
        "legacy",
        "unsupported",
        "bad_absence",
        "corrupt",
        "agent_unreachable",
        "process_unknown",
        "unknown",
        "wrong_pid",
        "wrong_name",
        "timeout",
    ] {
        check_micro(case, "blocked", true);
    }
    for case in [
        "delegated",
        "wrong_cpu",
        "foreign_socket",
        "wrong_digest",
        "linked_marker",
        "linked_record",
    ] {
        check_micro(case, "blocked", false);
    }
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn plan_id_tracks_resolved_intent_not_yaml_or_unrelated_env() {
    let env = setup("plan-id");
    fs::remove_dir(env.state_dir()).unwrap();
    let manifest = "vm:\n  - name: web\n    backend: tart\n    os: linux\n    image: ${PLAN_TEST_IMAGE}\n    cpu: 2\n    memory_mb: 4096\n    disk_gb: 60\n";
    let vars = env.tmp.join(".env");
    fs::write(&vars, "PLAN_TEST_IMAGE=server:1\nIGNORED=do-not-print\n").unwrap();
    let first = plan(&env, manifest);
    assert_eq!(first["apply_ready"], false);
    let id = first["plan_id"].as_str().unwrap();
    let hash = id.strip_prefix("v1:sha256:").unwrap();
    assert_eq!(hash.len(), 64);
    assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(!first.to_string().contains("do-not-print"));
    fs::write(&vars, "PLAN_TEST_IMAGE=server:1\nIGNORED=rotated\n").unwrap();
    assert_eq!(
        plan(&env, &format!("# presentation only\n{manifest}")),
        first
    );
    assert_eq!(
        plan(&env, &manifest.replace("${PLAN_TEST_IMAGE}", "server:1")),
        first
    );
    fs::write(&vars, "PLAN_TEST_IMAGE=server:2\n").unwrap();
    let next = plan(&env, manifest);
    assert_eq!(first["services"], next["services"]);
    assert_ne!(next["plan_id"], id);
    fs::write(&vars, "PLAN_TEST_IMAGE=server:1\n").unwrap();
    for (old, new) in [
        ("web", "db"),
        ("cpu: 2", "cpu: 3"),
        ("memory_mb: 4096", "memory_mb: 4097"),
        ("disk_gb: 60", "disk_gb: 61"),
        ("backend: tart", "backend: micro"),
        ("os: linux", "os: macos"),
    ] {
        assert_ne!(
            plan(&env, &manifest.replace(old, new))["plan_id"],
            id,
            "{old}"
        );
    }
    let file = env.tmp.join("vmcrate-compose.yaml");
    fs::write(&file, manifest).unwrap();
    let human = env.run(&["compose", "-f", file.to_str().unwrap(), "plan"], &[]);
    assert_success(&human, "plan id footer");
    assert!(String::from_utf8_lossy(&human.stdout).contains(&format!("plan_id: {id}")));
    assert!(!env.state_dir().exists());
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn plan_id_tracks_observation_and_created_but_never_conf_secrets() {
    let env = setup("plan-observation-id");
    let manifest = "vm:\n  - name: web\n    os: linux\n    image: base\n    cpu: 2\n    memory_mb: 4096\n    disk_gb: 60\n";
    let path = env.state_dir().join("sandbox-web.conf");
    let conf = "CREATED=2026-01-01 00:00:00\nBACKEND=tart\nMODE=full\nOS=linux\nBASE_IMAGE=base\nCPU=2\nMEMORY_MB=4096\nDISK_GB=60\nSSH_PASSWORD=test-password\n";
    fs::write(env.tmp.join("fake/names"), "sandbox-web\n").unwrap();
    fs::write(env.state_dir().join("sandbox-web.mounts"), "").unwrap();
    fs::write(&path, conf).unwrap();
    let first = plan(&env, manifest);
    assert_eq!(first["services"][0]["action"], "start");
    assert!(!first.to_string().contains("test-password"));
    fs::write(&path, conf.replace("test-password", "new-password")).unwrap();
    assert_eq!(plan(&env, manifest), first);
    fs::write(&path, conf.replace("00:00:00", "00:00:01")).unwrap();
    let replaced = plan(&env, manifest);
    assert_eq!(first["services"], replaced["services"]);
    assert_ne!(first["plan_id"], replaced["plan_id"]);
    fs::write(env.tmp.join("fake/state.sandbox-web"), "running").unwrap();
    let running = plan(&env, manifest);
    assert_eq!(running["services"][0]["action"], "noop");
    assert_ne!(running["plan_id"], replaced["plan_id"]);
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn plan_id_excludes_inline_credentials_and_secret_values() {
    let env = setup("plan-id-secrets");
    let manifest = "vm:\n  - name: worker\n    image: https://user:do-not-print@registry/repo\n    secrets: ['${PLAN_TEST_SECRET}']\n";
    fs::write(env.tmp.join(".env"), "PLAN_TEST_SECRET=secret-one\n").unwrap();
    let first = plan(&env, manifest);
    assert_eq!(first["blocked"], true);
    assert!(!first.to_string().contains("do-not-print"));
    assert!(!first.to_string().contains("secret-one"));
    fs::write(env.tmp.join(".env"), "PLAN_TEST_SECRET=secret-two\n").unwrap();
    assert_eq!(
        plan(&env, &manifest.replace("do-not-print", "changed")),
        first
    );
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn plan_id_uses_defaults_after_cli_config_resolution() {
    let env = setup("plan-id-defaults");
    fs::remove_dir(env.state_dir()).unwrap();
    let path = env.tmp.join("compose.yaml");
    fs::write(&path, "vm:\n  - name: web\n    os: linux\n").unwrap();
    let run = |cpu: &str, image: &str, password: &str| {
        let out = env.run(
            &["compose", "-f", path.to_str().unwrap(), "plan", "--json"],
            &[
                ("VMCRATE_DEFAULT_CPU", cpu),
                ("VMCRATE_IMAGE_LINUX", image),
                ("VMCRATE_DEFAULT_SSH_PASSWORD", password),
            ],
        );
        assert_success(&out, "effective defaults");
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let first = run("2", "base", "original");
    assert_eq!(first, run("2", "base", "changed"));
    assert_ne!(first["plan_id"], run("3", "base", "original")["plan_id"]);
    assert_ne!(
        first["plan_id"],
        run("2", "replacement", "original")["plan_id"]
    );
    assert!(!env.state_dir().exists());
}
