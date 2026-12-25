//! CLI regression tests for the native project beta.

#![cfg(unix)]

mod common;

use common::{assert_fail, out_str, setup};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use common::{assert_success, canonical_bundle_digest};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use std::fs;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn snapshot_tree(
    root: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    fn visit(
        root: &std::path::Path,
        dir: &std::path::Path,
        files: &mut std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
    ) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                visit(root, &path, files);
            } else if let Ok(bytes) = fs::read(&path) {
                files.insert(path.strip_prefix(root).unwrap().to_owned(), bytes);
            }
        }
    }
    let mut files = std::collections::BTreeMap::new();
    visit(root, root, &mut files);
    files
}

#[test]
fn launch_progress_does_not_infer_boot_or_readiness_from_provider_start() {
    use vmcrate::metrics::{LaunchEvents, LaunchStage, launch_progress};

    let events = LaunchEvents {
        admitted_ms: Some(10),
        image_verified_ms: Some(20),
        disk_attached_ms: Some(30),
        provider_started_ms: Some(40),
        ..Default::default()
    };
    let progress = launch_progress(&events, 50);
    assert_eq!(
        progress.last_successful_stage,
        Some(LaunchStage::ProviderStarted)
    );
    assert_eq!(events.boot_observed_ms, None);
    assert_eq!(events.ready_ms, None);

    let booted = LaunchEvents {
        boot_observed_ms: Some(50),
        ..events
    };
    assert_eq!(
        launch_progress(&booted, 60).last_successful_stage,
        Some(LaunchStage::BootObserved)
    );
}

#[test]
fn project_guest_cpu_metrics_keep_attempt_mismatch_and_old_samples_non_numeric() {
    use vmcrate::metrics::{CpuCounterSample, CpuRate, guest_cpu_rate};

    let before = CpuCounterSample {
        attempt: 17,
        captured_monotonic_ms: 1_000,
        total_ticks: 100,
        busy_ticks: 40,
    };
    let fresh = CpuCounterSample {
        attempt: 17,
        captured_monotonic_ms: 1_500,
        total_ticks: 150,
        busy_ticks: 70,
    };
    assert_eq!(
        guest_cpu_rate(before, fresh, 1_600, 1_000),
        CpuRate::PercentTenths(600)
    );
    assert_eq!(
        guest_cpu_rate(
            before,
            CpuCounterSample {
                attempt: 18,
                ..fresh
            },
            1_600,
            1_000,
        ),
        CpuRate::Unknown
    );
    assert_eq!(guest_cpu_rate(before, fresh, 3_000, 1_000), CpuRate::Stale);
}

#[test]
fn beta_has_no_compose_entry_point() {
    let env = setup("retired");
    let out = env.run(&["compose", "up"], &[]);
    assert_fail(&out, "Compose command removed");
    assert!(out_str(&out).contains("unrecognized subcommand"));
    assert_eq!(env.calls_log(), "");
    assert_eq!(env.micro_calls_log(), "");
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)] // Structural debt (r11-s4d inventory): one pinned end-to-end contract sequence
fn native_project_binds_runtime_previews_destroy_and_enforces_exec() {
    let env = setup("pj");
    let bundle = env.tmp.join("image");
    fs::create_dir(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"disk").unwrap();
    let digest = canonical_bundle_digest(&bundle);
    let body = format!(
        "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: builder\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n    policy: {{exec: {{mode: allow}}}}\n"
    );
    let manifest = env.tmp.join("veltile.yaml");
    fs::write(&manifest, &body).unwrap();
    let vars = [("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap())];
    let invoke = |verb, tail: &[&str]| {
        let mut argv = vec!["project", verb, "-f", manifest.to_str().unwrap()];
        argv.extend(tail);
        env.run(&argv, &vars)
    };
    let before_plan = snapshot_tree(&env.state_dir());
    let planned = invoke("plan", &["-o", "json"]);
    assert_success(&planned, "read-only native plan");
    let planned_json: serde_json::Value = serde_json::from_slice(&planned.stdout).unwrap();
    assert_eq!(planned_json["schema"], "veltile.dev/plan/v1");
    assert_eq!(planned_json["static"], true);
    assert_eq!(planned_json["machines"][0]["machine_id"], "builder");
    assert_eq!(planned_json["machines"][0]["action"], "create");
    assert_eq!(
        planned_json["machines"][0]["profile"],
        "macos/arm64 micro/micro"
    );
    assert_eq!(
        snapshot_tree(&env.state_dir()),
        before_plan,
        "plan -o json wrote state"
    );
    assert!(!env.state_dir().join("p").exists());
    fs::write(
        &manifest,
        body.replace("mode: allow", "mode: allow}, network: {mode: allow"),
    )
    .unwrap();
    assert_fail(&invoke("apply", &[]), "unimplemented network is denied");
    assert!(!env.state_dir().join("p").exists());
    fs::write(&manifest, &body).unwrap();
    assert_success(&invoke("apply", &[]), "create project");
    let spec: serde_json::Value = serde_json::from_str(&env.micro_spawn_spec()).unwrap();
    assert_eq!(spec["image_digest"], digest);
    assert_eq!(spec["intent"], "create");
    let generation = spec["generation"].as_str().unwrap();
    assert!(out_str(&invoke("apply", &[])).contains("unchanged"));
    let before_status = snapshot_tree(&env.state_dir());
    let status = invoke("status", &["-o", "json"]);
    assert_success(&status, "read-only project status");
    let status_output = String::from_utf8_lossy(&status.stdout).to_string();
    let status_json: serde_json::Value = serde_json::from_str(&status_output).unwrap();
    assert_eq!(status_json["schema"], "veltile.dev/status/v1");
    assert_eq!(status_json["steady"], true);
    assert_eq!(status_json["machines"][0]["machine_id"], "builder");
    assert_eq!(status_json["machines"][0]["phase"], "ready");
    assert_eq!(status_json["machines"][0]["runtime"], "running");
    assert_eq!(status_json["machines"][0]["binding"], "verified");
    assert_eq!(status_json["machines"][0]["launch"]["last_stage"], "ready");
    assert_eq!(
        snapshot_tree(&env.state_dir()),
        before_status,
        "status -o json wrote state"
    );
    assert_success(
        &invoke("stats", &["builder"]),
        "read real contract from fake guest",
    );
    assert!(env.micro_calls_log().contains(&format!(
        "stats --name builder --owner {} --attempt {}",
        spec["owner_run_id"].as_str().unwrap(),
        spec["attempt_id"].as_str().unwrap()
    )));
    assert_success(
        &invoke("exec", &["builder", "--", "echo", "hello world"]),
        "exec admitted",
    );
    let exec_log = env.micro_calls_log();
    let exec_call = exec_log
        .lines()
        .find(|line| line.starts_with("exec --name builder "))
        .expect("admitted project exec must be logged");
    assert!(exec_call.contains(&format!(
        "--owner {}",
        spec["owner_run_id"].as_str().unwrap()
    )));
    assert!(exec_call.contains(&format!(
        "--attempt {}",
        spec["attempt_id"].as_str().unwrap()
    )));
    assert!(exec_call.contains(" --"));
    let binary_result = env.run(
        &[
            "project",
            "exec",
            "-f",
            manifest.to_str().unwrap(),
            "builder",
            "-o",
            "json",
            "--",
            "/usr/bin/true",
        ],
        &[
            vars[0],
            ("FAKE_MICRO_EXEC_EXIT", "200"),
            ("FAKE_MICRO_EXEC_STDOUT_HEX", "ff000a"),
            ("FAKE_MICRO_EXEC_STDERR_HEX", "80"),
        ],
    );
    assert_eq!(
        binary_result.status.code(),
        Some(200),
        "{}",
        out_str(&binary_result)
    );
    let result: serde_json::Value = serde_json::from_slice(&binary_result.stdout).unwrap();
    assert_eq!(result["schema"], "veltile.dev/exec/v2");
    assert_eq!(
        result["exit"],
        serde_json::json!({"code": 200, "signal": null})
    );
    assert_eq!(
        result["stdout"],
        serde_json::json!({"encoding": "base64", "data": "/wAK"})
    );
    assert_eq!(
        result["stderr"],
        serde_json::json!({"encoding": "base64", "data": "gA=="})
    );

    let before_legacy = env.micro_calls_log();
    let legacy = env.run(
        &[
            "project",
            "exec",
            "-f",
            manifest.to_str().unwrap(),
            "builder",
            "--",
            "echo",
            "legacy",
        ],
        &[vars[0], ("FAKE_MICRO_EXEC2", "false")],
    );
    assert_fail(&legacy, "project refuses a peer without exec2");
    assert!(out_str(&legacy).contains("requires a running v2 exec2 peer"));
    let after_legacy = env.micro_calls_log();
    assert_eq!(
        after_legacy[before_legacy.len()..]
            .lines()
            .filter(|line| line.starts_with("exec "))
            .count(),
        0,
        "denied project exec must not spawn vmicro exec"
    );
    let project_state = fs::read_dir(env.state_dir().join("p"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let instance_conf = project_state.join("micro/builder/instance.conf");
    let original_instance_conf = fs::read(&instance_conf).unwrap();
    let before_changed_attempt = env.micro_calls_log();
    let changed_attempt = env.run(
        &[
            "project",
            "exec",
            "-f",
            manifest.to_str().unwrap(),
            "builder",
            "--",
            "echo",
            "attempt",
        ],
        &[
            vars[0],
            ("FAKE_MICRO_MUTATE_ON_STATUS", "builder"),
            (
                "FAKE_MICRO_MUTATE_ATTEMPT_CONF",
                instance_conf.to_str().unwrap(),
            ),
            (
                "FAKE_MICRO_EXPECT_OWNER",
                spec["owner_run_id"].as_str().unwrap(),
            ),
        ],
    );
    assert_fail(&changed_attempt, "attempt binding changed before exec");
    assert!(
        out_str(&changed_attempt).contains("attempt binding is unconfirmed")
            || out_str(&changed_attempt).contains("binding changed before exec"),
        "{}",
        out_str(&changed_attempt)
    );
    let after_changed_attempt = env.micro_calls_log();
    assert_eq!(
        after_changed_attempt[before_changed_attempt.len()..]
            .lines()
            .filter(|line| line.starts_with("exec "))
            .count(),
        0,
        "mismatched attempt must never reach vmicro exec"
    );
    fs::write(&instance_conf, original_instance_conf).unwrap();
    assert_fail(
        &invoke("destroy", &["--confirm"]),
        "destroy never stops a running VM",
    );
    fs::write(&manifest, body.replace("mode: allow", "mode: deny")).unwrap();
    let denied = invoke("exec", &["builder", "--", "echo", "hello world"]);
    assert_fail(&denied, "narrowed manifest denies immediately");
    assert!(out_str(&denied).contains("denied by project policy"));
    let after_denied = env.micro_calls_log();
    // Status probes are allowed to determine the exec2 verdict; policy denial forbids guest execs.
    let denied_calls = after_denied[before_legacy.len()..]
        .lines()
        .filter(|line| line.starts_with("exec "))
        .count();
    assert_eq!(denied_calls, 0, "policy denial must not reach vmicro exec");
    assert!(out_str(&invoke("apply", &[])).contains("update-policy"));
    let runtime_state = env.tmp.join("fake/state.builder");
    fs::write(&runtime_state, "agent_unreachable").unwrap();
    assert_fail(
        &invoke("status", &[]),
        "unreachable agent is not successful status",
    );
    fs::write(&runtime_state, "running").unwrap();
    let binding = env.tmp.join("fake/binding.builder.json");
    let mut foreign = spec.clone();
    foreign["owner_run_id"] = serde_json::json!("different-owner");
    fs::write(&binding, foreign.to_string()).unwrap();
    let project_state = fs::read_dir(env.state_dir().join("p"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let protected = [
        project_state.join("project.json"),
        project_state.join("micro/builder/instance.conf"),
        project_state.join("micro/builder/overlay.img"),
        project_state.join("micro/builder/disk.json"),
    ];
    let protected_before: Vec<_> = protected.iter().map(|path| fs::read(path).ok()).collect();
    let calls = env.micro_calls_log();
    assert_fail(
        &invoke("stop", &[]),
        "stop refuses foreign runtime ownership",
    );
    let new_calls = env.micro_calls_log();
    assert!(!new_calls[calls.len()..].contains("stop --name"));
    assert_eq!(
        protected
            .iter()
            .map(|path| fs::read(path).ok())
            .collect::<Vec<_>>(),
        protected_before
    );
    fs::write(&binding, spec.to_string()).unwrap();
    assert_fail(
        &env.run(
            &["project", "stop", "-f", manifest.to_str().unwrap()],
            &[vars[0], ("FAKE_MICRO_STOP_EXIT", "1")],
        ),
        "failed provider flush/stop retains ownership",
    );
    assert_fail(
        &invoke("destroy", &["--confirm"]),
        "failed stop never permits deletion",
    );
    assert_success(&invoke("stop", &[]), "bound stop");
    let attempt = spec["attempt_id"].as_str().unwrap();
    let owner = spec["owner_run_id"].as_str().unwrap();
    assert!(env.micro_calls_log().contains(&format!(
        "stop --name builder --generation {generation} --attempt {attempt} --owner {owner}"
    )));
    assert!(env.micro_calls_log().contains(&format!(
        "stop --name builder --generation {generation} --attempt {attempt} --owner {owner} --flush-guest"
    )));
    let receipt: serde_json::Value = serde_json::from_slice(
        &fs::read(project_state.join(format!("micro/receipts/builder/{attempt}.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(receipt["generation"], generation);
    assert_eq!(receipt["flush"], "confirmed");
    assert_eq!(receipt["attempt_id"], attempt);
    let disk_id = receipt["disk_id"].as_str().unwrap();
    assert_eq!(disk_id.len(), 32);
    assert!(receipt["vz_retirement_proof"]["flush_witness_sha256"].is_string());
    assert!(out_str(&invoke("destroy", &[])).contains("would delete"));
    // A completed engine transaction without its exact typed reply cannot
    // retire the app record. The following exact replay may finish it.
    for mode in ["empty", "wrong"] {
        let output = env.run(
            &[
                "project",
                "destroy",
                "-f",
                manifest.to_str().unwrap(),
                "--confirm",
            ],
            &[vars[0], ("FAKE_MICRO_PURGE_REPLY", mode)],
        );
        assert_fail(&output, "unverified completion cannot retire app record");
        let registry: serde_json::Value =
            serde_json::from_slice(&fs::read(project_state.join("project.json")).unwrap()).unwrap();
        assert_eq!(registry["machines"]["builder"]["phase"], "destroying");
        assert_eq!(registry["machines"]["builder"]["disk_id"], disk_id);
    }
    assert_success(&invoke("destroy", &["--confirm"]), "exact typed replay");
    assert!(env.micro_calls_log().contains(&format!("purge --name builder --generation {generation} --attempt {attempt} --owner {owner} --disk-id {disk_id} --flush-guest")));
    assert!(out_str(&invoke("status", &[])).contains("no machines applied"));
}
