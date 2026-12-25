//! Recovery regressions for the native project lifecycle.

#![cfg(unix)]

mod common;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use common::canonical_bundle_digest;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use common::{Env, assert_fail, setup};
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use std::fs;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn reservations_is_a_reserved_project_machine_name() {
    let env = setup("reserved");
    let bundle = env.tmp.join("image");
    fs::create_dir(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"disk").unwrap();
    let digest = canonical_bundle_digest(&bundle);
    let manifest = env.tmp.join("veltile.yaml");
    fs::write(
        &manifest,
        format!(
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: reservations\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"
        ),
    )
    .unwrap();
    let out = env.run(
        &["project", "apply", "-f", manifest.to_str().unwrap()],
        &[("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap())],
    );
    assert_fail(&out, "runtime-owned reservations name is rejected");
    assert!(String::from_utf8_lossy(&out.stderr).contains("reserved"));
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn project_admission_refuses_helpers_without_identity_disk_and_intent_capabilities() {
    let f = fixture("c1", &["w"]);
    let before = f.env.micro_calls_log();
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[("FAKE_MICRO_HELPER_DISK_ID", "false")],
    );
    assert_fail(&out, "old helper must fail project admission");
    assert!(String::from_utf8_lossy(&out.stderr).contains("disk_id"));
    let after = f.env.micro_calls_log();
    assert_eq!(
        after.matches("spawn").count(),
        before.matches("spawn").count()
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn exec_allow_requires_status_agent_exec2_capability() {
    use std::os::unix::fs::PermissionsExt;

    for (tag, exec2, succeeds) in [("e2f", "False", false), ("e2t", "True", true)] {
        let env = setup(tag);
        let shim = fs::read_to_string(&env.micro_shim).unwrap();
        let shim = shim.replace(
            "print(json.dumps(record))",
            &format!("record[\"agent\"]={{\"peer\":\"v2\",\"features\":\"0x0d\",\"exec2\":{exec2},\"flush\":True}}; print(json.dumps(record))"),
        );
        let micro_shim = env.tmp.join("micro-agent-shim");
        fs::write(&micro_shim, shim).unwrap();
        fs::set_permissions(&micro_shim, fs::Permissions::from_mode(0o755)).unwrap();
        let bundle = env.tmp.join("image");
        fs::create_dir(&bundle).unwrap();
        fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
        fs::write(bundle.join("rootfs.ext4"), b"rootfs").unwrap();
        let digest = canonical_bundle_digest(&bundle);
        let manifest = env.tmp.join("project.yaml");
        fs::write(&manifest, format!("apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: worker\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n    policy: {{exec: {{mode: allow}}}}\n")).unwrap();
        let out = env.run(
            &["project", "apply", "-f", manifest.to_str().unwrap()],
            &[("VMCRATE_MICRO_BIN", micro_shim.to_str().unwrap())],
        );
        assert_eq!(
            out.status.success(),
            succeeds,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if !succeeds {
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("capability missing: exec2"),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let calls = env.micro_calls_log();
        let statuses = calls
            .lines()
            .filter(|line| line.starts_with("status "))
            .count();
        assert!(statuses > 1, "status payload was not polled: {calls}");
        assert!(
            !calls.contains("agent"),
            "agent capability must come from status JSON"
        );
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
struct Fixture {
    env: Env,
    manifest: std::path::PathBuf,
    vars: Vec<(&'static str, String)>,
    owner: String,
    project_dir: std::path::PathBuf,
    slot: std::path::PathBuf,
    conf: std::path::PathBuf,
    overlay: std::path::PathBuf,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn fixture(tag: &str, machines: &[&str]) -> Fixture {
    fixture_inner(tag, machines, false)
}

/// The manifest machine rows: one micro machine per name, with the exec
/// policy line when the fixture wants the guest exec allowed.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn micro_manifest_rows(names: &[&str], digest: &str, exec: bool) -> String {
    let mut rows = String::new();
    for name in names {
        rows.push_str("  - name: ");
        rows.push_str(name);
        rows.push_str(
            "\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: ",
        );
        rows.push_str(digest);
        rows.push('\n');
        if exec {
            rows.push_str("    policy: {exec: {mode: allow}}\n");
        }
    }
    rows
}

/// Apply the fixture project and stop it again: the healthy baseline the
/// recovery scenarios start from.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn apply_and_stop(env: &Env, file: &str, vars_ref: &[(&str, &str)]) {
    let applied = env.run(&["project", "apply", "-f", file], vars_ref);
    assert!(
        applied.status.success(),
        "fixture apply failed: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let stopped = env.run(&["project", "stop", "-f", file], vars_ref);
    assert!(
        stopped.status.success(),
        "fixture stop failed: {}",
        String::from_utf8_lossy(&stopped.stderr)
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn fixture_inner(tag: &str, machines: &[&str], exec: bool) -> Fixture {
    use sha2::Digest;
    let env = setup(tag);
    let bundle = env.tmp.join("image");
    fs::create_dir(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"rootfs").unwrap();
    let digest = canonical_bundle_digest(&bundle);
    let manifest = env.tmp.join(format!("{tag}.yaml"));
    let rows = micro_manifest_rows(machines, &digest, exec);
    fs::write(
        &manifest,
        format!("apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n{rows}"),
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
    let project_dir = env.state_dir().join("p").join(&owner[..25]);
    let vars = vec![(
        "VMCRATE_MICRO_BIN",
        env.micro_shim.to_string_lossy().into_owned(),
    )];
    let vars_ref = [("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap())];
    apply_and_stop(&env, manifest.to_str().unwrap(), &vars_ref);
    let first = machines[0];
    let slot = project_dir.join("micro").join(first);
    let conf = slot.join("instance.conf");
    let overlay = slot.join("overlay.img");
    fs::write(&overlay, b"overlay-bytes").unwrap();
    Fixture {
        env,
        manifest,
        vars,
        owner,
        project_dir,
        slot,
        conf,
        overlay,
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn run(f: &Fixture, args: &[&str], extra: &[(&str, &str)]) -> std::process::Output {
    let mut vars: Vec<(&str, &str)> = f.vars.iter().map(|(k, v)| (*k, v.as_str())).collect();
    vars.extend_from_slice(extra);
    f.env.run(args, &vars)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn project_json(f: &Fixture) -> std::path::PathBuf {
    f.project_dir.join("project.json")
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn stop_receipt(f: &Fixture, name: &str) -> std::path::PathBuf {
    let registry: serde_json::Value =
        serde_json::from_slice(&fs::read(project_json(f)).unwrap()).unwrap();
    let attempt = registry["machines"][name]["attempt_id"].as_str().unwrap();
    f.project_dir
        .join(format!("micro/receipts/{name}/{attempt}.json"))
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn set_phase(f: &Fixture, machine: &str, phase: &str) {
    let path = project_json(f);
    let mut state: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    state["machines"][machine]["phase"] = serde_json::Value::String(phase.to_owned());
    fs::write(path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn byte_snapshot(paths: &[&std::path::Path]) -> Vec<Option<Vec<u8>>> {
    paths.iter().map(|path| fs::read(path).ok()).collect()
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn resume_missing_registry_slot_refuses_without_mutation() {
    let f = fixture("r1", &["w"]);
    set_phase(&f, "w", "stopped");
    let project = project_json(&f);
    let calls = f.env.micro_calls_log();
    fs::remove_dir_all(&f.slot).unwrap();
    let before = byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]);
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[],
    );
    assert_fail(&out, "missing registered disk must refuse resume");
    assert!(String::from_utf8_lossy(&out.stderr).contains("DiskMissing"));
    assert_eq!(
        byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]),
        before
    );
    assert!(!f.conf.exists());
    let after = f.env.micro_calls_log();
    assert_eq!(
        after.matches("clone ").count(),
        calls.matches("clone ").count()
    );
    assert_eq!(
        after.matches("spawn").count(),
        calls.matches("spawn").count()
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn resume_missing_or_empty_overlay_refuses_without_mutation() {
    for empty in [false, true] {
        let f = fixture(if empty { "r2" } else { "r3" }, &["w"]);
        set_phase(&f, "w", "stopped");
        if empty {
            fs::write(&f.overlay, b"").unwrap();
        } else {
            fs::remove_file(&f.overlay).unwrap();
        }
        let project = project_json(&f);
        let expected = byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]);
        let calls = f.env.micro_calls_log();
        let out = run(
            &f,
            &["project", "apply", "-f", f.manifest.to_str().unwrap()],
            &[],
        );
        assert_fail(&out, "missing/empty overlay must refuse resume");
        assert!(String::from_utf8_lossy(&out.stderr).contains("DiskMissing"));
        assert_eq!(
            byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]),
            expected
        );
        assert_eq!(
            f.env.micro_calls_log().matches("spawn").count(),
            calls.matches("spawn").count()
        );
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn resume_foreign_binding_refuses_without_mutation() {
    let f = fixture("r4", &["w"]);
    set_phase(&f, "w", "stopped");
    let conf = fs::read_to_string(&f.conf).unwrap();
    fs::write(&f.conf, conf.replace(&f.owner, "foreign-owner")).unwrap();
    let project = project_json(&f);
    let disk = f.slot.join("disk.json");
    let expected = byte_snapshot(&[&project, &f.conf, &f.overlay, &disk]);
    let calls = f.env.micro_calls_log();
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[],
    );
    assert_fail(&out, "foreign binding must refuse resume");
    assert_eq!(
        byte_snapshot(&[&project, &f.conf, &f.overlay, &disk]),
        expected
    );
    assert_eq!(
        f.env.micro_calls_log().matches("spawn").count(),
        calls.matches("spawn").count()
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
#[allow(clippy::too_many_lines)] // Structural debt (r11-s4d inventory): interrupted-start and recovery asserted in one sequence
fn interrupted_start_requires_terminal_proof_before_resume() {
    let f = fixture("r5", &["w"]);
    set_phase(&f, "w", "starting");
    let _ = fs::remove_file(f.env.tmp.join("fake/state.w"));
    fs::remove_file(stop_receipt(&f, "w")).unwrap();
    let project = project_json(&f);
    let disk = f.slot.join("disk.json");
    let before = byte_snapshot(&[&project, &f.conf, &f.overlay, &disk]);
    let calls = f.env.micro_calls_log();
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[],
    );
    assert_fail(&out, "disk identity alone cannot authorize a new attempt");
    assert!(String::from_utf8_lossy(&out.stderr).contains("reconciliation_required"));
    assert_eq!(
        byte_snapshot(&[&project, &f.conf, &f.overlay, &disk]),
        before
    );
    assert_eq!(
        f.env.micro_calls_log().matches("spawn").count(),
        calls.matches("spawn").count()
    );
    let stopped = run(
        &f,
        &["project", "stop", "-f", f.manifest.to_str().unwrap()],
        &[("FAKE_MICRO_STOP_RECEIPT", "matching")],
    );
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[],
    );
    assert!(
        out.status.success(),
        "terminal proof and valid disk should recover: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(f.env.micro_calls_log().contains("spawn\n"));
    let spec: serde_json::Value = serde_json::from_str(&f.env.micro_spawn_spec()).unwrap();
    assert_eq!(spec["intent"], "resume");
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(project_json(&f)).unwrap()).unwrap();
    assert_eq!(state["machines"]["w"]["phase"], "ready");

    let f = fixture("r6", &["w"]);
    let _ = fs::remove_file(f.env.tmp.join("fake/state.w"));
    let conf = fs::read_to_string(&f.conf).unwrap();
    fs::write(&f.conf, conf.replace(&f.owner, "foreign-owner")).unwrap();
    let project = project_json(&f);
    let disk = f.slot.join("disk.json");
    let expected = byte_snapshot(&[&project, &f.conf, &f.overlay, &disk]);
    let calls = f.env.micro_calls_log();
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[],
    );
    assert_fail(&out, "foreign binding interrupted start must refuse");
    assert_eq!(
        byte_snapshot(&[&project, &f.conf, &f.overlay, &disk]),
        expected
    );
    assert_eq!(
        f.env.micro_calls_log().matches("spawn").count(),
        calls.matches("spawn").count()
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn inconsistent_absence_does_not_authorize_project_resume() {
    let f = fixture("rabs", &["w"]);
    let project = project_json(&f);
    let before = byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]);
    let calls = f.env.micro_calls_log();
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[("FAKE_MICRO_CONTRADICTORY_ABSENCE", "true")],
    );
    assert_fail(&out, "inconsistent absence cannot authorize a new attempt");
    assert!(String::from_utf8_lossy(&out.stderr).contains("runtime absence is inconsistent"));
    assert_eq!(
        byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]),
        before
    );
    assert_eq!(
        f.env.micro_calls_log().matches("spawn").count(),
        calls.matches("spawn").count()
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn confirmed_stop_still_requires_matching_disk_json_identity() {
    for (tag, mode) in [("r10", "missing"), ("r11", "mismatch")] {
        let f = fixture(tag, &["w"]);
        let _ = fs::remove_file(f.env.tmp.join("fake/state.w"));
        let disk = f.slot.join("disk.json");
        if mode == "missing" {
            fs::remove_file(&disk).unwrap();
        } else {
            let mut value: serde_json::Value =
                serde_json::from_slice(&fs::read(&disk).unwrap()).unwrap();
            value["disk_id"] = serde_json::json!("other-disk");
            fs::write(&disk, value.to_string()).unwrap();
        }
        let project = project_json(&f);
        let before = byte_snapshot(&[&project, &f.conf, &f.overlay, &disk]);
        let calls = f.env.micro_calls_log();
        let out = run(
            &f,
            &["project", "apply", "-f", f.manifest.to_str().unwrap()],
            &[],
        );
        assert_fail(&out, "disk.json identity must be proven before resume");
        assert_eq!(
            byte_snapshot(&[&project, &f.conf, &f.overlay, &disk]),
            before
        );
        assert_eq!(
            f.env.micro_calls_log().matches("spawn").count(),
            calls.matches("spawn").count()
        );
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn create_uses_create_intent_and_stopped_vacant_slot_is_not_recloned() {
    let f = fixture("r12", &["w"]);
    let spec: serde_json::Value = serde_json::from_str(&f.env.micro_spawn_spec()).unwrap();
    assert_eq!(spec["intent"], "create");
    set_phase(&f, "w", "stopped");
    let project = project_json(&f);
    let calls = f.env.micro_calls_log();
    fs::remove_dir_all(&f.slot).unwrap();
    let before_project = fs::read(&project).unwrap();
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[],
    );
    assert_fail(
        &out,
        "stopped machine with missing slot must refuse without cloning",
    );
    assert_eq!(fs::read(&project).unwrap(), before_project);
    let after = f.env.micro_calls_log();
    assert_eq!(
        after.matches("clone ").count(),
        calls.matches("clone ").count()
    );
    assert_eq!(
        after.matches("spawn").count(),
        calls.matches("spawn").count()
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn interrupted_stop_receipt_success_and_failure_preserve_expected_phase() {
    for (tag, receipt, succeeds, phase_after) in [
        ("r7", "matching", true, "stopped"),
        ("r8", "none", false, "stopping"),
    ] {
        let f = fixture(tag, &["w"]);
        set_phase(&f, "w", "stopping");
        let _ = fs::remove_file(f.env.tmp.join("fake/state.w"));
        let project = project_json(&f);
        let before = fs::read(&project).unwrap();
        let disk_path = f.slot.join("disk.json");
        let disk_before = byte_snapshot(&[&f.conf, &f.overlay, &disk_path]);
        let out = run(
            &f,
            &["project", "stop", "-f", f.manifest.to_str().unwrap()],
            &[("FAKE_MICRO_STOP_RECEIPT", receipt)],
        );
        assert_eq!(
            out.status.success(),
            succeeds,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let state_bytes = fs::read(&project).unwrap();
        let state: serde_json::Value = serde_json::from_slice(&state_bytes).unwrap();
        let run = &state["machines"]["w"];
        let generation = run["generation"].as_str().unwrap();
        let attempt = run["attempt_id"].as_str().unwrap();
        assert!(f.env.micro_calls_log().contains(&format!(
            "stop --name w --generation {generation} --attempt {attempt} --owner {}",
            f.owner
        )));
        if !succeeds {
            assert_eq!(state_bytes, before);
            assert_eq!(
                byte_snapshot(&[&f.conf, &f.overlay, &disk_path]),
                disk_before
            );
        }
        assert_eq!(state["machines"]["w"]["phase"], phase_after);
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn interrupted_stop_requires_attempt_keyed_receipt_and_flush_confirmation() {
    let f = fixture("r15", &["w"]);
    set_phase(&f, "w", "stopping");
    let _ = fs::remove_file(f.env.tmp.join("fake/state.w"));
    let out = run(
        &f,
        &["project", "stop", "-f", f.manifest.to_str().unwrap()],
        &[("FAKE_MICRO_STOP_RECEIPT", "skipped")],
    );
    assert_fail(
        &out,
        "receipt with skipped flush cannot confirm a flushing stop",
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("flush was not confirmed"));
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(project_json(&f)).unwrap()).unwrap();
    assert_eq!(state["machines"]["w"]["phase"], "stopping");

    let f = fixture("r16", &["w"]);
    set_phase(&f, "w", "stopping");
    let _ = fs::remove_file(f.env.tmp.join("fake/state.w"));
    let out = run(
        &f,
        &["project", "stop", "-f", f.manifest.to_str().unwrap()],
        &[("FAKE_MICRO_STOP_RECEIPT", "mismatching")],
    );
    assert_fail(
        &out,
        "receipt for another attempt must not acknowledge stop",
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(project_json(&f)).unwrap()).unwrap();
    assert_eq!(state["machines"]["w"]["phase"], "stopping");

    let f = fixture("r16legacy", &["w"]);
    set_phase(&f, "w", "stopping");
    let before = fs::read(project_json(&f)).unwrap();
    let out = run(
        &f,
        &["project", "stop", "-f", f.manifest.to_str().unwrap()],
        &[("FAKE_MICRO_STOP_RECEIPT", "legacy")],
    );
    assert_fail(
        &out,
        "generation-only receipt cannot authorize project resume",
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("legacy stop receipt cannot confirm project attempt")
    );
    assert_eq!(fs::read(project_json(&f)).unwrap(), before);
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn starting_recovery_compares_runtime_attempt_to_project_journal() {
    let f = fixture("r18bind", &["w"]);
    set_phase(&f, "w", "starting");
    fs::write(f.env.tmp.join("fake/state.w"), "running\n").unwrap();
    let binding = f.env.tmp.join("fake/binding.w.json");
    let mut record: serde_json::Value =
        serde_json::from_slice(&fs::read(&binding).unwrap()).unwrap();
    let attempt = record["attempt_id"].as_str().unwrap().to_owned();
    let foreign = "ff".repeat(16);
    record["attempt_id"] = serde_json::json!(foreign);
    fs::write(&binding, record.to_string()).unwrap();
    let conf = fs::read_to_string(&f.conf).unwrap().replace(
        &format!("ATTEMPT_ID={attempt}"),
        &format!("ATTEMPT_ID={foreign}"),
    );
    fs::write(&f.conf, conf).unwrap();
    let project = project_json(&f);
    let before = byte_snapshot(&[&project, &f.conf, &f.overlay, &binding]);
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[],
    );
    assert_fail(
        &out,
        "runtime and local marker cannot replace the project journal attempt",
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("runtime attempt binding is unconfirmed")
    );
    assert_eq!(
        byte_snapshot(&[&project, &f.conf, &f.overlay, &binding]),
        before
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn resume_from_interrupted_stop_without_receipt_refuses_without_mutation() {
    let f = fixture("r19", &["w"]);
    set_phase(&f, "w", "stopping");
    let _ = fs::remove_file(f.env.tmp.join("fake/state.w"));
    fs::remove_file(stop_receipt(&f, "w")).unwrap();
    let project = project_json(&f);
    let before = byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]);
    let calls = f.env.micro_calls_log();
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[],
    );
    assert_fail(&out, "resume after interrupted stop requires its receipt");
    assert!(String::from_utf8_lossy(&out.stderr).contains("no matching stop receipt"));
    assert_eq!(
        byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]),
        before
    );
    assert_eq!(
        f.env.micro_calls_log().matches("spawn").count(),
        calls.matches("spawn").count()
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn stop_flush_receipt_outcomes_map_to_distinct_safe_phases() {
    for (tag, receipt, force, succeeds, phase, diagnostic) in [
        ("r20", "matching", false, true, "stopped", None),
        (
            "r21",
            "skipped",
            true,
            false,
            "stopping",
            Some("requires --flush-guest"),
        ),
        (
            "r22",
            "failed",
            false,
            false,
            "stopping",
            Some("guest flush failed"),
        ),
    ] {
        let f = fixture(tag, &["w"]);
        set_phase(&f, "w", "stopping");
        let _ = fs::remove_file(f.env.tmp.join("fake/state.w"));
        let mut args = vec!["project", "stop", "-f", f.manifest.to_str().unwrap()];
        if force {
            args.push("--force");
        }
        let out = run(&f, &args, &[("FAKE_MICRO_STOP_RECEIPT", receipt)]);
        assert_eq!(
            out.status.success(),
            succeeds,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if let Some(diagnostic) = diagnostic {
            assert!(String::from_utf8_lossy(&out.stderr).contains(diagnostic));
        }
        let state: serde_json::Value =
            serde_json::from_slice(&fs::read(project_json(&f)).unwrap()).unwrap();
        assert_eq!(state["machines"]["w"]["phase"], phase);
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn completed_stop_replay_performs_bookkeeping_without_provider_call() {
    let f = fixture("r23", &["w"]);
    let calls = f.env.micro_calls_log();
    let out = run(
        &f,
        &["project", "stop", "-f", f.manifest.to_str().unwrap()],
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let delta = &f.env.micro_calls_log()[calls.len()..];
    assert!(!delta.contains("stop --name w "), "{delta}");
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(project_json(&f)).unwrap()).unwrap();
    assert_eq!(state["machines"]["w"]["phase"], "stopped");
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn partial_stop_repeat_skips_stopped_absent_machine_and_finishes_remaining() {
    let f = fixture("r17", &["a", "b"]);
    set_phase(&f, "a", "stopped");
    set_phase(&f, "b", "ready");
    fs::write(f.env.tmp.join("fake/state.b"), "running\n").unwrap();
    let before = f.env.micro_calls_log();
    let out = run(
        &f,
        &["project", "stop", "-f", f.manifest.to_str().unwrap()],
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let delta = &f.env.micro_calls_log()[before.len()..];
    assert!(!delta.contains("stop --name a "), "{delta}");
    assert!(delta.contains("stop --name b "), "{delta}");
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(project_json(&f)).unwrap()).unwrap();
    assert_eq!(state["machines"]["a"]["phase"], "stopped");
    assert_eq!(state["machines"]["b"]["phase"], "stopped");
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn flush_capability_is_required_before_recording_ready() {
    let f = fixture_inner("fl1", &["w"], true);
    set_phase(&f, "w", "starting");
    fs::write(f.env.tmp.join("fake/state.w"), "running\n").unwrap();
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[("FAKE_MICRO_FLUSH", "false")],
    );
    assert_fail(&out, "flush capability required");
    assert!(String::from_utf8_lossy(&out.stderr).contains("capability missing: flush"));
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(project_json(&f)).unwrap()).unwrap();
    assert_eq!(state["machines"]["w"]["phase"], "starting");
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[("FAKE_MICRO_FLUSH", "true")],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(project_json(&f)).unwrap()).unwrap();
    assert_eq!(state["machines"]["w"]["phase"], "ready");
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn starting_running_recovery_rechecks_exec_and_records_disk_id_before_ready() {
    let f = fixture_inner("r18", &["w"], true);
    set_phase(&f, "w", "starting");
    fs::write(f.env.tmp.join("fake/state.w"), "running\n").unwrap();
    let project = project_json(&f);
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&project).unwrap()).unwrap();
    state["machines"]["w"]["disk_id"] = serde_json::Value::Null;
    fs::write(&project, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[("FAKE_MICRO_EXEC2", "false")],
    );
    assert_fail(&out, "recovery requires exec2 when exec is allowed");
    assert!(String::from_utf8_lossy(&out.stderr).contains("exec2"));
    let state: serde_json::Value = serde_json::from_slice(&fs::read(&project).unwrap()).unwrap();
    assert_eq!(state["machines"]["w"]["phase"], "starting");
    assert!(state["machines"]["w"]["disk_id"].is_null());
    let out = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let state: serde_json::Value = serde_json::from_slice(&fs::read(&project).unwrap()).unwrap();
    assert_eq!(state["machines"]["w"]["phase"], "ready");
    let disk: serde_json::Value =
        serde_json::from_slice(&fs::read(f.slot.join("disk.json")).unwrap()).unwrap();
    assert_eq!(state["machines"]["w"]["disk_id"], disk["disk_id"]);
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
#[allow(clippy::too_many_lines)] // Structural debt (r11-s4d inventory): two destroy scenarios sharing the byte-snapshot invariants
fn destroy_refuses_missing_slot_and_stops_on_mid_destroy_binding_change() {
    let f = fixture("r9", &["w"]);
    set_phase(&f, "w", "destroying");
    fs::remove_dir_all(&f.slot).unwrap();
    let before_calls = f.env.micro_calls_log();
    let before_registry = fs::read(project_json(&f)).unwrap();
    let out = run(
        &f,
        &[
            "project",
            "destroy",
            "-f",
            f.manifest.to_str().unwrap(),
            "--confirm",
        ],
        &[],
    );
    assert_fail(&out, "missing slot cannot authorize provider deletion");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("VZ purge source absent without completion"),
        "{}",
        out_str_of(&out)
    );
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(project_json(&f)).unwrap()).unwrap();
    assert!(state["machines"].get("w").is_some());
    assert_eq!(fs::read(project_json(&f)).unwrap(), before_registry);
    assert_eq!(
        f.env.micro_calls_log().matches("purge ").count(),
        before_calls.matches("purge ").count()
    );

    let f = fixture("r0", &["a", "b"]);
    // fixture initialized alpha's local slot; beta gets its corresponding slot and proof.
    let beta_slot = f.project_dir.join("micro/b");
    fs::create_dir_all(&beta_slot).unwrap();
    let beta_conf = beta_slot.join("instance.conf");
    let beta_overlay = beta_slot.join("overlay.img");
    fs::write(&beta_overlay, b"beta-overlay").unwrap();
    set_phase(&f, "a", "stopped");
    set_phase(&f, "b", "stopped");
    let project = project_json(&f);
    let before_beta_overlay = fs::read(&beta_overlay).unwrap();
    let out = run(
        &f,
        &[
            "project",
            "destroy",
            "-f",
            f.manifest.to_str().unwrap(),
            "--confirm",
        ],
        &[
            ("FAKE_MICRO_MUTATE_ON_STATUS", "a"),
            ("FAKE_MICRO_MUTATE_CONF", beta_conf.to_str().unwrap()),
        ],
    );
    assert_fail(
        &out,
        "mid-destroy binding mutation must stop pending deletion",
    );
    // Every object is reported; the failure carries the split itself.
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("a\tdestroyed"),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("b\tfailed\t"),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("destroy stopped at 'b' (exit 1); 1 machine(s) destroyed, 0 not changed"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!f.slot.exists());
    assert_eq!(
        fs::read(&beta_conf).unwrap(),
        b"OWNER_RUN_ID=foreign-during-destroy\n"
    );
    assert_eq!(fs::read(&beta_overlay).unwrap(), before_beta_overlay);
    let state: serde_json::Value = serde_json::from_slice(&fs::read(project).unwrap()).unwrap();
    assert!(state["machines"].get("a").is_none());
    assert!(
        state["machines"].get("b").is_some(),
        "state={state:#}; stdout={}; stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
#[allow(clippy::too_many_lines)] // Structural debt (r11-s4d inventory): purge-refusal and split-destroy scenarios in one sequence
fn purge_refusal_preserves_provider_files_and_partial_destroy_reports_split() {
    let f = fixture("r13", &["w"]);
    set_phase(&f, "w", "destroying");
    let project = project_json(&f);
    let before = byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]);
    let out = run(
        &f,
        &[
            "project",
            "destroy",
            "-f",
            f.manifest.to_str().unwrap(),
            "--confirm",
        ],
        &[("FAKE_MICRO_PURGE_EXIT", "1")],
    );
    assert_fail(&out, "purge refusal must retain state");
    assert_eq!(out.status.code(), Some(7), "a provider refusal is typed");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("w\tfailed\t7"),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("destroy stopped at 'w' (exit 7); 0 machine(s) destroyed, 0 not changed"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]),
        before
    );
    assert!(
        f.env
            .micro_calls_log()
            .lines()
            .any(|line| line.starts_with("purge --name w --generation "))
    );

    let f = fixture("r14", &["a", "b"]);
    let b_project = project_json(&f);
    let b_slot = f.project_dir.join("micro/b");
    let b_conf = b_slot.join("instance.conf");
    let b_overlay = b_slot.join("overlay.img");
    fs::write(&b_overlay, b"overlay-b").unwrap();
    let b_disk = b_slot.join("disk.json");
    set_phase(&f, "a", "stopped");
    set_phase(&f, "b", "stopped");
    let b_before = byte_snapshot(&[&b_conf, &b_overlay, &b_disk]);
    let out = run(
        &f,
        &[
            "project",
            "destroy",
            "-f",
            f.manifest.to_str().unwrap(),
            "--confirm",
        ],
        &[("FAKE_MICRO_PURGE_FAIL_NAME", "b")],
    );
    assert_fail(&out, "second purge failure must retain pending machine");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("a\tdestroyed"), "stdout={stdout}");
    assert!(stdout.contains("b\tfailed\t"), "stdout={stdout}");
    assert!(
        stderr.contains("destroy stopped at 'b' (exit ")
            && stderr.contains("1 machine(s) destroyed, 0 not changed"),
        "stderr={stderr}"
    );
    assert_eq!(byte_snapshot(&[&b_conf, &b_overlay, &b_disk]), b_before);
    assert!(!f.project_dir.join("micro/a").exists());
    assert!(b_project.exists(), "project journal survives slot removal");
    let receipt_scope = f.project_dir.join("micro/receipts/a");
    let pointer: serde_json::Value =
        serde_json::from_slice(&fs::read(receipt_scope.join("resume.json")).unwrap()).unwrap();
    assert!(
        receipt_scope
            .join(format!("{}.json", pointer["attempt_id"].as_str().unwrap()))
            .exists(),
        "exact Stop receipt survives slot removal"
    );
    let state: serde_json::Value = serde_json::from_slice(&fs::read(b_project).unwrap()).unwrap();
    assert!(state["machines"].get("a").is_none());
    assert!(
        state["machines"].get("b").is_some(),
        "state={state:#}; stdout={}; stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn old_stop_receipt_without_exact_retirement_proof_refuses_destroy_before_dispatch() {
    let f = fixture("ror", &["w"]);
    let receipt_path = stop_receipt(&f, "w");
    let mut old: serde_json::Value =
        serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    old.as_object_mut()
        .unwrap()
        .remove("vz_retirement_proof")
        .unwrap();
    fs::write(&receipt_path, serde_json::to_vec(&old).unwrap()).unwrap();
    let project = project_json(&f);
    let disk = f.slot.join("disk.json");
    let before = byte_snapshot(&[&project, &f.conf, &f.overlay, &disk, &receipt_path]);
    let prior = f.env.micro_calls_log();
    let out = run(
        &f,
        &[
            "project",
            "destroy",
            "-f",
            f.manifest.to_str().unwrap(),
            "--confirm",
        ],
        &[],
    );
    assert_fail(&out, "old Stop receipt cannot authorize modern Purge");
    assert_eq!(
        byte_snapshot(&[&project, &f.conf, &f.overlay, &disk, &receipt_path]),
        before
    );
    assert_eq!(
        f.env.micro_calls_log().matches("purge ").count(),
        prior.matches("purge ").count()
    );
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn corrupt_disk_proof_refuses_purge_and_preserves_all_files() {
    let f = fixture("r24", &["w"]);
    set_phase(&f, "w", "destroying");
    fs::write(f.slot.join("disk.json"), b"{corrupt").unwrap();
    let project = project_json(&f);
    let before = byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]);
    let out = run(
        &f,
        &[
            "project",
            "destroy",
            "-f",
            f.manifest.to_str().unwrap(),
            "--confirm",
        ],
        &[],
    );
    assert_fail(&out, "corrupt disk identity cannot authorize purge");
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid disk.json proof"));
    assert_eq!(
        byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]),
        before
    );
    assert!(f.slot.exists());
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn admitted_resume_waits_for_its_pending_claim_then_becomes_ready() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture("rp", &["worker"]);
    let previous: serde_json::Value =
        serde_json::from_slice(&fs::read(project_json(&f)).unwrap()).unwrap();
    let disk_id = previous["machines"]["worker"]["disk_id"].as_str().unwrap();
    assert_eq!(
        disk_id.len(),
        32,
        "fixture already has a canonical exact disk"
    );
    let spawn_count = || {
        f.env
            .micro_calls_log()
            .lines()
            .filter(|line| *line == "spawn")
            .count()
    };
    let initial_spawns = spawn_count();
    let shim = fs::read_to_string(&f.env.micro_shim).unwrap();
    let injection = r#"  status)
    if [ -f "$FAKE/state.$name" ] && [ ! -e "$FAKE/pending-start-reported" ]; then
      printf 'seen\n' > "$FAKE/pending-start-reported"
      python3 -c 'import json,sys
spec=json.load(open(sys.argv[1]))
assert spec["intent"] == "resume"
print(json.dumps(dict(schema_version=2, name=spec["name"], state="process_unknown", pid=None,
  image=None, pending_spawn=dict(schema_version=1, name=spec["name"],
  owner_run_id=spec["owner_run_id"], generation=spec["generation"],
  attempt_id=spec["attempt_id"], disk_id=spec["disk_id"]))))' "$FAKE/binding.$name.json"
      exit $?
    fi
"#;
    let pending_shim = f.env.tmp.join("fake-vmicro-pending");
    assert!(shim.contains("  status)\n"));
    fs::write(&pending_shim, shim.replacen("  status)\n", injection, 1)).unwrap();
    fs::set_permissions(&pending_shim, fs::Permissions::from_mode(0o700)).unwrap();

    let output = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[("VMCRATE_MICRO_BIN", pending_shim.to_str().unwrap())],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(f.env.tmp.join("fake/pending-start-reported").is_file());
    assert_eq!(spawn_count(), initial_spawns + 1);
    let current: serde_json::Value =
        serde_json::from_slice(&fs::read(project_json(&f)).unwrap()).unwrap();
    let old = &previous["machines"]["worker"];
    let new = &current["machines"]["worker"];
    assert_eq!(new["phase"], "ready");
    assert_eq!(new["disk_id"], old["disk_id"]);
    assert_eq!(new["generation"], old["generation"]);
    assert_ne!(new["attempt_id"], old["attempt_id"]);
    assert_eq!(fs::read(&f.overlay).unwrap(), b"overlay-bytes");
}

/// A status record without `attempt_id` for a machine with a recorded attempt
/// is refused everywhere, never accepted: `apply` reports the unconfirmed
/// observation as Uncertain (exit 6) before any effect — the machine already
/// has a record whose earlier effects cannot be confirmed, so the refusal is
/// not a pre-effect Invalid — `status` reports the refusal as an unknown
/// binding and exits 1, and `exec` is refused as a management failure
/// without any provider exec.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)] // Structural debt (r11-s4d inventory): one legacy-record refusal sequence asserted per command surface
fn status_record_without_attempt_id_is_refused_never_accepted() {
    let f = fixture("r25legacy", &["w"]);
    set_phase(&f, "w", "ready");
    fs::write(f.env.tmp.join("fake/state.w"), "running\n").unwrap();
    let knob = ("FAKE_MICRO_LEGACY_STATUS", "1");
    let calls = f.env.micro_calls_log();
    let project = project_json(&f);
    let before = byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]);

    let applied = run(
        &f,
        &["project", "apply", "-f", f.manifest.to_str().unwrap()],
        &[knob],
    );
    assert_eq!(
        applied.status.code(),
        Some(6),
        "unbound record must leave apply uncertain (6) before any effect: {}",
        out_str_of(&applied)
    );
    assert!(
        String::from_utf8_lossy(&applied.stderr).contains("no attempt binding"),
        "{}",
        out_str_of(&applied)
    );
    let after = f.env.micro_calls_log();
    assert_eq!(
        after.matches("spawn").count(),
        calls.matches("spawn").count(),
        "no spawn may follow an unbound status record"
    );
    assert!(
        !after[calls.len()..].contains("stop --name"),
        "no stop call may follow an unbound status record"
    );
    assert_eq!(
        byte_snapshot(&[&project, &f.conf, &f.overlay, &f.slot.join("disk.json")]),
        before,
        "a refused apply must not mutate the registry"
    );

    let status = run(
        &f,
        &["project", "status", "-f", f.manifest.to_str().unwrap()],
        &[knob],
    );
    assert_eq!(status.status.code(), Some(1), "{}", out_str_of(&status));
    assert!(
        String::from_utf8_lossy(&status.stdout).contains("w\tunknown\tready"),
        "{}",
        out_str_of(&status)
    );
    let status_json = run(
        &f,
        &[
            "project",
            "status",
            "-f",
            f.manifest.to_str().unwrap(),
            "-o",
            "json",
        ],
        &[knob],
    );
    assert_eq!(
        status_json.status.code(),
        Some(1),
        "{}",
        out_str_of(&status_json)
    );
    let report: serde_json::Value = serde_json::from_slice(&status_json.stdout).unwrap();
    assert_eq!(
        report["machines"][0]["binding"],
        "unknown:runtime_observation_failed"
    );
    assert!(
        report["machines"][0]["diagnostics"][0]["message"]
            .as_str()
            .unwrap()
            .contains("no attempt binding"),
        "{}",
        report["machines"][0]["diagnostics"]
    );

    let exec_plain = run(
        &f,
        &[
            "project",
            "exec",
            "-f",
            f.manifest.to_str().unwrap(),
            "w",
            "--",
            "/usr/bin/true",
        ],
        &[knob],
    );
    assert_eq!(
        exec_plain.status.code(),
        Some(200),
        "a management refusal is 200 without -o json: {}",
        out_str_of(&exec_plain)
    );
    assert!(
        String::from_utf8_lossy(&exec_plain.stderr).contains("no attempt binding"),
        "{}",
        out_str_of(&exec_plain)
    );
    let exec_json = run(
        &f,
        &[
            "project",
            "exec",
            "-f",
            f.manifest.to_str().unwrap(),
            "w",
            "-o",
            "json",
            "--",
            "/usr/bin/true",
        ],
        &[knob],
    );
    assert_eq!(
        exec_json.status.code(),
        Some(1),
        "{}",
        out_str_of(&exec_json)
    );
    let document: serde_json::Value = serde_json::from_slice(&exec_json.stdout).unwrap();
    assert_eq!(document["schema"], "veltile.dev/error/v1");
    assert_eq!(document["error"]["exit_code"], 1);
    assert!(
        !f.env
            .micro_calls_log()
            .lines()
            .any(|line| line.starts_with("exec ")),
        "no provider exec may happen: {}",
        f.env.micro_calls_log()
    );
}

/// The degenerate case the old compatibility path ACCEPTED: the recorded
/// attempt id equals the machine's generation, and the provider answers the
/// bound stop with a legacy stop receipt (no `attempt_id`). The stop is never
/// confirmed — the outcome is Uncertain, the machine stays `stopping`, and
/// the registry is byte-identical.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn legacy_stop_receipt_never_confirms_an_attempt_equal_to_the_generation() {
    let f = fixture("r26gen", &["w"]);
    set_phase(&f, "w", "stopping");
    let _ = fs::remove_file(f.env.tmp.join("fake/state.w"));
    let project = project_json(&f);
    let mut journal: serde_json::Value =
        serde_json::from_slice(&fs::read(&project).unwrap()).unwrap();
    let generation = journal["machines"]["w"]["generation"]
        .as_str()
        .unwrap()
        .to_owned();
    journal["machines"]["w"]["attempt_id"] = serde_json::json!(generation);
    fs::write(&project, serde_json::to_vec_pretty(&journal).unwrap()).unwrap();
    let binding = f.env.tmp.join("fake/binding.w.json");
    let mut spec: serde_json::Value = serde_json::from_slice(&fs::read(&binding).unwrap()).unwrap();
    spec["attempt_id"] = serde_json::json!(generation);
    fs::write(&binding, spec.to_string()).unwrap();

    let before = fs::read(&project).unwrap();
    let conf_before = fs::read(&f.conf).unwrap();
    let out = run(
        &f,
        &["project", "stop", "-f", f.manifest.to_str().unwrap()],
        &[("FAKE_MICRO_STOP_RECEIPT", "legacy")],
    );
    assert_eq!(
        out.status.code(),
        Some(6),
        "a receipt without attempt_id must leave the stop unconfirmed: {}",
        out_str_of(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("w\tfailed\t6"),
        "{}",
        out_str_of(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("stop not confirmed"),
        "{}",
        out_str_of(&out)
    );
    let journal: serde_json::Value = serde_json::from_slice(&fs::read(&project).unwrap()).unwrap();
    assert_eq!(journal["machines"]["w"]["phase"], "stopping");
    assert_eq!(
        fs::read(&project).unwrap(),
        before,
        "registry must not change"
    );
    assert_eq!(fs::read(&f.conf).unwrap(), conf_before);
}

/// A status failure after a successful spawn is an unconfirmed start: the
/// outcome is Uncertain (exit 6) with the machine left in `starting`, never
/// an Invalid refusal of something that may already be running.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn post_spawn_status_failure_is_uncertain_not_invalid() {
    use sha2::Digest as _;
    let env = setup("r27post");
    let bundle = env.tmp.join("image");
    fs::create_dir(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"rootfs").unwrap();
    let digest = canonical_bundle_digest(&bundle);
    let manifest = env.tmp.join("r27.yaml");
    fs::write(
        &manifest,
        format!(
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: w\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"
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
    let out = env.run(
        &["project", "apply", "-f", manifest.to_str().unwrap()],
        &[
            ("VMCRATE_MICRO_BIN", env.micro_shim.to_str().unwrap()),
            ("FAKE_MICRO_STATUS_EXIT_AFTER_SPAWN", "1"),
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(6),
        "an unconfirmed start is Uncertain: {}",
        out_str_of(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("w\tfailed\t6"),
        "{}",
        out_str_of(&out)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("apply stopped at 'w' (exit 6)"),
        "{}",
        out_str_of(&out)
    );
    let journal: serde_json::Value = serde_json::from_slice(
        &fs::read(
            env.state_dir()
                .join("p")
                .join(&owner[..25])
                .join("project.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(journal["machines"]["w"]["phase"], "starting");
    assert!(env.micro_calls_log().contains("spawn"));
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn out_str_of(output: &std::process::Output) -> String {
    format!(
        "exit={}\n--stdout--\n{}--stderr--\n{}",
        output
            .status
            .code()
            .map_or_else(|| "signal".into(), |code| code.to_string()),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}
