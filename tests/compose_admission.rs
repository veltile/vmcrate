//! Public CLI tests: admission is read-only, never a call to Compose up.
#![cfg(unix)]
mod common;

use common::{Env, assert_fail, assert_success, setup};
use serde_json::Value;
use std::fs;

const MANIFEST: &str = "settings:\n  prefix: p-\nvm:\n  - name: work\n    os: linux\n    image: base\n    cpu: 2\n    memory_mb: 4096\n    disk_gb: 60\n";

fn inspect(env: &Env, expected: Option<&str>, success: bool) -> Value {
    let file = env.tmp.join("compose.yaml");
    let mut args = vec!["compose", "-f", file.to_str().unwrap(), "plan", "--json"];
    if let Some(id) = expected {
        args.extend(["--expect-plan-id", id]);
    }
    let out = env.run(&args, &[]);
    if success {
        assert_success(&out, "advisory preview");
    } else {
        assert_fail(&out, "reject stale or unverifiable comparison");
        assert_eq!(out.status.code(), Some(1));
    }
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["apply_ready"], false);
    assert_eq!(value["admission"]["mode"], "read_only");
    assert_eq!(value["admission"]["schema_version"], 1);
    assert!(env.calls_log().lines().all(|l| l == "list"));
    assert!(env.micro_calls_log().is_empty());
    assert!(!env.tmp.join("home/.ssh").exists());
    assert!(!env.tmp.join("fake/ssh.log").exists());
    value
}

fn existing(env: &Env) {
    fs::write(env.tmp.join("compose.yaml"), MANIFEST).unwrap();
    fs::write(env.tmp.join("fake/names"), "p-work\n").unwrap();
    fs::write(env.state_dir().join("p-work.conf"),
        "BACKEND=tart\nMODE=full\nBASE_IMAGE=base\nOS=linux\nCPU=2\nMEMORY_MB=4096\nDISK_GB=60\nCREATED=2026-01-01 00:00:00\nSSH_PASSWORD=private-value\n").unwrap();
    fs::write(env.state_dir().join("p-work.mounts"), "").unwrap();
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn current_and_stale_preview_ids_never_initialize_state() {
    let env = setup("admission-new");
    fs::remove_dir(env.state_dir()).unwrap();
    fs::write(env.tmp.join("compose.yaml"), MANIFEST).unwrap();
    let preview = inspect(&env, None, true);
    let id = preview["plan_id"].as_str().unwrap();
    assert_eq!(preview["admission"]["comparison"], "not_requested");
    let checked = inspect(&env, Some(id), true);
    assert_eq!(checked["plan_id"], id);
    assert_eq!(checked["admission"]["comparison"], "matched");
    assert_eq!(
        checked["admission"]["local_metadata"],
        "absent_at_both_reads"
    );
    assert_eq!(
        checked["admission"]["services"][0]["binding"],
        "vacant_unreserved"
    );
    fs::write(
        env.tmp.join("compose.yaml"),
        MANIFEST.replace("cpu: 2", "cpu: 4"),
    )
    .unwrap();
    let changed = inspect(&env, Some(id), false);
    assert_eq!(changed["admission"]["comparison"], "stale");
    assert_eq!(changed["services"], checked["services"]);
    assert_ne!(changed["plan_id"], id);
    assert!(!env.state_dir().exists());
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn malformed_ids_do_not_even_read_the_project_or_probe_inventory() {
    let env = setup("admission-invalid");
    fs::remove_dir(env.state_dir()).unwrap();
    let valid_hash = "0".repeat(64);
    for id in [
        format!("v2:sha256:{valid_hash}"),
        format!("v1:sha256:{}", "A".repeat(64)),
        format!("v1:sha256:{valid_hash}x"),
        format!("v1:sha256:{valid_hash} "),
        "v1:sha256:do-not-print".into(),
        "v1:sha256:".into(),
    ] {
        let out = env.run(
            &[
                "compose",
                "-f",
                "missing-file.yaml",
                "plan",
                "--expect-plan-id",
                &id,
            ],
            &[],
        );
        assert_fail(&out, "invalid expected id");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("exactly 64"), "{stderr}");
        assert!(!stderr.contains("do-not-print"));
    }
    assert!(env.calls_log().is_empty());
    assert!(!env.state_dir().exists());
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn local_metadata_does_not_prove_project_ownership_or_provider_generation() {
    let env = setup("admission-existing");
    existing(&env);
    let preview = inspect(&env, None, true);
    let id = preview["plan_id"].as_str().unwrap();
    let checked = inspect(&env, Some(id), true);
    assert_eq!(checked["services"][0]["action"], "start");
    assert_eq!(
        checked["admission"]["local_metadata"],
        "equal_at_both_reads"
    );
    let evidence = &checked["admission"]["services"][0];
    assert_eq!(evidence["binding"], "local_metadata_only");
    let blockers = evidence["write_blockers"].as_array().unwrap();
    assert!(blockers.iter().any(|b| b == "project_ownership_unverified"));
    assert!(
        blockers
            .iter()
            .any(|b| b == "provider_generation_unverified")
    );
    assert!(!checked.to_string().contains("private-value"));
    assert_eq!(fs::read_dir(env.state_dir()).unwrap().count(), 2);
    fs::write(env.tmp.join("fake/state.p-work"), "running").unwrap();
    let changed = inspect(&env, Some(id), false);
    assert_eq!(changed["admission"]["comparison"], "stale");
    assert_eq!(changed["services"][0]["action"], "noop");
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn same_id_is_inconclusive_if_metadata_changes_during_observation() {
    let env = setup("admission-race");
    existing(&env);
    // Simulate an independent cooperating-writer race *inside* the local shim.
    // A PID file is private revision data, not a public fingerprint input.
    fs::write(
        &env.shim,
        r#"#!/bin/bash
printf '%s\n' "$*" >> "$VMCRATE_FAKE_DIR/calls.log"
if [ -e "$VMCRATE_FAKE_DIR/race" ]; then echo 123 > "$VMCRATE_STATE_DIR/p-work.pid"; fi
echo 'Source Name Disk State'
echo 'local p-work 4 stopped'
"#,
    )
    .unwrap();
    let preview = inspect(&env, None, true);
    let id = preview["plan_id"].as_str().unwrap();
    fs::write(env.tmp.join("fake/race"), "").unwrap();
    let checked = inspect(&env, Some(id), false);
    assert_eq!(checked["plan_id"], id);
    assert_eq!(checked["admission"]["comparison"], "unverifiable");
    assert_eq!(checked["admission"]["local_metadata"], "changed");
    assert_eq!(fs::read_dir(env.state_dir()).unwrap().count(), 3);
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn unsupported_features_are_explicit_but_not_disclosed() {
    let env = setup("admission-features");
    let manifest = MANIFEST.replace(
        "image: base",
        &format!("image: registry/app@sha256:{}", "a".repeat(64)),
    );
    fs::write(
        env.tmp.join("compose.yaml"),
        format!(
            "{manifest}    secrets: [PRIVATE_KEY_NAME]\n    provision: [private-provision.sh]\n"
        ),
    )
    .unwrap();
    let preview = inspect(&env, None, true);
    let evidence = &preview["admission"]["services"][0];
    assert_eq!(evidence["image"], "declared_oci_digest");
    let blockers = evidence["write_blockers"].as_array().unwrap();
    for key in [
        "provision",
        "secrets",
        "image_contents_unverified",
        "atomic_reservation_unavailable",
    ] {
        assert!(blockers.iter().any(|b| b == key));
    }
    assert!(!preview.to_string().contains("PRIVATE_KEY_NAME"));
    assert!(!preview.to_string().contains("private-provision.sh"));
    fs::write(env.tmp.join("fake/names"), "p-work\n").unwrap();
    let unowned = inspect(&env, None, true);
    assert_eq!(unowned["blocked"], true);
    let checked = inspect(&env, unowned["plan_id"].as_str(), false);
    assert_eq!(checked["admission"]["comparison"], "unverifiable");
    assert_eq!(fs::read_dir(env.state_dir()).unwrap().count(), 0);
}

#[test]
#[ignore = "historical fixture for removed Compose CLI"]
fn linked_or_unavailable_metadata_never_confirms_an_existing_machine() {
    let env = setup("admission-link");
    existing(&env);
    let preview = inspect(&env, None, true);
    let id = preview["plan_id"].as_str().unwrap();
    std::os::unix::fs::symlink(
        env.tmp.join("not-a-pid"),
        env.state_dir().join("p-work.pid"),
    )
    .unwrap();
    let check = inspect(&env, Some(id), false);
    assert_eq!(check["plan_id"], id);
    assert_eq!(check["admission"]["comparison"], "unverifiable");
    assert_eq!(check["admission"]["local_metadata"], "unavailable");
    assert!(!env.tmp.join("not-a-pid").exists());
    fs::hard_link(
        env.state_dir().join("p-work.conf"),
        env.tmp.join("other.conf"),
    )
    .unwrap();
    let linked = inspect(&env, None, true);
    assert_eq!(linked["services"][0]["action"], "blocked");
    assert_eq!(linked["services"][0]["reason"], "ownership_unverified");
    assert_eq!(fs::read_dir(env.state_dir()).unwrap().count(), 3);
}
