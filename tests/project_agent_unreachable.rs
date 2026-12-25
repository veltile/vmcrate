//! A recorded attempt whose guest is initially unreachable cannot be
//! forcibly retired. A checked Stop of the same recovered attempt and
//! typed Purge authorize its exact provider-only disk.
#![cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]

mod common;

#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
use common::setup;
#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
use sha2::{Digest as _, Sha256};
#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
use std::fs;

#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
struct Fixture {
    env: common::Env,
    file: String,
    project: std::path::PathBuf,
    disk_json: std::path::PathBuf,
    generation: String,
    attempt: String,
}

/// Seed the image bundle and the one-machine micro manifest; return the
/// manifest path and the canonical bundle digest.
#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
fn seeded_micro_bundle(env: &common::Env) -> (std::path::PathBuf, String) {
    let bundle = env.tmp.join("image");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
    fs::write(bundle.join("rootfs.ext4"), b"disk").unwrap();
    let digest = common::canonical_bundle_digest(&bundle);
    let manifest = env.tmp.join("veltile.yaml");
    fs::write(
        &manifest,
        format!(
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: w\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"
        ),
    )
    .unwrap();
    (manifest, digest)
}

/// Apply a micro machine whose spawn succeeds but whose guest agent never
/// answers: exit 6, phase Starting, attempt recorded, disk recorded only by
/// the provider's `disk.json`. The readiness wait runs its whole 35 s budget.
#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
fn fixture(tag: &str) -> Fixture {
    let env = setup(tag);
    let (manifest, _digest) = seeded_micro_bundle(&env);
    let file = manifest.to_string_lossy().into_owned();
    let bin = env.micro_shim.to_str().unwrap();
    let owner = format!(
        "p{:x}",
        Sha256::digest(
            manifest
                .canonicalize()
                .unwrap()
                .as_os_str()
                .as_encoded_bytes()
        )
    );
    let project = env
        .state_dir()
        .join("p")
        .join(&owner[..25])
        .join("project.json");
    let run = |args: &[&str], extra: &[(&str, &str)]| {
        let mut vars: Vec<(&str, &str)> = vec![("VMCRATE_MICRO_BIN", bin)];
        vars.extend_from_slice(extra);
        env.run(args, &vars)
    };

    let apply = run(
        &["project", "apply", "-f", &file],
        &[("FAKE_MICRO_SPAWN_STATE", "agent_unreachable")],
    );
    assert_eq!(apply.status.code(), Some(6), "{}", common::out_str(&apply));
    let text = common::out_str(&apply);
    assert!(
        text.contains(
            "guest agent did not become ready (agent_unreachable); state remains Starting"
        ),
        "{text}"
    );

    let state: serde_json::Value = serde_json::from_slice(&fs::read(&project).unwrap()).unwrap();
    let machine = &state["machines"]["w"];
    assert_eq!(machine["phase"], "starting");
    assert_eq!(machine["disk_id"], serde_json::Value::Null);
    let generation = machine["generation"].as_str().unwrap().to_owned();
    let attempt = machine["attempt_id"].as_str().unwrap().to_owned();
    let project_dir = env.state_dir().join("p").join(&owner[..25]);
    let disk_json = project_dir.join("micro").join("w").join("disk.json");
    // The provider wrote the disk identity before the VM ever started — the
    // proof destroy can resolve when no start ever completed.
    let disk: serde_json::Value = serde_json::from_slice(&fs::read(&disk_json).unwrap()).unwrap();
    assert!(
        disk["disk_id"].as_str().is_some_and(|id| !id.is_empty()),
        "{disk}"
    );
    Fixture {
        env,
        file,
        project,
        disk_json,
        generation,
        attempt,
    }
}

#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
fn run(f: &Fixture, args: &[&str], extra: &[(&str, &str)]) -> std::process::Output {
    let bin = f.env.micro_shim.to_str().unwrap();
    let mut vars: Vec<(&str, &str)> = vec![("VMCRATE_MICRO_BIN", bin)];
    vars.extend_from_slice(extra);
    f.env.run(args, &vars)
}

/// The purge was bound to the recorded generation, the recorded attempt and
/// the disk identity the provider wrote before the VM started, and it was
/// the only purge this fixture produced.
#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
fn assert_purge_was_bound_to_the_recorded_attempt(
    f: &Fixture,
    disk_id: &str,
    purges_before: usize,
) {
    let calls = f.env.micro_calls_log();
    assert_eq!(
        calls.matches("purge ").count(),
        purges_before + 1,
        "{calls}"
    );
    let purge = calls
        .lines()
        .find(|line| line.starts_with("purge "))
        .expect("the fake runtime received the purge call");
    assert!(
        purge.contains(&format!("--generation {}", f.generation)),
        "{purge}"
    );
    assert!(
        purge.contains(&format!("--attempt {}", f.attempt)),
        "{purge}"
    );
    assert!(
        purge.contains(&format!("--disk-id {disk_id} --flush-guest")),
        "{purge}"
    );
}

/// Force is never a substitute for checked guest shutdown. Recover
/// the same attempt, then use the exact disk proof for typed Purge.
#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
#[test]
fn an_agent_unreachable_start_refuses_force_then_checked_recovery_destroys() {
    let f = fixture("au");

    let stop = run(
        &f,
        &["project", "stop", "-f", &f.file],
        &[("FAKE_MICRO_FLUSH_REFUSE", "true")],
    );
    assert_eq!(stop.status.code(), Some(6), "{}", common::out_str(&stop));
    let text = common::out_str(&stop);
    assert!(text.contains("stop not confirmed"), "{text}");
    assert!(text.contains("--force skips guest flush"), "{text}");

    assert_force_and_destroy_refused(&f);
    checked_agent_recovery(&f);

    let status = run(&f, &["project", "status", "-f", &f.file, "-o", "json"], &[]);
    assert_eq!(
        status.status.code(),
        Some(0),
        "{}",
        common::out_str(&status)
    );
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(report["machines"][0]["phase"], "stopped", "{report}");

    let preview = run(&f, &["project", "destroy", "-f", &f.file], &[]);
    assert_eq!(
        preview.status.code(),
        Some(0),
        "{}",
        common::out_str(&preview)
    );
    assert!(
        String::from_utf8_lossy(&preview.stdout).contains("w\twould delete its virtual disk"),
        "{}",
        common::out_str(&preview)
    );

    let calls_before = f.env.micro_calls_log().matches("purge ").count();
    let disk_id: String = serde_json::from_slice::<serde_json::Value>(
        &fs::read(&f.disk_json).unwrap(),
    )
    .unwrap()["disk_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let confirm = run(&f, &["project", "destroy", "-f", &f.file, "--confirm"], &[]);
    assert_eq!(
        confirm.status.code(),
        Some(0),
        "{}",
        common::out_str(&confirm)
    );
    assert!(
        String::from_utf8_lossy(&confirm.stdout).contains("w\tdestroyed"),
        "{}",
        common::out_str(&confirm)
    );

    // The purge was bound to the recorded generation, the recorded attempt
    // and the disk identity the provider wrote before the VM started.
    assert_purge_was_bound_to_the_recorded_attempt(&f, &disk_id, calls_before);

    let state: serde_json::Value = serde_json::from_slice(&fs::read(&f.project).unwrap()).unwrap();
    assert_eq!(
        state["machines"].as_object().unwrap().len(),
        0,
        "a machine survived destroy: {state}"
    );
}

#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
fn assert_force_and_destroy_refused(f: &Fixture) {
    let force = run(f, &["project", "stop", "-f", &f.file, "--force"], &[]);
    assert_eq!(force.status.code(), Some(6), "{}", common::out_str(&force));
    let blocked = run(f, &["project", "destroy", "-f", &f.file, "--confirm"], &[]);
    assert!(!blocked.status.success());
    assert!(!f.env.micro_calls_log().contains("purge "));
}

#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
fn checked_agent_recovery(f: &Fixture) {
    fs::write(f.env.tmp.join("fake/state.w"), "running\n").unwrap();
    let stop = run(f, &["project", "stop", "-f", &f.file], &[]);
    assert_eq!(stop.status.code(), Some(0), "{}", common::out_str(&stop));
}

/// The order regression: without `disk.json` the destroy refuses BEFORE it
/// records `Destroying`, so the machine stays `stopped` and a retry refuses
/// the same way instead of entering the Destroying dead end.
#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
#[test]
fn destroy_without_disk_json_refuses_before_any_effect() {
    let f = fixture("ao");
    checked_agent_recovery(&f);

    fs::remove_file(&f.disk_json).unwrap();
    let before = fs::read(&f.project).unwrap();
    for _ in 0..2 {
        let confirm = run(&f, &["project", "destroy", "-f", &f.file, "--confirm"], &[]);
        assert_eq!(
            confirm.status.code(),
            Some(1),
            "{}",
            common::out_str(&confirm)
        );
        let text = common::out_str(&confirm);
        assert!(
            text.contains("VZ purge requires exact recorded disk identity"),
            "{text}"
        );
        assert!(text.contains("disk.json"), "{text}");
        assert!(!f.env.micro_calls_log().contains("purge "), "{text}");

        let status = run(&f, &["project", "status", "-f", &f.file, "-o", "json"], &[]);
        let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
        assert_eq!(report["machines"][0]["phase"], "stopped", "{report}");
        assert_eq!(fs::read(&f.project).unwrap(), before);
    }
}
