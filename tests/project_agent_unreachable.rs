//! The other failed-start variant, the common one: the runtime RECORDED the
//! attempt (spawn succeeded, the guest agent never came up, status reports
//! `agent_unreachable`). Nothing is a dead end here: `project stop` refuses
//! only the unconfirmed guest flush (exit 6), `project stop --force` records
//! `Stopped`, and `project destroy --confirm` purges against the runtime's
//! receipt, resolving the disk identity from the provider's `disk.json` —
//! which exists even though no start ever completed. Pinned against the
//! order regression where destroy refused `missing recorded disk identity`
//! after it had already recorded `Destroying`.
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
    assert!(purge.contains(&format!("--disk-id {disk_id}")), "{purge}");
}

/// The full recorded-attempt sequence with exact exit codes: stop refuses the
/// unconfirmed flush (6), stop --force records Stopped (0), the destroy
/// preview lists (0), destroy --confirm purges bound to the recorded
/// generation, attempt and the disk id from disk.json (0), and no machine is
/// left in the project state.
#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
#[test]
fn an_agent_unreachable_start_stops_force_stops_and_destroys() {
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

    let force = run(&f, &["project", "stop", "-f", &f.file, "--force"], &[]);
    assert_eq!(force.status.code(), Some(0), "{}", common::out_str(&force));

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

/// The order regression: without `disk.json` the destroy refuses BEFORE it
/// records `Destroying`, so the machine stays `stopped` and a retry refuses
/// the same way instead of entering the Destroying dead end.
#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
#[test]
fn destroy_without_disk_json_refuses_before_any_effect() {
    let f = fixture("ao");
    let force = run(&f, &["project", "stop", "-f", &f.file, "--force"], &[]);
    assert_eq!(force.status.code(), Some(0), "{}", common::out_str(&force));

    fs::remove_file(&f.disk_json).unwrap();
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
            text.contains("destroy could not read the disk identity"),
            "{text}"
        );
        assert!(text.contains("disk.json"), "{text}");
        assert!(text.contains("nothing was changed"), "{text}");

        let status = run(&f, &["project", "status", "-f", &f.file, "-o", "json"], &[]);
        let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
        assert_eq!(report["machines"][0]["phase"], "stopped", "{report}");
    }
}
