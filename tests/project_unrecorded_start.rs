//! The unrecorded-start dead end, pinned end to end: a micro machine whose
//! `apply` spawn the runtime refused before recording it refuses every
//! remaining project command, touches nothing, and never even asks the
//! runtime to stop or purge. This documents today's behaviour — the refusal
//! is correct (a receipt keyed by generation and attempt cannot exist for an
//! attempt the runtime never saw); the messages name the state and the
//! README.md#unrecorded-start explains why state must be preserved.
#![cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]

mod common;

#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
use common::setup;
#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
use sha2::{Digest as _, Sha256};
#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
use std::fs;

/// The full lifecycle, in order, with exact exit codes and full refusal
/// texts: apply (exit 6, "start not confirmed"), apply again, stop,
/// stop --force, destroy and destroy --confirm all refuse; the fake runtime
/// receives no `stop` and no `purge`; project.json is byte-identical from
/// the refused apply to the last refusal.
#[cfg(all(unix, target_os = "macos", target_arch = "aarch64"))]
#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)] // Structural debt (r11-s4d inventory): one pinned end-to-end refusal sequence
fn an_unrecorded_start_refuses_every_command_and_changes_nothing() {
    let env = setup("us");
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
    let file = manifest.to_string_lossy().into_owned();
    let bin = env.micro_shim.to_str().unwrap();
    let run = |args: &[&str], extra: &[(&str, &str)]| {
        let mut vars: Vec<(&str, &str)> = vec![("VMCRATE_MICRO_BIN", bin)];
        vars.extend_from_slice(extra);
        env.run(args, &vars)
    };

    // The spawn is refused before the runtime records anything: exit 6
    // (uncertain — an effect may have happened), phase Starting, no disk.
    let apply = run(
        &["project", "apply", "-f", &file],
        &[("FAKE_MICRO_SPAWN_EXIT", "1")],
    );
    assert_eq!(apply.status.code(), Some(6), "{}", common::out_str(&apply));
    let text = common::out_str(&apply);
    assert!(text.contains("start not confirmed"), "{text}");
    assert!(
        text.contains("inspect project status and its log"),
        "{text}"
    );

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
    let state: serde_json::Value = serde_json::from_slice(&fs::read(&project).unwrap()).unwrap();
    assert_eq!(state["machines"]["w"]["phase"], "starting");
    assert_eq!(state["machines"]["w"]["disk_id"], serde_json::Value::Null);
    let attempt = state["machines"]["w"]["attempt_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(attempt.len(), 32, "the recorded attempt is a 32-hex id");

    // `status -o json` names the state: recorded starting, no runtime record.
    let status = run(&["project", "status", "-f", &file, "-o", "json"], &[]);
    assert_eq!(
        status.status.code(),
        Some(1),
        "{}",
        common::out_str(&status)
    );
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    let machine = &report["machines"][0];
    assert_eq!(machine["phase"], "starting", "{report}");
    assert_eq!(
        machine["runtime"], "unknown (no runtime record)",
        "{report}"
    );
    assert_eq!(machine["binding"], "unknown:runtime_observation_absent");
    assert_eq!(
        machine["diagnostics"][0]["code"],
        "runtime_observation_absent"
    );
    assert_eq!(machine["attempt_id"], attempt.as_str());

    // The state file every refusal must preserve, byte for byte.
    let before = fs::read(&project).unwrap();
    let calls_before = env.micro_calls_log();

    let apply_text = "'w': reconciliation_required: the runtime has no record of the interrupted start, so project stop cannot confirm it; see https://github.com/veltile/vmcrate#unrecorded-start";
    let apply_again = run(&["project", "apply", "-f", &file], &[]);
    assert_eq!(
        apply_again.status.code(),
        Some(1),
        "{}",
        common::out_str(&apply_again)
    );
    assert!(
        String::from_utf8_lossy(&apply_again.stderr).contains(apply_text),
        "{}",
        common::out_str(&apply_again)
    );

    let stop_text = format!(
        "w: the runtime has no record of start attempt {attempt}; no stop receipt can prove it ended, so stop cannot confirm it. Nothing was changed. See https://github.com/veltile/vmcrate#unrecorded-start."
    );
    for args in [
        vec!["project", "stop", "-f", file.as_str()],
        vec!["project", "stop", "-f", file.as_str(), "--force"],
    ] {
        let stop = run(&args, &[]);
        assert_eq!(stop.status.code(), Some(1), "{}", common::out_str(&stop));
        assert!(
            String::from_utf8_lossy(&stop.stderr).contains(&stop_text),
            "{}",
            common::out_str(&stop)
        );
    }

    let destroy_text = "w: stop and confirm the project is stopped before destroy";
    for args in [
        vec!["project", "destroy", "-f", file.as_str()],
        vec!["project", "destroy", "-f", file.as_str(), "--confirm"],
    ] {
        let destroy = run(&args, &[]);
        assert_eq!(
            destroy.status.code(),
            Some(1),
            "{}",
            common::out_str(&destroy)
        );
        assert!(
            String::from_utf8_lossy(&destroy.stderr).contains(destroy_text),
            "{}",
            common::out_str(&destroy)
        );
    }

    // Nothing was written, and the runtime was never asked to stop or purge.
    assert_eq!(fs::read(&project).unwrap(), before, "project.json changed");
    let calls = env.micro_calls_log();
    assert_eq!(
        calls.matches("spawn").count(),
        calls_before.matches("spawn").count(),
        "a refusal spawned again: {calls}"
    );
    assert!(
        !calls
            .lines()
            .any(|line| line.starts_with("stop") || line.starts_with("purge")),
        "the runtime was asked to stop or purge: {calls}"
    );
}
