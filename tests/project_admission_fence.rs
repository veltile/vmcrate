//! Isolated, non-hypervisor CLI checks for project admission.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Self {
        // Use a short path, independently of the host's TMPDIR; the
        // application enforces the macOS Unix-socket path bound.
        let root = Path::new("/tmp").join(format!("bpf-{tag}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root.canonicalize().unwrap())
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vmcrate"))
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.0.join("home"))
            .env("VMCRATE_STATE_DIR", self.0.join("state"))
            .env("VMCRATE_BACKEND", "micro")
            .env("VMCRATE_MICRO_BIN", self.0.join("fake-micro"))
            .env("BEWRAY_ADMISSION_CALLS", self.0.join("calls"))
            .current_dir(&self.0)
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn fixture(tag: &str) -> Fixture {
    let f = Fixture::new(tag);
    for child in ["home", "state", "image"] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(f.0.join(child))
            .unwrap();
    }
    let fake = f.0.join("fake-micro");
    fs::write(
        &fake,
        r#"#!/bin/sh
printf '%s\n' "$1" >> "$BEWRAY_ADMISSION_CALLS"
case "$1" in
  --version) printf '%s\n' 'vmicro 0.1.0-fake';;
  capabilities) printf '%s\n' '{"schema_version":1,"delegated_spawn":true,"project_flush":true,"helpers":{"process_identity":true,"disk_id":true,"intent":true}}';;
  status)
    [ "$*" = 'status --name b --read-only' ] || exit 66
    printf '%s\n' '{"schema_version":2,"name":"b","state":"absent","pid":null,"image":null}'
    exit 129;;
  *) exit 66;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();

    f
}

const HEADER: &str = "apiVersion: bewray.dev/v1alpha1\nkind: Project\nmachines:\n";

#[test]
fn reserved_names_fail_before_project_state_creation() {
    let f = fixture("n");
    let manifest = f.0.join("bewray.yaml");
    for name in ["terminals", "TERMINALS"] {
        fs::write(&manifest, format!("{HEADER}  - name: {name}\n")).unwrap();
        let output = f.run(&["project", "validate", "bewray.yaml", "--json"]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["violations"][0]["code"], "reserved_machine_name");
        let output = f.run(&["project", "apply", "-f", "bewray.yaml"]);
        assert!(!output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("reserved_machine_name"));
    }
    assert!(!f.0.join("calls").exists());
    assert!(!f.0.join("state/p").exists());
}

#[test]
fn absent_unbound_starting_preflights_before_processing_an_earlier_machine() {
    let f = fixture("s");
    let manifest = f.0.join("bewray.yaml");
    let mut hash = Sha256::new();
    hash.update(b"vmicro-image-v1");
    for (name, bytes) in [("vmlinux", b"kernel".as_slice()), ("rootfs.ext4", b"disk")] {
        fs::write(f.0.join("image").join(name), bytes).unwrap();
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    }
    let digest = format!("sha256:{:x}", hash.finalize());
    let rows: String = ["a", "b"].iter().map(|name| {
        format!("  - name: {name}\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n")
    }).collect();
    fs::write(&manifest, format!("{HEADER}{rows}")).unwrap();
    let owner = format!(
        "p{:x}",
        Sha256::digest(manifest.as_os_str().as_encoded_bytes())
    );
    let prefix = f.0.join("state/p");
    let scope = prefix.join(&owner[..25]);
    for path in [&prefix, &scope] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let ledger = scope.join("project.json");
    let original = serde_json::to_vec(&json!({
        "owner": owner,
        "machines": {
            "b": {
                "desired": {"image": f.0.join("image"), "digest": digest, "cpu": 1, "memory": 512, "exec": false},
                "generation": "1234567890abcdef1234567890abcdef",
                "attempt_id": "abcd1234567890efabcd1234567890ef",
                "disk_id": null,
                "operation": "create",
                "phase": "starting"
            }
        }
    })).unwrap();
    fs::write(&ledger, &original).unwrap();

    // Check plan and apply against the same inputs. Check each independently
    // so a plan-only guard cannot hide an apply that mutates the first slot.
    let plan = f.run(&["project", "plan", "-f", "bewray.yaml"]);
    let apply = f.run(&["project", "apply", "-f", "bewray.yaml"]);
    assert!(
        fs::read(&ledger).unwrap() == original,
        "project ledger was mutated"
    );
    assert!(!scope.join("micro/a").exists());
    assert!(!scope.join("micro/b").exists());
    for output in [plan, apply] {
        assert!(!output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("reconciliation_required"),
            "{output:?}"
        );
    }
    let calls = fs::read_to_string(f.0.join("calls")).unwrap();
    assert!(
        calls
            .lines()
            .all(|call| matches!(call, "--version" | "capabilities" | "status")),
        "{calls}"
    );
}

#[test]
fn retained_runtime_artifacts_preflight_every_fresh_machine_without_mutation() {
    use std::os::unix::fs::{MetadataExt as _, symlink};

    for (tag, artifact, diagnostic) in [
        ("rs", "receipts/b", "retained_history"),
        ("rf", "receipts/b.json", "retained_history"),
        ("rr", "reservations/b.json", "retained_history"),
        ("rl", "receipts", "evidence_unavailable"),
    ] {
        let f = fixture(tag);
        let manifest = f.0.join("bewray.yaml");
        let mut hash = Sha256::new();
        hash.update(b"vmicro-image-v1");
        for (name, bytes) in [("vmlinux", b"kernel".as_slice()), ("rootfs.ext4", b"disk")] {
            fs::write(f.0.join("image").join(name), bytes).unwrap();
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
        let digest = format!("sha256:{:x}", hash.finalize());
        let rows: String = ["a", "b"].iter()
            .map(|name| format!("  - name: {name}\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"))
            .collect();
        fs::write(&manifest, format!("{HEADER}{rows}")).unwrap();
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let scope = f.0.join("state/p").join(&owner[..25]);
        let micro = scope.join("micro");
        let artifact = micro.join(artifact);
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(artifact.parent().unwrap())
            .unwrap();
        match tag {
            "rs" => fs::create_dir(&artifact).unwrap(),
            "rf" => fs::write(&artifact, b"retained opaque bytes").unwrap(),
            "rr" | "rl" => symlink(f.0.join("unresolved"), &artifact).unwrap(),
            _ => unreachable!(),
        }
        let metadata = fs::symlink_metadata(&artifact).unwrap();
        let plan = f.run(&["project", "plan", "-f", "bewray.yaml"]);
        let apply = f.run(&["project", "apply", "-f", "bewray.yaml"]);
        assert!(
            !scope.join("project.json").exists(),
            "admission wrote the ledger"
        );
        assert!(
            !micro.join("a").exists(),
            "admission mutated earlier fresh slot a"
        );
        assert!(
            !micro.join("b").exists(),
            "admission mutated blocked slot b"
        );
        for output in [plan, apply] {
            assert!(!output.status.success(), "{tag}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(diagnostic),
                "{tag}: {output:?}"
            );
        }
        let after = fs::symlink_metadata(&artifact).unwrap();
        assert_eq!((metadata.dev(), metadata.ino()), (after.dev(), after.ino()));
        if tag == "rf" {
            assert_eq!(fs::read(&artifact).unwrap(), b"retained opaque bytes");
        }
        let calls = fs::read_to_string(f.0.join("calls")).unwrap();
        assert!(
            calls
                .lines()
                .all(|verb| matches!(verb, "--version" | "capabilities")),
            "{calls}"
        );
    }
}

#[test]
fn purge_pending_preflights_fresh_and_resume_before_project_effects() {
    use std::os::unix::fs::{MetadataExt as _, symlink};

    for (tag, resume, kind, diagnostic) in [
        ("pf", false, "file", "purge_pending"),
        ("pr", true, "dangling", "purge_pending"),
        ("pd", true, "directory", "purge_pending"),
        ("pl", false, "namespace-alias", "evidence_unavailable"),
        ("pu", false, "unrelated", ""),
    ] {
        let f = fixture(tag);
        let manifest = f.0.join("bewray.yaml");
        let mut hash = Sha256::new();
        hash.update(b"vmicro-image-v1");
        for (name, bytes) in [("vmlinux", b"kernel".as_slice()), ("rootfs.ext4", b"disk")] {
            fs::write(f.0.join("image").join(name), bytes).unwrap();
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        }
        let digest = format!("sha256:{:x}", hash.finalize());
        let rows: String = ["a", "b"].iter()
            .map(|name| format!("  - name: {name}\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"))
            .collect();
        fs::write(&manifest, format!("{HEADER}{rows}")).unwrap();
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let scope = f.0.join("state/p").join(&owner[..25]);
        let micro = scope.join("micro");
        let locks = micro.join("locks");
        let ledger = scope.join("project.json");
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&micro)
            .unwrap();
        let artifact = if kind == "namespace-alias" {
            symlink(f.0.join("missing"), &locks).unwrap();
            locks
        } else {
            fs::DirBuilder::new().mode(0o700).create(&locks).unwrap();
            let marker = locks.join(if kind == "unrelated" {
                "other.purge-pending"
            } else {
                "b.purge-pending"
            });
            match kind {
                "file" | "unrelated" => fs::write(&marker, b"opaque purge state").unwrap(),
                "directory" => fs::create_dir(&marker).unwrap(),
                "dangling" => symlink(f.0.join("missing"), &marker).unwrap(),
                _ => unreachable!(),
            }
            marker
        };
        let original = resume.then(|| {
            let bytes = serde_json::to_vec(&json!({
                "owner": owner,
                "machines": {"b": {
                    "desired": {"image": f.0.join("image"), "digest": digest, "cpu": 1, "memory": 512, "exec": false},
                    "generation": "1234567890abcdef1234567890abcdef",
                    "attempt_id": "abcd1234567890efabcd1234567890ef",
                    "disk_id": "proved-disk", "operation": "stop", "phase": "stopped"
                }}
            })).unwrap();
            fs::write(&ledger, &bytes).unwrap();
            bytes
        });
        let files = || {
            let mut names: Vec<_> = fs::read_dir(&scope)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let before = fs::symlink_metadata(&artifact).unwrap();
        let names = files();
        let plan = f.run(&["project", "plan", "-f", "bewray.yaml"]);
        if kind == "unrelated" {
            assert!(plan.status.success(), "{tag}: {plan:?}");
            assert!(String::from_utf8_lossy(&plan.stdout).contains("b\tcreate"));
        } else {
            let apply = f.run(&["project", "apply", "-f", "bewray.yaml"]);
            for output in [plan, apply] {
                assert!(!output.status.success(), "{tag}: {output:?}");
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains(diagnostic),
                    "{tag}: {output:?}"
                );
            }
            assert!(!f.0.join("calls").exists(), "{tag}: provider was called");
        }
        if let Some(bytes) = original {
            assert_eq!(fs::read(&ledger).unwrap(), bytes);
        } else {
            assert!(!ledger.exists(), "{tag}: project ledger was created");
        }
        assert_eq!(
            files(),
            names,
            "{tag}: opened a project lock or changed state"
        );
        assert!(
            !micro.join("a").exists() && !micro.join("b").exists(),
            "{tag}: touched a runtime slot"
        );
        let after = fs::symlink_metadata(&artifact).unwrap();
        assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
        if kind == "file" || kind == "unrelated" {
            assert_eq!(fs::read(&artifact).unwrap(), b"opaque purge state");
        }
    }
}
