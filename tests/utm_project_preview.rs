//! Verify that the UTM project preview does not mutate state or bring back the old CLI.
#[cfg(target_os = "macos")]
mod mac {
    use serde_json::Value;
    use std::{fs, path::PathBuf, process::Command};

    struct Project(PathBuf);
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    impl Project {
        fn new(yaml: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "veltile-utm-preview-{}-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
            ));
            fs::create_dir(&path).unwrap();
            fs::write(path.join("veltile.yaml"), yaml).unwrap();
            Project(path)
        }
        fn run(&self, args: &[&str]) -> std::process::Output {
            let output = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
                .current_dir(&self.0)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", self.0.join("no-home"))
                .env("VMCRATE_STATE_DIR", self.0.join("no-state"))
                .env("VMCRATE_MICRO_BIN", self.0.join("no-provider"))
                .args(args)
                .output()
                .unwrap();
            for forbidden in ["no-home", "no-state", "missing.utm"] {
                assert!(!self.0.join(forbidden).exists(), "{forbidden} created");
            }
            output
        }
    }
    impl Drop for Project {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    const PROJECT: &str = "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: demo\n    mode: full\n    driver: utm\n    image: missing.utm\n    imageDigest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    fn json(output: &std::process::Output) -> Value {
        serde_json::from_slice(&output.stdout).unwrap_or_else(|err| panic!("{err}: {output:?}"))
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn valid_recorded_import_plans_start_blocked_without_any_runtime_probe() {
        use sha2::{Digest, Sha256};
        let p = Project::new(PROJECT);
        let manifest = p.0.join("veltile.yaml").canonicalize().unwrap();
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let parent = p.0.join("scratch-state");
        let state = parent.join("p").join(&owner[..25]);
        fs::create_dir_all(&state).unwrap();
        let content = serde_json::json!({"owner": owner, "machines": {"demo": {
            "desired": {"image": manifest.parent().unwrap().join("missing.utm"),
                "digest": format!("sha256:{}", "a".repeat(64)), "cpu": 2, "memory": 512,
                "exec": false, "network": false, "backend": "utm"},
            "generation": "a".repeat(32), "attempt_id": "b".repeat(32), "disk_id": null,
            "operation": "c".repeat(32), "phase": "stopped",
            "utm_import": {"schema": 1, "owner": owner, "machine": "demo", "generation": "a".repeat(32),
                "attempt": "b".repeat(32), "reservation": "c".repeat(32),
                "uuid": "DFEB2B30-0416-42BC-A155-A85DD9FBCB3F", "package": "/private/nonexistent.utm",
                "package_device": 1, "package_inode": 2, "config_sha256": "a".repeat(64)},
        }}}).to_string();
        let journal = state.join("project.json");
        fs::write(&journal, &content).unwrap();
        let exec = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_vmcrate"))
                .current_dir(&p.0)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("VMCRATE_STATE_DIR", &parent)
                .args(args)
                .output()
                .unwrap()
        };
        let plan = exec(&["project", "plan", "-o", "json"]);
        assert_eq!(plan.status.code(), Some(0), "{plan:?}");
        assert_eq!(json(&plan)["machines"][0]["action"], "utm-start-blocked");
        assert_eq!(json(&plan)["machines"][0]["runtime_evidence"], false);
        let apply = exec(&["project", "apply"]);
        assert_eq!(apply.status.code(), Some(3), "{apply:?}");
        assert!(
            String::from_utf8_lossy(&apply.stderr).contains("utm_launch_device_fence_unavailable")
        );
        assert_eq!(fs::read_to_string(journal).unwrap(), content);
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn pending_receipt_blocks_all_replay_and_stays_unknown() {
        use sha2::{Digest, Sha256};
        let p = Project::new(PROJECT);
        let manifest = p.0.join("veltile.yaml").canonicalize().unwrap();
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let parent = p.0.join("scratch-state");
        let state = parent.join("p").join(&owner[..25]);
        fs::create_dir_all(&state).unwrap();
        let journal = state.join("project.json");
        let content = serde_json::json!({"owner": owner, "machines": {"demo": {
            "desired": {"image": manifest.parent().unwrap().join("missing.utm"), "digest": format!("sha256:{}", "a".repeat(64)), "cpu": 2, "memory": 512,
                "exec": false, "network": false, "backend": "utm"},
            "generation": "a".repeat(32), "attempt_id": "b".repeat(32), "disk_id": null,
            "operation": "c".repeat(32), "phase": "create_pending",
        }}})
        .to_string();
        fs::write(&journal, &content).unwrap();
        let invoke = |args: &[&str]| {
            let result = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
                .current_dir(&p.0)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("VMCRATE_STATE_DIR", &parent)
                .args(args)
                .output()
                .unwrap();
            assert_eq!(fs::read_to_string(&journal).unwrap(), content);
            result
        };
        let plan = invoke(&["project", "plan", "-o", "json"]);
        assert_eq!(plan.status.code(), Some(0), "{plan:?}");
        assert_eq!(
            json(&plan)["machines"][0]["action"],
            "utm-reconciliation-hold"
        );
        assert_eq!(json(&plan)["machines"][0]["runtime_evidence"], false);
        let report = invoke(&["project", "status", "-o", "json"]);
        assert_eq!(report.status.code(), Some(1));
        assert_eq!(
            json(&report)["machines"][0]["diagnostics"][0]["code"],
            "utm_observation_unconfirmed"
        );
        assert_eq!(
            invoke(&["project", "prepare", "--confirm"]).status.code(),
            Some(6)
        );
        assert_eq!(
            invoke(&["project", "stop", "--force"]).status.code(),
            Some(3)
        );
        assert_eq!(
            invoke(&["project", "destroy", "--confirm"]).status.code(),
            Some(3)
        );
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn prepare_without_confirmation_never_reaches_the_native_app() {
        let p = Project::new(PROJECT);
        let output = p.run(&["project", "prepare"]);
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("--confirm"));
        let output = p.run(&["project", "prepare", "--confirm"]);
        // No approved file exists; this must fail before inspecting or
        // launching an application, and must not create private state.
        assert_eq!(output.status.code(), Some(1), "{output:?}");
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn exact_project_entrypoints_show_preview_and_refuse_all_mutation() {
        let p = Project::new(PROJECT);
        assert_eq!(
            p.run(&["project", "validate", "veltile.yaml"])
                .status
                .code(),
            Some(0)
        );
        let plan = p.run(&["project", "plan", "-o", "json"]);
        assert_eq!(plan.status.code(), Some(0), "{plan:?}");
        let plan = json(&plan);
        assert_eq!(plan["machines"][0]["action"], "utm-apply-blocked");
        assert_eq!(plan["machines"][0]["runtime_evidence"], false);

        let status = p.run(&["project", "status", "-o", "json"]);
        assert_eq!(status.status.code(), Some(1), "{status:?}");
        let status = json(&status);
        assert_eq!(status["machines"][0]["runtime"], "unknown");
        assert_eq!(
            status["machines"][0]["diagnostics"][0]["code"],
            "utm_apply_blocked"
        );

        for (args, code) in [
            (
                &["project", "apply"][..],
                "utm_launch_device_fence_unavailable",
            ),
            (
                &["project", "stop"][..],
                "utm_stop_owned_launch_unavailable",
            ),
            (
                &["project", "stop", "--force"][..],
                "utm_force_not_supported",
            ),
            (
                &["project", "destroy", "--confirm"][..],
                "utm_delete_atomic_custody_unavailable",
            ),
        ] {
            let result = p.run(args);
            assert_eq!(result.status.code(), Some(3), "{args:?}: {result:?}");
            assert!(
                String::from_utf8_lossy(&result.stderr).contains(code),
                "{args:?}: {result:?}"
            );
        }
        assert_eq!(p.run(&["utm", "list"]).status.code(), Some(2));
    }

    #[test]
    fn mixed_apply_fails_before_a_missing_other_image_or_provider() {
        let p = Project::new(&format!(
            "{PROJECT}  - name: independent\n    mode: micro\n    driver: micro\n    image: never-there\n    imageDigest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        ));
        let output = p.run(&["project", "apply"]);
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(
            text.contains("UTM") && !text.contains("never-there"),
            "{text}"
        );
    }

    #[test]
    fn disallowed_guest_and_network_capabilities_fail_before_provider() {
        let p = Project::new(&format!(
            "{PROJECT}    readiness: agent\n    policy: {{network: {{mode: allow}}, exec: {{mode: allow}}}}\n"
        ));
        let plan = p.run(&["project", "plan", "-o", "json"]);
        assert_eq!(plan.status.code(), Some(3), "{plan:?}");
        assert_eq!(json(&plan)["error"]["kind"], "unsupported");
    }
}
