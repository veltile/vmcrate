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
    fn plan_and_prepare_refuse_manifest_shapes_that_cannot_import() {
        let second = PROJECT
            .split_once("machines:\n")
            .unwrap()
            .1
            .replace("demo", "second");
        let multi = Project::new(&format!("{PROJECT}{second}"));
        let out_of_range = Project::new(&format!("{PROJECT}    resources: {{cpu: 9}}\n"));
        for (project, expected) in [(&multi, 3), (&out_of_range, 1)] {
            for args in [
                &["project", "plan", "-o", "json"][..],
                &["project", "prepare", "--confirm"][..],
            ] {
                let output = project.run(args);
                assert_eq!(output.status.code(), Some(expected), "{args:?}: {output:?}");
            }
        }
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn recorded_import_never_becomes_runtime_evidence() {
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
        let mut record = serde_json::json!({"owner": owner, "machines": {"demo": {
            "desired": {"image": manifest.parent().unwrap().join("missing.utm"),
                "digest": format!("sha256:{}", "a".repeat(64)), "cpu": 2, "memory": 512,
                "exec": false, "network": false, "backend": "utm"},
            "generation": "a".repeat(32), "attempt_id": "b".repeat(32), "disk_id": null,
            "operation": "c".repeat(32), "phase": "create_pending",
        }}});
        let invoke = |args: &[&str], content: &str| {
            fs::write(&journal, content).unwrap();
            let result = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
                .current_dir(&p.0)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("VMCRATE_STATE_DIR", &parent)
                .env("VMCRATE_MICRO_BIN", p.0.join("no-provider"))
                .args(args)
                .output()
                .unwrap();
            assert_eq!(fs::read_to_string(&journal).unwrap(), content);
            result
        };
        let pending = record.to_string();
        let action = |content: &str| {
            let output = invoke(&["project", "plan", "-o", "json"], content);
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            let plan = json(&output);
            assert_eq!(plan["machines"][0]["runtime_evidence"], false);
            plan["machines"][0]["action"].as_str().unwrap().to_owned()
        };
        assert_eq!(action(&pending), "utm-reconciliation-hold");
        let report = invoke(&["project", "status", "-o", "json"], &pending);
        assert_eq!(report.status.code(), Some(1));
        assert_eq!(
            json(&report)["machines"][0]["diagnostics"][0]["code"],
            "utm_observation_unconfirmed"
        );
        for (args, code) in [
            (&["project", "prepare", "--confirm"][..], 6),
            (&["project", "stop", "--force"][..], 3),
            (&["project", "destroy", "--confirm"][..], 3),
        ] {
            assert_eq!(invoke(args, &pending).status.code(), Some(code));
        }

        let run = &mut record["machines"]["demo"];
        run["phase"] = serde_json::json!("stopped");
        run["utm_import"] = serde_json::json!({
            "schema": 1, "owner": owner, "machine": "demo", "generation": "a".repeat(32),
            "attempt": "b".repeat(32), "reservation": "c".repeat(32),
            "uuid": "DFEB2B30-0416-42BC-A155-A85DD9FBCB3F", "package": "/private/nonexistent.utm",
            "package_device": 1, "package_inode": 2, "config_sha256": "a".repeat(64),
        });
        let stopped = record.to_string();
        assert_eq!(action(&stopped), "utm-start-blocked");
        assert_eq!(
            invoke(&["project", "apply"], &stopped).status.code(),
            Some(3)
        );
        record["machines"]["demo"]["utm_import"]["reservation"] = serde_json::json!("d".repeat(32));
        assert_eq!(action(&record.to_string()), "utm-reconciliation-hold");

        fs::write(&manifest, PROJECT.replace("missing.utm", "other.utm")).unwrap();
        let drifted = invoke(&["project", "plan", "-o", "json"], &stopped);
        assert_eq!(drifted.status.code(), Some(3), "{drifted:?}");
        assert_eq!(json(&drifted)["error"]["kind"], "unsupported");

        fs::write(
            &manifest,
            PROJECT
                .replace("mode: full", "mode: micro")
                .replace("driver: utm", "driver: micro"),
        )
        .unwrap();
        let refused = invoke(&["project", "apply"], &stopped);
        assert_eq!(refused.status.code(), Some(3), "{refused:?}");
        assert!(String::from_utf8_lossy(&refused.stderr).contains("UTM Apply is disabled"));
        assert_eq!(fs::read_dir(&state).unwrap().count(), 1);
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

        for args in [
            &["project", "apply"][..],
            &["project", "stop"][..],
            &["project", "stop", "--force"][..],
            &["project", "destroy", "--confirm"][..],
        ] {
            let result = p.run(args);
            assert_eq!(result.status.code(), Some(3), "{args:?}: {result:?}");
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
