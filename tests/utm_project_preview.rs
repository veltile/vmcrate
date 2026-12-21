//! Verify that the UTM project preview does not mutate state or bring back the old CLI.
#[cfg(target_os = "macos")]
mod mac {
    use serde_json::Value;
    use std::{fs, path::PathBuf, process::Command};

    struct Project(PathBuf);
    impl Project {
        fn new(yaml: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "veltile-utm-preview-{}-{}",
                std::process::id(),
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
