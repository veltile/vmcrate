//! Verify that the UTM project driver admits only its prepared lifecycle:
//! unregistered manifests refuse with prepare guidance, a pending
//! reservation blocks every replay, and a registered machine refuses every
//! lifecycle command before any provider dispatch when its receipt no
//! longer matches the package. Every case runs without a live UTM.
#[cfg(target_os = "macos")]
mod mac {
    use serde_json::Value;
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt as _, MetadataExt as _},
        path::PathBuf,
        process::Command,
    };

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
            Self(path)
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
    #[allow(clippy::panic)] // fixture helper: an unparseable report is the test failure
    fn json(output: &std::process::Output) -> Value {
        serde_json::from_slice(&output.stdout).unwrap_or_else(|err| panic!("{err}: {output:?}"))
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn pending_receipt_blocks_all_replay_and_stays_unknown() {
        let p = Project::new(PROJECT);
        let manifest = p.0.join("veltile.yaml").canonicalize().unwrap();
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let parent = p.0.join("scratch-state");
        let state = parent.join("p").join(&owner[..25]);
        let mut make = fs::DirBuilder::new();
        make.recursive(true).mode(0o700).create(&state).unwrap();
        let journal = state.join("project.json");
        let content = serde_json::json!({"owner": owner, "machines": {"demo": {
            "desired": {"image": "missing.utm", "digest": "placeholder", "cpu": 2, "memory": 512,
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
    fn exact_project_entrypoints_show_the_prepare_guidance_and_refuse_mutation() {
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
        assert_eq!(plan["machines"][0]["action"], "prepare-required");
        assert_eq!(plan["machines"][0]["runtime_evidence"], false);

        let status = p.run(&["project", "status", "-o", "json"]);
        assert_eq!(status.status.code(), Some(1), "{status:?}");
        let status = json(&status);
        assert_eq!(status["machines"][0]["runtime"], "unknown");
        assert_eq!(
            status["machines"][0]["diagnostics"][0]["code"],
            "utm_prepare_required"
        );

        for args in [
            &["project", "apply"][..],
            &["project", "stop"][..],
            &["project", "stop", "--force"][..],
            &["project", "destroy", "--confirm"][..],
        ] {
            let result = p.run(args);
            assert_eq!(result.status.code(), Some(3), "{args:?}: {result:?}");
            assert!(
                String::from_utf8_lossy(&result.stderr)
                    .contains("no managed UTM machine is registered"),
                "{args:?}: {result:?}"
            );
        }
        assert_eq!(p.run(&["utm", "list"]).status.code(), Some(2));
    }

    /// A project whose machine was really registered (a prepared package on
    /// disk with a full bound receipt) but whose pinned configuration no
    /// longer matches: every lifecycle command must refuse before any
    /// provider dispatch, and the registry must stay byte-identical.
    #[cfg(target_arch = "aarch64")]
    fn registered_project() -> (Project, PathBuf) {
        let p = Project::new(&PROJECT.replace("missing.utm", "guest.utm"));
        let bundle = p.0.join("guest.utm");
        fs::create_dir_all(bundle.join("Data")).unwrap();
        fs::write(bundle.join("config.plist"), b"pinned configuration").unwrap();
        fs::write(bundle.join("Data/Image"), b"kernel").unwrap();
        fs::write(bundle.join("Data/outer.cpio"), b"initramfs").unwrap();
        let manifest = p.0.join("veltile.yaml").canonicalize().unwrap();
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let parent = p.0.join("scratch-state");
        let state = parent.join("p").join(&owner[..25]);
        let mut make = fs::DirBuilder::new();
        make.recursive(true).mode(0o700).create(&state).unwrap();
        let metadata = bundle.symlink_metadata().unwrap();
        let documents = bundle.parent().unwrap().symlink_metadata().unwrap();
        let identity = |inode: u64| serde_json::json!({"device": documents.dev(), "inode": inode});
        let member = |inode: u64| {
            serde_json::json!({"identity": identity(inode), "size": 1,
            "modified_s": 0, "modified_ns": 0, "changed_s": 0, "changed_ns": 0})
        };

        // The registry spelling resolves exactly as `prepare` resolves it:
        // canonical scope parent plus the manifest's relative spelling.
        let image =
            p.0.canonicalize()
                .unwrap()
                .join("guest.utm")
                .to_str()
                .unwrap()
                .to_owned();
        // The receipt binds the true device/inode but a configuration digest
        // that matches nothing: the identity proof refuses before the
        // application preflight, so no process is ever spawned.
        let content = serde_json::json!({"owner": owner, "machines": {"demo": {
            "desired": {"image": image, "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "cpu": 2, "memory": 512, "exec": false, "network": false, "backend": "utm"},
            "generation": "a".repeat(32), "attempt_id": "b".repeat(32), "disk_id": null,
            "operation": "c".repeat(32), "phase": "stopped",
            "utm_import": {
                "schema": 2, "owner": owner, "machine": "demo",
                "generation": "a".repeat(32), "attempt": "b".repeat(32),
                "reservation": "c".repeat(32),
                "uuid": "16E71E6A-33FE-4EFA-A603-882EC3E3D869",
                "package": image,
                "package_device": metadata.dev(), "package_inode": metadata.ino(),
                "config_sha256": "cd".repeat(32),
                "boot_digest": format!("sha256:{}", "a".repeat(64)),
                "documents": {"device": documents.dev(), "inode": documents.ino()},
                "staging": {
                    "bundle": identity(11), "data": identity(12),
                    "config": member(13), "kernel": member(14), "initramfs": member(15)
                },
            },
        }}})
        .to_string();
        fs::write(state.join("project.json"), &content).unwrap();
        (p, parent)
    }

    #[cfg(target_arch = "aarch64")]
    fn registered_plan_fixture() -> (Project, PathBuf, PathBuf, Value) {
        let (p, parent) = registered_project();
        let manifest = p.0.join("veltile.yaml").canonicalize().unwrap();
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let registry = parent.join("p").join(&owner[..25]).join("project.json");
        let mut record: Value = serde_json::from_slice(&fs::read(&registry).unwrap()).unwrap();
        let config = fs::read(p.0.join("guest.utm/config.plist")).unwrap();
        record["machines"]["demo"]["utm_import"]["config_sha256"] =
            format!("{:x}", Sha256::digest(&config)).into();
        (p, parent, registry, record)
    }

    #[cfg(target_arch = "aarch64")]
    fn invoke_registered_plan(
        p: &Project,
        parent: &std::path::Path,
        registry: &std::path::Path,
        record: &Value,
    ) -> std::process::Output {
        let bundle = p.0.join("guest.utm");
        let config = fs::read(bundle.join("config.plist")).unwrap();
        let raw = serde_json::to_vec(record).unwrap();
        fs::write(registry, &raw).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
            .current_dir(&p.0)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", p.0.join("no-home"))
            .env("VMCRATE_STATE_DIR", parent)
            .args(["project", "plan", "-o", "json"])
            .output()
            .unwrap();
        assert_eq!(fs::read(registry).unwrap(), raw);
        assert_eq!(fs::read(bundle.join("config.plist")).unwrap(), config);
        assert_eq!(fs::read(bundle.join("Data/Image")).unwrap(), b"kernel");
        assert_eq!(
            fs::read(bundle.join("Data/outer.cpio")).unwrap(),
            b"initramfs"
        );
        assert!(!registry.parent().unwrap().join("logs").exists());
        assert!(!p.0.join("no-home").exists());
        result
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn registered_static_plan_reads_one_exact_receipt_without_provider_or_writes() {
        let (p, parent, registry, mut record) = registered_plan_fixture();
        let invoke = |record: &Value| invoke_registered_plan(&p, &parent, &registry, record);
        for (phase, progress, action) in [
            ("stopped", "idle", "start"),
            ("stopped", "stop_confirmed", "start"),
            ("starting", "start_may_have_dispatched", "verify"),
            ("provider_started", "start_confirmed", "verify"),
            ("stopping", "stop_prepared", "verify"),
            ("destroying", "delete_prepared", "finish-destroy"),
        ] {
            record["machines"]["demo"]["phase"] = phase.into();
            record["machines"]["demo"]["utm_import"]["progress"] = progress.into();
            let result = invoke(&record);
            assert!(result.status.success(), "{phase}/{progress}: {result:?}");
            let plan = json(&result);
            assert_eq!(plan["static"], true);
            assert_eq!(plan["machines"][0]["action"], action);
            assert_eq!(plan["machines"][0]["runtime_evidence"], true);
        }
        let base = record.clone();
        for (field, bad) in [
            ("attempt", "d".repeat(32)),
            ("reservation", "d".repeat(32)),
            ("boot_digest", format!("sha256:{}", "d".repeat(64))),
            ("uuid", "not-a-uuid".into()),
            ("config_sha256", "d".repeat(64)),
            ("progress", "start_confirmed".into()),
        ] {
            let mut invalid = base.clone();
            invalid["machines"]["demo"]["utm_import"][field] = bad.into();
            let result = invoke(&invalid);
            assert!(!result.status.success(), "{field}: {result:?}");
        }
        let mut pending = base;
        pending["machines"]["demo"]
            .as_object_mut()
            .unwrap()
            .remove("utm_import");
        let result = invoke(&pending);
        assert!(!result.status.success(), "{result:?}");
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn a_registered_machine_refuses_every_lifecycle_before_a_provider_dispatch() {
        let (p, parent) = registered_project();
        let registry =
            p.0.join("scratch-state")
                .join("p")
                .join({
                    let manifest = p.0.join("veltile.yaml").canonicalize().unwrap();
                    let owner = format!(
                        "p{:x}",
                        Sha256::digest(manifest.as_os_str().as_encoded_bytes())
                    );
                    owner[..25].to_owned()
                })
                .join("project.json");
        let before = fs::read(&registry).unwrap();
        let invoke = |args: &[&str]| {
            let result = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
                .current_dir(&p.0)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("VMCRATE_STATE_DIR", &parent)
                .args(args)
                .output()
                .unwrap();
            assert_eq!(
                fs::read(&registry).unwrap(),
                before,
                "{args:?}: the registry changed"
            );
            result
        };
        for args in [
            &["project", "apply"][..],
            &["project", "stop"][..],
            &["project", "stop", "--force"][..],
            &["project", "destroy", "--confirm"][..],
        ] {
            let result = invoke(args);
            assert_eq!(result.status.code(), Some(6), "{args:?}: {result:?}");
            assert!(
                String::from_utf8_lossy(&result.stderr)
                    .contains("UTM observation was not confirmed"),
                "{args:?}: {result:?}"
            );
        }
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn destroy_prepared_cannot_forget_a_run_when_only_the_package_disappears() {
        let (p, parent) = registered_project();
        let manifest = p.0.join("veltile.yaml").canonicalize().unwrap();
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let scope = parent.join("p").join(&owner[..25]);
        let registry = scope.join("project.json");
        let mut record: Value = serde_json::from_slice(&fs::read(&registry).unwrap()).unwrap();
        record["machines"]["demo"]["phase"] = "destroying".into();
        record["machines"]["demo"]["utm_import"]["progress"] = "delete_prepared".into();
        let before = serde_json::to_vec(&record).unwrap();
        fs::write(&registry, &before).unwrap();
        let retired = p.0.join("outside-provider.utm");
        fs::rename(p.0.join("guest.utm"), &retired).unwrap();
        let staging = scope.join(format!("utm-stage-{}.utm", "c".repeat(32)));
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("sentinel"), b"preserve").unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
            .current_dir(&p.0)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("VMCRATE_STATE_DIR", &parent)
            .args(["project", "destroy", "--confirm"])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(6));
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("UTM observation was not confirmed")
        );
        assert_eq!(fs::read(registry).unwrap(), before);
        assert_eq!(fs::read(staging.join("sentinel")).unwrap(), b"preserve");
        assert!(retired.is_dir());
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn the_guest_channel_refuses_with_agent_guidance_before_any_probe() {
        let (p, parent) = registered_project();
        for args in [
            &["project", "exec", "demo", "--", "true"][..],
            &["project", "stats", "demo"][..],
            &["project", "logs", "demo"][..],
        ] {
            let result = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
                .current_dir(&p.0)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("VMCRATE_STATE_DIR", &parent)
                .args(args)
                .output()
                .unwrap();
            // `exec` without `-o json` reports a management failure as
            // EXIT_MANAGEMENT; stats and logs use the typed code itself and
            // carry the message in the stdout error document.
            let expected = if args[1] == "exec" { 200 } else { 3 };
            assert_eq!(result.status.code(), Some(expected), "{args:?}: {result:?}");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&result.stderr),
                String::from_utf8_lossy(&result.stdout),
            );
            assert!(text.contains("the guest agent is not installed"), "{text}");
        }
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn the_exec_refusal_travels_as_the_typed_error_document_in_json_mode() {
        let (p, parent) = registered_project();
        let registry =
            p.0.join("scratch-state")
                .join("p")
                .join({
                    let manifest = p.0.join("veltile.yaml").canonicalize().unwrap();
                    let owner = format!(
                        "p{:x}",
                        Sha256::digest(manifest.as_os_str().as_encoded_bytes())
                    );
                    owner[..25].to_owned()
                })
                .join("project.json");
        let before = fs::read(&registry).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_vmcrate"))
            .current_dir(&p.0)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("VMCRATE_STATE_DIR", &parent)
            .args([
                "project",
                "exec",
                "demo",
                "-o",
                "json",
                "--",
                "/usr/bin/true",
            ])
            .output()
            .unwrap();
        // `-o json` uses the typed management code itself and carries the
        // refusal as stdout's only document; stderr stays empty. The
        // default mode keeps its EXIT_MANAGEMENT text report (pinned by
        // `the_guest_channel_refuses_with_agent_guidance_before_any_probe`).
        assert_eq!(result.status.code(), Some(3), "{result:?}");
        assert!(result.stderr.is_empty(), "{result:?}");
        let document = json(&result);
        assert_eq!(document["schema"], "veltile.dev/error/v1");
        assert_eq!(document["error"]["kind"], "unsupported");
        assert_eq!(document["error"]["exit_code"], 3);
        let message = document["error"]["message"].as_str().unwrap_or("");
        assert!(
            message.contains("the guest agent is not installed"),
            "{message}"
        );
        assert_eq!(fs::read(&registry).unwrap(), before);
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
