use super::*;

#[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
fn vacancy_fixture() -> (crate::testutil::TempDir, Ctx, PathBuf) {
    let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "dashboard-destroy");
    let manifest = fixture.join("veltile.yaml");
    fs::write(&manifest, manifest_bytes()).unwrap();
    let cfg = crate::config::Config {
        tart_bin: "/no-tart-provider".into(),
        micro_bin: "/no-micro-provider".into(),
        hyperv_powershell: String::new(),
        hyperv_vmconnect: String::new(),
        backend: BackendKind::Micro,
        locale: crate::i18n::Locale::En,
        default_cpu: "1".into(),
        default_memory_mb: "512".into(),
        state_dir: fixture.join("state"),
    };
    let parent = Ctx {
        state: State::new(cfg.state_dir.clone()),
        cfg,
    };
    (fixture, parent, manifest)
}

fn manifest_bytes() -> String {
    format!(
        "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: worker\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: sha256:{}\n",
        "a".repeat(64)
    )
}

#[test]
fn empty_preview_cannot_create_project_state_or_a_ticket() {
    let (_fixture, parent, manifest) = vacancy_fixture();
    let result = project_destroy_preview(&parent, &manifest);
    assert!(
        result
            .err()
            .unwrap()
            .to_string()
            .contains("no managed machines")
    );
    assert!(!parent.state.dir.exists());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn stale_manifest_never_saves_or_calls_a_provider() {
    let fixture = populated_fixture();
    let preview = project_destroy_preview(&fixture.parent, &fixture.manifest).unwrap();
    let registry = fixture.scope.ctx.state.dir.join("project.json");
    let before = fs::read(&registry).unwrap();
    fs::write(&fixture.manifest, format!("{}# edit\n", manifest_bytes())).unwrap();
    let result = project_destroy_confirm(&fixture.parent, &preview);
    assert!(result.result.unwrap_err().to_string().contains("stale"));
    assert_eq!(result.rows, [] as [String; 0]);
    assert!(!fixture.purges.exists());
    assert_eq!(fs::read(registry).unwrap(), before);
}

#[test]
fn disk_identity_rejects_same_size_inode_replacement_and_links() {
    use std::os::unix::fs::symlink;
    let (fixture, _, _) = vacancy_fixture();
    let disk = fixture.join("overlay.img");
    let replacement = fixture.join("replacement");
    fs::write(&disk, b"abcd").unwrap();
    let before = destroy_file(&disk, false, false).unwrap();
    fs::write(&replacement, b"abcd").unwrap();
    fs::rename(&replacement, &disk).unwrap();
    // `DestroyFile` grew its `Debug` derive with the UTM ticket revision,
    // which enabled clippy's `manual_assert_eq` on this pre-existing pin.
    assert_ne!(before, destroy_file(&disk, false, false).unwrap());
    symlink(&disk, &replacement).unwrap();
    assert!(destroy_file(&replacement, false, false).is_err());
}

struct Populated {
    _fixture: crate::testutil::TempDir,
    parent: Ctx,
    manifest: PathBuf,
    scope: ProjectScope,
    disk: PathBuf,
    purges: PathBuf,
}

#[allow(clippy::unwrap_used)]
// fixture helper: unwrap mirrors the #[test]-body allowance
// Structural debt (r11-s5 inventory): fixture assembly sequence whose assertion order stays untouched; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
fn populated_fixture() -> Populated {
    use std::os::unix::fs::PermissionsExt as _;
    let (fixture, mut parent, manifest) = vacancy_fixture();
    let provider = fixture.join("provider");
    fs::write(
        &provider,
        r#"#!/bin/sh
case "$1" in
    status)
        printf '{"schema_version":2,"name":"%s","state":"absent","pid":null,"image":null}\n' "$3"
        exit 129 ;;
    purge)
        printf '%s\n' "$3" >> "$VMICRO_STATE_DIR/purges"
        exit 4 ;;
esac
exit 2
"#,
    )
    .unwrap();
    fs::set_permissions(&provider, fs::Permissions::from_mode(0o700)).unwrap();
    parent.cfg.micro_bin = provider.into_os_string().into_string().unwrap();
    let scope = ProjectScope::open(&parent, &manifest).unwrap();
    scope.ctx.state.ensure().unwrap();
    let mut state = scope.read().unwrap();
    let micro = scope.ctx.state.dir.join("micro");
    let mut disk = micro.clone();
    for name in ["worker", "worker-two"] {
        let instance = micro.join(name);
        fs::create_dir_all(&instance).unwrap();
        let generation = "b".repeat(32);
        let disk_id = "d".repeat(32);
        let digest = format!("sha256:{}", "a".repeat(64));
        let config = crate::backends::micro::app_instance_path(&scope.ctx.cfg, name);
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(
            config,
            format!(
                "OWNER_RUN_ID={}\nIMAGE_DIGEST={digest}\nDELEGATION={}\n",
                scope.owner,
                serde_json::json!({"owner_run_id":scope.owner,"generation":generation})
            ),
        )
        .unwrap();
        fs::write(
            instance.join("disk.json"),
            serde_json::json!({"disk_id":disk_id}).to_string(),
        )
        .unwrap();
        disk = if cfg!(target_os = "linux") {
            micro.join(format!("workspace-{name}-{generation}.ext4"))
        } else {
            instance.join("overlay.img")
        };
        fs::write(&disk, b"disk").unwrap();
        #[cfg(target_os = "macos")]
        crate::backends::micro::seed_preview_stop(
            &micro,
            name,
            &scope.owner,
            &generation,
            &"c".repeat(32),
            &disk_id,
        );
        state.machines.insert(
            name.into(),
            MachineRun {
                desired: DesiredMachine {
                    image: "image".into(),
                    digest,
                    cpu: 1,
                    memory: 512,
                    exec: false,
                    network: false,
                    backend: "micro".into(),
                },
                generation,
                attempt_id: "c".repeat(32),
                disk_id: Some(disk_id),
                operation: Some("create".into()),
                phase: Phase::Stopped,
                utm_import: None,
                launch_events: crate::metrics::LaunchEvents::default(),
            },
        );
    }
    scope.save(&state).unwrap();
    Populated {
        _fixture: fixture,
        parent,
        manifest,
        scope,
        disk,
        purges: micro.join("purges"),
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn second_target_disk_replacement_fences_first_target_before_mutation() {
    let fixture = populated_fixture();
    let preview = project_destroy_preview(&fixture.parent, &fixture.manifest).unwrap();
    assert_eq!(preview.targets, ["worker", "worker-two"]);
    let registry = fixture.scope.ctx.state.dir.join("project.json");
    let before = fs::read(&registry).unwrap();
    let replacement = fixture.disk.with_extension("replacement");
    fs::write(&replacement, b"disk").unwrap();
    fs::rename(replacement, &fixture.disk).unwrap();
    let result = project_destroy_confirm(&fixture.parent, &preview);
    assert!(result.result.unwrap_err().to_string().contains("stale"));
    assert_eq!(result.rows, [] as [String; 0]);
    assert!(!fixture.purges.exists());
    assert_eq!(fs::read(registry).unwrap(), before);
}

#[cfg(not(target_os = "linux"))]
#[test]
fn purge_failure_with_valid_preview_stops_before_next_target() {
    let fixture = populated_fixture();
    let preview = project_destroy_preview(&fixture.parent, &fixture.manifest).unwrap();
    let result = project_destroy_confirm(&fixture.parent, &preview);
    assert!(
        result
            .result
            .unwrap_err()
            .to_string()
            .contains("1 not changed")
    );
    assert_eq!(result.rows.len(), 1);
    assert_eq!(fs::read_to_string(fixture.purges).unwrap(), "worker\n");
    let state = fixture.scope.read().unwrap();
    assert_eq!(state.machines["worker"].phase, Phase::Destroying);
    assert_eq!(state.machines["worker-two"].phase, Phase::Stopped);
}

#[test]
fn firecracker_workspace_binds_the_expected_hard_link_count() {
    let (fixture, _, _) = vacancy_fixture();
    let workspace = fixture.join("workspace-worker-b.ext4");
    let jail_disk = fixture.join("jail-disk.ext4");
    fs::write(&workspace, b"disk").unwrap();
    fs::hard_link(&workspace, &jail_disk).unwrap();
    assert!(destroy_file(&workspace, false, false).is_err());
    let linked = destroy_file(&workspace, false, true).unwrap();
    fs::remove_file(jail_disk).unwrap();
    assert_ne!(destroy_file(&workspace, false, true).unwrap(), linked);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_destroy_tickets_hold_without_typed_retirement_even_with_disk() {
    let fixture = populated_fixture();
    let detached = fixture.scope.read().unwrap();
    let run = &detached.machines["worker-two"];
    let before = fs::read(fixture.scope.ctx.state.dir.join("project.json")).unwrap();
    let jail_disk = fixture.disk.with_extension("jail-disk.ext4");
    fs::hard_link(&fixture.disk, &jail_disk).unwrap();
    assert!(destroy_revision(&fixture.scope, "worker-two", run).is_err());
    let refusal = project_destroy_preview(&fixture.parent, &fixture.manifest)
        .err()
        .unwrap();
    assert_eq!(exit::exit_code(&refusal), Failure::Unsupported.code());
    fs::remove_file(jail_disk).unwrap();
    // Physical link-count observations alone no longer mint a Linux ticket.
    assert!(destroy_revision(&fixture.scope, "worker-two", run).is_err());
    assert!(
        destroy(&fixture.scope, true)
            .unwrap_err()
            .to_string()
            .contains("on HOLD")
    );
    assert!(!fixture.purges.exists());
    assert_eq!(
        fs::read(fixture.scope.ctx.state.dir.join("project.json")).unwrap(),
        before
    );
}

#[test]
fn tart_destroy_refuses_before_probing_or_mutating_any_target() {
    let fixture = populated_fixture();
    let mut state = fixture.scope.read().unwrap();
    state
        .machines
        .get_mut("worker-two")
        .unwrap()
        .desired
        .backend = "tart".into();
    fixture.scope.save(&state).unwrap();
    let registry = fixture.scope.ctx.state.dir.join("project.json");
    let before = fs::read(&registry).unwrap();

    // Even attempting status on the earlier eligible microVM is too soon.
    // Make it impossible to query this provider and check the refusal reason.
    fs::remove_file(&fixture.parent.cfg.micro_bin).unwrap();
    let error = project_destroy_preview(&fixture.parent, &fixture.manifest)
        .err()
        .expect("Tart must not be admitted by dashboard destroy");
    assert!(error.to_string().contains("Tart deletes by name"));
    assert!(!fixture.purges.exists());
    assert_eq!(fs::read(registry).unwrap(), before);
}

/// The UTM ticket: the preview/confirm revision pins the exact
/// registered-package identity (path, device, inode, configuration digest)
/// from the bound receipt, re-proven against the live package — the same
/// identity guard the CLI destroy admission runs.
#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod utm_identity {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

    const CONFIG: &[u8] = b"pinned diskless configuration";
    const GENERATION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ATTEMPT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const RESERVATION: &str = "cccccccccccccccccccccccccccccccc";

    struct UtmFixture {
        _dir: crate::testutil::TempDir,
        parent: Ctx,
        manifest: PathBuf,
        scope: ProjectScope,
        package: PathBuf,
        config: PathBuf,
    }

    #[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
    fn write_package(package: &Path) {
        let mut make = fs::DirBuilder::new();
        make.recursive(true)
            .mode(0o700)
            .create(package.join("Data"))
            .unwrap();
        fs::write(package.join("config.plist"), CONFIG).unwrap();
        fs::set_permissions(
            package.join("config.plist"),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
    }

    /// Append one byte to the registered configuration, as the live tamper
    /// pin did: the read-only 0400 mode is lifted for the write and
    /// restored afterwards.
    #[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
    fn tamper_config(config: &Path) {
        fs::set_permissions(config, fs::Permissions::from_mode(0o600)).unwrap();
        let mut bytes = fs::read(config).unwrap();
        bytes.push(b' ');
        fs::write(config, &bytes).unwrap();
        fs::set_permissions(config, fs::Permissions::from_mode(0o400)).unwrap();
    }

    /// The manifest, configuration and opened scope of one UTM project
    /// fixture; the caller registers the machine record it needs.
    #[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
    fn utm_project(dir: &crate::testutil::TempDir) -> (Ctx, PathBuf, ProjectScope) {
        let root = dir.path().canonicalize().unwrap();
        let manifest = root.join("veltile.yaml");
        fs::write(
            &manifest,
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: demo\n    mode: full\n    driver: utm\n    image: guest.utm\n    imageDigest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        )
        .unwrap();
        let cfg = crate::config::Config {
            tart_bin: "/no-tart-provider".into(),
            micro_bin: "/no-micro-provider".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Micro,
            locale: crate::i18n::Locale::En,
            default_cpu: "1".into(),
            default_memory_mb: "512".into(),
            state_dir: root.join("state"),
        };
        let parent = Ctx {
            state: State::new(cfg.state_dir.clone()),
            cfg,
        };
        let scope = ProjectScope::open(&parent, &manifest).unwrap();
        scope.ctx.state.ensure().unwrap();
        (parent, manifest, scope)
    }

    /// The registered run record for the fixture's `guest.utm` package,
    /// bound to a receipt that carries the true device/inode and the
    /// pinned configuration digest.
    #[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
    fn registered_run(scope: &ProjectScope, package: &Path) -> MachineRun {
        let metadata = package.symlink_metadata().unwrap();
        let parent = package.parent().unwrap().symlink_metadata().unwrap();
        let identity = |inode: u64| serde_json::json!({"device": parent.dev(), "inode": inode});
        let member = |inode: u64| {
            serde_json::json!({"identity": identity(inode), "size": 1,
            "modified_s": 0, "modified_ns": 0, "changed_s": 0, "changed_ns": 0})
        };

        MachineRun {
            desired: DesiredMachine {
                image: package.to_str().unwrap().into(),
                digest: format!("sha256:{}", "a".repeat(64)),
                cpu: 2,
                memory: 512,
                exec: false,
                network: false,
                backend: "utm".into(),
            },
            generation: GENERATION.into(),
            attempt_id: ATTEMPT.into(),
            disk_id: None,
            operation: Some(RESERVATION.into()),
            phase: Phase::Stopped,
            // The receipt travels exactly as the persisted journal
            // carries it; build it through that shape.
            utm_import: Some(
                serde_json::from_value(serde_json::json!({
                    "schema": 2,
                    "owner": scope.owner,
                    "machine": "demo",
                    "generation": GENERATION,
                    "attempt": ATTEMPT,
                    "reservation": RESERVATION,
                    "uuid": "16E71E6A-33FE-4EFA-A603-882EC3E3D869",
                    "package": package.to_str().unwrap(),
                    "package_device": metadata.dev(),
                    "package_inode": metadata.ino(),
                    "config_sha256": format!("{:x}", Sha256::digest(CONFIG)),
                    "boot_digest": format!("sha256:{}", "a".repeat(64)),
                    "documents": {"device": parent.dev(), "inode": parent.ino()},
                    "staging": {
                    "bundle": identity(11), "data": identity(12),
                    "config": member(13), "kernel": member(14), "initramfs": member(15)
                },

                }))
                .unwrap(),
            ),
            launch_events: crate::metrics::LaunchEvents::default(),
        }
    }

    #[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
    fn utm_fixture() -> UtmFixture {
        let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "dashboard-destroy-utm");
        let (parent, manifest, scope) = utm_project(&dir);
        let package = dir.path().canonicalize().unwrap().join("guest.utm");
        write_package(&package);
        let mut state = scope.read().unwrap();
        state
            .machines
            .insert("demo".into(), registered_run(&scope, &package));
        scope.save(&state).unwrap();
        UtmFixture {
            _dir: dir,
            parent,
            manifest,
            scope,
            config: package.join("config.plist"),
            package,
        }
    }

    #[allow(clippy::panic)] // an unexpected revision shape is the test failure
    #[test]
    fn the_utm_revision_pins_the_exact_registered_package_identity() {
        let fixture = utm_fixture();
        let state = fixture.scope.read().unwrap();
        let revision = destroy_revision(&fixture.scope, "demo", &state.machines["demo"]).unwrap();
        let DestroyRevision::Utm { package, .. } = &revision else {
            panic!("a UTM machine must build a UTM revision");
        };
        let metadata = fs::symlink_metadata(&fixture.package).unwrap();
        assert_eq!(package.package, fixture.package.to_str().unwrap());
        assert_eq!(package.package_device, metadata.dev());
        assert_eq!(package.package_inode, metadata.ino());
        assert_eq!(
            package.config_sha256,
            format!("{:x}", Sha256::digest(CONFIG))
        );
        // The ticket is a capability: a re-proof of the same package
        // compares equal, so confirm can fence on it.
        let again = destroy_revision(&fixture.scope, "demo", &state.machines["demo"]).unwrap();
        assert_eq!(revision, again);
    }

    #[test]
    fn a_tampered_registered_config_refuses_the_dashboard_revision() {
        let fixture = utm_fixture();
        tamper_config(&fixture.config);
        let registry = fixture.scope.ctx.state.dir.join("project.json");
        let before = fs::read(&registry).unwrap();
        let state = fixture.scope.read().unwrap();
        let error = destroy_revision(&fixture.scope, "demo", &state.machines["demo"]).unwrap_err();
        assert!(
            format!("{error:#}").contains("no longer matches the receipt"),
            "{error:#}"
        );
        assert_eq!(fs::read(&registry).unwrap(), before);
        assert!(fs::symlink_metadata(&fixture.package).is_ok());
    }

    #[test]
    fn a_replaced_package_directory_refuses_the_dashboard_revision() {
        let fixture = utm_fixture();
        // A same-shape directory object created while the original still
        // existed, so its inode provably differs from the receipt's — no
        // dependence on allocator inode reuse.
        let replacement = fixture.package.with_extension("replacement");
        write_package(&replacement);
        fs::remove_dir_all(&fixture.package).unwrap();
        fs::rename(&replacement, &fixture.package).unwrap();
        let registry = fixture.scope.ctx.state.dir.join("project.json");
        let before = fs::read(&registry).unwrap();
        let state = fixture.scope.read().unwrap();
        let error = destroy_revision(&fixture.scope, "demo", &state.machines["demo"]).unwrap_err();
        assert!(
            format!("{error:#}").contains("no longer matches the retained directory identity"),
            "{error:#}"
        );
        assert_eq!(fs::read(&registry).unwrap(), before);
    }

    #[test]
    fn bound_stopped_utm_dashboard_destroy_ticket_requires_owned_readback() {
        let fixture = utm_fixture();
        let registry = fixture.scope.ctx.state.dir.join("project.json");
        let before = fs::read(&registry).unwrap();
        let original_package = fixture.package.symlink_metadata().unwrap();
        // The real package revision is independently verified by this
        // preview. Only the provider's stopped readback is simulated here.
        let stopped = |scope: &ProjectScope, name: &str, run: &MachineRun| -> Result<bool> {
            let receipt = run.utm_import.as_ref().context("fixture receipt missing")?;
            receipt.check_binding(
                &scope.owner,
                name,
                &run.generation,
                &run.attempt_id,
                run.operation.as_deref(),
            )?;
            receipt.check_desired_digest(&run.desired.digest)?;
            Ok(run.phase == Phase::Stopped)
        };
        let preview =
            project_destroy_preview_with_utm(&fixture.parent, &fixture.manifest, stopped).unwrap();
        assert_eq!(preview.targets, ["demo"]);
        assert_eq!(preview.proof.revisions.len(), 1);
        assert!(matches!(
            preview.proof.revisions[0].1,
            DestroyRevision::Utm { .. }
        ));
        let running =
            project_destroy_preview_with_utm(&fixture.parent, &fixture.manifest, |_, _, _| {
                Ok(false)
            });
        assert!(running.is_err());
        let unavailable =
            project_destroy_preview_with_utm(&fixture.parent, &fixture.manifest, |_, _, _| {
                bail!("fixture UTM observation unavailable")
            });
        assert!(unavailable.is_err());
        assert_eq!(fs::read(&registry).unwrap(), before);
        assert_eq!(
            fixture.package.symlink_metadata().unwrap().ino(),
            original_package.ino()
        );

        fs::write(
            &fixture.manifest,
            "# changed after Destroy preview
",
        )
        .unwrap();
        let outcome = project_destroy_confirm(&fixture.parent, &preview);
        assert!(outcome.result.is_err());
        assert_eq!(outcome.rows, [] as [String; 0]);
        assert_eq!(fs::read(&registry).unwrap(), before);
        assert_eq!(
            fixture.package.symlink_metadata().unwrap().ino(),
            original_package.ino()
        );
    }

    #[test]
    fn the_preview_refusal_is_the_identity_proof_not_an_upfront_utm_refusal() {
        let fixture = utm_fixture();
        tamper_config(&fixture.config);
        let registry = fixture.scope.ctx.state.dir.join("project.json");
        let before = fs::read(&registry).unwrap();
        // The preview now reaches the same identity proof the CLI destroy
        // admission runs; the old upfront "cannot prove" refusal is gone.
        let error = project_destroy_preview(&fixture.parent, &fixture.manifest)
            .err()
            .expect("a tampered package must refuse the preview");
        let text = format!("{error:#}");
        assert!(text.contains("no longer matches the receipt"), "{text}");
        assert!(!text.contains("cannot prove the exact UTM package identity"));
        assert_eq!(fs::read(&registry).unwrap(), before);
    }
}

#[cfg(target_os = "macos")]
#[test]
fn generic_purge_exit_zero_cannot_clear_registry_and_resolved_disk_is_persisted() {
    let fixture = populated_fixture();
    let provider = Path::new(&fixture.parent.cfg.micro_bin);
    let script = fs::read_to_string(provider).unwrap();
    fs::write(provider, script.replace("exit 4", "exit 0")).unwrap();
    let mut state = fixture.scope.read().unwrap();
    state.machines.get_mut("worker").unwrap().disk_id = None;
    fixture.scope.save(&state).unwrap();
    // The late disk candidate must be validated by typed Stop before dispatch.
    assert!(destroy(&fixture.scope, false).is_ok());
    let result = destroy(&fixture.scope, true).unwrap_err();
    assert!(format!("{result:#}").contains("purge refused"));
    let current = fixture.scope.read().unwrap();
    assert_eq!(current.machines.len(), 2);
    assert_eq!(current.machines["worker"].phase, Phase::Destroying);
    assert_eq!(
        current.machines["worker"].disk_id.as_deref(),
        Some("dddddddddddddddddddddddddddddddd")
    );
    assert_eq!(current.machines["worker-two"].phase, Phase::Stopped);
    assert!(
        fixture
            .scope
            .ctx
            .state
            .dir
            .join("micro/worker/overlay.img")
            .exists()
    );
    assert_eq!(fs::read_to_string(fixture.purges).unwrap(), "worker\n");
}
