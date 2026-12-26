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

// An old ticket must not bypass Linux retirement HOLD, even if a stale
// UI confirmation is carried across a manifest edit.
#[cfg(target_os = "linux")]
#[test]
fn stale_manifest_never_saves_or_calls_a_provider() {
    let fixture = populated_fixture();
    let registry = fixture.scope.ctx.state.dir.join("project.json");
    let before = fs::read(&registry).unwrap();
    let legacy_ticket = held_linux_ticket(&fixture).unwrap();
    fs::write(&fixture.manifest, format!("{}# edit\n", manifest_bytes())).unwrap();
    assert_linux_destroy_confirm_held(&fixture, &legacy_ticket, &before).unwrap();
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
        #[cfg(target_os = "linux")]
        let marker = {
            use std::os::unix::fs::DirBuilderExt as _;
            let app = scope.ctx.state.dir.join("micro-meta").join(name);
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&app)
                .unwrap();
            app.join("instance.conf")
        };
        #[cfg(not(target_os = "linux"))]
        let marker = instance.join("instance.conf");
        fs::write(
            &marker,
            format!(
                "OWNER_RUN_ID={}\nIMAGE_DIGEST={digest}\nDELEGATION={}\n",
                scope.owner,
                serde_json::json!({"owner_run_id":scope.owner,"generation":generation})
            ),
        )
        .unwrap();
        #[cfg(target_os = "linux")]
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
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
                #[cfg(target_os = "linux")]
                v3: None,
                #[cfg(all(test, target_os = "linux"))]
                checked_stop: None,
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
fn linux_destroy_is_on_hold_before_provider_or_registry_effects() {
    let fixture = populated_fixture();
    let jail_disk = fixture.disk.with_extension("jail-disk.ext4");
    fs::hard_link(&fixture.disk, &jail_disk).unwrap();
    let registry = fixture.scope.ctx.state.dir.join("project.json");
    let before = fs::read(&registry).unwrap();
    let disk_before = fs::read(&fixture.disk).unwrap();
    // Even a linked provider workspace and a locally consistent record do
    // not authorize the old purge path for either CLI or TUI.
    fs::remove_file(&fixture.parent.cfg.micro_bin).unwrap();
    let preview = project_destroy_preview(&fixture.parent, &fixture.manifest)
        .err()
        .expect("Linux retirement must refuse preview");
    assert!(preview.to_string().contains("retirement is on HOLD"));
    let refusal = destroy(&fixture.scope, true).unwrap_err();
    assert!(refusal.to_string().contains("retirement is on HOLD"));
    assert_eq!(fs::read(registry).unwrap(), before);
    assert_eq!(fs::read(&fixture.disk).unwrap(), disk_before);
    assert_eq!(fs::read(&jail_disk).unwrap(), disk_before);
    assert!(!fixture.purges.exists());
}

#[cfg(target_os = "linux")]
fn held_linux_ticket(fixture: &Populated) -> Result<ProjectDestroyPreview> {
    let scope = &fixture.scope;
    Ok(ProjectDestroyPreview {
        scope: ProjectScopeKey(scope.manifest.clone()),
        targets: vec!["worker".into(), "worker-two".into()],
        proof: DestroyProof {
            scope: scope.manifest.clone(),
            state_root: scope.ctx.state.dir.canonicalize()?,
            micro_bin: scope.ctx.cfg.micro_bin.clone(),
            fingerprint: manifest_snapshot(scope)?.fingerprint,
            // No owned Linux retirement revision can be issued yet.
            revisions: Vec::new(),
        },
    })
}

#[cfg(target_os = "linux")]
fn assert_linux_destroy_confirm_held(
    fixture: &Populated,
    ticket: &ProjectDestroyPreview,
    before: &[u8],
) -> Result<()> {
    // Even the initial provider probe is impossible; the retirement guard
    // must give its own error without advancing either registry row.
    fs::remove_file(&fixture.parent.cfg.micro_bin)?;
    let result = project_destroy_confirm(&fixture.parent, ticket);
    assert!(
        result
            .result
            .is_err_and(|error| error.to_string().contains("retirement is on HOLD"))
    );
    assert_eq!(result.rows, [] as [String; 0]);
    assert!(!fixture.purges.exists());
    assert_eq!(
        fs::read(fixture.scope.ctx.state.dir.join("project.json"))?,
        before
    );
    assert!(
        fixture
            .scope
            .ctx
            .state
            .dir
            .join("micro-meta/worker/instance.conf")
            .is_file()
    );
    assert!(
        fixture
            .scope
            .ctx
            .state
            .dir
            .join("micro-meta/worker-two/instance.conf")
            .is_file()
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn linux_changed_workspace_link_cannot_produce_or_confirm_destroy_ticket() {
    let fixture = populated_fixture();
    let link = fixture.disk.with_extension("jail-disk.ext4");
    fs::hard_link(&fixture.disk, &link).unwrap();
    let before = fs::read(fixture.scope.ctx.state.dir.join("project.json")).unwrap();
    let ticket = held_linux_ticket(&fixture).unwrap();
    let preview = project_destroy_preview(&fixture.parent, &fixture.manifest);
    assert!(
        preview
            .err()
            .is_some_and(|error| error.to_string().contains("retirement is on HOLD"))
    );
    fs::remove_file(&link).unwrap();
    assert_linux_destroy_confirm_held(&fixture, &ticket, &before).unwrap();
    assert_eq!(fs::read(&fixture.disk).unwrap(), b"disk");
}

#[cfg(target_os = "linux")]
#[test]
fn linux_replaced_second_disk_never_admits_first_target() {
    let fixture = populated_fixture();
    let before = fs::read(fixture.scope.ctx.state.dir.join("project.json")).unwrap();
    let ticket = held_linux_ticket(&fixture).unwrap();
    let replacement = fixture.disk.with_extension("replacement");
    fs::write(&replacement, b"replacement bytes").unwrap();
    fs::rename(replacement, &fixture.disk).unwrap();
    assert_linux_destroy_confirm_held(&fixture, &ticket, &before).unwrap();
    assert_eq!(fs::read(fixture.disk).unwrap(), b"replacement bytes");
}

#[cfg(target_os = "linux")]
#[test]
fn linux_unqualified_purge_never_advances_or_dispatches_a_target() {
    let fixture = populated_fixture();
    let before = fs::read(fixture.scope.ctx.state.dir.join("project.json")).unwrap();
    let ticket = held_linux_ticket(&fixture).unwrap();
    assert_linux_destroy_confirm_held(&fixture, &ticket, &before).unwrap();
    let state = fixture.scope.read().unwrap();
    assert_eq!(state.machines["worker"].phase, Phase::Stopped);
    assert_eq!(state.machines["worker-two"].phase, Phase::Stopped);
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
                    "schema": 1,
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
                }))
                .unwrap(),
            ),
            #[cfg(target_os = "linux")]
            v3: None,
            #[cfg(all(test, target_os = "linux"))]
            checked_stop: None,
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
