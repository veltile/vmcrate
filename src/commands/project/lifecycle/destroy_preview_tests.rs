use super::*;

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

#[test]
fn stale_manifest_never_saves_or_calls_a_provider() {
    let fixture = populated_fixture();
    let preview = project_destroy_preview(&fixture.parent, &fixture.manifest).unwrap();
    let registry = fixture.scope.ctx.state.dir.join("project.json");
    let before = fs::read(&registry).unwrap();
    fs::write(&fixture.manifest, format!("{}# edit\n", manifest_bytes())).unwrap();
    let result = project_destroy_confirm(&fixture.parent, preview);
    assert!(result.result.unwrap_err().to_string().contains("stale"));
    assert!(result.rows.is_empty());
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
    assert!(before != destroy_file(&disk, false, false).unwrap());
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

fn populated_fixture() -> Populated {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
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
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&instance)
            .unwrap();
        let generation = "b".repeat(32);
        let disk_id = "d".repeat(32);
        let attempt_id = "c".repeat(32);
        let digest = format!("sha256:{}", "a".repeat(64));
        fs::write(
            instance.join("instance.conf"),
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
        // A stopped ledger entry alone is not authority to purge a Linux disk.
        #[cfg(target_os = "linux")]
        seed_guest_stop_receipt(
            &micro,
            api::ProjectStopBinding {
                name,
                owner: &scope.owner,
                generation: &generation,
                attempt: &attempt_id,
                disk: &disk_id,
            },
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
                attempt_id,
                disk_id: Some(disk_id),
                operation: Some("create".into()),
                resume_from_attempt: None,
                phase: Phase::Stopped,
                utm_import: None,
                launch_events: Default::default(),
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

#[cfg(target_os = "linux")]
fn seed_guest_stop_receipt(root: &Path, binding: api::ProjectStopBinding<'_>) {
    use crate::fsx::write_atomic;
    use serde_json::json;
    let api::ProjectStopBinding {
        name,
        owner,
        generation,
        attempt,
        disk,
    } = binding;
    let dir = root.join("receipts").join(name);
    let pointer = json!({"attempt_id": attempt});
    let receipt = json!({
        "schema": 1, "name": name, "owner_run_id": owner, "generation": generation,
        "attempt_id": attempt, "disk_id": disk, "stopped_unix": 1, "flush": "confirmed",
        "firecracker_stop_mode": "guest_shutdown_accepted_and_terminal_observed"
    });
    write_atomic(
        &dir.join(format!("{attempt}.json")),
        &receipt.to_string(),
        0o600,
    )
    .unwrap();
    write_atomic(&dir.join("resume.json"), &pointer.to_string(), 0o600).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn missing_second_shutdown_receipt_fences_both_targets_before_mutation() {
    let fixture = populated_fixture();
    let state_root = &fixture.scope.ctx.state.dir;
    let registry = state_root.join("project.json");
    let before = fs::read(&registry).unwrap();
    fs::remove_file(state_root.join("micro/receipts/worker-two/resume.json")).unwrap();

    let error = project_destroy_preview(&fixture.parent, &fixture.manifest)
        .err()
        .expect("stopped ledger state must not stand in for shutdown evidence");
    assert!(
        error
            .to_string()
            .contains("worker-two: exact Firecracker guest shutdown remains unconfirmed"),
        "{error:#}"
    );
    assert!(!fixture.purges.exists());
    assert_eq!(fs::read(registry).unwrap(), before);
}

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
    let result = project_destroy_confirm(&fixture.parent, preview);
    assert!(result.result.unwrap_err().to_string().contains("stale"));
    assert!(result.rows.is_empty());
    assert!(!fixture.purges.exists());
    assert_eq!(fs::read(registry).unwrap(), before);
}

#[test]
fn purge_failure_with_valid_preview_stops_before_next_target() {
    let fixture = populated_fixture();
    let preview = project_destroy_preview(&fixture.parent, &fixture.manifest).unwrap();
    let result = project_destroy_confirm(&fixture.parent, preview);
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
    assert!(destroy_file(&workspace, false, true).unwrap() != linked);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_preview_accepts_provider_workspace_link_and_fences_link_changes() {
    let fixture = populated_fixture();
    let jail_disk = fixture.disk.with_extension("jail-disk.ext4");
    fs::hard_link(&fixture.disk, &jail_disk).unwrap();
    let preview = project_destroy_preview(&fixture.parent, &fixture.manifest).unwrap();
    assert_eq!(preview.targets, ["worker", "worker-two"]);
    fs::remove_file(jail_disk).unwrap();
    let result = project_destroy_confirm(&fixture.parent, preview);
    assert!(result.result.unwrap_err().to_string().contains("stale"));
    assert!(!fixture.purges.exists());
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
