//! The pinned `stop --force` semantics for a UTM project: the flag is
//! consulted only when a stop dispatch would be spent — there it refuses
//! typed `unsupported` before anything is recorded or dispatched; a
//! machine whose owned readback already confirms stopped needs no
//! dispatch, so `--force` is the same no-op as plain `stop`.

use super::*;

#[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
pub(super) fn utm_stop_fixture(
    phase: Phase,
) -> (crate::testutil::TempDir, ProjectScope, ProjectState) {
    let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "utm-stop-force");
    let manifest = fixture.join("veltile.yaml");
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
        state_dir: fixture.join("state"),
    };
    let parent = Ctx {
        state: State::new(cfg.state_dir.clone()),
        cfg,
    };
    let scope = ProjectScope::open(&parent, &manifest).unwrap();
    scope.ctx.state.ensure().unwrap();
    let mut state = scope.read().unwrap();
    state.machines.insert(
        "demo".into(),
        MachineRun {
            desired: DesiredMachine {
                image: "guest.utm".into(),
                digest: format!("sha256:{}", "a".repeat(64)),
                cpu: 2,
                memory: 512,
                exec: false,
                network: false,
                backend: "utm".into(),
            },
            generation: "a".repeat(32),
            attempt_id: "b".repeat(32),
            disk_id: None,
            operation: Some("c".repeat(32)),
            phase,
            utm_import: None,
            launch_events: crate::metrics::LaunchEvents::default(),
        },
    );
    scope.save(&state).unwrap();
    (fixture, scope, state)
}

fn registry(scope: &ProjectScope) -> PathBuf {
    scope.ctx.state.dir.join("project.json")
}

#[test]
fn a_forced_stop_of_a_live_utm_machine_refuses_before_any_record_change() {
    let (_fixture, scope, mut current) = utm_stop_fixture(Phase::Ready);
    let registry = registry(&scope);
    let before = fs::read(&registry).unwrap();
    let error = stop_one(&scope, &mut current, "demo", true, true, None).unwrap_err();
    let typed = error
        .downcast_ref::<exit::CommandError>()
        .expect("the force refusal must carry its typed failure");
    assert_eq!(typed.failure, Failure::Unsupported);
    assert!(
        typed.message.contains("never uses force"),
        "{}",
        typed.message
    );
    // The refusal is a policy refusal before any effect: the phase was
    // never moved to `Stopping` and the registry is byte-identical.
    assert_eq!(fs::read(&registry).unwrap(), before);
    assert_eq!(scope.read().unwrap().machines["demo"].phase, Phase::Ready);
}

#[test]
fn a_forced_stop_of_a_confirmed_stopped_utm_machine_is_the_plain_no_op() {
    let (_fixture, scope, mut current) = utm_stop_fixture(Phase::Stopped);
    // The owned readback already confirms stopped, so no dispatch would be
    // spent and the force flag is never consulted: the same silent no-op
    // as plain `stop`.
    stop_one(&scope, &mut current, "demo", false, true, None).unwrap();
    assert_eq!(scope.read().unwrap().machines["demo"].phase, Phase::Stopped);
}

/// The test-only provider readback below supplies a synthetic exact bound
/// package. The production preview and confirmation use `utm::observe_run`.
#[allow(clippy::unwrap_used)]
fn preview_receipt(
    scope: &ProjectScope,
    run: &MachineRun,
    owner: &str,
) -> crate::backends::utm::OwnedImport {
    let identity = |inode: u64| serde_json::json!({"device": 1, "inode": inode});
    let member = |inode: u64| {
        serde_json::json!({
            "identity": identity(inode), "size": 1,
            "modified_s": 0, "modified_ns": 0, "changed_s": 0, "changed_ns": 0
        })
    };
    serde_json::from_value(serde_json::json!({
        "schema": 2, "owner": owner, "machine": "demo",
        "generation": run.generation, "attempt": run.attempt_id,
        "reservation": run.operation, "uuid": "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
        "package": "/private/unused.utm", "package_device": 1, "package_inode": 2,
        "config_sha256": "a".repeat(64), "boot_digest": run.desired.digest,
        "documents": identity(3), "staging": {
            "bundle": identity(11), "data": identity(12),
            "config": member(13), "kernel": member(14), "initramfs": member(15)
        }, "progress": "start_confirmed"
    }))
    .inspect(|receipt: &crate::backends::utm::OwnedImport| {
        // Assert the fixture binds all actual run fields rather than treating
        // a bare provider status string as authorization.
        if owner == scope.owner {
            receipt
                .check_binding(
                    &scope.owner,
                    "demo",
                    &run.generation,
                    &run.attempt_id,
                    run.operation.as_deref(),
                )
                .unwrap();
        }
    })
    .unwrap()
}

#[allow(clippy::unwrap_used)]
fn preview_parent(scope: &ProjectScope) -> Ctx {
    let mut cfg = scope.ctx.cfg.clone();
    cfg.state_dir = scope
        .ctx
        .state
        .dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    Ctx {
        state: State::new(cfg.state_dir.clone()),
        cfg,
    }
}

fn fixture_utm_observation(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
    observed: Option<&str>,
) -> Result<Option<String>> {
    let receipt = run
        .utm_import
        .as_ref()
        .context("fixture import receipt missing")?;
    receipt.check_binding(
        &scope.owner,
        name,
        &run.generation,
        &run.attempt_id,
        run.operation.as_deref(),
    )?;
    let wire = serde_json::to_value(receipt)?;
    if wire["boot_digest"] != run.desired.digest
        || wire["progress"] != "start_confirmed"
        || run.phase != Phase::ProviderStarted
    {
        bail!("fixture UTM receipt does not bind desired digest and journal phase");
    }
    Ok(observed.map(str::to_owned))
}

#[test]
fn stop_preview_accepts_the_bound_utm_provider_started_ticket_not_guest_ready() {
    let (_fixture, scope, mut current) = utm_stop_fixture(Phase::ProviderStarted);
    let run = current.machines.get_mut("demo").unwrap();
    run.utm_import = Some(preview_receipt(&scope, run, &scope.owner));
    scope.save(&current).unwrap();
    let before = fs::read(registry(&scope)).unwrap();
    let parent = preview_parent(&scope);
    let preview = project_stop_preview_with_utm(&parent, &scope.manifest, |s, n, r| {
        fixture_utm_observation(s, n, r, Some("utm_provider_started"))
    })
    .unwrap();
    assert_eq!(preview.targets, ["demo"]);
    assert_eq!(preview.proof.targets.len(), 1);
    let target = &preview.proof.targets[0];
    assert!(target.stop_runtime);
    assert_eq!(target.observed.as_deref(), Some("utm_provider_started"));
    assert!(target.tart_identity.is_none());
    assert_eq!(fs::read(registry(&scope)).unwrap(), before);
    assert_eq!(
        scope.read().unwrap().machines["demo"].phase,
        Phase::ProviderStarted
    );
    assert!(
        scope.read().unwrap().machines["demo"]
            .launch_events
            .ready_ms
            .is_none()
    );

    // The same confirmation-admission helper production calls while
    // locked re-observes the exact receipt. No fixture dispatch is made.
    let guard = scope.lock().unwrap();
    let admitted =
        confirm_stop_targets_with_utm(&scope, &scope.read().unwrap(), &preview.proof, |s, n, r| {
            fixture_utm_observation(s, n, r, Some("utm_provider_started"))
        })
        .unwrap();
    assert_eq!(admitted, preview.proof.targets);
    assert!(
        confirm_stop_targets_with_utm(&scope, &scope.read().unwrap(), &preview.proof, |s, n, r| {
            fixture_utm_observation(s, n, r, Some("utm_provider_transition"))
        })
        .is_err()
    );
    assert_eq!(fs::read(registry(&scope)).unwrap(), before);
    drop(guard);
}

#[test]
fn stale_utm_stop_ticket_refuses_manifest_and_attempt_replacement() {
    let (_fixture, scope, mut current) = utm_stop_fixture(Phase::ProviderStarted);
    let run = current.machines.get_mut("demo").unwrap();
    run.utm_import = Some(preview_receipt(&scope, run, &scope.owner));
    scope.save(&current).unwrap();
    let before = fs::read(registry(&scope)).unwrap();
    let parent = preview_parent(&scope);
    let preview = project_stop_preview_with_utm(&parent, &scope.manifest, |s, n, r| {
        fixture_utm_observation(s, n, r, Some("utm_provider_started"))
    })
    .unwrap();

    // Change the exact manifest after the actual preview ticket was minted.
    // Confirmation must refuse before calling the real provider.
    let original_manifest = fs::read(&scope.manifest).unwrap();
    fs::write(
        &scope.manifest,
        "# changed after the preview
",
    )
    .unwrap();
    let result = project_stop_confirm(&parent, &preview);
    assert!(
        result
            .result
            .unwrap_err()
            .to_string()
            .contains("open a new preview")
    );
    assert_eq!(result.rows, [] as [String; 0]);
    assert_eq!(fs::read(registry(&scope)).unwrap(), before);

    // A replaced attempt/receipt also invalidates this same ticket even
    // when the manifest bytes and claimed provider state are unchanged.
    fs::write(&scope.manifest, original_manifest).unwrap();
    let run = current.machines.get_mut("demo").unwrap();
    run.attempt_id = "e".repeat(32);
    run.utm_import = Some(preview_receipt(&scope, run, &scope.owner));
    scope.save(&current).unwrap();
    let replaced = fs::read(registry(&scope)).unwrap();
    let result = project_stop_confirm(&parent, &preview);
    assert!(
        result
            .result
            .unwrap_err()
            .to_string()
            .contains("open a new preview")
    );
    assert_eq!(result.rows, [] as [String; 0]);
    assert_eq!(fs::read(registry(&scope)).unwrap(), replaced);
}

#[test]
fn stop_preview_refuses_busy_unknown_stopped_or_foreign_utm_observations() {
    let (_fixture, scope, mut current) = utm_stop_fixture(Phase::ProviderStarted);
    let run = current.machines.get_mut("demo").unwrap();
    run.utm_import = Some(preview_receipt(&scope, run, &scope.owner));
    scope.save(&current).unwrap();
    let parent = preview_parent(&scope);
    let before = fs::read(registry(&scope)).unwrap();
    for observed in [
        Some("utm_provider_transition"),
        Some("utm_provider_stopped"),
        None,
        Some("running"),
    ] {
        assert!(
            project_stop_preview_with_utm(&parent, &scope.manifest, |s, n, r| {
                fixture_utm_observation(s, n, r, observed)
            })
            .is_err()
        );
        assert_eq!(fs::read(registry(&scope)).unwrap(), before);
    }
    let run = current.machines.get_mut("demo").unwrap();
    run.utm_import = Some(preview_receipt(&scope, run, "foreign-owner"));
    scope.save(&current).unwrap();
    let foreign = fs::read(registry(&scope)).unwrap();
    assert!(
        project_stop_preview_with_utm(&parent, &scope.manifest, |s, n, r| {
            fixture_utm_observation(s, n, r, Some("utm_provider_started"))
        })
        .is_err()
    );
    assert_eq!(fs::read(registry(&scope)).unwrap(), foreign);
}

#[test]
fn stopped_utm_receipt_never_spends_a_second_dashboard_stop() {
    let (_fixture, scope, mut current) = utm_stop_fixture(Phase::Stopped);
    let run = current.machines.get_mut("demo").unwrap();
    let mut wire = serde_json::to_value(preview_receipt(&scope, run, &scope.owner)).unwrap();
    wire["progress"] = serde_json::json!("stop_confirmed");
    run.utm_import = Some(serde_json::from_value(wire).unwrap());
    scope.save(&current).unwrap();
    let before = fs::read(registry(&scope)).unwrap();
    let observe = |s: &ProjectScope, n: &str, r: &MachineRun| -> Result<Option<String>> {
        r.utm_import.as_ref().unwrap().check_binding(
            &s.owner,
            n,
            &r.generation,
            &r.attempt_id,
            r.operation.as_deref(),
        )?;
        Ok(Some("utm_provider_stopped".into()))
    };
    let targets = stop_targets_with_utm(&scope, &current, true, observe).unwrap();
    assert_eq!(targets.len(), 1);
    assert!(!targets[0].stop_runtime);
    let error = project_stop_preview_with_utm(&preview_parent(&scope), &scope.manifest, observe)
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("no verified live machine to stop")
    );
    assert_eq!(fs::read(registry(&scope)).unwrap(), before);
}

#[test]
fn stop_preview_does_not_conflate_provider_state_with_other_backends() {
    assert!(stop_preview_target_admitted(
        true,
        Phase::ProviderStarted,
        Some("utm_provider_started"),
        true
    ));
    assert!(stop_preview_target_admitted(
        true,
        Phase::Stopped,
        Some("utm_provider_stopped"),
        false
    ));
    for (phase, observed, will_stop) in [
        (Phase::Ready, Some("utm_provider_started"), true),
        (Phase::Starting, Some("utm_provider_started"), true),
        (Phase::Stopping, Some("utm_provider_started"), true),
        (
            Phase::ProviderStarted,
            Some("utm_provider_transition"),
            true,
        ),
        (Phase::ProviderStarted, Some("utm_provider_started"), false),
        (Phase::Stopped, None, false),
        (Phase::Stopped, Some("stopped"), false),
    ] {
        assert!(!stop_preview_target_admitted(
            true, phase, observed, will_stop
        ));
    }
    assert!(!stop_preview_target_admitted(
        false,
        Phase::ProviderStarted,
        Some("utm_provider_started"),
        true
    ));
    assert!(!stop_preview_target_admitted(
        false,
        Phase::Ready,
        Some("utm_provider_started"),
        true
    ));
    assert!(!stop_preview_target_admitted(
        false,
        Phase::Stopped,
        Some("utm_provider_stopped"),
        false
    ));
    for (phase, observed, will_stop) in [
        (Phase::Ready, Some("running"), true),
        (Phase::Ready, Some("agent_unreachable"), true),
        (Phase::Stopped, Some("stopped"), false),
        (Phase::Stopped, Some("unlisted"), false),
        (Phase::Stopped, None, false),
    ] {
        assert!(stop_preview_target_admitted(
            false, phase, observed, will_stop
        ));
    }
}
