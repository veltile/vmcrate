//! The pinned `stop --force` semantics for a UTM project: the flag is
//! consulted only when a stop dispatch would be spent — there it refuses
//! typed `unsupported` before anything is recorded or dispatched; a
//! machine whose owned readback already confirms stopped needs no
//! dispatch, so `--force` is the same no-op as plain `stop`.

use super::*;

#[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
fn utm_stop_fixture(phase: Phase) -> (crate::testutil::TempDir, ProjectScope, ProjectState) {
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
            #[cfg(target_os = "linux")]
            v3: None,
            #[cfg(all(test, target_os = "linux"))]
            checked_stop: None,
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
    let reason = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "never uses force"
    } else {
        "requires a macOS/arm64 host"
    };
    assert!(typed.message.contains(reason), "{}", typed.message);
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
