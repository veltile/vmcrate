//! Test-only project-locked rehearsal. No path from public Stop dispatch.

use super::*;
use crate::backends::micro::{
    LinuxLaunchKey as Key,
    checked_stop::{StopDriver, VmicroStop},
};

struct StopTarget<A> {
    key: Key,
    proof: A,
}

fn admit<D: StopDriver>(
    scope: &ProjectScope,
    state: &ProjectState,
    driver: &mut D,
) -> Result<Vec<StopTarget<D::Admission>>> {
    let mut targets = Vec::new();
    for (name, run) in &state.machines {
        if run.desired.backend != "micro"
            || !matches!(
                run.phase,
                Phase::Ready | Phase::Starting | Phase::Stopping | Phase::Stopped
            )
        {
            bail!(
                "{name}: checked Linux Stop requires an exact recorded launch, not partial or foreign state"
            );
        }
        let key = linux_run_key(scope, name, run)?;
        let proof = driver.preflight(&scope.ctx.cfg, &key).map_err(|error| {
            if run.phase == Phase::Stopping {
                exit::error(
                    Failure::Uncertain,
                    format!("{name}: interrupted Stop proof uncertain; no resend: {error:#}"),
                )
            } else {
                error
            }
        })?;
        if matches!(run.phase, Phase::Stopping | Phase::Stopped) && !driver.already_stopped(&proof)
        {
            return exit::fail(
                Failure::Uncertain,
                format!("{name}: interrupted Linux Stop has no qualified terminal; no resend"),
            );
        }
        targets.push(StopTarget { key, proof });
    }
    Ok(targets)
}

fn mark_stopped(scope: &ProjectScope, current: &mut ProjectState, key: &Key) -> Result<()> {
    let run = machine_mut(current, &key.name)?;
    if run.phase == Phase::Stopped && run.disk_id.as_deref() == Some(key.disk.as_str()) {
        return Ok(());
    }
    run.disk_id = Some(key.disk.clone());
    run.phase = Phase::Stopped;
    scope.save(current)
}

fn recheck_target<D: StopDriver>(
    scope: &ProjectScope,
    current: &ProjectState,
    target: &StopTarget<D::Admission>,
    driver: &mut D,
) -> Result<()> {
    driver
        .recheck(&scope.ctx.cfg, &target.key, &target.proof)
        .map_err(|error| {
            if current.machines[&target.key.name].phase == Phase::Stopping {
                exit::error(
                    Failure::Uncertain,
                    format!(
                        "{}: interrupted Stop recheck uncertain; no resend: {error:#}",
                        target.key.name
                    ),
                )
            } else {
                error
            }
        })
}

fn execute_one<D: StopDriver>(
    scope: &ProjectScope,
    current: &mut ProjectState,
    target: StopTarget<D::Admission>,
    driver: &mut D,
) -> Result<()> {
    recheck_target(scope, current, &target, driver)?;
    let StopTarget { key, proof } = target;
    if driver.already_stopped(&proof) {
        // Read-only replay: recheck above independently confirmed exact v3.
        return mark_stopped(scope, current, &key).kind_with(Failure::Uncertain, || {
            format!("{}: qualified Stop journal write unconfirmed", key.name)
        });
    }
    let uncertain = |error: anyhow::Error| {
        exit::error(
            Failure::Uncertain,
            format!(
                "{}: checked Linux Stop outcome uncertain; retain Stopping and exact attempt: {error:#}",
                key.name
            ),
        )
    };
    machine_mut(current, &key.name)?.phase = Phase::Stopping;
    scope.save(current).map_err(uncertain)?;
    driver
        .dispatch_and_verify(&scope.ctx.cfg, &key, &proof)
        .map_err(uncertain)?;
    mark_stopped(scope, current, &key).map_err(uncertain)
}

fn checked_stop<D: StopDriver>(scope: &ProjectScope, force: bool, driver: &mut D) -> Result<()> {
    if force {
        return exit::fail(
            Failure::Denied,
            "Linux --force Stop is refused before any phase write",
        );
    }
    let _locked = scope.lock()?;
    let mut current = scope.read()?;
    // Admit every exact target before any sibling phase write or dispatch.
    let targets = admit(scope, &current, driver)?;
    // A stale later sibling must refuse before the first journal write.
    // Recheck again immediately before each individual effect as well.
    for target in &targets {
        recheck_target(scope, &current, target, driver)?;
    }
    for target in targets {
        execute_one(scope, &mut current, target, driver)?;
    }
    Ok(())
}

// The real adapter is wired only here, inside the Linux test module. A
// production build has no reference to this function or its provider driver.
fn checked_vmicro_stop_rehearsal(scope: &ProjectScope, force: bool) -> Result<()> {
    checked_stop(scope, force, &mut VmicroStop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[derive(Debug, PartialEq, Eq)]
    struct FixtureProof {
        key: Key,
        stopped: bool,
    }

    #[derive(Default)]
    struct FixtureDriver {
        denied: Option<String>,
        changed: Option<String>,
        uncertain: Option<String>,
        stopped: BTreeSet<String>,
        admitted: Vec<String>,
        rechecked: Vec<String>,
        dispatched: Vec<String>,
    }

    impl StopDriver for FixtureDriver {
        type Admission = FixtureProof;

        fn preflight(&mut self, cfg: &crate::config::Config, key: &Key) -> Result<FixtureProof> {
            // An independent lock cannot enter while the real project guard is held.
            let state = State::new(cfg.state_dir.clone());
            assert!(
                OperationLocks::acquire(&state, AdmissionMode::Exclusive, &[], Duration::ZERO)
                    .is_err()
            );
            self.admitted.push(key.name.clone());
            if self.denied.as_deref() == Some(key.name.as_str()) {
                bail!("fixture partial or foreign launch");
            }
            Ok(FixtureProof {
                key: key.clone(),
                stopped: self.stopped.contains(&key.name),
            })
        }

        fn already_stopped(&self, proof: &FixtureProof) -> bool {
            proof.stopped
        }

        fn recheck(
            &mut self,
            _cfg: &crate::config::Config,
            key: &Key,
            proof: &FixtureProof,
        ) -> Result<()> {
            self.rechecked.push(key.name.clone());
            if *key != proof.key || self.changed.as_deref() == Some(key.name.as_str()) {
                bail!("fixture stale held observation");
            }
            Ok(())
        }

        fn dispatch_and_verify(
            &mut self,
            cfg: &crate::config::Config,
            key: &Key,
            proof: &FixtureProof,
        ) -> Result<()> {
            let current: ProjectState =
                serde_json::from_slice(&fs::read(cfg.state_dir.join("project.json"))?)?;
            let run = &current.machines[&key.name];
            assert_eq!(run.phase, Phase::Stopping);
            assert_eq!(run.attempt_id, key.attempt);
            assert_eq!(&current.owner, &key.owner);
            assert!(!proof.stopped);
            self.dispatched.push(key.name.clone());
            if self.uncertain.as_deref() == Some(key.name.as_str()) {
                bail!("fixture deadline or terminal mismatch");
            }
            self.stopped.insert(key.name.clone());
            Ok(())
        }
    }

    fn fixture() -> Result<(crate::testutil::TempDir, ProjectScope)> {
        let scratch = crate::testutil::TempDir::new(&std::env::temp_dir(), "linux-stop-caller");
        let manifest = scratch.join("veltile.yaml");
        fs::write(&manifest, b"fixture manifest; never dispatched")?;
        let cfg = crate::config::Config {
            tart_bin: "/missing/tart".into(),
            micro_bin: "/missing/vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Micro,
            locale: crate::i18n::Locale::En,
            default_cpu: "1".into(),
            default_memory_mb: "512".into(),
            state_dir: scratch.join("state"),
        };
        let parent = Ctx {
            state: State::new(cfg.state_dir.clone()),
            cfg,
        };
        let scope = ProjectScope::open(&parent, manifest)?;
        Ok((scratch, scope))
    }

    fn fixture_run(phase: Phase, id: &str) -> MachineRun {
        MachineRun {
            desired: DesiredMachine {
                image: "/fixture".into(),
                digest: format!("sha256:{}", "a".repeat(64)),
                cpu: 1,
                memory: 512,
                exec: false,
                network: false,
                backend: "micro".into(),
            },
            generation: "b".repeat(32),
            attempt_id: id.repeat(32),
            disk_id: Some(id.repeat(32)),
            operation: Some("create".into()),
            phase,
            utm_import: None,
            #[cfg(target_os = "linux")]
            v3: None,
            #[cfg(all(test, target_os = "linux"))]
            checked_stop: None,
            launch_events: crate::metrics::LaunchEvents::default(),
        }
    }

    fn save_fixture(scope: &ProjectScope, entries: &[(&str, Phase, &str)]) -> Result<()> {
        let _guard = scope.lock()?;
        let machines = entries
            .iter()
            .map(|(name, phase, id)| ((*name).into(), fixture_run(*phase, id)))
            .collect();
        scope.save(&ProjectState {
            owner: scope.owner.clone(),
            machines,
        })
    }

    #[test]
    fn checked_stop_force_and_partial_sibling_refuse_before_dispatch_or_phase_write() -> Result<()>
    {
        let (_tmp, scope) = fixture()?;
        save_fixture(
            &scope,
            &[("a", Phase::Ready, "c"), ("b", Phase::Ready, "d")],
        )?;
        let file = scope.ctx.state.dir.join("project.json");
        let before = fs::read(&file)?;
        let mut driver = FixtureDriver {
            denied: Some("b".into()),
            ..Default::default()
        };
        let force = checked_stop(&scope, true, &mut driver)
            .err()
            .context("expected force refusal")?;
        assert_eq!(exit::exit_code(&force), Failure::Denied.code());
        let real_force = checked_vmicro_stop_rehearsal(&scope, true)
            .err()
            .context("expected real adapter force refusal")?;
        assert_eq!(exit::exit_code(&real_force), Failure::Denied.code());
        assert_eq!(driver.admitted, [] as [String; 0]);
        assert!(checked_stop(&scope, false, &mut driver).is_err());
        assert_eq!(driver.admitted, ["a", "b"]);
        assert_eq!(driver.dispatched, [] as [String; 0]);
        assert_eq!(fs::read(&file)?, before);
        Ok(())
    }

    #[test]
    fn checked_stop_timeout_or_mismatch_retains_exact_stopping_without_retry() -> Result<()> {
        let (_tmp, scope) = fixture()?;
        save_fixture(
            &scope,
            &[("a", Phase::Ready, "c"), ("b", Phase::Ready, "d")],
        )?;
        let mut driver = FixtureDriver {
            uncertain: Some("a".into()),
            ..Default::default()
        };
        let result = checked_stop(&scope, false, &mut driver)
            .err()
            .context("expected uncertain Stop")?;
        assert_eq!(exit::exit_code(&result), Failure::Uncertain.code());
        let current = scope.read()?;
        assert_eq!(current.machines["a"].phase, Phase::Stopping);
        assert_eq!(current.machines["a"].attempt_id, "c".repeat(32));
        assert_eq!(current.machines["b"].phase, Phase::Ready);
        assert_eq!(driver.dispatched, ["a"]);
        let replay = checked_stop(&scope, false, &mut driver)
            .err()
            .context("expected interrupted Stop HOLD")?;
        assert_eq!(exit::exit_code(&replay), Failure::Uncertain.code());
        assert_eq!(driver.dispatched, ["a"]);
        Ok(())
    }

    #[test]
    fn checked_stop_stale_preflight_cannot_write_stopping() -> Result<()> {
        let (_tmp, scope) = fixture()?;
        save_fixture(&scope, &[("a", Phase::Ready, "c")])?;
        let before = fs::read(scope.ctx.state.dir.join("project.json"))?;
        let mut driver = FixtureDriver {
            changed: Some("a".into()),
            ..Default::default()
        };
        assert!(checked_stop(&scope, false, &mut driver).is_err());
        assert_eq!(driver.dispatched, [] as [String; 0]);
        assert_eq!(fs::read(scope.ctx.state.dir.join("project.json"))?, before);
        Ok(())
    }

    #[test]
    fn checked_stop_stale_stopping_replay_is_uncertain_without_resend() -> Result<()> {
        let (_tmp, scope) = fixture()?;
        save_fixture(&scope, &[("a", Phase::Stopping, "c")])?;
        let path = scope.ctx.state.dir.join("project.json");
        let before = fs::read(&path)?;
        let mut driver = FixtureDriver {
            changed: Some("a".into()),
            stopped: BTreeSet::from(["a".into()]),
            ..Default::default()
        };
        let error = checked_stop(&scope, false, &mut driver)
            .err()
            .context("expected stale qualified replay HOLD")?;
        assert_eq!(exit::exit_code(&error), Failure::Uncertain.code());
        assert_eq!(driver.dispatched, [] as [String; 0]);
        assert_eq!(fs::read(path)?, before);
        assert_eq!(scope.read()?.machines["a"].phase, Phase::Stopping);
        Ok(())
    }

    #[test]
    fn checked_stop_stale_second_sibling_refuses_before_first_write() -> Result<()> {
        let (_tmp, scope) = fixture()?;
        save_fixture(
            &scope,
            &[("a", Phase::Ready, "c"), ("b", Phase::Ready, "d")],
        )?;
        let path = scope.ctx.state.dir.join("project.json");
        let before = fs::read(&path)?;
        let mut driver = FixtureDriver {
            changed: Some("b".into()),
            ..Default::default()
        };
        assert!(checked_stop(&scope, false, &mut driver).is_err());
        assert_eq!(driver.admitted, ["a", "b"]);
        assert_eq!(driver.rechecked, ["a", "b"]);
        assert_eq!(driver.dispatched, [] as [String; 0]);
        assert_eq!(fs::read(path)?, before);
        Ok(())
    }

    #[test]
    fn checked_stop_qualified_already_stopped_is_idempotent_and_pending_gets_disk() -> Result<()> {
        let (_tmp, scope) = fixture()?;
        save_fixture(
            &scope,
            &[("a", Phase::Stopped, "c"), ("b", Phase::Starting, "d")],
        )?;
        {
            let _guard = scope.lock()?;
            let mut current = scope.read()?;
            machine_mut(&mut current, "b")?.disk_id = None;
            scope.save(&current)?;
        }
        let mut driver = FixtureDriver {
            stopped: BTreeSet::from(["a".into(), "b".into()]),
            ..Default::default()
        };
        checked_stop(&scope, false, &mut driver)?;
        assert_eq!(driver.dispatched, [] as [String; 0]);
        let current = scope.read()?;
        assert_eq!(current.machines["b"].phase, Phase::Stopped);
        assert_eq!(
            current.machines["b"].disk_id.as_deref(),
            Some("d".repeat(32).as_str())
        );
        let file = scope.ctx.state.dir.join("project.json");
        let before = fs::read(&file)?;
        checked_stop(&scope, false, &mut driver)?;
        assert_eq!(fs::read(file)?, before);
        assert_eq!(driver.dispatched, [] as [String; 0]);
        Ok(())
    }

    #[test]
    fn checked_stop_success_persists_stopped_only_after_verifier() -> Result<()> {
        let (_tmp, scope) = fixture()?;
        save_fixture(&scope, &[("a", Phase::Ready, "c")])?;
        let mut driver = FixtureDriver::default();
        checked_stop(&scope, false, &mut driver)?;
        assert_eq!(driver.dispatched, ["a"]);
        let current = scope.read()?;
        assert_eq!(current.machines["a"].phase, Phase::Stopped);
        assert_eq!(
            current.machines["a"].disk_id.as_deref(),
            Some("c".repeat(32).as_str())
        );
        Ok(())
    }
}
