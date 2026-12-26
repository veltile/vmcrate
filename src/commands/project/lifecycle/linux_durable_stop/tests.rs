use super::*;
use crate::backends::micro::checked_stop::durable::{
    Active, CursorReceipt, Reply, fixture::SyntheticGuest,
};
use std::collections::BTreeSet;

struct Fixture {
    scratch: crate::testutil::TempDir,
    scope: ProjectScope,
    key: Key,
    adapter: Adapter,
    cursor: FileCursor,
}

struct FileCursor {
    path: PathBuf,
    fail_persist: bool,
}

impl CursorStore for FileCursor {
    fn load(&self) -> Result<Option<CursorReceipt>> {
        match fs::read(&self.path) {
            Ok(raw) => Ok(Some(serde_json::from_slice(&raw)?)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn persist(&mut self, previous: Option<&CursorReceipt>, next: &CursorReceipt) -> Result<()> {
        if self.load()?.as_ref() != previous || self.fail_persist {
            bail!("synthetic independent cursor persistence failure");
        }
        // Separate fixture authority file, not the project row/checkpoint.
        crate::fsx::write_atomic(&self.path, &serde_json::to_string(next)?, 0o600)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ReplyMode {
    Complete,
    Timeout,
    WrongStdout,
}

struct Adapter {
    guest: SyntheticGuest,
    pin: String,
    calls: usize,
    reply_mode: ReplyMode,
    stopped: bool,
    replace_row_on_active: bool,
}

impl InjectedStop for Adapter {
    fn active(&mut self, cfg: &crate::config::Config, _key: &Key) -> Result<Active> {
        assert!(
            OperationLocks::acquire(
                &State::new(cfg.state_dir.clone()),
                AdmissionMode::Exclusive,
                &[],
                Duration::ZERO
            )
            .is_err()
        );
        if self.stopped {
            bail!("synthetic guest is stopped");
        }
        if self.replace_row_on_active {
            let path = cfg.state_dir.join("project.json");
            let raw = fs::read(&path)?;
            let row: ProjectState = serde_json::from_slice(&raw)?;
            if row
                .machines
                .values()
                .any(|run| run.phase == Phase::Stopping)
            {
                use std::io::Write as _;
                use std::os::unix::fs::OpenOptionsExt as _;
                fs::rename(&path, path.with_file_name("project-held-for-test.json"))?;
                let mut replacement = fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)?;
                replacement.write_all(&raw)?;
                replacement.sync_all()?;
                self.replace_row_on_active = false;
            }
        }
        Ok(Active {
            pid: 42,
            pin: self.pin.clone(),
        })
    }

    fn stop(&mut self, cfg: &crate::config::Config, key: &Key, pin: &str) -> Result<Reply> {
        assert_eq!(pin, self.pin);
        let state: ProjectState =
            serde_json::from_slice(&fs::read(cfg.state_dir.join("project.json"))?)?;
        let run = &state.machines[&key.name];
        assert_eq!(run.phase, Phase::Stopping);
        let stored = run
            .checked_stop
            .as_ref()
            .context("missing exact persisted Stop row")?;
        assert_eq!(stored.key(), key);
        assert!(stored.terminal().is_none());
        let checkpoint = cfg.state_dir.join(format!(
            "project.checked-stop-{}-stopping.json",
            stored.operation()
        ));
        assert!(checkpoint.exists());
        let displaced: ProjectState = serde_json::from_slice(&fs::read(checkpoint)?)?;
        assert_eq!(displaced.machines[&key.name].phase, Phase::Ready);
        assert!(displaced.machines[&key.name].checked_stop.is_none());
        self.calls += 1;
        if self.reply_mode == ReplyMode::Timeout {
            bail!("synthetic provider timeout");
        }
        let stdout = self.guest.publish_terminal()?;
        self.stopped = true;
        if self.reply_mode == ReplyMode::WrongStdout {
            return Ok(Reply {
                code: 0,
                stdout: b"wrong stdout".to_vec(),
            });
        }
        Ok(Reply { code: 0, stdout })
    }

    fn stopped(&mut self, _cfg: &crate::config::Config, _key: &Key, pin: &str) -> Result<Reply> {
        assert_eq!(pin, self.pin);
        if !self.stopped {
            bail!("synthetic guest has no qualified stopped status");
        }
        self.guest.stopped_status()
    }
}

fn ready_run() -> MachineRun {
    MachineRun {
        desired: DesiredMachine {
            image: "/fixture/image".into(),
            digest: format!("sha256:{}", "a".repeat(64)),
            cpu: 1,
            memory: 512,
            exec: false,
            network: false,
            backend: "micro".into(),
        },
        generation: "b".repeat(32),
        attempt_id: "c".repeat(32),
        disk_id: Some("c".repeat(32)),
        operation: Some("create".into()),
        phase: Phase::Ready,
        utm_import: None,
        v3: None,
        checked_stop: None,
        launch_events: crate::metrics::LaunchEvents::default(),
    }
}

impl Fixture {
    fn create() -> Result<Self> {
        let scratch = crate::testutil::TempDir::new(&std::env::temp_dir(), "durable-stop-wiring");
        let manifest = scratch.join("veltile.yaml");
        fs::write(&manifest, b"fixture only")?;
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
        let guard = scope.lock()?;
        let run = ready_run();
        let name = "worker";
        let key = linux_run_key(&scope, name, &run)?;
        scope.save(&ProjectState {
            owner: scope.owner.clone(),
            machines: BTreeMap::from([(name.into(), run)]),
        })?;
        let guest = SyntheticGuest::create(&scope.ctx.cfg, &key)?;
        drop(guard);
        let adapter = Adapter {
            guest,
            pin: "d".repeat(64),
            calls: 0,
            reply_mode: ReplyMode::Complete,
            stopped: false,
            replace_row_on_active: false,
        };
        let cursor = FileCursor {
            path: scratch.join("independent-project-cursor.json"),
            fail_persist: false,
        };
        Ok(Self {
            scratch,
            scope,
            key,
            adapter,
            cursor,
        })
    }

    fn run(&mut self, faults: Faults) -> Result<()> {
        durable_stop(
            &self.scope,
            false,
            &mut self.adapter,
            &mut self.cursor,
            faults,
        )
    }

    fn phase(&self) -> Result<Phase> {
        Ok(self.scope.read()?.machines[&self.key.name].phase)
    }

    fn records(&self) -> Result<BTreeSet<String>> {
        let ns = self.scope.ctx.cfg.state_dir.join("micro-meta-operations");
        if !ns.exists() {
            return Ok(BTreeSet::new());
        }
        fs::read_dir(ns)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect()
    }
}

const NO_FAULT: Faults = Faults {
    stopping: RowFault::None,
    stopped: RowFault::None,
};

#[test]
fn durable_caller_stopping_row_and_receipt_precede_single_dispatch_and_replay() -> Result<()> {
    let mut f = Fixture::create()?;
    f.run(NO_FAULT)?;
    assert_eq!(f.phase()?, Phase::Stopped);
    let state = f.scope.read()?;
    let stored = state.machines[&f.key.name]
        .checked_stop
        .as_ref()
        .context("missing Stopped receipt")?;
    assert!(stored.terminal().is_some());
    let checkpoint = f.scope.ctx.state.dir.join(format!(
        "project.checked-stop-{}-stopped.json",
        stored.operation()
    ));
    let before: ProjectState = serde_json::from_slice(&fs::read(checkpoint)?)?;
    assert_eq!(before.machines[&f.key.name].phase, Phase::Stopping);
    assert!(
        before.machines[&f.key.name]
            .checked_stop
            .as_ref()
            .is_some_and(|s| s.terminal().is_none())
    );
    let records = f.records()?;
    assert_eq!(records.len(), 1);
    f.run(NO_FAULT)?;
    assert_eq!(f.adapter.calls, 1);
    assert_eq!(f.records()?, records);
    assert_eq!(f.phase()?, Phase::Stopped);
    Ok(())
}

#[test]
fn durable_caller_interrupted_before_stopping_publication_never_resends() -> Result<()> {
    for fault in [
        RowFault::AfterCreate,
        RowFault::AfterFileSync,
        RowFault::AfterSealSync,
        RowFault::AfterExchange,
    ] {
        let mut f = Fixture::create()?;
        assert!(
            f.run(Faults {
                stopping: fault,
                stopped: RowFault::None
            })
            .is_err()
        );
        let expected_phase = if fault == RowFault::AfterExchange {
            Phase::Stopping
        } else {
            Phase::Ready
        };
        assert_eq!(f.phase()?, expected_phase);
        assert_eq!(f.adapter.calls, 0);
        assert_eq!(f.records()?.len(), 1);
        assert!(f.run(NO_FAULT).is_err());
        assert_eq!(f.adapter.calls, 0);
        assert_eq!(f.phase()?, expected_phase);
    }
    Ok(())
}

#[test]
fn durable_caller_timeout_retains_stopping_seal_and_never_resends() -> Result<()> {
    let mut f = Fixture::create()?;
    f.adapter.reply_mode = ReplyMode::Timeout;
    assert!(f.run(NO_FAULT).is_err());
    assert_eq!(f.phase()?, Phase::Stopping);
    let before = fs::read(f.scope.ctx.state.dir.join("project.json"))?;
    assert!(f.run(NO_FAULT).is_err());
    assert_eq!(f.adapter.calls, 1);
    assert_eq!(
        fs::read(f.scope.ctx.state.dir.join("project.json"))?,
        before
    );
    Ok(())
}

#[test]
fn durable_caller_actual_qualified_terminal_after_uncertain_stdout_recovers_without_resend()
-> Result<()> {
    let mut f = Fixture::create()?;
    f.adapter.reply_mode = ReplyMode::WrongStdout;
    assert!(f.run(NO_FAULT).is_err());
    assert_eq!(f.phase()?, Phase::Stopping);
    assert_eq!(f.adapter.calls, 1);
    f.run(NO_FAULT)?;
    assert_eq!(f.phase()?, Phase::Stopped);
    assert_eq!(f.adapter.calls, 1);
    Ok(())
}

#[test]
fn durable_caller_partial_stopping_row_and_force_refuse_without_admission() -> Result<()> {
    let mut f = Fixture::create()?;
    assert!(durable_stop(&f.scope, true, &mut f.adapter, &mut f.cursor, NO_FAULT).is_err());
    assert_eq!(f.phase()?, Phase::Ready);
    {
        let _guard = f.scope.lock()?;
        let mut state = f.scope.read()?;
        state
            .machines
            .get_mut(&f.key.name)
            .context("fixture row")?
            .phase = Phase::Stopping;
        f.scope.save(&state)?;
    }
    assert!(f.run(NO_FAULT).is_err());
    assert_eq!(f.adapter.calls, 0);
    assert!(f.records()?.is_empty());
    Ok(())
}

#[test]
fn durable_caller_unconfirmed_stopped_row_preserves_evidence_and_no_resend() -> Result<()> {
    for fault in [
        RowFault::AfterCreate,
        RowFault::AfterFileSync,
        RowFault::AfterSealSync,
        RowFault::AfterExchange,
    ] {
        let mut f = Fixture::create()?;
        assert!(
            f.run(Faults {
                stopping: RowFault::None,
                stopped: fault
            })
            .is_err()
        );
        let phase = if fault == RowFault::AfterExchange {
            Phase::Stopped
        } else {
            Phase::Stopping
        };
        assert_eq!(f.phase()?, phase);
        assert_eq!(f.adapter.calls, 1);
        // Visibility of an exchanged Stopped row is not an independently
        // persisted current checkpoint receipt. Every interrupted stage
        // retains prior cursor and MUST refuse recovery without resend.
        assert!(f.run(NO_FAULT).is_err());
        assert_eq!(f.adapter.calls, 1);
        assert_eq!(f.records()?.len(), 1);
    }
    Ok(())
}

#[test]
fn durable_caller_same_bytes_replaced_held_project_row_blocks_dispatch() -> Result<()> {
    let mut f = Fixture::create()?;
    f.adapter.replace_row_on_active = true;
    assert!(f.run(NO_FAULT).is_err());
    assert_eq!(f.adapter.calls, 0);
    assert_eq!(f.phase()?, Phase::Stopping);
    let state = f.scope.ctx.state.dir.join("project.json");
    let retained = state.with_file_name("project-held-for-test.json");
    assert_eq!(fs::read(&state)?, fs::read(&retained)?);
    assert!(f.run(NO_FAULT).is_err());
    assert_eq!(f.adapter.calls, 0);
    Ok(())
}

#[test]
fn durable_caller_old_boot_or_partial_persisted_seal_refuses_recovery() -> Result<()> {
    for case in ["boot", "partial-seal"] {
        let mut f = Fixture::create()?;
        f.adapter.reply_mode = ReplyMode::WrongStdout;
        assert!(f.run(NO_FAULT).is_err());
        assert_eq!(f.phase()?, Phase::Stopping);
        let path = f.scope.ctx.state.dir.join("project.json");
        let mut state: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
        let receipt = &mut state["machines"][&f.key.name]["checked_stop"];
        if case == "boot" {
            receipt["expected"]["boot_id"] =
                serde_json::json!("00000000-0000-0000-0000-000000000001");
        } else {
            receipt["admission"] = serde_json::json!({"raw_sha256":"a".repeat(64)});
        }
        let raw = serde_json::to_vec(&state)?;
        fs::write(&path, &raw)?;
        assert!(f.run(NO_FAULT).is_err(), "{case}");
        assert_eq!(f.adapter.calls, 1);
        assert_eq!(fs::read(&path)?, raw);
    }
    Ok(())
}

fn replace_same_bytes(path: &Path, retained: &Path) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let bytes = fs::read(path)?;
    fs::rename(path, retained)?;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    assert_eq!(fs::read(path)?, fs::read(retained)?);
    Ok(())
}

#[test]
fn durable_checkpoint_restart_refuses_missing_or_stale_independent_cursor() -> Result<()> {
    let mut f = Fixture::create()?;
    f.adapter.reply_mode = ReplyMode::WrongStdout;
    assert!(f.run(NO_FAULT).is_err());
    let old = fs::read(&f.cursor.path)?;
    f.run(NO_FAULT)?;
    assert_eq!(f.phase()?, Phase::Stopped);
    let actual = fs::read(&f.cursor.path)?;
    assert_ne!(actual, old);
    fs::write(&f.cursor.path, &old)?;
    assert!(f.run(NO_FAULT).is_err());
    assert_eq!(f.adapter.calls, 1);
    fs::rename(&f.cursor.path, f.scratch.join("old-cursor-retained"))?;
    assert!(f.run(NO_FAULT).is_err());
    assert_eq!(f.adapter.calls, 1);
    Ok(())
}

#[test]
fn durable_checkpoint_restart_refuses_byte_identical_row_displaced_or_seal_replacement()
-> Result<()> {
    for case in ["current", "displaced", "seal"] {
        let mut f = Fixture::create()?;
        f.run(NO_FAULT)?;
        let state = f.scope.read()?;
        let run = &state.machines[&f.key.name];
        let op = run
            .checked_stop
            .as_ref()
            .context("missing fixture stop disposition")?
            .operation();
        // Replace older checkpoint (not just the newest) for the chain case.
        let path = match case {
            "current" => f.scope.ctx.state.dir.join("project.json"),
            "displaced" => f
                .scope
                .ctx
                .state
                .dir
                .join(format!("project.checked-stop-{op}-stopping.json")),
            "seal" => f
                .scope
                .ctx
                .state
                .dir
                .join(format!("project.checked-stop-{op}-stopping.seal.json")),
            _ => bail!("unknown fixture case"),
        };
        replace_same_bytes(&path, &f.scratch.join("original-object-retained"))?;
        assert!(f.run(NO_FAULT).is_err(), "{case}");
        assert_eq!(f.adapter.calls, 1);
        assert_eq!(f.phase()?, Phase::Stopped);
    }
    Ok(())
}

#[test]
fn durable_checkpoint_cursor_persistence_failure_never_dispatches() -> Result<()> {
    let mut f = Fixture::create()?;
    f.cursor.fail_persist = true;
    assert!(f.run(NO_FAULT).is_err());
    assert_eq!(f.phase()?, Phase::Stopping);
    assert_eq!(f.adapter.calls, 0);
    assert!(!f.cursor.path.exists());
    f.cursor.fail_persist = false;
    assert!(f.run(NO_FAULT).is_err());
    assert_eq!(f.adapter.calls, 0);
    assert_eq!(f.records()?.len(), 1);
    Ok(())
}

struct Multi {
    guests: BTreeMap<String, Adapter>,
    events: Vec<String>,
}

impl InjectedStop for Multi {
    fn active(&mut self, cfg: &crate::config::Config, key: &Key) -> Result<Active> {
        self.events.push(format!("active:{}", key.name));
        self.guests
            .get_mut(&key.name)
            .context("missing synthetic guest")?
            .active(cfg, key)
    }

    fn stop(&mut self, cfg: &crate::config::Config, key: &Key, pin: &str) -> Result<Reply> {
        self.events.push(format!("stop:{}", key.name));
        self.guests
            .get_mut(&key.name)
            .context("missing synthetic guest")?
            .stop(cfg, key, pin)
    }

    fn stopped(&mut self, cfg: &crate::config::Config, key: &Key, pin: &str) -> Result<Reply> {
        self.events.push(format!("stopped:{}", key.name));
        self.guests
            .get_mut(&key.name)
            .context("missing synthetic guest")?
            .stopped(cfg, key, pin)
    }
}

fn second_guest(scope: &ProjectScope, key: &Key, second: &str) -> Result<(Key, Adapter)> {
    let (second_key, guest) = {
        let _guard = scope.lock()?;
        let mut state = scope.read()?;
        let mut run: MachineRun =
            serde_json::from_value(serde_json::to_value(&state.machines[&key.name])?)?;
        run.attempt_id = "e".repeat(32);
        run.disk_id = Some(run.attempt_id.clone());
        let second_key = linux_run_key(scope, second, &run)?;
        state.machines.insert(second.into(), run);
        scope.save(&state)?;
        let guest = SyntheticGuest::create(&scope.ctx.cfg, &second_key)?;
        (second_key, guest)
    };
    let second_adapter = Adapter {
        guest,
        pin: "d".repeat(64),
        calls: 0,
        reply_mode: ReplyMode::Complete,
        stopped: false,
        replace_row_on_active: false,
    };
    Ok((second_key, second_adapter))
}

fn assert_before(events: &[String], before: &str, dispatch: &str) -> Result<()> {
    let stop = events
        .iter()
        .position(|event| event == dispatch)
        .context("dispatch absent")?;
    assert!(events[..stop].iter().any(|event| event == before));
    Ok(())
}

#[test]
fn durable_checkpoint_mixed_replay_and_fresh_sibling_admitted_before_dispatch() -> Result<()> {
    let Fixture {
        scratch: _scratch,
        scope,
        key,
        mut adapter,
        mut cursor,
    } = Fixture::create()?;
    let second = "worker-z";
    let (second_key, second_adapter) = second_guest(&scope, &key, second)?;
    adapter.reply_mode = ReplyMode::WrongStdout;
    let mut multi = Multi {
        guests: BTreeMap::from([
            (key.name.clone(), adapter),
            (second_key.name, second_adapter),
        ]),
        events: Vec::new(),
    };
    assert!(durable_stop(&scope, false, &mut multi, &mut cursor, NO_FAULT).is_err());
    assert_eq!(multi.guests[&key.name].calls, 1);
    assert_eq!(multi.guests[second].calls, 0);
    assert_before(&multi.events, "active:worker-z", "stop:worker")?;
    multi.events.clear();

    durable_stop(&scope, false, &mut multi, &mut cursor, NO_FAULT)?;
    assert_before(&multi.events, "stopped:worker", "stop:worker-z")?;
    assert_before(&multi.events, "active:worker-z", "stop:worker-z")?;
    assert!(!multi.events.iter().any(|e| e == "stop:worker"));
    assert_eq!(multi.guests[&key.name].calls, 1);
    assert_eq!(multi.guests[second].calls, 1);
    assert!(
        scope
            .read()?
            .machines
            .values()
            .all(|run| run.phase == Phase::Stopped)
    );
    // Reopen verifies the complete four-transition checkpoint chain.
    durable_stop(&scope, false, &mut multi, &mut cursor, NO_FAULT)?;
    assert_eq!(multi.guests[&key.name].calls, 1);
    assert_eq!(multi.guests[second].calls, 1);
    Ok(())
}
