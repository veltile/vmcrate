//! Test-only controller integration for an injected checked Stop transport.
//! Production CLI/TUI/daemon dispatch remains unchanged and HOLD.
use super::*;
use crate::backends::micro::{
    LinuxLaunchKey as Key,
    checked_stop::durable::{
        self, AdmittedActive, CursorStore, InjectedStop, ProjectRow, RowFault, RowPhase, RowWrite,
        StoredStop,
    },
};

enum Admission {
    Fresh(AdmittedActive),
    Replay {
        stored: Box<StoredStop>,
        terminal: String,
    },
}

struct Target {
    key: Key,
    admission: Admission,
}

fn admit(
    scope: &ProjectScope,
    state: &ProjectState,
    adapter: &mut impl InjectedStop,
) -> Result<Vec<Target>> {
    let mut result = Vec::new();
    for (name, run) in &state.machines {
        if run.desired.backend != "micro" {
            bail!("durable Stop refuses foreign or non-micro driver");
        }
        let key = linux_run_key(scope, name, run)?;
        let admission = match (&run.checked_stop, run.phase) {
            (None, Phase::Ready | Phase::Starting) => {
                Admission::Fresh(durable::fresh_preflight(&scope.ctx.cfg, &key, adapter)?)
            }
            (Some(stored), Phase::Stopping | Phase::Stopped) if stored.key() == &key => {
                if (run.phase == Phase::Stopped) != stored.terminal().is_some() {
                    bail!("partial durable Stop row; no resend");
                }
                let terminal = durable::recover(&scope.ctx.cfg, stored, adapter)?;
                Admission::Replay {
                    stored: Box::new(stored.clone()),
                    terminal,
                }
            }
            _ => bail!("durable Stop row is absent, partial, foreign or occupied; no resend"),
        };
        result.push(Target { key, admission });
    }
    Ok(result)
}

fn recheck(scope: &ProjectScope, target: &Target, adapter: &mut impl InjectedStop) -> Result<()> {
    match &target.admission {
        Admission::Fresh(proof) => {
            if durable::fresh_preflight(&scope.ctx.cfg, &target.key, adapter)? != *proof {
                bail!("durable Stop active admission changed");
            }
        }
        Admission::Replay { stored, terminal } => {
            if durable::recover(&scope.ctx.cfg, stored, adapter)? != *terminal {
                bail!("durable Stop recovery changed");
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Faults {
    stopping: RowFault,
    stopped: RowFault,
}

fn persist(
    row: &mut ProjectRow<'_>,
    current: &ProjectState,
    op: &str,
    stage: (RowPhase, RowFault),
    external: &mut dyn CursorStore,
) -> Result<()> {
    row.commit(
        &RowWrite {
            operation: op,
            phase: stage.0,
            raw: &serde_json::to_vec_pretty(current)?,
            fault: stage.1,
        },
        external,
    )
}

fn require_row(
    scope: &ProjectScope,
    row: &ProjectRow<'_>,
    key: &Key,
    stored: &StoredStop,
    external: &dyn CursorStore,
) -> Result<()> {
    row.revalidate(external)?;
    let current = scope.decode_state(Ok(row.bytes().to_vec()))?;
    let run = current
        .machines
        .get(&key.name)
        .context("missing held Stopping row")?;
    if current.owner != key.owner
        || run.phase != Phase::Stopping
        || run.checked_stop.as_ref() != Some(stored)
        || linux_run_key(scope, &key.name, run)? != *key
    {
        bail!("held durable Stopping row differs; no dispatch or advance");
    }
    Ok(())
}

fn confirm_stopped(
    context: StateContext<'_, '_>,
    key: &Key,
    terminal: String,
    fault: RowFault,
) -> Result<()> {
    let StateContext {
        row,
        state,
        external,
        ..
    } = context;
    let run = machine_mut(state, &key.name)?;
    let stored = run
        .checked_stop
        .as_mut()
        .context("missing durable Stop admission")?;
    if run.phase == Phase::Stopped {
        if stored.terminal() == Some(terminal.as_str()) {
            return Ok(());
        }
        bail!("Stopped row disposition differs from exact terminal");
    }
    if run.phase != Phase::Stopping {
        bail!("cannot persist Stopped without durable Stopping");
    }
    stored.confirm(terminal)?;
    let op = stored.operation().to_owned();
    run.phase = Phase::Stopped;
    run.disk_id = Some(key.disk.clone());
    persist(row, state, &op, (RowPhase::Stopped, fault), external)
}

struct StateContext<'a, 'cfg> {
    scope: &'a ProjectScope,
    row: &'a mut ProjectRow<'cfg>,
    state: &'a mut ProjectState,
    external: &'a mut dyn CursorStore,
}

fn execute_fresh(
    context: StateContext<'_, '_>,
    target: &Target,
    proof: &AdmittedActive,
    adapter: &mut impl InjectedStop,
    faults: Faults,
) -> Result<()> {
    let StateContext {
        scope,
        row,
        state,
        external,
    } = context;
    let prepared = durable::prepare(&scope.ctx.cfg, &target.key, proof, adapter)?;
    let stored = prepared.stored().clone();
    let run = machine_mut(state, &target.key.name)?;
    if run.checked_stop.is_some() || !matches!(run.phase, Phase::Ready | Phase::Starting) {
        bail!("Stop row changed before Stopping");
    }
    run.checked_stop = Some(stored.clone());
    run.phase = Phase::Stopping;
    run.disk_id = Some(target.key.disk.clone());
    persist(
        row,
        state,
        stored.operation(),
        (RowPhase::Stopping, faults.stopping),
        external,
    )?;
    require_row(scope, row, &target.key, &stored, external)?;
    let terminal = prepared.dispatch_once(&scope.ctx.cfg, &stored, adapter, || {
        require_row(scope, row, &target.key, &stored, external)
    })?;
    require_row(scope, row, &target.key, &stored, external)?;
    confirm_stopped(
        StateContext {
            scope,
            row,
            state,
            external,
        },
        &target.key,
        terminal,
        faults.stopped,
    )
}

fn durable_stop(
    scope: &ProjectScope,
    force: bool,
    adapter: &mut impl InjectedStop,
    external: &mut dyn CursorStore,
    faults: Faults,
) -> Result<()> {
    if force {
        bail!("durable Linux --force Stop refused before phase write");
    }
    let _locked = scope.lock()?;
    let mut row = ProjectRow::open(&scope.ctx.cfg, external)?;
    let mut state = scope.decode_state(Ok(row.bytes().to_vec()))?;
    if !row.has_cursor()
        && state
            .machines
            .values()
            .any(|run| run.checked_stop.is_some())
    {
        bail!("durable Stop state without independently persisted project checkpoint cursor; HOLD");
    }
    let targets = admit(scope, &state, adapter)?;
    for target in &targets {
        recheck(scope, target, adapter)?;
    }
    for target in targets {
        row.revalidate(external)?;
        recheck(scope, &target, adapter)?;
        match &target.admission {
            Admission::Fresh(proof) => execute_fresh(
                StateContext {
                    scope,
                    row: &mut row,
                    state: &mut state,
                    external,
                },
                &target,
                proof,
                adapter,
                faults,
            )?,
            Admission::Replay { stored, terminal } => {
                if state.machines[&target.key.name].phase == Phase::Stopping {
                    require_row(scope, &row, &target.key, stored, external)?;
                }
                confirm_stopped(
                    StateContext {
                        scope,
                        row: &mut row,
                        state: &mut state,
                        external,
                    },
                    &target.key,
                    terminal.clone(),
                    faults.stopped,
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
