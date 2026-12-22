//! Linux managed shutdown policy shared by CLI and dashboard lifecycle.

use super::{Failure, MachineRun, Phase, ProjectScope, ProjectState, StopTarget};
use crate::api;
use crate::application::exit::{self, FailureContext as _};
use anyhow::{Context, Result, bail};

// This known pre-shutdown bundle parks on the new boot argument. An
// accidentally reused operator pin cannot make it safe to dispatch.
const PRE_SHUTDOWN_IMAGE: &str =
    "sha256:f3c62e73c1d2d72ec09ff0b1b9adb066cf35f50029cabde9a4b2c4c1db755679";

pub(super) fn compatible_image(pin_list: Option<&str>, digest: &str) -> bool {
    if digest == PRE_SHUTDOWN_IMAGE {
        return false;
    }
    let Some(pin_list) = pin_list else {
        return false;
    };
    let valid_pin = |pin: &str| {
        pin.strip_prefix("sha256:").is_some_and(|hex| {
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    };
    let mut found = false;
    for (index, pin) in pin_list.split(',').enumerate() {
        if index >= 32 || !valid_pin(pin) {
            return false;
        }
        found |= pin == digest;
    }
    found
}

pub(super) fn stop_binding<'a>(
    scope: &'a ProjectScope,
    name: &'a str,
    run: &'a MachineRun,
    attempt: &'a str,
) -> Result<api::ProjectStopBinding<'a>> {
    let disk = run
        .disk_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .with_context(|| {
            format!("{name}: no recorded disk binding; shutdown proof is unconfirmed")
        })?;
    Ok(api::ProjectStopBinding {
        name,
        owner: &scope.owner,
        generation: &run.generation,
        attempt,
        disk,
    })
}

pub(super) fn require_stop(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
    attempt: &str,
) -> Result<()> {
    let binding = stop_binding(scope, name, run, attempt)?;
    api::validate_firecracker_stop(&scope.ctx.cfg, &binding).kind_with(Failure::Uncertain, || {
        format!("{name}: exact Firecracker guest shutdown remains unconfirmed; VM and disk records retained")
    })
}

pub(super) fn require_prior_stop(scope: &ProjectScope, name: &str, run: &MachineRun) -> Result<()> {
    let previous = run.prior_resume_attempt().with_context(|| {
        format!("{name}: previous shutdown attempt missing; refusing Firecracker resume")
    })?;
    require_stop(scope, name, run, previous)
}

pub(super) fn stop_target(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
) -> Result<StopTarget> {
    let observed = match run.phase {
        Phase::Stopped | Phase::Stopping => {
            require_stop(scope, name, run, &run.attempt_id)?;
            None
        }
        Phase::Ready | Phase::Starting => {
            let binding = stop_binding(scope, name, run, &run.attempt_id)?;
            let observed = api::observe_project_run_detail(
                &scope.ctx.cfg,
                name,
                &scope.owner,
                &run.generation,
                &run.attempt_id,
            )?;
            if !observed.as_ref().is_some_and(|evidence| {
                evidence.state == "running"
                    && evidence.attempt_id.as_deref() == Some(binding.attempt)
                    && evidence.disk_id.as_deref() == Some(binding.disk)
                    && evidence.capabilities.peer_v2
                    && evidence.capabilities.flush
                    && evidence.capabilities.shutdown
            }) {
                return exit::fail(
                    Failure::Uncertain,
                    format!(
                        "{name}: cannot confirm a shutdown-capable guest for the exact running Firecracker attempt; no stop request sent"
                    ),
                );
            }
            Some("running".to_owned())
        }
        _ => {
            return exit::fail(
                Failure::Invalid,
                format!("{name}: no admitted managed Firecracker attempt to stop"),
            );
        }
    };
    Ok(StopTarget {
        name: name.to_owned(),
        observed,
        tart_identity: None,
        // A Stopping target needs reconciliation, never new dispatch.
        stop_runtime: run.phase != Phase::Stopped,
    })
}

pub(super) fn stop_one(
    scope: &ProjectScope,
    current: &mut ProjectState,
    name: &str,
    stop_runtime: bool,
) -> Result<()> {
    let prior = current.machines[name].phase;
    if matches!(prior, Phase::Stopped | Phase::Stopping) {
        let run = &current.machines[name];
        // In particular, a second invocation after an unknown result
        // never sends a second command or falls back to a host signal.
        require_stop(scope, name, run, &run.attempt_id)?;
    } else if stop_runtime {
        current.machines.get_mut(name).unwrap().phase = Phase::Stopping;
        scope.save(current)?;
        let run = &current.machines[name];
        let binding = stop_binding(scope, name, run, &run.attempt_id)?;
        api::stop_firecracker_project(&scope.ctx.cfg, &binding)
            .kind_with(Failure::Uncertain, || {
                format!("{name}: guest shutdown unconfirmed; retained the Stopping record, no retry or force fallback")
            })?;
    } else {
        bail!("{name}: no admitted Firecracker stop target");
    }
    if prior != Phase::Stopped {
        current.machines.get_mut(name).unwrap().phase = Phase::Stopped;
        scope.save(current)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_legacy_image_is_rejected_even_if_still_allowlisted() {
        assert!(!compatible_image(
            Some(PRE_SHUTDOWN_IMAGE),
            PRE_SHUTDOWN_IMAGE
        ));
    }
}
