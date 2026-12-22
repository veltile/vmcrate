//! Static UTM preparation eligibility and recorded receipt classification.
//!
//! Neither operation opens guest media or asks UTM for status.

use super::{MachineRun, ManifestSnapshot, Phase, ProjectScope, check_name};
use crate::{
    application::exit::{self, Failure},
    application::project::{ProjectPlan, ProjectPlanRow, ProjectScopeKey},
    backends::utm,
    project::{MachineSpec, ProjectDocument},
};
use anyhow::{Context as _, Result};
use std::path::Path;

pub(super) fn check_manifest(document: &ProjectDocument) -> Result<&MachineSpec> {
    let [spec] = document.machines.as_slice() else {
        return exit::fail(
            Failure::Unsupported,
            "stopped import requires exactly one UTM machine",
        );
    };
    if !utm::requested(spec) || !document.routes.is_empty() || !spec.depends_on.is_empty() {
        return exit::fail(
            Failure::Unsupported,
            "stopped import requires one UTM machine with no routes or dependencies",
        );
    }
    utm::check_preview(spec)?;
    check_name(&spec.name)?;
    Ok(spec)
}

pub(super) fn plan(scope: &ProjectScope, snapshot: ManifestSnapshot) -> Result<ProjectPlan> {
    let spec = check_manifest(&snapshot.document)?;
    let current = scope.read()?;
    let root = scope
        .manifest
        .parent()
        .context("UTM manifest has no parent")?;
    let path = spec
        .image
        .as_deref()
        .context("UTM boot input is not specified")?;
    let action =
        if current.machines.is_empty() {
            "utm-apply-blocked"
        } else if let Some(run) = current.machines.get(&spec.name).filter(|run| {
            current.machines.len() == 1 && matches_manifest(run, spec, &root.join(path))
        }) {
            recorded_action(scope, &spec.name, run)
        } else {
            return exit::fail(
                Failure::Unsupported,
                "UTM Plan cannot replace or adopt different project records",
            );
        };
    Ok(ProjectPlan {
        scope: ProjectScopeKey(scope.manifest.clone()),
        fingerprint: snapshot.fingerprint,
        profiles: vec![utm::PREVIEW],
        rows: vec![ProjectPlanRow {
            profile: utm::PREVIEW,
            machine: spec.name.clone(),
            action,
            runtime_evidence: false,
        }],
        needs_runtime: false,
    })
}

fn matches_manifest(run: &MachineRun, spec: &MachineSpec, path: &Path) -> bool {
    run.is_utm()
        && path == Path::new(&run.desired.image)
        && spec.image_digest.as_deref() == Some(run.desired.digest.as_str())
        && spec.cpu.unwrap_or(2) == run.desired.cpu
        && spec.memory_mib.unwrap_or(512) == run.desired.memory
        && !run.desired.exec
        && !run.desired.network
}

fn recorded_action(scope: &ProjectScope, machine: &str, run: &MachineRun) -> &'static str {
    if run.phase == Phase::Stopped
        && run.utm_import.as_ref().is_some_and(|receipt| {
            receipt
                .check_binding(utm::ImportExpectation {
                    owner: &scope.owner,
                    machine,
                    generation: &run.generation,
                    attempt: &run.attempt_id,
                    reservation: run.operation.as_deref(),
                })
                .is_ok()
        })
    {
        "utm-start-blocked"
    } else {
        "utm-reconciliation-hold"
    }
}
