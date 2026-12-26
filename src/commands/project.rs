//! The `project` command family under one output contract.
//!
//! `validate` is the read-only admission surface for the versioned project
//! document (ADR-0012, review §15): parse → normalize → validate, redacted
//! diagnostics only. It never touches a provider, never reads a secret, and
//! never mutates state. A violation or a parse refusal is exit 1 (`invalid`);
//! a document that cannot be read is an I/O failure.
//!
//! By default the facts are printed for a terminal. With `-o json` stdout
//! carries exactly one versioned document, and a failure that produces no
//! document is reported as `veltile.dev/error/v1` with the typed management
//! code instead of bare text.

use crate::application::exit::{self, Failure, FailureContext as _};
use crate::application::out;
use crate::cli::{ProjectAction, ProjectOutput};
use crate::ctx::Ctx;
use crate::project::LoadError;
use anyhow::{Context as _, Result};
use std::path::Path;

/// Validate one project document and print its redacted diagnostics.
fn validate(_ctx: &Ctx, file: &str, output: Option<ProjectOutput>) -> Result<i32> {
    let document = match crate::project::load(Path::new(file)) {
        Ok(document) => document,
        Err(LoadError::Invalid(violations)) => {
            match output {
                Some(ProjectOutput::Json) => emit_json(&serde_json::json!({
                    "schema": "veltile.dev/validate/v1",
                    "valid": false,
                    "violations": violations.iter().map(|violation| serde_json::json!({
                        "field": violation.field_path,
                        "code": violation.code,
                        "layer": violation.layer.as_str(),
                    })).collect::<Vec<_>>(),
                }))?,
                _ => {
                    for violation in &violations {
                        // Diagnostics are the command's data: field path, code,
                        // layer — never values, tokens, or arguments.
                        out::line(format!(
                            "{}: {} ({})",
                            violation.field_path,
                            violation.code,
                            violation.layer.as_str()
                        ))?;
                    }
                }
            }
            return Ok(Failure::Invalid.code());
        }
        Err(LoadError::Parse(message)) => {
            return exit::fail::<i32>(Failure::Invalid, format!("invalid project YAML: {message}"));
        }
        Err(LoadError::Io(error)) => {
            return Err(error).kind_with(Failure::Invalid, || {
                format!("cannot read the project file {file}")
            });
        }
    };
    match output {
        Some(ProjectOutput::Json) => emit_json(&serde_json::json!({
            "schema": "veltile.dev/validate/v1",
            "valid": true,
            "machines": document.machines.len(),
            "violations": [],
        }))?,
        _ => out::line(format!(
            "project: valid ({} machine(s))",
            document.machines.len()
        ))?,
    }
    Ok(0)
}

/// Print one JSON document, pretty, followed by a newline.
fn emit_json(document: &serde_json::Value) -> Result<()> {
    out::text(serde_json::to_string_pretty(document)?)?;
    out::line("")
}

const fn json_requested(action: &ProjectAction) -> bool {
    match action {
        ProjectAction::Validate { output, .. }
        | ProjectAction::Plan { output, .. }
        | ProjectAction::Status { output, .. }
        | ProjectAction::Exec { output, .. } => matches!(output, Some(ProjectOutput::Json)),
        // `stats` is a document command in its default mode too: a refusal
        // is a `veltile.dev/error/v1` document unless the sample was asked
        // for as text.
        ProjectAction::Stats { output, .. } => !matches!(output, Some(ProjectOutput::Human)),
        ProjectAction::AdmissionStatus
        | ProjectAction::AdmissionInit { .. }
        | ProjectAction::Prepare { .. }
        | ProjectAction::Apply { .. }
        | ProjectAction::Tui { .. }
        | ProjectAction::Logs { .. }
        | ProjectAction::Stop { .. }
        | ProjectAction::Destroy { .. } => false,
    }
}

/// Report a failed command under the exit-code contract. A JSON request gets
/// exactly one `veltile.dev/error/v1` document and the typed management code.
/// Otherwise the error travels to the single printer in `main` — except for
/// `project exec`, whose guest statuses occupy the ordinary range: its
/// management failures are `EXIT_MANAGEMENT`, with the typed message on
/// stderr, so a guest status can never be read as one of them.
// CLI console contract: this function writes the pinned stderr protocol line.
#[allow(clippy::print_stderr)]
fn report_failure(error: anyhow::Error, json: bool, exec: bool) -> Result<i32> {
    let code = exit::exit_code(&error);
    if json {
        emit_json(&exit::error_document(code, &format!("{error:#}")))?;
        return Ok(code);
    }
    if exec {
        eprintln!("ERROR: {error:#}");
        return Ok(exit::EXIT_MANAGEMENT);
    }
    Err(error)
}

/// Non-Unix counterpart: the holder exists to serve an isolated Tart launch
/// and cannot run without the Unix process machinery, so it fails closed.
#[cfg(not(unix))]
pub fn run_net_holder(_config: &Path) -> Result<i32> {
    exit::fail(
        Failure::Unsupported,
        "Tart machines run on macOS/arm64 hosts only",
    )
}

/// Entry point of the detached network holder process
/// (`vmcrate __net-holder --config <path>`). It owns exactly one Tart child
/// and never touches the state directory, the logs or the configuration.
///
/// # Errors
///
/// Returns an error when the holder configuration is missing, is not a
/// regular 0600 file, cannot be read or parsed as JSON, or when serving
/// fails.
#[cfg(unix)]
pub fn run_net_holder(config: &Path) -> Result<i32> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(config)
        .with_context(|| format!("cannot read the holder configuration {}", config.display()))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.mode() & 0o077 != 0 {
        anyhow::bail!("holder configuration must be a regular 0600 file");
    }
    let text = std::fs::read_to_string(config)
        .with_context(|| format!("cannot read the holder configuration {}", config.display()))?;
    let config = serde_json::from_str(&text)
        .map_err(|error| anyhow::anyhow!("holder configuration is not readable: {error}"))?;
    crate::isolated_network::serve_holder(&config)
}

/// Dispatch a native project command.
///
/// # Errors
///
/// Returns an error when a subcommand fails outside the JSON/exec reporting
/// paths, or when the JSON error document cannot be emitted.
pub fn dispatch(ctx: &Ctx, action: ProjectAction) -> Result<i32> {
    let json = json_requested(&action);
    let exec = matches!(action, ProjectAction::Exec { .. });
    let result = match action {
        ProjectAction::Validate { file, output } => validate(ctx, &file, output),
        ProjectAction::AdmissionStatus => crate::application::admission::authority::host_status(),
        ProjectAction::AdmissionInit { confirm } => {
            crate::application::admission::authority::initialize(confirm)
        }
        action => lifecycle::run(ctx, action),
    };
    match result {
        Ok(code) => Ok(code),
        Err(error) => report_failure(error, json, exec),
    }
}

pub(super) mod lifecycle;
#[cfg(target_os = "linux")]
#[allow(unused_imports, reason = "Private route coordinator not wired")]
pub(crate) use lifecycle::HeldRouteProjectTicket;

mod format;
