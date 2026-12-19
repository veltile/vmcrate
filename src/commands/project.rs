//! `project validate` — the read-only admission surface for the versioned
//! project document (ADR-0012, review §15): parse → normalize → validate,
//! redacted diagnostics only. It never touches a provider, never reads a
//! secret, and never mutates state; a deny is a non-zero exit code, a
//! parse failure is exit 2.

use crate::ctx::Ctx;
use crate::project::LoadError;
use anyhow::{Context as _, Result};
use std::path::Path;

/// Validate one project document and print its redacted diagnostics.
pub fn run(_ctx: &Ctx, file: &str, json: bool) -> Result<i32> {
    match crate::project::load(Path::new(file)) {
        Ok(document) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "valid": true,
                        "machines": document.machines.len(),
                        "violations": [],
                    })
                );
            } else {
                println!("project: valid ({} machine(s))", document.machines.len());
            }
            Ok(0)
        }
        Err(LoadError::Invalid(violations)) => {
            if json {
                let list: Vec<_> = violations
                    .iter()
                    .map(|violation| {
                        serde_json::json!({
                            "field": violation.field_path,
                            "code": violation.code,
                            "layer": violation.layer.as_str(),
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::json!({"valid": false, "violations": list})
                );
            } else {
                for violation in &violations {
                    // Diagnostics are the command's data: field path, code,
                    // layer — never values, tokens, or arguments.
                    println!(
                        "{}: {} ({})",
                        violation.field_path,
                        violation.code,
                        violation.layer.as_str()
                    );
                }
            }
            Ok(1)
        }
        Err(LoadError::Parse(message)) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"valid": false, "parse_error": message})
                );
            } else {
                println!("project: parse error — {message}");
            }
            Ok(2)
        }
        Err(LoadError::Io(error)) => Err(error)
            .with_context(|| format!("cannot read the project file {file}"))
            .map(|()| 0),
    }
}

pub(super) mod lifecycle;

/// Dispatch a native project command.
pub fn dispatch(ctx: &Ctx, action: crate::cli::ProjectAction) -> Result<i32> {
    match action {
        crate::cli::ProjectAction::Validate { file, json } => run(ctx, &file, json),
        action => lifecycle::run(ctx, action),
    }
}

mod format;
