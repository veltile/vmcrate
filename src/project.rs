//! `apiVersion: veltile.dev/v1alpha1`, `kind: Project` — the versioned,
//! strict project document (ADR-0012). The pipeline is read-only:
//! parse → normalize → validate. Validation never mutates state, reads no
//! secrets, and launches no provider (review §15); every diagnostic names
//! its field path, machine-readable code, and the policy layer that
//! produced it — without secrets, bearer tokens, or data-bearing
//! arguments in any output format.

mod decode;
mod normalize;
mod policy;
mod schema;
mod topology;
mod validate;

#[cfg(test)]
mod tests;

use std::path::Path;

pub(super) use schema::API_VERSION;
pub(super) use schema::LoadError;
pub(super) use schema::MachineSpec;
use schema::PolicyLayer;
pub(super) use schema::ProjectDocument;
pub(super) use schema::TargetSpec;
use schema::Violation;
pub(super) use topology::start_order;

/// Load, normalize, and validate a project document. Read-only by
/// contract: this touches one file and nothing else.
pub(super) fn load(path: &Path) -> Result<ProjectDocument, LoadError> {
    let text = std::fs::read_to_string(path).map_err(LoadError::Io)?;
    load_str(&text)
}

/// Parse, normalize, and validate the exact text of one project document
/// (`load` without the file read). A command reads the manifest once and
/// derives every machine, the start order and the fingerprint from that
/// one snapshot through this seam.
pub(super) fn load_str(text: &str) -> Result<ProjectDocument, LoadError> {
    let mut docs = yaml_rust2::YamlLoader::load_from_str(text)
        .map_err(|error| LoadError::Parse(error.to_string()))?;
    if docs.is_empty() {
        return Err(LoadError::Parse("the document is empty".into()));
    }
    if docs.len() != 1 {
        return Err(LoadError::Parse(format!(
            "expected a single YAML document, got {}",
            docs.len()
        )));
    }
    let root = docs.remove(0);
    let raw = decode::decode_document(&root)?;
    validate::validate(raw)
}
