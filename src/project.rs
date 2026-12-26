//! Application manifest file adapter; the pure schema is shared with the broker.

use project_spec::Violation;
use std::path::Path;

#[allow(clippy::redundant_pub_crate)]
pub(crate) use project_spec::{MachineSpec, ProjectDocument, TargetSpec, start_order};

/// Application error: pure schema diagnostics plus file I/O.
#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum LoadError {
    /// Manifest file could not be read.
    Io(std::io::Error),
    /// Malformed manifest.
    Parse(String),
    /// Parsed manifest with validation violations.
    Invalid(Vec<Violation>),
}

/// Load the exact file and delegate parsing without changing diagnostics.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn load(path: &Path) -> Result<ProjectDocument, LoadError> {
    let text = std::fs::read_to_string(path).map_err(LoadError::Io)?;
    load_str(&text)
}

/// Parse and validate the caller's already captured manifest snapshot.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn load_str(text: &str) -> Result<ProjectDocument, LoadError> {
    project_spec::load_str(text).map_err(|error| match error {
        project_spec::LoadError::Parse(message) => LoadError::Parse(message),
        project_spec::LoadError::Invalid(violations) => LoadError::Invalid(violations),
    })
}
