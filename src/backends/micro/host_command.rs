//! Managed Linux project operations through the authenticated root broker.
use crate::application::host_session_v3::{self, ClientFailure, CreateWitness};
#[allow(clippy::redundant_pub_crate)]
pub(crate) use crate::application::host_session_v3::{BrokerAvailability, CreateDeclaration};
use host_command::{Operation, Outcome, TargetKey};
use std::{path::Path, time::Duration};

/// The exact public root endpoint is present; this is not effect authority.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn available() -> bool {
    host_session_v3::available()
}

/// Distinguish independently observed absence from a refused namespace.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn availability() -> BrokerAvailability {
    host_session_v3::availability()
}

/// Prepare a held Create witness before persisting the local cache intent.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn prepare_create(
    path: &Path,
    declaration: &CreateDeclaration<'_>,
) -> Result<CreateWitness, ClientFailure> {
    CreateWitness::open(path, declaration)
}

/// One exact managed operation; all authority remains with the root broker.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn execute(
    key: &TargetKey,
    operation: Operation,
    timeout: Duration,
) -> Result<Outcome, ClientFailure> {
    host_session_v3::execute(key, operation, timeout)
}
