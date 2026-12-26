//! Pure application-to-engine launch projection. An independently retained
//! authority must pin these exact bytes before any provider action. Nothing
//! here starts a provider, writes a boot argument or enables a guest route.
use super::broker::BrokerIdentity;
use super::policy::{RouteError, RoutePolicy, RouteResult};
use crate::application::project::RunKey;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::path::Component;

const SCHEMA: &str = "veltile.dev/route-launch-profile/v1";
const MAX_BYTES: usize = 4096;

/// Canonical direction and destination service port, derived from the
/// validated manifest; neither address nor port is supplied independently
/// by the workload.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(super) struct LaunchRule {
    pub(super) source: String,
    pub(super) destination: String,
    pub(super) port: u16,
}

#[derive(Serialize)]
struct Document<'a> {
    schema: &'static str,
    owner_run_id: String,
    installation: String,
    incarnation: String,
    manifest_sha256: String,
    name: &'a str,
    generation: &'a str,
    attempt_id: &'a str,
    rules: Vec<LaunchRule>,
}

/// Exact bytes and digest for independent immutable launch custody. Do not
/// accept a new digest supplied by the same untrusted caller as the bytes.
#[derive(Debug)]
pub(super) struct LaunchProjection {
    pub(super) bytes: Vec<u8>,
    pub(super) sha256: [u8; 32],
}

/// The caller owns a canonical project scope and independently reserved
/// local run tuple; this projection is not proof of present runtime state.
/// No routes are emitted for unrequested peers or unsupported profiles.
pub(super) fn project_launch(
    policy: &RoutePolicy,
    run: &RunKey,
    broker: BrokerIdentity,
) -> RouteResult<LaunchProjection> {
    if broker.installation == [0; 16]
        || broker.incarnation == [0; 16]
        || !policy.scope.0.is_absolute()
        || policy
            .scope
            .0
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err(RouteError::Denied);
    }
    let rules = policy.launch_rules(run)?;
    let document = Document {
        schema: SCHEMA,
        owner_run_id: format!(
            "p{:x}",
            Sha256::digest(policy.scope.0.as_os_str().as_encoded_bytes())
        ),
        installation: lower_hex(&broker.installation),
        incarnation: lower_hex(&broker.incarnation),
        manifest_sha256: lower_hex(&policy.epoch),
        name: &run.machine.machine,
        generation: &run.generation,
        attempt_id: &run.attempt,
        rules,
    };
    let bytes = serde_json::to_vec(&document).map_err(|_| RouteError::InvalidPolicy)?;
    if bytes.len() > MAX_BYTES {
        return Err(RouteError::Limit);
    }
    Ok(LaunchProjection {
        sha256: Sha256::digest(&bytes).into(),
        bytes,
    })
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 15)]));
    }
    out
}

#[cfg(all(test, unix))]
#[path = "projection_tests.rs"]
mod tests;
