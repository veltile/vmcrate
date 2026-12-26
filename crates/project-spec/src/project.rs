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

pub use schema::{
    API_VERSION, LoadError, MachineSpec, PolicyLayer, ProjectDocument, RouteSpec, ServiceSpec,
    TargetSpec, Violation,
};
pub use topology::start_order;

/// Pure backend spelling vocabulary. Runtime capability remains outside
/// the manifest parser; UTM is a project driver, not a generic backend.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriverName {
    /// Tart.
    Tart,
    /// Reserved Apple virtualization or its historical spelling.
    Avf,
    /// Reserved QEMU.
    Qemu,
    /// Hyper-V.
    HyperV,
    /// Managed microVM.
    Micro,
    /// UTM project driver.
    Utm,
    /// Removed driver vocabulary; not an alias.
    Removed,
    /// A spelling not defined by the manifest.
    Unknown,
}

/// Classify a driver spelling without probing host capabilities.
#[must_use]
pub fn classify_driver(value: &str) -> DriverName {
    match value {
        "tart" => DriverName::Tart,
        "avf" | "apple" => DriverName::Avf,
        "qemu" => DriverName::Qemu,
        "hyperv" | "hyper-v" => DriverName::HyperV,
        "micro" => DriverName::Micro,
        "utm" => DriverName::Utm,
        "openvmm" | "microvm" | "micro-vm" | "microsandbox" => DriverName::Removed,
        _ => DriverName::Unknown,
    }
}

/// Shared lexical whitelist for a VM or SSH token. Length is governed by
/// the caller's actual domain (VM maximum 128, SSH user maximum 64).
#[must_use]
pub fn valid_name_token(name: &str) -> bool {
    !name.is_empty()
        && name.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn valid_machine_name(name: &str) -> bool {
    name.len() <= 128 && valid_name_token(name)
}

/// Parse and validate the exact project text without filesystem access.
///
/// A command reads the manifest once and
/// derives every machine, the start order and the fingerprint from that
/// one snapshot through this seam.
///
/// # Errors
/// Returns a parse or validation diagnostic for invalid input.
pub fn load_str(text: &str) -> Result<ProjectDocument, LoadError> {
    validate::validate(decode_str(text)?)
}

impl ProjectDocument {
    // Bound machine inventory before recursive dependency validation for
    // the broker. The public application parser retains its original
    // accepted schema and diagnostics.
    pub(crate) fn load_broker_str(
        text: &str,
        max_machines: usize,
    ) -> Result<Self, crate::BrokerManifestError> {
        use crate::BrokerManifestError;
        let raw = decode_str(text).map_err(|_| BrokerManifestError::Malformed)?;
        if raw.machines.len() > max_machines {
            return Err(BrokerManifestError::Bounds);
        }
        validate::validate(raw).map_err(|_| BrokerManifestError::Malformed)
    }
}

fn decode_str(text: &str) -> Result<schema::ProjectDocumentRaw, LoadError> {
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
    decode::decode_document(&root)
}
