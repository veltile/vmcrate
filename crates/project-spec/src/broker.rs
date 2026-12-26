//! Narrow, pure Create-only admission from exact held manifest bytes.
//! Produces only declarative target facts, never provider authority.
use crate::{MachineSpec, ProjectDocument};
use sha2::{Digest as _, Sha256};
use std::fmt;
use yaml_rust2::parser::{Event, Parser};

const MAX_MANIFEST: usize = 1024 * 1024;
const MAX_DEPTH: usize = 16;
const MAX_EVENTS: usize = 10_000;
const MAX_SCALAR: usize = 4096;
const MAX_MACHINES: usize = 64;
const DISK_GIB: u32 = 2;
const DOMAIN: &[u8] =
    b"veltile-project-worker-spec/v1\0create\0linux\0arm64\0micro\0agent\0deny-all\0";

const EXEC_DOMAIN: &[u8] = b"veltile-project-worker-spec/v1\0create\0linux\0arm64\0micro\0agent\0deny-network-transfer-tty\0exec-allow\0";

/// Witnesses of the broker's independently held descriptors and request.
///
/// Relative paths are home-relative; manifest image
/// names are interpreted only relative to that held manifest's parent.
#[derive(Clone, Copy, Debug)]
pub struct BrokerExpected<'a> {
    /// Exact selected machine name.
    pub machine: &'a str,
    /// Canonical home-relative path of the held manifest.
    pub manifest_rel: &'a str,
    /// Canonical home-relative path of the independently held image bundle.
    pub image_rel: &'a str,
    /// Digest of the exact manifest raw bytes.
    pub manifest_sha256: [u8; 32],
    /// Independently held canonical image-bundle digest.
    pub image_sha256: [u8; 32],
    /// Admitted virtual CPU request.
    pub cpu: u32,
    /// Admitted memory request, in MiB.
    pub memory_mib: u64,
}

/// A verified declarative Create-only worker target. Private fields prevent
/// minting a target with an arbitrary image, resource or route override.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalWorkerSpec {
    machine: String,
    image_rel: String,
    manifest_sha256: [u8; 32],
    image_sha256: [u8; 32],
    cpu: u32,
    memory_mib: u64,
    exec_allowed: bool,
    canonical_sha256: [u8; 32],
}

impl CanonicalWorkerSpec {
    /// Exact selected machine name.
    #[must_use]
    pub fn machine(&self) -> &str {
        &self.machine
    }

    /// Canonical home-relative image bundle; broker must hold this path.
    #[must_use]
    pub fn image_rel(&self) -> &str {
        &self.image_rel
    }

    /// Raw manifest SHA-256 from which this worker spec was derived.
    #[must_use]
    pub const fn manifest_sha256(&self) -> [u8; 32] {
        self.manifest_sha256
    }

    /// Exact independently admitted image-bundle SHA-256.
    #[must_use]
    pub const fn image_sha256(&self) -> [u8; 32] {
        self.image_sha256
    }

    /// Exact declared vCPU.
    #[must_use]
    pub const fn cpu(&self) -> u32 {
        self.cpu
    }

    /// Exact declared memory in MiB.
    #[must_use]
    pub const fn memory_mib(&self) -> u64 {
        self.memory_mib
    }

    /// Fixed fresh Firecracker workspace capacity in GiB; not a measured
    /// physical host disk budget.
    #[must_use]
    pub const fn disk_gb(&self) -> u32 {
        DISK_GIB
    }

    /// Exact enrolled Exec declaration, not operation authority.
    #[must_use]
    pub const fn exec_allowed(&self) -> bool {
        self.exec_allowed
    }

    /// Domain-separated digest of this typed Create-only declaration,
    /// including the exact manifest bytes' digest. This is not the engine
    /// Spawn digest or an installation/operation permit.
    #[must_use]
    pub const fn canonical_sha256(&self) -> [u8; 32] {
        self.canonical_sha256
    }
}

/// Redacted failures for the authority boundary. No manifest scalar or
/// user-supplied name is interpolated into these diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrokerManifestError {
    /// Manifest extent or event budget exceeds the strict subset.
    Bounds,
    /// Raw manifest digest differs from the independent witness.
    ManifestDigest,
    /// Invalid UTF-8, YAML or strict project schema.
    Malformed,
    /// Unsupported YAML anchor, alias or explicit tag.
    UnsupportedYaml,
    /// Invalid or unavailable exact machine target.
    Target,
    /// Driver, policy, resource or optional feature outside Create-only scope.
    UnsupportedPolicy,
    /// Path is not canonical and anchored to the held manifest parent.
    ImagePath,
    /// Exact image digest or resource request differs from witness.
    Mismatch,
}

impl fmt::Display for BrokerManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bounds => "broker manifest exceeds strict bounds",
            Self::ManifestDigest => "broker manifest digest differs",
            Self::Malformed => "invalid broker manifest schema",
            Self::UnsupportedYaml => "unsupported YAML construct",
            Self::Target => "exact broker machine target unavailable",
            Self::UnsupportedPolicy => "manifest outside supported Create-only policy",
            Self::ImagePath => "image reference outside exact held relative path",
            Self::Mismatch => "manifest image or resources differ from admitted witnesses",
        })
    }
}

impl std::error::Error for BrokerManifestError {}

/// Reject expansion and deeply nested input before constructing a YAML
/// tree. The normal application parser retains its original behavior.
fn bounded_yaml(text: &str) -> Result<(), BrokerManifestError> {
    let mut parser = Parser::new_from_str(text);
    let mut depth: usize = 0;
    for _ in 0..MAX_EVENTS {
        let (event, _) = parser
            .next_token()
            .map_err(|_| BrokerManifestError::Malformed)?;
        match event {
            Event::StreamEnd if depth == 0 => return Ok(()),
            Event::Alias(_) => return Err(BrokerManifestError::UnsupportedYaml),
            Event::Scalar(text, _, anchor, tag) => {
                if anchor != 0 || tag.is_some() {
                    return Err(BrokerManifestError::UnsupportedYaml);
                }
                if text.len() > MAX_SCALAR {
                    return Err(BrokerManifestError::Bounds);
                }
            }
            Event::SequenceStart(anchor, tag) | Event::MappingStart(anchor, tag) => {
                if anchor != 0 || tag.is_some() {
                    return Err(BrokerManifestError::UnsupportedYaml);
                }
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(BrokerManifestError::Bounds);
                }
            }
            Event::SequenceEnd | Event::MappingEnd => {
                depth = depth.checked_sub(1).ok_or(BrokerManifestError::Malformed)?;
            }
            _ => {}
        }
    }
    Err(BrokerManifestError::Bounds)
}

fn relative(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && path.split('/').all(|part| {
            !part.is_empty()
                && part.len() <= 255
                && !matches!(part, "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}

fn anchored_image(manifest_rel: &str, image: &str) -> Result<String, BrokerManifestError> {
    if !relative(manifest_rel) || !relative(image) {
        return Err(BrokerManifestError::ImagePath);
    }
    let resolved = manifest_rel.rsplit_once('/').map_or_else(
        || image.to_owned(),
        |(parent, _)| format!("{parent}/{image}"),
    );
    if !relative(&resolved) {
        return Err(BrokerManifestError::ImagePath);
    }
    Ok(resolved)
}

fn broker_machine(name: &str) -> bool {
    crate::valid_name_token(name)
        && name.len() <= 40
        && !name.contains('.')
        && ![
            "images",
            "locks",
            "logs",
            "receipts",
            "reservations",
            "terminals",
            "firecracker",
            "vmicro.log",
        ]
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
        && !name.to_ascii_lowercase().starts_with("workspace-")
}

fn denied(value: Option<&Option<String>>) -> bool {
    value.and_then(Option::as_deref) == Some("deny")
}

fn exact_policy(machine: &MachineSpec, exec_allowed: bool) -> Result<(), BrokerManifestError> {
    let target = machine
        .target
        .as_ref()
        .ok_or(BrokerManifestError::UnsupportedPolicy)?;
    let target_supported = machine.mode.as_deref() == Some("micro")
        && machine.driver.as_deref() == Some("micro")
        && target.os == "linux"
        && target.arch == "arm64"
        && machine.readiness.as_deref() == Some("agent");
    let no_optional_features = machine.profile.is_none()
        && machine.ttl.is_none()
        && machine.depends_on.is_empty()
        && machine.services.is_empty();
    let all_denied = [
        machine.policy_network.as_ref(),
        machine.policy_transfer.as_ref(),
        machine.policy_tty.as_ref(),
    ]
    .into_iter()
    .all(denied);
    let exact_exec = machine.policy_exec.as_ref().and_then(Option::as_deref)
        == Some(if exec_allowed { "allow" } else { "deny" });
    let resources_supported = machine.disk_gb == Some(DISK_GIB)
        && machine.cpu.is_some_and(|n| (1..=8).contains(&n))
        && machine.memory_mib.is_some_and(|n| (1..=8192).contains(&n));
    if !(target_supported
        && no_optional_features
        && all_denied
        && exact_exec
        && resources_supported)
    {
        return Err(BrokerManifestError::UnsupportedPolicy);
    }
    if !broker_machine(&machine.name) {
        return Err(BrokerManifestError::Target);
    }
    Ok(())
}

fn canonical_digest(expected: &BrokerExpected<'_>, exec_allowed: bool) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(if exec_allowed { EXEC_DOMAIN } else { DOMAIN });
    digest.update(expected.manifest_sha256);
    digest.update(expected.image_sha256);
    // Strings are already bounded and forbid NUL; length-delimiting is
    // unambiguous even if the supported lexical subset grows later.
    for text in [expected.machine, expected.manifest_rel, expected.image_rel] {
        digest.update((text.len() as u64).to_le_bytes());
        digest.update(text.as_bytes());
    }
    digest.update(expected.cpu.to_le_bytes());
    digest.update(expected.memory_mib.to_le_bytes());
    digest.update(DISK_GIB.to_le_bytes());
    digest.finalize().into()
}

fn derive_worker(
    machine: &MachineSpec,
    expected: &BrokerExpected<'_>,
    exec_allowed: bool,
) -> Result<CanonicalWorkerSpec, BrokerManifestError> {
    let image = machine
        .image
        .as_deref()
        .ok_or(BrokerManifestError::ImagePath)?;
    let image_rel = anchored_image(expected.manifest_rel, image)?;
    if image_rel != expected.image_rel {
        return Err(BrokerManifestError::ImagePath);
    }
    let declared = machine
        .image_digest
        .as_deref()
        .ok_or(BrokerManifestError::Mismatch)?;
    let image_digest = format!("sha256:{:x}", HexDigest(expected.image_sha256));
    if declared != image_digest
        || machine.cpu != Some(expected.cpu)
        || machine.memory_mib.map(u64::from) != Some(expected.memory_mib)
    {
        return Err(BrokerManifestError::Mismatch);
    }
    Ok(CanonicalWorkerSpec {
        machine: machine.name.clone(),
        image_rel,
        manifest_sha256: expected.manifest_sha256,
        image_sha256: expected.image_sha256,
        cpu: expected.cpu,
        memory_mib: expected.memory_mib,
        exec_allowed,
        canonical_sha256: canonical_digest(expected, exec_allowed),
    })
}

struct HexDigest([u8; 32]);

impl fmt::LowerHex for HexDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Validate exact held manifest bytes against the broker's request.
///
/// Every machine declaration must be inside
/// today's narrow supported subset. The returned target binds only the
/// exact selected machine; it does not authorize any sibling or runtime.
/// Broker still has to independently verify descriptors, executable pins,
/// stopped/active custody, owner, capacity and operation authority.
///
/// # Errors
/// Returns a redacted category for invalid, unsupported or mismatched input.
pub fn validate_broker_manifest(
    bytes: &[u8],
    expected: &BrokerExpected<'_>,
) -> Result<CanonicalWorkerSpec, BrokerManifestError> {
    validate_broker_manifest_with_exec(bytes, expected, false)
}

/// Validate a held declaration against an independently enrolled Exec entitlement.
///
/// The selected machine must explicitly match the administrator entitlement;
/// all siblings must decline Exec. Network, transfer and TTY remain denied.
/// An allowed declaration is not itself permission to execute an operation.
///
/// # Errors
/// Returns a redacted category for mismatch or unsupported policy.
pub fn validate_broker_manifest_with_exec(
    bytes: &[u8],
    expected: &BrokerExpected<'_>,
    admin_exec_allowed: bool,
) -> Result<CanonicalWorkerSpec, BrokerManifestError> {
    if bytes.is_empty() || bytes.len() > MAX_MANIFEST {
        return Err(BrokerManifestError::Bounds);
    }
    if expected.manifest_sha256 == [0; 32]
        || <[u8; 32]>::from(Sha256::digest(bytes)) != expected.manifest_sha256
    {
        return Err(BrokerManifestError::ManifestDigest);
    }
    if !broker_machine(expected.machine) {
        return Err(BrokerManifestError::Target);
    }
    if !relative(expected.manifest_rel) || !relative(expected.image_rel) {
        return Err(BrokerManifestError::ImagePath);
    }
    if expected.image_sha256 == [0; 32]
        || !(1..=8).contains(&expected.cpu)
        || !(1..=8192).contains(&expected.memory_mib)
    {
        return Err(BrokerManifestError::Mismatch);
    }
    let document = load_document(bytes, expected, admin_exec_allowed)?;
    let machine = document
        .machines
        .iter()
        .find(|m| m.name == expected.machine)
        .ok_or(BrokerManifestError::Target)?;
    derive_worker(machine, expected, admin_exec_allowed)
}

fn load_document(
    bytes: &[u8],
    expected: &BrokerExpected<'_>,
    admin_exec_allowed: bool,
) -> Result<ProjectDocument, BrokerManifestError> {
    let text = std::str::from_utf8(bytes).map_err(|_| BrokerManifestError::Malformed)?;
    bounded_yaml(text)?;
    let document = ProjectDocument::load_broker_str(text, MAX_MACHINES)?;
    validate_machine_set(
        &document,
        expected.manifest_rel,
        expected.machine,
        admin_exec_allowed,
    )?;
    Ok(document)
}

fn validate_machine_set(
    document: &ProjectDocument,
    manifest_rel: &str,
    selected: &str,
    admin_exec_allowed: bool,
) -> Result<(), BrokerManifestError> {
    if !document.routes.is_empty() {
        return Err(BrokerManifestError::UnsupportedPolicy);
    }
    for machine in &document.machines {
        exact_policy(machine, admin_exec_allowed && machine.name == selected)?;
        let image = machine
            .image
            .as_deref()
            .ok_or(BrokerManifestError::ImagePath)?;
        anchored_image(manifest_rel, image)?;
        let digest = machine
            .image_digest
            .as_deref()
            .ok_or(BrokerManifestError::Mismatch)?;
        if !digest.strip_prefix("sha256:").is_some_and(|sha| {
            sha.len() == 64
                && sha
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && sha.bytes().any(|b| b != b'0')
        }) {
            return Err(BrokerManifestError::Mismatch);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
