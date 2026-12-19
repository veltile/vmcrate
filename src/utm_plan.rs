//! UTM creation intent shared by application clients. Planning has no host or
//! provider access; it never represents a validated image or a running VM.

use anyhow::{Result, bail};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub(crate) struct CreateRequest {
    pub name: String,
    pub installer_iso: PathBuf,
    pub cpus: u16,
    pub memory_mib: u32,
    pub disk_gib: u32,
}

/// Evidence missing from the production creation path. These are requirements,
/// not the results of probing any app, installer or VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ApplyBlocker {
    ExactUtmTarget,
    VerifiedInstallerHandoff,
    ObservedVmProfile,
    DurableOwnershipReceipt,
}

impl ApplyBlocker {
    const ALL: [Self; 4] = [
        Self::ExactUtmTarget,
        Self::VerifiedInstallerHandoff,
        Self::ObservedVmProfile,
        Self::DurableOwnershipReceipt,
    ];

    const fn explanation(self) -> &'static str {
        match self {
            Self::ExactUtmTarget => "dispatch to the exact verified running UTM process",
            Self::VerifiedInstallerHandoff => "handoff of the verified installer file to UTM",
            Self::ObservedVmProfile => "readback of the actual VM UUID and isolation profile",
            Self::DurableOwnershipReceipt => "durable UUID ownership receipt without replay",
        }
    }
}

pub(crate) fn explain_apply_blockers() -> String {
    ApplyBlocker::ALL.map(ApplyBlocker::explanation).join("; ")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CreatePlan {
    schema_version: u8,
    driver: &'static str,
    backend: &'static str,
    architecture: &'static str,
    name: String,
    installer_iso: String,
    cpus: u16,
    memory_mib: u32,
    disk_mib: u32,
    host_network: &'static str,
    directory_share_mode: &'static str,
    clipboard_verified: bool,
    installer_verified: bool,
    apply_ready: bool,
    apply_blockers: [ApplyBlocker; 4],
}

impl CreatePlan {
    pub(crate) fn summary(&self) -> String {
        format!(
            "UTM plan: {} ({} / {})\n{} vCPU, {} MiB RAM, {} GiB disk\nInstaller: {} (not verified)\nPlanned without networking or directory sharing. Clipboard not verified; no VM created.\nLive creation blocked: {}.",
            self.name,
            self.backend,
            self.architecture,
            self.cpus,
            self.memory_mib,
            self.disk_mib / 1024,
            self.installer_iso,
            explain_apply_blockers(),
        )
    }
}

pub(crate) fn plan_create(request: CreateRequest) -> Result<CreatePlan> {
    if request.name.len() > 48
        || !request
            .name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !request
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!(
            "UTM VM name must start with an ASCII letter or digit and contain 1–48 letters, digits, dots, underscores or hyphens"
        );
    }
    if !(1..=64).contains(&request.cpus) {
        bail!("UTM CPU count must be between 1 and 64");
    }
    if !(512..=262_144).contains(&request.memory_mib) {
        bail!("UTM memory must be between 512 and 262144 MiB");
    }
    if !(1..=2048).contains(&request.disk_gib) {
        bail!("UTM disk must be between 1 and 2048 GiB");
    }
    let installer_iso = validate_iso_path(&request.installer_iso)?;
    Ok(CreatePlan {
        schema_version: 1,
        driver: "utm",
        backend: "qemu",
        architecture: "aarch64",
        name: request.name,
        installer_iso,
        cpus: request.cpus,
        memory_mib: request.memory_mib,
        disk_mib: request.disk_gib * 1024,
        host_network: "disabled",
        directory_share_mode: "none",
        clipboard_verified: false,
        installer_verified: false,
        apply_ready: false,
        apply_blockers: ApplyBlocker::ALL,
    })
}

fn validate_iso_path(path: &Path) -> Result<String> {
    let Some(text) = path.to_str() else {
        bail!("UTM installer path must be valid UTF-8");
    };
    // The target host is macOS, even when a plan is built by a different host.
    // This checks only the spelling, not file identity, presence or trust.
    let leaf = text.rsplit('/').next().unwrap_or_default();
    let has_iso_extension = leaf
        .rsplit_once('.')
        .is_some_and(|(stem, ext)| !stem.is_empty() && ext.eq_ignore_ascii_case("iso"));
    if !text.starts_with('/')
        || text.len() > 4096
        || text.contains('\\')
        || text.chars().any(char::is_control)
        || text[1..]
            .split('/')
            .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
        || !has_iso_extension
    {
        bail!(
            "UTM installer must be an absolute macOS path ending in .iso without traversal or control characters"
        );
    }
    Ok(text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(media: &str) -> CreateRequest {
        CreateRequest {
            name: "windows-test".to_owned(),
            installer_iso: PathBuf::from(media),
            cpus: 4,
            memory_mib: 8192,
            disk_gib: 64,
        }
    }

    #[test]
    fn preview_exposes_only_intent() {
        let plan = plan_create(request("/nonexistent-fixture/installer.ISO")).unwrap();
        let value = serde_json::to_value(&plan).unwrap();
        assert_eq!(value["architecture"], "aarch64");
        assert_eq!(value["disk_mib"], 65_536);
        assert_eq!(value["host_network"], "disabled");
        assert_eq!(value["directory_share_mode"], "none");
        assert_eq!(value["clipboard_verified"], false);
        assert_eq!(value["installer_verified"], false);
        assert_eq!(value["apply_ready"], false);
        assert!(plan.summary().contains("no VM created"));
    }

    #[test]
    fn malformed_requests_are_rejected_before_any_host_access() {
        for invalid in [
            "relative.iso",
            "//disk/image.iso",
            "/disk/../image.iso",
            "/disk/./image.iso",
            "/disk/new\nline.iso",
            "/disk/image.img",
            "/disk/image.iso/",
            "/disk//image.iso",
            "/disk/.iso",
            r"/disk/back\slash.iso",
        ] {
            assert!(plan_create(request(invalid)).is_err(), "{invalid:?}");
        }
        let mut bad = request("/disk/image.iso");
        bad.name = "broken\nname".into();
        assert!(plan_create(bad).is_err());
        let mut bad = request("/disk/image.iso");
        bad.disk_gib = u32::MAX;
        assert!(plan_create(bad).is_err());
    }
}
