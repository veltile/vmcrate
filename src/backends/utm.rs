//! UTM project capability boundary and the owned import receipt.
//!
//! The manifest spelling only admits the UTM project flow. Runtime status
//! and every lifecycle action consume an independently committed import
//! receipt and never derive a UUID from the manifest, a machine name, or a
//! caller probe.

use crate::{
    application::exit::{self, Failure},
    project::{MachineSpec, TargetSpec},
};
use anyhow::Result;
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use std::path::Path;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
use std::time::Duration;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod boot_custody;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) mod lifecycle;
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
mod registry;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod staging;

// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) const LABEL: &str = "macos/arm64 full/utm";
#[allow(clippy::redundant_pub_crate)]
pub(crate) const UNREGISTERED: &str = "no managed UTM machine is registered: run `project prepare --confirm` first; nothing was stopped, started or deleted";
#[allow(clippy::redundant_pub_crate)]
pub(crate) const STANDALONE_REFUSAL: &str = "the UTM driver is admitted only through the project commands with mode: full; there is no standalone UTM profile";
#[allow(clippy::redundant_pub_crate)]
pub(crate) const GUEST_BLOCKED: &str = "UTM guest exec, stats and logs are not admitted: this diskless profile has no SPICE channel and the guest agent is not installed (the live lab record is OSStatus -2700)";

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn requested(spec: &MachineSpec) -> bool {
    spec.driver.as_deref() == Some("utm")
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn admission_reason(mode: &str, target: Option<&TargetSpec>) -> &'static str {
    if !cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "the UTM project requires a macOS/arm64 host"
    } else if mode != "full" {
        "UTM requires mode: full; use the native micro profile for microVMs"
    } else if target.is_some_and(|target| target.os != "linux" || target.arch != "arm64") {
        "the UTM project profile is limited to ARM64 Linux guests"
    } else {
        STANDALONE_REFUSAL
    }
}

/// Read-only admission of one UTM manifest machine. UTM is never part of the
/// resolved profile table (`profile::resolve` refuses the driver), so this
/// check is the whole admission for `decide`, `prepare` and the static plan.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn check_spec(spec: &MachineSpec) -> Result<()> {
    let reason = admission_reason(spec.mode.as_deref().unwrap_or(""), spec.target.as_ref());
    if reason != STANDALONE_REFUSAL {
        return exit::fail(Failure::Unsupported, format!("{}: {reason}", spec.name));
    }
    if [
        &spec.policy_network,
        &spec.policy_transfer,
        &spec.policy_exec,
        &spec.policy_tty,
    ]
    .iter()
    .any(|rule| rule.is_some() && rule.as_ref().and_then(Option::as_deref) != Some("deny"))
        || spec.readiness.is_some()
        || !spec.services.is_empty()
        || spec.ttl.is_some()
        || spec.profile.is_some()
        || spec.disk_gb.is_some()
    {
        return exit::fail(
            Failure::Unsupported,
            format!(
                "{}: UTM admits no readiness promise, network, guest operation, transfer, TTY or service",
                spec.name
            ),
        );
    }
    if !spec.image.as_ref().is_some_and(|image| {
        let path = Path::new(image);
        !path.is_absolute()
            && !image.contains(['\r', '\n', '\\'])
            && path.components().all(|part| {
                matches!(
                    part,
                    std::path::Component::Normal(_) | std::path::Component::CurDir
                )
            })
            && path.extension().is_some_and(|suffix| suffix == "utm")
    }) || spec.image_digest.is_none()
    {
        return exit::fail(
            Failure::Invalid,
            format!(
                "{}: UTM requires a project-relative .utm bundle and an explicit imageDigest (the static plan does not open or verify the media)",
                spec.name
            ),
        );
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct OwnedImport {
    schema: u8,
    owner: String,
    machine: String,
    generation: String,
    attempt: String,
    /// The pre-effect reservation token must be retained in project state
    /// and matched by the independent import completion record.
    reservation: String,
    uuid: String,
    package: String,
    package_device: u64,
    package_inode: u64,
    config_sha256: String,
    #[serde(default)]
    boot_digest: String,
    #[serde(default)]
    documents: Option<DirectoryIdentity>,
    #[serde(default)]
    staging: Option<StageInventory>,
    #[serde(default)]
    progress: ControlProgress,
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn retire_confirmed_staging(root: &Path, receipt: &OwnedImport) -> Result<()> {
    staging::retire(root, receipt)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DirectoryIdentity {
    device: u64,
    inode: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct StageMember {
    identity: DirectoryIdentity,
    size: u64,
    modified_s: i64,
    modified_ns: i64,
    changed_s: i64,
    changed_ns: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct StageInventory {
    bundle: DirectoryIdentity,
    data: DirectoryIdentity,
    config: StageMember,
    kernel: StageMember,
    initramfs: StageMember,
}

impl StageInventory {
    #[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
    fn valid(self) -> bool {
        let entries = [
            self.bundle,
            self.data,
            self.config.identity,
            self.kernel.identity,
            self.initramfs.identity,
        ];
        entries.iter().enumerate().all(|(index, entry)| {
            entry.inode > 0
                && entry.device == self.bundle.device
                && !entries[..index].contains(entry)
        }) && [self.config.size, self.kernel.size, self.initramfs.size]
            .into_iter()
            .all(|size| size > 0)
    }

    #[cfg(test)]
    const fn fixture() -> Self {
        const fn member(inode: u64) -> StageMember {
            StageMember {
                identity: DirectoryIdentity { device: 2, inode },
                size: 1,
                modified_s: 0,
                modified_ns: 0,
                changed_s: 0,
                changed_ns: 0,
            }
        }
        Self {
            bundle: DirectoryIdentity {
                device: 2,
                inode: 5,
            },
            data: DirectoryIdentity {
                device: 2,
                inode: 6,
            },
            config: member(7),
            kernel: member(8),
            initramfs: member(9),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum ControlProgress {
    #[default]
    Idle,
    StartPrepared,
    StartMayHaveDispatched,
    StartConfirmed,
    StopPrepared,
    StopMayHaveDispatched,
    StopConfirmed,
    DeletePrepared,
    DeleteMayHaveDispatched,
    DeleteConfirmed,
}

impl OwnedImport {
    // Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
    #[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_binding(
        &self,
        owner: &str,
        machine: &str,
        generation: &str,
        attempt: &str,
        reservation: Option<&str>,
    ) -> Result<()> {
        if self.schema != 2 {
            bail!(
                "UTM import receipt has no version-2 custody proof; retained without automatic adoption"
            );
        }
        if self.owner != owner
            || self.machine != machine
            || self.generation != generation
            || self.attempt != attempt
            || reservation != Some(self.reservation.as_str())
            || !canonical_uuid(&self.uuid)
            || !lower_hex(&self.reservation, 32)
            || !lower_hex(&self.config_sha256, 64)
            || !self
                .boot_digest
                .strip_prefix("sha256:")
                .is_some_and(|digest| lower_hex(digest, 64))
            || self.documents.is_none_or(|identity| identity.inode == 0)
            || !self.staging.is_some_and(StageInventory::valid)
            || !canonical_package_spelling(&self.package)
            || self.package_inode == 0
        {
            bail!("UTM import ownership receipt is missing, malformed, or mismatched");
        }
        Ok(())
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) fn observe(&self, timeout: Duration) -> Result<&'static str> {
        native::observe(self, timeout)
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) fn check_desired_digest(&self, digest: &str) -> Result<()> {
        if self.boot_digest != digest {
            bail!("UTM import receipt does not bind the desired boot digest");
        }
        Ok(())
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) const fn progress(&self) -> ControlProgress {
        self.progress
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) const fn set_progress(&mut self, progress: ControlProgress) {
        self.progress = progress;
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) fn reservation(&self) -> &str {
        &self.reservation
    }

    /// The exact registered-package identity this receipt binds: the same
    /// triple the deletion admission proves before its dispatch.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    pub(crate) fn identity(&self) -> PackageIdentity {
        PackageIdentity {
            package: self.package.clone(),
            package_device: self.package_device,
            package_inode: self.package_inode,
            config_sha256: self.config_sha256.clone(),
        }
    }
}

/// The registered package identity the deletion admission is built on: the
/// exact path, its device and inode, and the byte-pinned configuration
/// digest retained at import. A destroy ticket pins this triple and
/// re-proves the live object against it before anything is dispatched.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct PackageIdentity {
    pub(crate) package: String,
    pub(crate) package_device: u64,
    pub(crate) package_inode: u64,
    pub(crate) config_sha256: String,
}

/// Re-prove the live registered package against this receipt — canonical
/// path, owned directory identity, byte-pinned configuration — and return
/// the identity triple on success. This is the same proof the CLI destroy
/// admission and the owned observation run; the dashboard destroy ticket
/// consumes it instead of trusting displayed state.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) fn prove_package_identity(receipt: &OwnedImport) -> Result<PackageIdentity> {
    native::verify_package(receipt)?;
    Ok(receipt.identity())
}

#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
fn canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, byte)| {
            if [8, 13, 18, 23].contains(&i) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte)
            }
        })
        && value.bytes().any(|byte| byte != b'-' && byte != b'0')
}

#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
fn canonical_package_spelling(value: &str) -> bool {
    let path = Path::new(value);
    path.is_absolute()
        && path.extension().is_some_and(|suffix| suffix == "utm")
        && !value.contains(['\r', '\n', '\t', '\0'])
        && value.as_bytes().first() == Some(&b'/')
        && value
            .split('/')
            .skip(1)
            .all(|component| !matches!(component, "" | "." | ".."))
}

#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
fn parse_observation(bytes: &[u8], receipt: &OwnedImport) -> Result<&'static str> {
    if bytes.len() > 4096 {
        bail!("UTM status report exceeds its size bound");
    }
    let output = std::str::from_utf8(bytes).context("UTM status was not UTF-8")?;
    let Some(output) = output.strip_suffix('\n') else {
        bail!("UTM status report is empty or incomplete");
    };
    let mut fields = output.split('\n');
    if fields.next() != Some("VELTILE_UTM_STATUS_V1")
        || fields.next() != Some(receipt.uuid.as_str())
        || fields.next() != Some(receipt.package.as_str())
        || fields.next() != Some("apple_linux")
    {
        bail!("UTM did not confirm the exact owned UUID, package and backend");
    }
    let state = match fields.next() {
        Some("stopped") => "utm_provider_stopped",
        Some("started") => "utm_provider_started",
        Some("transition") => "utm_provider_transition",
        _ => bail!("UTM returned an unknown provider state"),
    };
    if fields.next().is_some() {
        bail!("UTM returned unexpected status fields");
    }
    Ok(state)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[allow(clippy::redundant_pub_crate)]
pub(crate) mod prepare;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod native {
    use super::{OwnedImport, parse_observation};
    use anyhow::{Context as _, Result, bail};
    use sha2::{Digest, Sha256};
    use std::{
        fs::{self, OpenOptions},
        io::Read as _,
        os::fd::{AsRawFd as _, FromRawFd as _},
        os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
        path::Path,
        process::Command,
        time::{Duration, Instant},
    };

    pub(super) fn verify_package(receipt: &OwnedImport) -> Result<()> {
        hold_package(receipt).map(drop)
    }

    pub(super) fn hold_package(receipt: &OwnedImport) -> Result<(fs::File, fs::File)> {
        let path = Path::new(&receipt.package);
        if path.canonicalize()? != path {
            bail!("UTM owned bundle is no longer at its canonical path");
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let metadata = directory.metadata()?;
        // SAFETY: geteuid has no arguments or shared state supplied by Rust.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_dir()
            || metadata.uid() != uid
            || metadata.mode() & 0o022 != 0
            || metadata.dev() != receipt.package_device
            || metadata.ino() != receipt.package_inode
        {
            bail!("UTM owned bundle no longer matches the retained directory identity");
        }
        // SAFETY: use the held, valid directory descriptor and one static
        // NUL-terminated basename; no mode is needed without O_CREAT.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                c"config.plist".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: openat returned a fresh owned descriptor on success.
        let file = unsafe { fs::File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != uid
            || metadata.mode() & 0o022 != 0
            || metadata.nlink() != 1
        {
            bail!("UTM configuration is not an owned regular file");
        }
        let mut bytes = Vec::new();
        (&file).take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > 1024 * 1024
            || format!("{:x}", Sha256::digest(&bytes)) != receipt.config_sha256
        {
            bail!("UTM configuration no longer matches the receipt");
        }
        let current = fs::symlink_metadata(path)?;
        if !current.is_dir()
            || current.dev() != receipt.package_device
            || current.ino() != receipt.package_inode
        {
            bail!("UTM owned bundle was replaced during verification");
        }
        Ok((directory, file))
    }

    pub(super) fn observe(receipt: &OwnedImport, timeout: Duration) -> Result<&'static str> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .context("UTM status deadline is invalid")?;
        verify_package(receipt)?;
        let app = super::prepare::preflight_app_before(deadline)?;
        let mut command = Command::new("/usr/bin/osascript");
        command.env_clear().args([
            "-e",
            include_str!("utm/status.applescript"),
            "--",
            &receipt.uuid,
        ]);
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(5));
        let output = crate::backends::run_bounded(&mut command, remaining, "UTM owned status")?;
        if !output.status.success() || !output.stderr.is_empty() {
            bail!("UTM owned status was refused or unavailable");
        }
        let state = parse_observation(&output.stdout, receipt)?;
        super::prepare::same_app_before(app, deadline)?;
        verify_package(receipt)?;
        if Instant::now() >= deadline {
            bail!("UTM status proof exceeded the shared deadline");
        }
        Ok(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receipt() -> OwnedImport {
        OwnedImport {
            schema: 2,
            owner: "owner".into(),
            machine: "smoke".into(),
            generation: "generation".into(),
            attempt: "attempt".into(),
            reservation: "ab".repeat(16),
            uuid: "16E71E6A-33FE-4EFA-A603-882EC3E3D869".into(),
            package: "/private/example.utm".into(),
            package_device: 2,
            package_inode: 3,
            config_sha256: "cd".repeat(32),
            boot_digest: format!("sha256:{}", "ef".repeat(32)),
            documents: Some(DirectoryIdentity {
                device: 2,
                inode: 4,
            }),
            staging: Some(StageInventory::fixture()),
            progress: ControlProgress::Idle,
        }
    }

    fn evaluate(receipt: &OwnedImport) -> Result<()> {
        receipt.check_binding(
            "owner",
            "smoke",
            "generation",
            "attempt",
            Some(&"ab".repeat(16)),
        )
    }

    #[test]
    fn owned_import_requires_the_exact_committed_reservation_and_scope() {
        let r = receipt();
        assert!(evaluate(&r).is_ok());
        assert!(
            r.check_binding("owner", "smoke", "generation", "attempt", None)
                .is_err()
        );
        assert!(
            r.check_binding(
                "owner",
                "smoke",
                "generation",
                "second",
                Some(&"ab".repeat(16))
            )
            .is_err()
        );
        assert!(
            r.check_binding(
                "other",
                "smoke",
                "generation",
                "attempt",
                Some(&"ab".repeat(16))
            )
            .is_err()
        );
        for package in [
            "/private/../example.utm",
            "//private/example.utm",
            "example.utm",
            "/private/example.utm\n",
        ] {
            let mut other = r.clone();
            other.package = package.into();
            assert!(evaluate(&other).is_err());
        }
        let mut other = r;
        other.uuid = "00000000-0000-0000-0000-000000000000".into();
        assert!(evaluate(&other).is_err());
    }

    #[test]
    fn legacy_receipts_and_unpinned_boot_digests_are_refused() {
        let mut legacy = receipt();
        legacy.schema = 1;
        assert!(evaluate(&legacy).is_err());
        legacy.schema = 2;
        legacy.boot_digest.clear();
        assert!(evaluate(&legacy).is_err());
        let mut duplicate = receipt();
        let mut staging = StageInventory::fixture();
        staging.kernel = staging.initramfs;
        duplicate.staging = Some(staging);
        assert!(evaluate(&duplicate).is_err());
    }

    #[test]
    fn observed_provider_state_never_proves_guest_readiness() {
        let r = receipt();
        let raw = |uuid: &str, path: &str, backend: &str, state: &str| {
            format!("VELTILE_UTM_STATUS_V1\n{uuid}\n{path}\n{backend}\n{state}\n")
        };
        let report = raw(&r.uuid, &r.package, "apple_linux", "started");
        assert_eq!(
            parse_observation(report.as_bytes(), &r).unwrap(),
            "utm_provider_started"
        );
        for broken in [
            String::new(),
            report.trim_end().into(),
            report.repeat(2),
            raw("foreign", &r.package, "apple_linux", "started"),
            raw(&r.uuid, "/private/foreign.utm", "apple_linux", "started"),
            raw(&r.uuid, &r.package, "qemu", "started"),
            raw(&r.uuid, &r.package, "apple_linux", "ready"),
        ] {
            assert!(
                parse_observation(broken.as_bytes(), &r).is_err(),
                "{broken}"
            );
        }
    }
}
