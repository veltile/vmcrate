//! Claimed release profiles and the typed refusal for everything else.
//!
//! A profile is the tuple the resolver accepts: host OS and
//! architecture, workload mode and the driver that implements it. The
//! factory matches the whole tuple and returns [`Unsupported`] for anything
//! that is not claimed — no shell command, provider binary or fallback is
//! reached for an unsupported request (review §3 gates). Live evidence and
//! limitations are tracked separately in docs/support-matrix.md.

use std::fmt;

use crate::project::TargetSpec;

/// Every profile this candidate claims, in the order used in diagnostics.
const CLAIMED: &[Profile] = &[
    Profile::TartFull,
    Profile::VzMicro,
    Profile::FirecrackerMicro,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Host {
    Macos,
    Linux,
    Windows,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Arch {
    Aarch64,
    X86_64,
    Other,
}

/// The host this binary was compiled for.
const fn host() -> Host {
    if cfg!(target_os = "macos") {
        Host::Macos
    } else if cfg!(target_os = "linux") {
        Host::Linux
    } else if cfg!(target_os = "windows") {
        Host::Windows
    } else {
        Host::Other
    }
}

const fn arch() -> Arch {
    if cfg!(target_arch = "aarch64") {
        Arch::Aarch64
    } else if cfg!(target_arch = "x86_64") {
        Arch::X86_64
    } else {
        Arch::Other
    }
}

const fn host_label() -> &'static str {
    match (host(), arch()) {
        (Host::Macos, Arch::Aarch64) => "macos/arm64",
        (Host::Macos, Arch::X86_64) => "macos/x86_64",
        (Host::Linux, Arch::Aarch64) => "linux/arm64",
        (Host::Linux, Arch::X86_64) => "linux/x86_64",
        (Host::Windows, Arch::Aarch64) => "windows/arm64",
        (Host::Windows, Arch::X86_64) => "windows/x86_64",
        (Host::Windows | Host::Macos | Host::Linux, Arch::Other) => "unknown-arch",
        (Host::Other, _) => "unknown-os",
    }
}

/// An implemented (host, mode, driver) combination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum Profile {
    /// Full Linux VM on Apple Silicon macOS through Tart.
    TartFull,
    /// microVM on Apple Silicon macOS through Apple Virtualization (vmicro).
    VzMicro,
    /// microVM on ARM64 Linux through Firecracker/KVM (vmicro).
    FirecrackerMicro,
}

impl Profile {
    /// Stable `host mode/driver` label used in plans, reports and receipts.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::TartFull => "macos/arm64 full/tart",
            Self::VzMicro => "macos/arm64 micro/micro",
            Self::FirecrackerMicro => {
                "linux/arm64 micro/micro (experimental, nested KVM only tested)"
            }
        }
    }

    /// The only guest target a microVM profile was verified with.
    pub(crate) const fn guest_target() -> (&'static str, &'static str) {
        ("linux", "arm64")
    }
}

/// The typed refusal for a tuple this candidate does not claim. It carries
/// the request and a fixed reason so callers never fall back to a string
/// match on an error message.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct Unsupported {
    pub requested: String,
    pub reason: &'static str,
}

impl fmt::Display for Unsupported {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "unsupported target {} on {}: {}; implemented profiles: {}",
            self.requested,
            host_label(),
            self.reason,
            CLAIMED
                .iter()
                .map(|profile| profile.label())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

impl std::error::Error for Unsupported {}

/// Resolve one machine's (mode, driver, target) against the claimed profiles
/// on this host. `mode`/`driver` are the manifest values verbatim.
// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn resolve(
    mode: Option<&str>,
    driver: Option<&str>,
    target: Option<&TargetSpec>,
) -> Result<Profile, Unsupported> {
    let requested = format!(
        "mode={}/driver={}",
        mode.unwrap_or("<unset>"),
        driver.unwrap_or("<unset>")
    );
    let refuse = |reason: &'static str| Unsupported {
        requested: requested.clone(),
        reason,
    };
    let (mode, driver) = match (mode, driver) {
        (Some(mode), Some(driver)) if !mode.is_empty() && !driver.is_empty() => (mode, driver),
        _ => return Err(refuse("both `mode` and `driver` must be set explicitly")),
    };
    if driver == "utm" {
        return Err(refuse(crate::backends::utm::admission_reason(mode, target)));
    }
    let profile = match (host(), arch(), mode, driver) {
        (Host::Macos, Arch::Aarch64, "full", "tart") => Profile::TartFull,
        (Host::Macos, Arch::Aarch64, "micro", "micro") => Profile::VzMicro,
        (Host::Linux, Arch::Aarch64, "micro", "micro") => Profile::FirecrackerMicro,
        (Host::Windows, _, _, _) => {
            return Err(refuse(
                "Windows is experimental in this release and runs no project machine",
            ));
        }
        (Host::Other, _, _, _) => return Err(refuse("this host operating system has no profile")),
        (_, Arch::Other, _, _) => return Err(refuse("this host architecture has no profile")),
        (_, Arch::X86_64, "micro", "micro") => {
            return Err(refuse(
                "x86-64 Linux hosts are not a verified profile of this candidate",
            ));
        }
        (_, Arch::X86_64, _, _) => {
            return Err(refuse(
                "x86-64 hosts are not a verified profile of this candidate",
            ));
        }
        (Host::Linux, _, "full", "tart") => {
            return Err(refuse("Tart runs on macOS hosts only"));
        }
        (Host::Linux, _, "full", _) => {
            return Err(refuse(
                "full VMs on Linux have no release driver in this candidate (vetu was removed)",
            ));
        }
        (_, _, "micro" | "full", "hyperv") => {
            return Err(refuse(
                "Hyper-V is experimental in this release and is not a project driver",
            ));
        }
        (_, _, _, "vetu") => {
            return Err(refuse(
                "`vetu` was removed; no Linux full-VM driver is released",
            ));
        }
        (_, _, _, _) => {
            return Err(refuse(
                "no verified profile implements this mode and driver on this host",
            ));
        }
    };
    if let Some(target) = target {
        let (os, arch) = Profile::guest_target();
        if target.os != os || target.arch != arch {
            return Err(Unsupported {
                requested: format!("{requested} target={}/{}", target.os, target.arch),
                reason: "the profile runs linux/arm64 guests only",
            });
        }
    }
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(os: &str, arch: &str) -> TargetSpec {
        TargetSpec {
            os: os.into(),
            arch: arch.into(),
        }
    }

    #[test]
    fn claimed_tuples_resolve_and_everything_else_is_a_typed_refusal() {
        let current = host();
        let expect = |mode: &str, driver: &str| match (current, mode, driver) {
            (Host::Macos, "full", "tart") => Some(Profile::TartFull),
            (Host::Macos, "micro", "micro") => Some(Profile::VzMicro),
            (Host::Linux, "micro", "micro") if arch() == Arch::Aarch64 => {
                Some(Profile::FirecrackerMicro)
            }
            _ => None,
        };
        for (mode, driver) in [
            ("full", "tart"),
            ("micro", "micro"),
            ("full", "vetu"),
            ("full", "hyperv"),
            ("micro", "hyperv"),
            ("full", "avf"),
            ("micro", "qemu"),
            ("batch", "micro"),
        ] {
            let resolved = resolve(Some(mode), Some(driver), None);
            match expect(mode, driver) {
                Some(profile) => assert_eq!(resolved, Ok(profile), "{mode}/{driver}"),
                None => assert!(resolved.is_err(), "{mode}/{driver} must be refused"),
            }
        }
        // Unset axes never select a default driver: the manifest must say so.
        assert!(resolve(None, Some("micro"), None).is_err());
        assert!(resolve(Some("micro"), None, None).is_err());
        assert!(resolve(Some(""), Some("micro"), None).is_err());
    }

    #[test]
    fn an_explicit_target_must_match_the_profile_guest() {
        if host() == Host::Macos {
            assert_eq!(
                resolve(Some("full"), Some("tart"), Some(&target("linux", "arm64"))),
                Ok(Profile::TartFull)
            );
            let refusal = resolve(Some("full"), Some("tart"), Some(&target("linux", "x86_64")))
                .err()
                .unwrap();
            assert_eq!(refusal.reason, "the profile runs linux/arm64 guests only");
            assert!(
                refusal
                    .to_string()
                    .contains("implemented profiles: macos/arm64 full/tart")
            );
        }
    }

    #[test]
    fn every_claimed_profile_names_a_distinct_label() {
        let labels: Vec<_> = CLAIMED.iter().map(|profile| profile.label()).collect();
        assert_eq!(labels.len(), 3);
        for (index, label) in labels.iter().enumerate() {
            assert!(!labels[..index].contains(label));
            assert!(label.contains('/'));
        }
    }
}
