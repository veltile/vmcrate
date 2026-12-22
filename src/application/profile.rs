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

const fn host_label(host: Host, arch: Arch) -> &'static str {
    match (host, arch) {
        (Host::Macos, Arch::Aarch64) => "macos/arm64",
        (Host::Macos, Arch::X86_64) => "macos/x86_64",
        (Host::Linux, Arch::Aarch64) => "linux/arm64",
        (Host::Linux, Arch::X86_64) => "linux/x86_64",
        (Host::Windows, Arch::Aarch64) => "windows/arm64",
        (Host::Windows, Arch::X86_64) => "windows/x86_64",
        (Host::Macos, Arch::Other) => "macos/unknown-arch",
        (Host::Linux, Arch::Other) => "linux/unknown-arch",
        (Host::Windows, Arch::Other) => "windows/unknown-arch",
        (Host::Other, Arch::Aarch64) => "unknown-os/arm64",
        (Host::Other, Arch::X86_64) => "unknown-os/x86_64",
        (Host::Other, Arch::Other) => "unknown-os/unknown-arch",
    }
}

/// An implemented (host, mode, driver) combination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Profile {
    /// Full Linux VM on Apple Silicon macOS through Tart.
    TartFull,
    /// microVM on Apple Silicon macOS through Apple Virtualization (vmicro).
    VzMicro,
    /// microVM on ARM64 Linux through Firecracker/KVM (vmicro).
    FirecrackerMicro,
}

struct ProfileEntry {
    profile: Profile,
    host: Host,
    arch: Arch,
    mode: &'static str,
    driver: &'static str,
    guest: (&'static str, &'static str),
}

const LINUX_ARM64: (&str, &str) = ("linux", "arm64");

/// The complete set of admitted project profiles, in diagnostic order. A UTM
/// stopped-import preview is deliberately not a project Apply profile.
const CLAIMED: &[ProfileEntry] = &[
    ProfileEntry {
        profile: Profile::TartFull,
        host: Host::Macos,
        arch: Arch::Aarch64,
        mode: "full",
        driver: "tart",
        guest: LINUX_ARM64,
    },
    ProfileEntry {
        profile: Profile::VzMicro,
        host: Host::Macos,
        arch: Arch::Aarch64,
        mode: "micro",
        driver: "micro",
        guest: LINUX_ARM64,
    },
    ProfileEntry {
        profile: Profile::FirecrackerMicro,
        host: Host::Linux,
        arch: Arch::Aarch64,
        mode: "micro",
        driver: "micro",
        guest: LINUX_ARM64,
    },
];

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
}

/// The typed refusal for a tuple this candidate does not claim. It carries
/// the request and a fixed reason so callers never fall back to a string
/// match on an error message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Unsupported {
    pub requested: String,
    pub reason: &'static str,
    host: Host,
    arch: Arch,
}

impl fmt::Display for Unsupported {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let implemented = CLAIMED
            .iter()
            .filter(|entry| (entry.host, entry.arch) == (self.host, self.arch))
            .map(|entry| entry.profile.label())
            .collect::<Vec<_>>()
            .join(", ");
        write!(
            out,
            "unsupported target {} on {}: {}; implemented profiles for this host: {}",
            self.requested,
            host_label(self.host, self.arch),
            self.reason,
            if implemented.is_empty() {
                "none"
            } else {
                &implemented
            }
        )
    }
}

impl std::error::Error for Unsupported {}

/// Resolve one machine's (mode, driver, target) against the claimed profiles
/// on this host. `mode`/`driver` are the manifest values verbatim.
pub(crate) fn resolve(
    mode: Option<&str>,
    driver: Option<&str>,
    target: Option<&TargetSpec>,
) -> Result<Profile, Unsupported> {
    resolve_for(host(), arch(), mode, driver, target)
}

fn resolve_for(
    host: Host,
    arch: Arch,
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
        host,
        arch,
    };
    let (mode, driver) = match (mode, driver) {
        (Some(mode), Some(driver)) if !mode.is_empty() && !driver.is_empty() => (mode, driver),
        _ => return Err(refuse("both `mode` and `driver` must be set explicitly")),
    };
    if driver == "utm" {
        return Err(refuse(crate::backends::utm::admission_reason_for(
            (host, arch) == (Host::Macos, Arch::Aarch64),
            mode,
            target,
        )));
    }
    let Some(entry) = CLAIMED.iter().find(|entry| {
        (entry.host, entry.arch, entry.mode, entry.driver) == (host, arch, mode, driver)
    }) else {
        return Err(refuse(unsupported_reason(host, arch, mode, driver)));
    };
    let profile = entry.profile;
    if let Some(target) = target {
        let (guest_os, guest_arch) = entry.guest;
        if target.os != guest_os || target.arch != guest_arch {
            return Err(Unsupported {
                requested: format!("{requested} target={}/{}", target.os, target.arch),
                reason: "the profile runs linux/arm64 guests only",
                host,
                arch,
            });
        }
    }
    Ok(profile)
}

fn unsupported_reason(host: Host, arch: Arch, mode: &str, driver: &str) -> &'static str {
    match (host, arch, mode, driver) {
        (Host::Windows, _, _, _) => {
            "Windows is experimental in this release and runs no project machine"
        }
        (Host::Other, _, _, _) => "this host operating system has no profile",
        (_, Arch::Other, _, _) => "this host architecture has no profile",
        (Host::Macos, Arch::X86_64, _, _) => "Intel macOS hosts are not supported by this release",
        (Host::Linux, Arch::X86_64, _, _) => "x86-64 Linux hosts are not supported by this release",
        (Host::Linux, _, "full", "tart") => "Tart runs on macOS hosts only",
        (Host::Linux, _, "full", _) => {
            "full VMs on Linux have no release driver in this candidate (vetu was removed)"
        }
        (_, _, "micro" | "full", "hyperv") => {
            "Hyper-V is experimental in this release and is not a project driver"
        }
        (_, _, _, "vetu") => "`vetu` was removed; no Linux full-VM driver is released",
        (_, _, _, _) => "no release profile implements this mode and driver on this host",
    }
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
        use Profile::{FirecrackerMicro, TartFull, VzMicro};

        let hosts = [Host::Macos, Host::Linux, Host::Windows, Host::Other];
        let platforms = hosts.into_iter().flat_map(|host| {
            [Arch::Aarch64, Arch::X86_64, Arch::Other]
                .into_iter()
                .map(move |arch| (host, arch))
        });
        for (host, arch) in platforms {
            for (mode, driver) in [
                ("full", "tart"),
                ("micro", "micro"),
                ("full", "utm"),
                ("micro", "utm"),
                ("full", "vetu"),
                ("full", "hyperv"),
                ("micro", "hyperv"),
                ("full", "avf"),
                ("micro", "qemu"),
                ("batch", "micro"),
            ] {
                let expect = match (host, arch, mode, driver) {
                    (Host::Macos, Arch::Aarch64, "full", "tart") => Some(TartFull),
                    (Host::Macos, Arch::Aarch64, "micro", "micro") => Some(VzMicro),
                    (Host::Linux, Arch::Aarch64, "micro", "micro") => Some(FirecrackerMicro),
                    _ => None,
                };
                let result = resolve_for(host, arch, Some(mode), Some(driver), None);
                assert_eq!(result.ok(), expect, "{host:?}/{arch:?} {mode}/{driver}");
            }
        }
        for (mode, driver) in [
            (None, Some("micro")),
            (Some("micro"), None),
            (Some(""), Some("micro")),
        ] {
            assert!(resolve_for(Host::Macos, Arch::Aarch64, mode, driver, None).is_err());
        }
    }

    #[test]
    fn unsupported_diagnostic_names_only_profiles_for_requested_host() {
        let mac = resolve_for(
            Host::Macos,
            Arch::X86_64,
            Some("micro"),
            Some("micro"),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(mac.contains("macos/x86_64") && mac.contains("Intel macOS"));
        assert!(!mac.contains("Linux"));
        assert!(mac.ends_with("implemented profiles for this host: none"));

        let linux = resolve_for(
            Host::Linux,
            Arch::X86_64,
            Some("micro"),
            Some("micro"),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(linux.contains("linux/x86_64") && linux.contains("x86-64 Linux"));
        assert!(linux.ends_with("implemented profiles for this host: none"));

        let linux_full = resolve_for(Host::Linux, Arch::Aarch64, Some("full"), Some("tart"), None)
            .unwrap_err()
            .to_string();
        assert!(linux_full.ends_with(
            "implemented profiles for this host: linux/arm64 micro/micro (experimental, nested KVM only tested)"
        ));

        let mac_utm =
            resolve_for(Host::Macos, Arch::Aarch64, Some("full"), Some("utm"), None).unwrap_err();
        assert_eq!(mac_utm.reason, crate::backends::utm::APPLY_BLOCKED);
        assert!(mac_utm.to_string().ends_with(
            "implemented profiles for this host: macos/arm64 full/tart, macos/arm64 micro/micro"
        ));
        let linux_utm =
            resolve_for(Host::Linux, Arch::Aarch64, Some("full"), Some("utm"), None).unwrap_err();
        assert_eq!(
            linux_utm.reason,
            "the UTM project preview requires a macOS/arm64 host"
        );
    }

    #[test]
    fn an_explicit_target_must_match_the_profile_guest() {
        for (host, mode, driver, profile) in [
            (Host::Macos, "full", "tart", Profile::TartFull),
            (Host::Macos, "micro", "micro", Profile::VzMicro),
            (Host::Linux, "micro", "micro", Profile::FirecrackerMicro),
        ] {
            let resolve_target = |target: &TargetSpec| {
                resolve_for(host, Arch::Aarch64, Some(mode), Some(driver), Some(target))
            };
            assert_eq!(resolve_target(&target("linux", "arm64")), Ok(profile));
            for (os, arch) in [("linux", "x86_64"), ("macos", "arm64")] {
                let refusal = resolve_target(&target(os, arch)).unwrap_err();
                assert_eq!(refusal.reason, "the profile runs linux/arm64 guests only");
                assert!(refusal.requested.ends_with(&format!("target={os}/{arch}")));
            }
        }
    }

    #[test]
    fn every_claimed_profile_names_a_distinct_label() {
        let labels: Vec<_> = CLAIMED.iter().map(|entry| entry.profile.label()).collect();
        assert_eq!(labels.len(), 3);
        for (index, label) in labels.iter().enumerate() {
            assert!(!labels[..index].contains(label));
            assert!(label.contains('/'));
        }
    }
}
