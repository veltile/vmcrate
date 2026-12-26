//! Linux host effect-session transport fixture. No provider dispatch.
#![cfg(target_os = "linux")]

mod custody;
// The shared v2 model is retained byte-for-byte. This crate only opens an
// existing zero-charge journal through the read-only enrollment path.
#[allow(
    dead_code,
    unused_imports,
    reason = "Shared v2 ledger model with no effect path"
)]
mod ledger;
#[allow(
    dead_code,
    reason = "Shared v2 storage also defines unused mutation operations"
)]
mod storage;
#[cfg(all(test, target_arch = "aarch64"))]
mod tests;
#[cfg(all(test, target_arch = "aarch64"))]
mod v3;

use ledger::{Binding, Budget, LeaseKey, Policy, Provider, Scope, Target};

type Decision<T> = std::result::Result<T, Refusal>;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    Invalid,
    Capacity,
    Identity,
    Corrupt,
    Uncertain,
    Busy,
    UnknownHeadroom,
    Pressure,
    Stale,
}
impl From<std::io::Error> for Refusal {
    fn from(_: std::io::Error) -> Self {
        Self::Uncertain
    }
}
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "host ledger refused: {self:?}")
    }
}
impl std::error::Error for Refusal {}

#[derive(Debug)]
struct Safety {
    #[cfg(all(test, target_arch = "aarch64"))]
    captured_fixture: Option<std::time::Instant>,
}

impl Safety {
    const fn sample() -> Self {
        Self {
            #[cfg(all(test, target_arch = "aarch64"))]
            captured_fixture: None,
        }
    }

    fn require_normal(&self) -> anyhow::Result<()> {
        #[cfg(all(test, target_arch = "aarch64"))]
        if self
            .captured_fixture
            .is_some_and(|captured| captured.elapsed() <= std::time::Duration::from_secs(2))
        {
            return Ok(());
        }
        anyhow::bail!("Linux physical headroom is not available to the transport fixture")
    }

    #[cfg(all(test, target_arch = "aarch64"))]
    fn fixture() -> Self {
        Self {
            captured_fixture: Some(std::time::Instant::now()),
        }
    }

    #[cfg(all(test, target_arch = "aarch64"))]
    const fn unavailable() -> Self {
        Self::sample()
    }
}

/// Serve the fixed, independently enrolled Linux endpoint. Prepare can
/// return only HOLD, and neither operation can authorize or dispatch a VM.
///
/// # Errors
/// Refuses invalid enrollment, unsupported custody, or a changed listener.
pub fn serve_effect_v2() -> anyhow::Result<()> {
    custody::serve_effect_v2()
}

/// Explicit fresh test-store initialization for isolated ARM64 qualification only.
/// # Errors
/// Refuses absent enrollment, nonroot/changed executable or existing store.
#[cfg(feature = "root-hold-qualification")]
pub fn fixture_initialize() -> anyhow::Result<()> {
    custody::fixture_initialize()
}
