//! Private host-wide effect-authority proof library. It is not installed or
//! activated by vmcrate. Provider effects and retirement credit are absent.
#![cfg(unix)]

mod custody;
mod ledger;
mod peer;
mod storage;

pub use custody::HostAuthority;
pub use ledger::LeaseKey;
pub use ledger::{Binding, Budget, Policy, Provider, Scope, Summary, Target};
pub use peer::PeerIdentity;
pub use storage::Recorded;

use anyhow::{Result, bail};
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

/// A future native effect adapter must construct this only after validating
/// held canonical state, manifest, executable/image/disk and provider binding.
/// No constructor accepting caller JSON or claimed ownership is provided.
#[derive(Debug)]
pub struct VerifiedTarget(Target, std::sync::Arc<()>);

impl VerifiedTarget {
    #[cfg(test)]
    fn fixture(target: Target) -> Self {
        Self(target, std::sync::Arc::new(()))
    }
}

/// Exact held launch-commit witness. No public constructor.
#[derive(Debug)]
pub struct VerifiedCommit {
    request: std::sync::Arc<()>,
    target: Target,
    start_sha256: [u8; 32],
}
/// Exact held provider terminal witness. No public constructor.
#[derive(Debug)]
pub struct VerifiedStop {
    request: std::sync::Arc<()>,
    target: Target,
    proof: ledger::TerminalProof,
}
/// Exact prior terminal and freshly staged same-generation Resume.
#[derive(Debug)]
pub struct VerifiedResume {
    request: std::sync::Arc<()>,
    previous: Target,
    previous_terminal_sha256: [u8; 32],
    next_attempt: String,
}
/// Never-dispatched proof issued only before any possible effect.
#[derive(Debug)]
pub struct VerifiedCancel {
    request: std::sync::Arc<()>,
    target: Target,
    never_dispatched_sha256: [u8; 32],
}
/// Whole-generation held typed Purge proof including all attempt terminals.
#[derive(Debug)]
pub struct VerifiedRetirement {
    request: std::sync::Arc<()>,
    target: Target,
    retired: Vec<ledger::RetiredAttempt>,
    proof: ledger::PurgeProof,
}

/// Input from the future trusted native host-pressure adapter, never from
/// guest metrics or IPC payload. Linux remains unqualified in this prototype.
#[derive(Debug)]
struct Safety {
    captured: std::time::Instant,
    normal: bool,
}

impl Safety {
    fn require_normal(&self) -> Result<()> {
        if !self.normal || self.captured.elapsed() > std::time::Duration::from_secs(2) {
            bail!("host pressure unknown, unsafe or stale");
        }
        Ok(())
    }

    fn sample() -> Self {
        #[cfg(target_os = "macos")]
        {
            let captured = std::time::Instant::now();
            let mut level = 0_i32;
            let mut size = size_of::<i32>();
            // SAFETY: bounded writable output, no new sysctl data.
            let result = unsafe {
                libc::sysctlbyname(
                    c"kern.memorystatus_vm_pressure_level".as_ptr(),
                    (&raw mut level).cast(),
                    &raw mut size,
                    std::ptr::null_mut(),
                    0,
                )
            };
            Self {
                captured,
                normal: result == 0 && size == size_of::<i32>() && level == 1,
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self {
                captured: std::time::Instant::now(),
                normal: false,
            }
        }
    }

    #[cfg(test)]
    fn fixture() -> Self {
        Self {
            captured: std::time::Instant::now(),
            normal: true,
        }
    }
}

#[cfg(test)]
mod tests;

/// Serve fixed, enrolled root inspection only; never authorizes growth.
/// # Errors
/// Refuses invalid root custody, store, socket, or listener state.
#[cfg(target_os = "linux")]
pub fn serve_inspection() -> anyhow::Result<()> {
    custody::serve_inspection()
}
