//! One result type for `project exec`, whatever the runtime.
//!
//! A guest command's own exit status is data. The management plane around it
//! (admission, the transport, the deadlines) either delivers that status or
//! fails with a typed failure; the two are never folded into one number.

use super::exit::{Failure, error};

/// How the guest command ended, as the runtime reported it to the host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum GuestExit {
    /// The guest command's own exit status, passed on by the runtime.
    /// `vmicro` keeps `126..=130` for its own failures, and those are typed
    /// before this value is built; it also clamps a guest status above 125
    /// down to `125` (observed live: 200 → 125, and a guest process killed
    /// by a signal arrives as 125 too, with `"signal": null`). Tart has no
    /// such contract: whatever its `tart exec` child exited with arrives
    /// here as it is, including the `128 + signal` of a guest process that
    /// was killed by a signal (observed live: 143 for SIGTERM).
    Code(i32),
    /// The runtime's own exec process on the host died from a signal, so the
    /// guest command's outcome is unknown. A signalled guest process is never
    /// reported this way — that arrives as [`Self::Code`].
    Signal(i32),
}

impl GuestExit {
    /// The largest status a guest command can report. `vmicro` reserves
    /// 126..=130 for transport and tool errors and clamps a larger guest
    /// status down to this value; shells use the same cut.
    pub(crate) const MAX_CODE: i32 = 125;

    /// The process exit status passed through to the caller, following the
    /// `ssh`/`timeout` conventions: the guest status, or `128 + signal`.
    pub(crate) const fn pass_through(self) -> i32 {
        match self {
            Self::Code(code) => code,
            Self::Signal(signal) => 128 + signal,
        }
    }
}

/// What one `project exec` produced.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct ExecResult {
    pub exit: GuestExit,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// The typed management failure behind a status the runtime reserved for
/// itself (`vmicro`: 126..=130), or behind a child that died from a signal.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn reserved_failure(status: std::process::ExitStatus) -> Option<anyhow::Error> {
    #[cfg(unix)]
    if let Some(signal) = unix_signal(status) {
        return Some(error(
            Failure::Uncertain,
            format!(
                "the runtime exec process died from signal {signal}; the guest command's outcome is unknown"
            ),
        ));
    }
    let code = status.code()?;
    if (0..=GuestExit::MAX_CODE).contains(&code) {
        return None;
    }
    Some(match code {
        126 => error(
            Failure::Provider,
            "the runtime reported a protocol violation while running the guest command",
        ),
        127 => error(
            Failure::Provider,
            "the runtime could not connect to the guest agent; nothing was run",
        ),
        128 => error(
            Failure::Uncertain,
            "the runtime stopped waiting for the guest command (deadline); the guest process may still be running",
        ),
        129 => error(
            Failure::Invalid,
            "the runtime does not know this instance; the binding was lost before anything was run",
        ),
        130 => error(
            Failure::Uncertain,
            "the runtime cancelled the guest command; its outcome is unknown",
        ),
        other => error(
            Failure::Uncertain,
            format!(
                "the runtime exec process exited with {other}, outside the guest status range; the outcome is unknown"
            ),
        ),
    })
}

#[cfg(unix)]
fn unix_signal(status: std::process::ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt as _;
    status.signal()
}

#[cfg(not(unix))]
fn unix_signal(_status: std::process::ExitStatus) -> Option<i32> {
    None
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn exited(code: i32) -> std::process::ExitStatus {
        use std::os::unix::process::ExitStatusExt as _;
        std::process::ExitStatus::from_raw(code << 8)
    }

    #[cfg(unix)]
    fn killed(signal: i32) -> std::process::ExitStatus {
        use std::os::unix::process::ExitStatusExt as _;
        std::process::ExitStatus::from_raw(signal)
    }

    #[test]
    #[allow(clippy::panic)] // fixture helper: a missing reserved-code mapping is the test failure
    fn guest_statuses_pass_through_and_reserved_codes_are_typed() {
        // Everything up to 125 is the guest's own status by the runtime
        // contract, whatever the runtime itself may have meant by it.
        for code in [0, 1, 7, 101, 124, 125] {
            assert!(reserved_failure(exited(code)).is_none(), "{code}");
        }
        let kinds = [
            (126, 7),
            (127, 7),
            (128, 6),
            (129, 1),
            (130, 6),
            (131, 6),
            (200, 6),
        ];
        for (code, expected) in kinds {
            let error = reserved_failure(exited(code)).unwrap_or_else(|| panic!("{code}"));
            assert_eq!(super::super::exit::exit_code(&error), expected, "{code}");
        }
        let error = reserved_failure(killed(9)).unwrap();
        assert_eq!(super::super::exit::exit_code(&error), 6);
    }

    #[test]
    fn pass_through_follows_the_shell_conventions() {
        assert_eq!(GuestExit::Code(124).pass_through(), 124);
        assert_eq!(GuestExit::Signal(15).pass_through(), 143);
    }
}
