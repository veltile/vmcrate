//! One exit-code contract for every project command (PR-6).
//!
//! A guest command's own exit status is data, not a management result. When
//! it is known, `project exec` passes it through unchanged (the `ssh`/`time`
//! convention: the status, or `128 + signal`); a machine is never reported
//! "applied" or a guest command "successful" by a code that means something
//! else. A management failure is reported by the typed codes below — in the
//! default output mode `project exec` reports it as [`EXIT_MANAGEMENT`] so
//! that a guest status 1–7 can never be mistaken for one of them; with
//! `-o json` the management code is used and stdout carries the
//! `veltile.dev/error/v1` document that disambiguates it.
//!
//! | code | meaning |
//! |---|---|
//! | 0 | success; for `status` and `stats`: every admitted machine is Ready and observed, or Stopped and absent |
//! | 1 | invalid spec, unknown machine, or a refusal that happened before any effect; for `status`/`stats` also: a machine is not in a confirmed steady state (the rows say which) |
//! | 2 | command-line usage error (reported by the argument parser, in every output mode) |
//! | 3 | unsupported: the (host, mode, driver, target) tuple is not a claimed profile |
//! | 4 | denied by project policy |
//! | 5 | busy: another cooperating process holds the project lock; nothing happened |
//! | 6 | timeout or uncertain: an effect may have happened, the outcome is unknown |
//! | 7 | provider failure reported by the runtime |
//! | 200 | `project exec` only, without `-o json`: the management plane failed; the typed message is on stderr |
//! | other | `project exec` only: the guest command's own exit status |
//!
//! With `-o json` stdout carries exactly one document: the command's own
//! schema on success, `veltile.dev/error/v1` otherwise.

use std::fmt;

/// Management-plane failure of `project exec` in pass-through mode.
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) const EXIT_MANAGEMENT: i32 = 200;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum Failure {
    /// Invalid spec or a request refused before any effect.
    Invalid,
    /// Not a claimed profile on this host.
    Unsupported,
    /// Refused by project policy.
    Denied,
    /// Another cooperating process holds the lock.
    Busy,
    /// The deadline elapsed or the outcome is unknown after a possible effect.
    Uncertain,
    /// The runtime reported a failure.
    Provider,
}

impl Failure {
    pub(crate) const fn code(self) -> i32 {
        match self {
            Self::Invalid => 1,
            Self::Unsupported => 3,
            Self::Denied => 4,
            Self::Busy => 5,
            Self::Uncertain => 6,
            Self::Provider => 7,
        }
    }

    /// Stable machine-readable spelling used in `-o json` error documents.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Unsupported => "unsupported",
            Self::Denied => "denied",
            Self::Busy => "busy",
            Self::Uncertain => "uncertain",
            Self::Provider => "provider_failure",
        }
    }

    /// The failure a management exit code names, if it is one of them.
    pub(crate) fn from_code(code: i32) -> Option<Self> {
        [
            Self::Invalid,
            Self::Unsupported,
            Self::Denied,
            Self::Busy,
            Self::Uncertain,
            Self::Provider,
        ]
        .into_iter()
        .find(|failure| failure.code() == code)
    }
}

/// A failure that carries its kind next to the human message.
#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct CommandError {
    pub failure: Failure,
    pub message: String,
}

impl fmt::Display for CommandError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.message)
    }
}

impl std::error::Error for CommandError {}

/// A typed failure as an error value, for `Option` and `Err` positions.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn error(failure: Failure, message: impl Into<String>) -> anyhow::Error {
    CommandError {
        failure,
        message: message.into(),
    }
    .into()
}

/// Fail with a typed kind.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn fail<T>(failure: Failure, message: impl Into<String>) -> anyhow::Result<T> {
    Err(error(failure, message))
}

/// Attach a kind to an error produced deeper in the stack. `anyhow` only
/// downcasts its outermost error, so every hop that should keep the kind
/// goes through this method rather than plain `context`.
#[allow(clippy::redundant_pub_crate)]
pub(crate) trait FailureContext<T> {
    /// Name the operation that failed while keeping the original text.
    fn kind_with(self, failure: Failure, context: impl FnOnce() -> String) -> anyhow::Result<T>;
}

impl<T, E: fmt::Display> FailureContext<T> for Result<T, E> {
    fn kind_with(self, failure: Failure, context: impl FnOnce() -> String) -> anyhow::Result<T> {
        self.map_err(|error| {
            CommandError {
                failure,
                message: format!("{}: {error}", context()),
            }
            .into()
        })
    }
}

/// The exit status for a failed command: the typed failure when the error
/// chain carries one, the generic refusal otherwise. The chain is walked so
/// a kind survives one `context` hop.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn exit_code(error: &anyhow::Error) -> i32 {
    for cause in error.chain() {
        if let Some(typed) = cause.downcast_ref::<CommandError>() {
            return typed.failure.code();
        }
        if cause
            .downcast_ref::<crate::application::profile::Unsupported>()
            .is_some()
        {
            return Failure::Unsupported.code();
        }
        if cause
            .downcast_ref::<crate::operation_lock::Busy>()
            .is_some()
        {
            return Failure::Busy.code();
        }
        if cause
            .downcast_ref::<crate::backends::BackendQueryTimeout>()
            .is_some()
        {
            return Failure::Uncertain.code();
        }
        if cause
            .downcast_ref::<crate::guest_transport::DeadlineExceeded>()
            .is_some()
        {
            return Failure::Uncertain.code();
        }
    }
    Failure::Invalid.code()
}

/// Whether the error chain carries the guest transport's own deadline.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn is_deadline(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(<dyn std::error::Error + 'static>::is::<crate::guest_transport::DeadlineExceeded>)
}

/// The single error-document shape emitted with `-o json` instead of data.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn error_document(code: i32, message: &str) -> serde_json::Value {
    serde_json::json!({
        "schema": "veltile.dev/error/v1",
        "error": {
            "exit_code": code,
            "kind": Failure::from_code(code)
                .map_or("internal", Failure::as_str),
            "message": message,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_distinct_and_stable() {
        let codes: Vec<i32> = [
            Failure::Invalid,
            Failure::Unsupported,
            Failure::Denied,
            Failure::Busy,
            Failure::Uncertain,
            Failure::Provider,
        ]
        .map(Failure::code)
        .to_vec();
        assert_eq!(codes, [1, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn kind_survives_a_context_hop_and_defaults_to_invalid() {
        let error = fail::<()>(Failure::Denied, "exec is off")
            .unwrap_err()
            .context("while admitting");
        assert_eq!(exit_code(&error), 4);
        let wrapped = std::fs::read("/definitely/missing")
            .kind_with(Failure::Provider, || "tart list".to_owned())
            .unwrap_err();
        assert_eq!(exit_code(&wrapped), 7);
        assert!(wrapped.to_string().starts_with("tart list: "), "{wrapped}");
        assert_eq!(exit_code(&anyhow::anyhow!("plain")), 1);
        let busy = crate::operation_lock::Busy {
            description: "global operation admission".into(),
            waited_ms: 30_000,
        };
        assert_eq!(exit_code(&anyhow::Error::new(busy)), 5);
    }

    #[test]
    fn error_document_names_the_kind() {
        let document = error_document(6, "stop deadline elapsed");
        assert_eq!(document["schema"], "veltile.dev/error/v1");
        assert_eq!(document["error"]["kind"], "uncertain");
        assert_eq!(document["error"]["exit_code"], 6);
        assert_eq!(error_document(99, "x")["error"]["kind"], "internal");
    }
}
