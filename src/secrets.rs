//! Secret redaction: the process-wide registry of values that must never
//! appear in logs, audit lines or event records (see `redact`).
//!
//! Security invariant: every log/event write path filters through `redact`
//! before it leaves the process. The legacy host-side secret store (files
//! under `$STATE_DIR/secrets`, scp delivery into guests, the store lock) was
//! removed together with the legacy `secret`/`oauth` commands; the registry
//! keeps serving the redaction filter the project log tail uses.
//!
//! Production writers are gone with the legacy surface, so `register` is
//! test-only today: unit tests seed the registry through it to exercise the
//! filter. The write path returns with the first module that produces
//! secrets again.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::Mutex;

static REGISTRY: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Remember a secret value for redaction. Empty values are ignored.
///
/// Test-only: the legacy secret store and OAuth flows were the production
/// writers; both were removed with the rc surface. Keeping the fn gated
/// avoids a dead-code writer in the shipped binary while unit tests (here
/// and in `logging`) can still exercise the filter end to end.
// The same strict-lint ping-pong as the `fsx` seam records it: `pub` trips
// `unreachable_pub`, private breaks the sibling callers; allowed per site.
#[cfg(test)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn register(value: &str) {
    if value.is_empty() {
        return;
    }
    if let Ok(mut set) = REGISTRY.lock() {
        set.insert(value.to_string());
    }
}

/// Replace every registered secret value with `***`.
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn redact(text: &str) -> Cow<'_, str> {
    let Ok(set) = REGISTRY.lock() else {
        return Cow::Borrowed(text);
    };
    let mut values: Vec<&String> = set.iter().collect();
    values.sort_by_key(|value| std::cmp::Reverse(value.len()));
    let mut out: Option<String> = None;
    for value in values {
        let haystack = out.as_deref().unwrap_or(text);
        if haystack.contains(value.as_str()) {
            out = Some(haystack.replace(value.as_str(), "***"));
        }
    }
    out.map_or(Cow::Borrowed(text), Cow::Owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_values_are_redacted_everywhere() {
        register("task1-hush-hush");
        register("second-one");
        assert_eq!(redact("plain"), "plain");
        assert_eq!(redact("token=task1-hush-hush"), "token=***");
        // every registered value is replaced, in one pass or chained
        assert_eq!(redact("task1-hush-hush and second-one"), "*** and ***");
    }

    #[test]
    fn empty_values_are_ignored() {
        register("");
        assert_eq!(redact("nothing to see"), "nothing to see");
    }
}
