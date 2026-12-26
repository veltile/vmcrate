//! Scalar policy narrowing shared by project rules.

use super::PolicyLayer;
use super::Violation;

/// The narrowing rule for one scalar (review §15): a lower layer may only
/// lower a value; raising above an upper-layer ceiling is a violation and
/// the ceiling wins. This is the property the apply path must reuse — a
/// lower layer never widens a higher one.
#[allow(dead_code)] // test-pinned pure rule; the guarded apply path that must reuse it is planned, not yet present
pub(super) fn narrow_scalar(
    upper: Option<u32>,
    lower: Option<u32>,
    field_path: &str,
    lower_layer: PolicyLayer,
) -> (Option<u32>, Vec<Violation>) {
    match (upper, lower) {
        (None, None) => (None, Vec::new()),
        (Some(value), None) | (None, Some(value)) => (Some(value), Vec::new()),
        (Some(ceiling), Some(request)) => {
            if request > ceiling {
                (
                    Some(ceiling),
                    vec![Violation::new(
                        field_path,
                        "exceeds_upper_layer_limit",
                        lower_layer,
                    )],
                )
            } else {
                (Some(request), Vec::new())
            }
        }
    }
}
