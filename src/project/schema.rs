//! Typed schema and diagnostics for the project manifest.

/// The only accepted apiVersion; additive minor versions arrive as new
/// constants, never as relaxed parsing.
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) const API_VERSION: &str = "veltile.dev/v1alpha1";

/// The policy layer that produced a violation (review §15 layering):
/// immutable host denials → profile ceilings → narrowing project rules →
/// narrowing per-VM/launch overrides. A lower layer may only narrow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
// test-pinned layering; the guarded apply path that arms Profile/Machine/Invocation is planned, not yet present
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum PolicyLayer {
    Host,
    Profile,
    Project,
    Machine,
    Invocation,
}

impl PolicyLayer {
    /// The stable machine-readable spelling used in JSON diagnostics.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Profile => "profile",
            Self::Project => "project",
            Self::Machine => "machine",
            Self::Invocation => "invocation",
        }
    }
}

/// One validation finding: the field path, the machine-readable code, and
/// the layer that produced it. Never carries secret values, tokens, or
/// data-bearing arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct Violation {
    pub field_path: String,
    pub code: &'static str,
    pub layer: PolicyLayer,
}

impl Violation {
    pub(super) fn new(
        field_path: impl Into<String>,
        code: &'static str,
        layer: PolicyLayer,
    ) -> Self {
        Self {
            field_path: field_path.into(),
            code,
            layer,
        }
    }
}

/// Why a project document could not be loaded.
#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum LoadError {
    /// The file could not be read.
    Io(std::io::Error),
    /// The file is not valid YAML for the strict schema; the message names
    /// the parse failure, never file contents.
    Parse(String),
    /// The document parsed but violates the schema or the host layer.
    Invalid(Vec<Violation>),
}

/// One validated machine of a project document.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct MachineSpec {
    pub name: String,
    pub mode: Option<String>,
    pub driver: Option<String>,
    pub profile: Option<String>,
    pub image: Option<String>,
    pub image_digest: Option<String>,
    pub cpu: Option<u32>,
    pub memory_mib: Option<u32>,
    pub disk_gb: Option<u32>,
    pub readiness: Option<String>,
    /// Per-machine policy: `Some(None)` is an explicitly empty set,
    /// `None` is absence; each present rule is `allow` or `deny`.
    // Tri-state schema contract: outer None is absence, Some(None) is an
    // explicitly empty set. Reshaping it would change the decoded document.
    #[allow(clippy::option_option)]
    pub policy_network: Option<Option<String>>,
    #[allow(clippy::option_option)]
    pub policy_transfer: Option<Option<String>>,
    #[allow(clippy::option_option)]
    pub policy_exec: Option<Option<String>>,
    #[allow(clippy::option_option)]
    pub policy_tty: Option<Option<String>>,
    pub ttl: Option<String>,
    /// Guest this machine expects; `None` selects the profile's default.
    pub target: Option<TargetSpec>,
    /// Machines of this project that must be Ready before this one starts.
    pub depends_on: Vec<String>,
    /// Services this machine's owner registers for incoming routes. A guest
    /// address or a machine name alone never identifies a route endpoint.
    pub services: Vec<ServiceSpec>,
}

/// An explicit guest target.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct TargetSpec {
    pub os: String,
    pub arch: String,
}

/// A service the destination owner registers for routes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct ServiceSpec {
    pub name: String,
    pub port: u16,
    pub protocol: String,
}

/// One explicit, directional grant: `from` may reach exactly `service` on
/// `to`. The reverse direction is a separate route.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct RouteSpec {
    pub from: String,
    pub to: String,
    pub service: String,
}

/// A validated project document (v1alpha1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct ProjectDocument {
    pub machines: Vec<MachineSpec>,
    pub routes: Vec<RouteSpec>,
}

/// The parsed-but-not-yet-validated document shape. Field types mirror
/// the schema exactly; unknown keys are refused at decode time with the
/// field name and location, never silently dropped.
#[derive(Debug, PartialEq)]
pub(super) struct ProjectDocumentRaw {
    pub(super) api_version: String,
    pub(super) kind: String,
    pub(super) machines: Vec<MachineRaw>,
    pub(super) routes: Vec<RouteRaw>,
}

#[derive(Debug, PartialEq)]
pub(super) struct MachineRaw {
    pub(super) name: String,
    pub(super) mode: Option<String>,
    pub(super) driver: Option<String>,
    pub(super) profile: Option<String>,
    pub(super) image: Option<String>,
    pub(super) image_digest: Option<String>,
    pub(super) resources: Option<ResourcesRaw>,
    pub(super) readiness: Option<String>,
    pub(super) policy: Option<MachinePolicyRaw>,
    pub(super) ttl: Option<String>,
    pub(super) target: Option<TargetRaw>,
    pub(super) depends_on: Vec<String>,
    pub(super) services: Vec<ServiceRaw>,
}

/// The guest a machine runs. `None` means the profile's single default.
#[derive(Debug, PartialEq)]
pub(super) struct TargetRaw {
    pub(super) os: String,
    pub(super) arch: String,
}

/// One service the destination owner registers for routes; an address or a
/// guest name never identifies a route endpoint on its own.
#[derive(Debug, PartialEq)]
pub(super) struct ServiceRaw {
    pub(super) name: String,
    pub(super) port: i64,
    pub(super) protocol: String,
}

/// One explicit, directional grant: `from` may reach exactly `service` on
/// `to`. The reverse direction is a separate route.
#[derive(Debug, PartialEq)]
pub(super) struct RouteRaw {
    pub(super) from: String,
    pub(super) to: String,
    pub(super) service: String,
}

#[derive(Debug, PartialEq)]
pub(super) struct ResourcesRaw {
    pub(super) cpu: Option<u32>,
    pub(super) memory_mib: Option<u32>,
    pub(super) disk_gb: Option<u32>,
}

#[derive(Debug, PartialEq)]
pub(super) struct MachinePolicyRaw {
    pub(super) network: Option<PolicyRuleRaw>,
    pub(super) transfer: Option<PolicyRuleRaw>,
    pub(super) exec: Option<PolicyRuleRaw>,
    pub(super) tty: Option<PolicyRuleRaw>,
    pub(super) null_rules: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub(super) struct PolicyRuleRaw {
    /// `allow` or `deny`. An explicit deny wins everywhere; an absent rule
    /// inherits, which is distinct from an explicitly empty set (review
    /// §15: absence and an explicit empty set are different facts).
    pub(super) mode: String,
}
