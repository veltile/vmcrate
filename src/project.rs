//! `apiVersion: bewray.dev/v1alpha1`, `kind: Project` — the versioned,
//! strict project document (ADR-0012). The pipeline is read-only:
//! parse → normalize → validate. Validation never mutates state, reads no
//! secrets, and launches no provider (review §15); every diagnostic names
//! its field path, machine-readable code, and the policy layer that
//! produced it — without secrets, bearer tokens, or data-bearing
//! arguments in any output format.

use std::path::Path;
use yaml_rust2::Yaml;

/// The only accepted apiVersion; additive minor versions arrive as new
/// constants, never as relaxed parsing.
pub const API_VERSION: &str = "bewray.dev/v1alpha1";

/// The policy layer that produced a violation (review §15 layering):
/// immutable host denials → profile ceilings → narrowing project rules →
/// narrowing per-VM/launch overrides. A lower layer may only narrow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Profile/Machine/Invocation arm the guarded apply path (PR 11)
pub enum PolicyLayer {
    Host,
    Profile,
    Project,
    Machine,
    Invocation,
}

impl PolicyLayer {
    /// The stable machine-readable spelling used in JSON diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyLayer::Host => "host",
            PolicyLayer::Profile => "profile",
            PolicyLayer::Project => "project",
            PolicyLayer::Machine => "machine",
            PolicyLayer::Invocation => "invocation",
        }
    }
}

/// One validation finding: the field path, the machine-readable code, and
/// the layer that produced it. Never carries secret values, tokens, or
/// data-bearing arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub field_path: String,
    pub code: &'static str,
    pub layer: PolicyLayer,
}

impl Violation {
    fn new(field_path: impl Into<String>, code: &'static str, layer: PolicyLayer) -> Self {
        Self {
            field_path: field_path.into(),
            code,
            layer,
        }
    }
}

/// Why a project document could not be loaded.
#[derive(Debug)]
pub enum LoadError {
    /// The file could not be read.
    Io(std::io::Error),
    /// The file is not valid JSON for the strict schema; the message names
    /// the parse failure (serde paths), never file contents.
    Parse(String),
    /// The document parsed but violates the schema or the host layer.
    Invalid(Vec<Violation>),
}

/// The parsed-but-not-yet-validated document shape. Field types mirror
/// the schema exactly; unknown keys are refused at decode time with the
/// field name and location, never silently dropped.
#[derive(Debug, PartialEq)]
pub(crate) struct ProjectDocumentRaw {
    api_version: String,
    kind: String,
    machines: Vec<MachineRaw>,
}

#[derive(Debug, PartialEq)]
struct MachineRaw {
    name: String,
    mode: Option<String>,
    driver: Option<String>,
    profile: Option<String>,
    image: Option<String>,
    image_digest: Option<String>,
    resources: Option<ResourcesRaw>,
    readiness: Option<String>,
    policy: Option<MachinePolicyRaw>,
    ttl: Option<String>,
}

#[derive(Debug, PartialEq)]
struct ResourcesRaw {
    cpu: Option<u32>,
    memory_mib: Option<u32>,
    disk_gb: Option<u32>,
}

#[derive(Debug, PartialEq)]
struct MachinePolicyRaw {
    network: Option<PolicyRuleRaw>,
    transfer: Option<PolicyRuleRaw>,
    exec: Option<PolicyRuleRaw>,
    tty: Option<PolicyRuleRaw>,
    null_rules: Vec<String>,
}

#[derive(Debug, PartialEq)]
struct PolicyRuleRaw {
    /// `allow` or `deny`. An explicit deny wins everywhere; an absent rule
    /// inherits, which is distinct from an explicitly empty set (review
    /// §15: absence and an explicit empty set are different facts).
    mode: String,
}

// --- strict decode: YAML → raw, refusing unknown keys and wrong types ---

fn decode_document(root: &Yaml) -> Result<ProjectDocumentRaw, LoadError> {
    const ALLOWED: &[&str] = &["apiVersion", "kind", "machines"];
    let hash = root
        .as_hash()
        .ok_or_else(|| LoadError::Parse("the document must be a mapping".into()))?;
    let mut api_version = None;
    let mut kind = None;
    let mut machines = Vec::new();
    for (key, value) in hash {
        let Some(name) = key.as_str() else {
            return Err(LoadError::Parse("document keys must be strings".into()));
        };
        if !ALLOWED.contains(&name) {
            return Err(LoadError::Parse(format!(
                "unknown field '{name}' at the document root"
            )));
        }
        match name {
            "apiVersion" => api_version = Some(scalar_string(value, "apiVersion")?),
            "kind" => kind = Some(scalar_string(value, "kind")?),
            "machines" => machines = decode_machines(value)?,
            _ => unreachable!("allowed-key list checked above"),
        }
    }
    Ok(ProjectDocumentRaw {
        api_version: api_version
            .ok_or_else(|| LoadError::Parse("missing field 'apiVersion'".into()))?,
        kind: kind.ok_or_else(|| LoadError::Parse("missing field 'kind'".into()))?,
        machines,
    })
}

fn decode_machines(value: &Yaml) -> Result<Vec<MachineRaw>, LoadError> {
    const ALLOWED: &[&str] = &[
        "name",
        "mode",
        "driver",
        "profile",
        "image",
        "imageDigest",
        "resources",
        "readiness",
        "policy",
        "ttl",
    ];
    let items = value
        .as_vec()
        .ok_or_else(|| LoadError::Parse("'machines' must be a list".into()))?;
    let mut machines = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let hash = item
            .as_hash()
            .ok_or_else(|| LoadError::Parse(format!("machines[{index}] must be a mapping")))?;
        let mut machine = MachineRaw {
            name: String::new(),
            mode: None,
            driver: None,
            profile: None,
            image: None,
            image_digest: None,
            resources: None,
            readiness: None,
            policy: None,
            ttl: None,
        };
        for (key, value) in hash {
            let Some(name) = key.as_str() else {
                return Err(LoadError::Parse(format!(
                    "machines[{index}] keys must be strings"
                )));
            };
            if !ALLOWED.contains(&name) {
                return Err(LoadError::Parse(format!(
                    "unknown field '{name}' at machines[{index}]"
                )));
            }
            let field = format!("machines[{index}].{name}");
            match name {
                "name" => machine.name = scalar_string(value, &field)?,
                "mode" | "driver" | "profile" | "image" | "imageDigest" | "readiness" | "ttl" => {
                    let parsed = optional_string(value, &field)?;
                    match name {
                        "mode" => machine.mode = parsed,
                        "driver" => machine.driver = parsed,
                        "profile" => machine.profile = parsed,
                        "image" => machine.image = parsed,
                        "imageDigest" => machine.image_digest = parsed,
                        "readiness" => machine.readiness = parsed,
                        "ttl" => machine.ttl = parsed,
                        _ => unreachable!("matched above"),
                    }
                }
                "resources" => {
                    machine.resources = if value.is_null() {
                        None
                    } else {
                        Some(decode_resources(value, index)?)
                    };
                }
                "policy" => {
                    machine.policy = if value.is_null() {
                        None
                    } else {
                        Some(decode_policy(value, index)?)
                    };
                }
                _ => unreachable!("allowed-key list checked above"),
            }
        }
        machines.push(machine);
    }
    Ok(machines)
}

fn decode_resources(value: &Yaml, index: usize) -> Result<ResourcesRaw, LoadError> {
    const ALLOWED: &[&str] = &["cpu", "memory_mib", "disk_gb"];
    let hash = value.as_hash().ok_or_else(|| {
        LoadError::Parse(format!("machines[{index}].resources must be a mapping"))
    })?;
    let mut resources = ResourcesRaw {
        cpu: None,
        memory_mib: None,
        disk_gb: None,
    };
    for (key, value) in hash {
        let Some(name) = key.as_str() else {
            return Err(LoadError::Parse(format!(
                "machines[{index}].resources keys must be strings"
            )));
        };
        if !ALLOWED.contains(&name) {
            return Err(LoadError::Parse(format!(
                "unknown field '{name}' at machines[{index}].resources"
            )));
        }
        let field = format!("machines[{index}].resources.{name}");
        let parsed = optional_u32(value, &field)?;
        match name {
            "cpu" => resources.cpu = parsed,
            "memory_mib" => resources.memory_mib = parsed,
            "disk_gb" => resources.disk_gb = parsed,
            _ => unreachable!("allowed-key list checked above"),
        }
    }
    Ok(resources)
}

fn decode_policy(value: &Yaml, index: usize) -> Result<MachinePolicyRaw, LoadError> {
    const ALLOWED: &[&str] = &["network", "transfer", "exec", "tty"];
    let hash = value
        .as_hash()
        .ok_or_else(|| LoadError::Parse(format!("machines[{index}].policy must be a mapping")))?;
    let mut policy = MachinePolicyRaw {
        network: None,
        transfer: None,
        exec: None,
        tty: None,
        null_rules: Vec::new(),
    };
    for (key, value) in hash {
        let Some(name) = key.as_str() else {
            return Err(LoadError::Parse(format!(
                "machines[{index}].policy keys must be strings"
            )));
        };
        if !ALLOWED.contains(&name) {
            return Err(LoadError::Parse(format!(
                "unknown field '{name}' at machines[{index}].policy"
            )));
        }
        if value.is_null() {
            policy.null_rules.push(name.to_owned());
            continue;
        }
        let rule_hash = value.as_hash().ok_or_else(|| {
            LoadError::Parse(format!("machines[{index}].policy.{name} must be a mapping"))
        })?;
        for (rule_key, rule_value) in rule_hash {
            let Some(rule_name) = rule_key.as_str() else {
                return Err(LoadError::Parse(format!(
                    "machines[{index}].policy.{name} keys must be strings"
                )));
            };
            if rule_name != "mode" {
                return Err(LoadError::Parse(format!(
                    "unknown field '{rule_name}' at machines[{index}].policy.{name}"
                )));
            }
            let mode = scalar_string(rule_value, &format!("machines[{index}].policy.{name}.mode"))?;
            let rule = PolicyRuleRaw { mode };
            match name {
                "network" => policy.network = Some(rule),
                "transfer" => policy.transfer = Some(rule),
                "exec" => policy.exec = Some(rule),
                "tty" => policy.tty = Some(rule),
                _ => unreachable!("allowed-key list checked above"),
            }
        }
    }
    Ok(policy)
}

fn scalar_string(value: &Yaml, field: &str) -> Result<String, LoadError> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| LoadError::Parse(format!("{field} must be a string")))
}

fn optional_string(value: &Yaml, field: &str) -> Result<Option<String>, LoadError> {
    if value.is_null() {
        // An explicit null reads as absence in v1alpha1 (documented).
        return Ok(None);
    }
    scalar_string(value, field).map(Some)
}

fn optional_u32(value: &Yaml, field: &str) -> Result<Option<u32>, LoadError> {
    if value.is_null() {
        return Ok(None);
    }
    let parsed = value
        .as_i64()
        .ok_or_else(|| LoadError::Parse(format!("{field} must be a non-negative integer")))?;
    u32::try_from(parsed)
        .map(Some)
        .map_err(|_| LoadError::Parse(format!("{field} must fit in u32")))
}

/// One validated machine of a project document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineSpec {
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
    pub policy_network: Option<Option<String>>,
    pub policy_transfer: Option<Option<String>>,
    pub policy_exec: Option<Option<String>>,
    pub policy_tty: Option<Option<String>>,
    pub ttl: Option<String>,
}

/// A validated project document (v1alpha1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectDocument {
    pub machines: Vec<MachineSpec>,
}

/// Load, normalize, and validate a project document. Read-only by
/// contract: this touches one file and nothing else.
pub fn load(path: &Path) -> Result<ProjectDocument, LoadError> {
    let text = std::fs::read_to_string(path).map_err(LoadError::Io)?;
    let mut docs = yaml_rust2::YamlLoader::load_from_str(&text)
        .map_err(|error| LoadError::Parse(error.to_string()))?;
    if docs.is_empty() {
        return Err(LoadError::Parse("the document is empty".into()));
    }
    if docs.len() != 1 {
        return Err(LoadError::Parse(format!(
            "expected a single YAML document, got {}",
            docs.len()
        )));
    }
    let root = docs.remove(0);
    let raw = decode_document(&root)?;
    validate(raw)
}

/// Validate an already-parsed raw document (also the unit-test seam).
pub(crate) fn validate(raw: ProjectDocumentRaw) -> Result<ProjectDocument, LoadError> {
    let mut violations = Vec::new();
    if raw.api_version != API_VERSION {
        violations.push(Violation::new(
            "apiVersion",
            "unsupported_api_version",
            PolicyLayer::Project,
        ));
    }
    if raw.kind != "Project" {
        violations.push(Violation::new(
            "kind",
            "unsupported_kind",
            PolicyLayer::Project,
        ));
    }
    if raw.machines.is_empty() {
        violations.push(Violation::new(
            "machines",
            "empty_project",
            PolicyLayer::Project,
        ));
    }
    let mut seen: Vec<&str> = Vec::new();
    for (index, machine) in raw.machines.iter().enumerate() {
        let prefix = format!("machines[{index}]");
        if crate::security::check_vm_name(&machine.name).is_err() {
            violations.push(Violation::new(
                format!("{prefix}.name"),
                "invalid_machine_name",
                PolicyLayer::Project,
            ));
        } else if [
            "images",
            "locks",
            "logs",
            "receipts",
            "reservations",
            "terminals",
        ]
        .iter()
        .any(|reserved| machine.name.eq_ignore_ascii_case(reserved))
        {
            // These are runtime-owned directories. Reject their case aliases
            // even on a case-sensitive host so the manifest is portable.
            violations.push(Violation::new(
                format!("{prefix}.name"),
                "reserved_machine_name",
                PolicyLayer::Host,
            ));
        }
        if seen.contains(&machine.name.as_str()) {
            violations.push(Violation::new(
                format!("{prefix}.name"),
                "duplicate_machine_name",
                PolicyLayer::Project,
            ));
        }
        seen.push(&machine.name);
        if let Some(mode) = &machine.mode
            && mode != "full"
            && mode != "micro"
        {
            violations.push(Violation::new(
                format!("{prefix}.mode"),
                "unknown_mode",
                PolicyLayer::Project,
            ));
        }
        if let Some(driver) = &machine.driver {
            // Known-but-unavailable drivers are HOST facts, not typos: the
            // spelling parses, this host does not provide the runtime.
            let known = crate::backends::BackendKind::parse(driver);
            if crate::backends::BackendKind::removed_backend_error(driver).is_some() {
                violations.push(Violation::new(
                    format!("{prefix}.driver"),
                    "driver_removed",
                    PolicyLayer::Host,
                ));
            } else if known == Some(crate::backends::BackendKind::Avf)
                || known == Some(crate::backends::BackendKind::Qemu)
            {
                violations.push(Violation::new(
                    format!("{prefix}.driver"),
                    "driver_reserved",
                    PolicyLayer::Host,
                ));
            } else if known.is_none() {
                violations.push(Violation::new(
                    format!("{prefix}.driver"),
                    "unknown_driver",
                    PolicyLayer::Project,
                ));
            }
        }
        if let Some(digest) = &machine.image_digest {
            let valid = digest
                .strip_prefix("sha256:")
                .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
            if !valid {
                violations.push(Violation::new(
                    format!("{prefix}.imageDigest"),
                    "malformed_image_digest",
                    PolicyLayer::Project,
                ));
            }
        }
        if let Some(resources) = &machine.resources {
            for (field, value) in [
                ("cpu", resources.cpu),
                ("memory_mib", resources.memory_mib),
                ("disk_gb", resources.disk_gb),
            ] {
                if value == Some(0) {
                    violations.push(Violation::new(
                        format!("{prefix}.resources.{field}"),
                        "invalid_resource_value",
                        PolicyLayer::Project,
                    ));
                }
            }
        }
        if let Some(readiness) = &machine.readiness
            && !matches!(
                readiness.as_str(),
                "ssh" | "agent" | "process" | "healthcheck"
            )
        {
            violations.push(Violation::new(
                format!("{prefix}.readiness"),
                "unknown_readiness",
                PolicyLayer::Project,
            ));
        }
        if let Some(policy) = &machine.policy {
            for field in &policy.null_rules {
                violations.push(Violation::new(
                    format!("{prefix}.policy.{field}"),
                    "explicit_null_not_allowed",
                    PolicyLayer::Project,
                ));
            }
            for (field, rule) in [
                ("network", &policy.network),
                ("transfer", &policy.transfer),
                ("exec", &policy.exec),
                ("tty", &policy.tty),
            ] {
                if let Some(rule) = rule
                    && rule.mode != "allow"
                    && rule.mode != "deny"
                {
                    violations.push(Violation::new(
                        format!("{prefix}.policy.{field}.mode"),
                        "unknown_policy_mode",
                        PolicyLayer::Project,
                    ));
                }
            }
        }
        if let Some(ttl) = &machine.ttl
            && parse_ttl(ttl).is_none()
        {
            violations.push(Violation::new(
                format!("{prefix}.ttl"),
                "malformed_ttl",
                PolicyLayer::Project,
            ));
        }
    }
    if !violations.is_empty() {
        return Err(LoadError::Invalid(violations));
    }
    Ok(ProjectDocument {
        machines: raw
            .machines
            .into_iter()
            .map(|machine| {
                let resources = machine.resources;
                let policy = machine.policy;
                MachineSpec {
                    name: machine.name,
                    mode: machine.mode,
                    driver: machine.driver,
                    profile: machine.profile,
                    image: machine.image,
                    image_digest: machine.image_digest,
                    cpu: resources.as_ref().and_then(|r| r.cpu),
                    memory_mib: resources.as_ref().and_then(|r| r.memory_mib),
                    disk_gb: resources.as_ref().and_then(|r| r.disk_gb),
                    readiness: machine.readiness,
                    policy_network: policy
                        .as_ref()
                        .and_then(|p| p.network.as_ref().map(|r| Some(r.mode.clone()))),
                    policy_transfer: policy
                        .as_ref()
                        .and_then(|p| p.transfer.as_ref().map(|r| Some(r.mode.clone()))),
                    policy_exec: policy
                        .as_ref()
                        .and_then(|p| p.exec.as_ref().map(|r| Some(r.mode.clone()))),
                    policy_tty: policy
                        .as_ref()
                        .and_then(|p| p.tty.as_ref().map(|r| Some(r.mode.clone()))),
                    ttl: machine.ttl,
                }
            })
            .collect(),
    })
}

/// Parse a positive duration (`300s`, `30m`, `2h`). Seconds, minutes, and
/// hours only: the schema stays small and unambiguous.
fn parse_ttl(raw: &str) -> Option<u64> {
    // Manual digit-prefix split: std's split_once with a closure pattern
    // matched the string end instead of the first unit character.
    let digits_end = raw.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits_end == 0 || digits_end == raw.len() {
        return None;
    }
    let (digits, unit) = raw.split_at(digits_end);
    let value: u64 = digits.parse().ok()?;
    if value == 0 {
        return None;
    }
    match unit {
        "s" => Some(value),
        "m" => value.checked_mul(60),
        "h" => value.checked_mul(3600),
        _ => None,
    }
}

/// The narrowing rule for one scalar (review §15): a lower layer may only
/// lower a value; raising above an upper-layer ceiling is a violation and
/// the ceiling wins. This is the property the apply path must reuse — a
/// lower layer never widens a higher one.
#[allow(dead_code)] // consumed by the guarded apply path (PR 11)
pub fn narrow_scalar(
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

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(yaml: &str) -> Result<ProjectDocument, LoadError> {
        let mut docs = yaml_rust2::YamlLoader::load_from_str(yaml)
            .map_err(|error| LoadError::Parse(error.to_string()))?;
        let root = docs.pop().expect("a non-empty yaml document");
        validate(decode_document(&root)?)
    }

    /// The golden shape: every documented field parses; unknown fields are
    /// refused by the strict schema before validation runs.
    #[test]
    fn golden_document_parses_with_every_documented_field() {
        let parsed = doc(r#"
apiVersion: bewray.dev/v1alpha1
kind: Project
machines:
  - name: builder
    mode: micro
    driver: micro
    profile: profiles/ci-ephemeral
    image: /images/micro
    imageDigest: sha256:04cbad81b6c9f7b5608c8aeecddff57a3a836601169405847dc90f9aa03d6e3f
    resources:
      cpu: 2
      memory_mib: 512
      disk_gb: 4
    readiness: agent
    policy:
      network: { mode: deny }
      exec: { mode: allow }
    ttl: 30m
"#)
        .unwrap();
        assert_eq!(parsed.machines.len(), 1);
        let machine = &parsed.machines[0];
        assert_eq!(machine.name, "builder");
        assert_eq!(machine.mode.as_deref(), Some("micro"));
        assert_eq!(
            machine.image_digest.as_deref(),
            Some("sha256:04cbad81b6c9f7b5608c8aeecddff57a3a836601169405847dc90f9aa03d6e3f")
        );
        assert_eq!(machine.cpu, Some(2));
        assert_eq!(machine.policy_network, Some(Some("deny".into())));
        assert_eq!(machine.policy_exec, Some(Some("allow".into())));
        // Absence stays absence for untouched rules.
        assert_eq!(machine.policy_tty, None);
        assert_eq!(machine.ttl.as_deref(), Some("30m"));
    }

    #[test]
    fn unknown_fields_and_wrong_headers_are_refused() {
        // Unknown field: the strict decoder refuses the whole document and
        // names the field and its location.
        let LoadError::Parse(message) = doc(
            "apiVersion: bewray.dev/v1alpha1\nkind: Project\nmachines:\n  - name: a\n    nickname: a\n",
        )
        .expect_err("unknown fields must fail") else {
            panic!("expected Parse");
        };
        assert!(message.contains("unknown field 'nickname'"), "{message}");
        assert!(message.contains("machines[0]"), "{message}");
        // Wrong apiVersion: a Project-layer violation with the field path.
        let LoadError::Invalid(violations) =
            doc("apiVersion: bewray.dev/v1beta9\nkind: Project\nmachines:\n  - name: a\n")
                .expect_err("unsupported apiVersion must fail")
        else {
            panic!("expected Invalid");
        };
        assert!(
            violations
                .iter()
                .any(|v| v.code == "unsupported_api_version")
        );
        // Wrong kind.
        assert!(doc("apiVersion: bewray.dev/v1alpha1\nkind: Cluster\nmachines: []\n").is_err());
    }

    #[test]
    fn document_level_violations_name_field_paths_and_codes() {
        let LoadError::Invalid(violations) = doc(r#"
apiVersion: bewray.dev/v1alpha1
kind: Project
machines:
  - name: a
    driver: avf
    readiness: telepathy
    imageDigest: sha256:short
    ttl: 90x
    resources:
      cpu: 0
  - name: a
"#)
        .expect_err("the document must fail") else {
            panic!("expected Invalid");
        };
        let codes: Vec<_> = violations.iter().map(|v| (v.code, v.layer)).collect();
        // A reserved driver is a HOST fact; the rest are Project facts.
        assert!(codes.contains(&("driver_reserved", PolicyLayer::Host)));
        assert!(codes.contains(&("unknown_readiness", PolicyLayer::Project)));
        assert!(codes.contains(&("malformed_image_digest", PolicyLayer::Project)));
        assert!(codes.contains(&("malformed_ttl", PolicyLayer::Project)));
        assert!(codes.contains(&("invalid_resource_value", PolicyLayer::Project)));
        assert!(codes.contains(&("duplicate_machine_name", PolicyLayer::Project)));
        // Field paths are machine-indexed for exact diagnostics.
        assert!(
            violations
                .iter()
                .any(|v| v.field_path == "machines[0].driver" && v.layer == PolicyLayer::Host)
        );
    }

    /// The vNext property (review §15): a lower layer never widens a
    /// higher one — raising above a ceiling yields the ceiling plus a
    /// violation, and absence on either side composes.
    #[test]
    fn narrowing_never_widens_the_upper_layer() {
        let (value, violations) = narrow_scalar(
            Some(4),
            Some(8),
            "machines[0].resources.cpu",
            PolicyLayer::Machine,
        );
        assert_eq!(value, Some(4), "the ceiling wins");
        assert_eq!(
            violations,
            vec![Violation {
                field_path: "machines[0].resources.cpu".into(),
                code: "exceeds_upper_layer_limit",
                layer: PolicyLayer::Machine,
            }]
        );
        // Narrowing below the ceiling is accepted.
        let (value, violations) = narrow_scalar(Some(4), Some(2), "cpu", PolicyLayer::Machine);
        assert_eq!(value, Some(2));
        assert!(violations.is_empty());
        // Absence composes on either side.
        assert_eq!(
            narrow_scalar(None, Some(2), "cpu", PolicyLayer::Machine).0,
            Some(2)
        );
        assert_eq!(
            narrow_scalar(Some(2), None, "cpu", PolicyLayer::Machine).0,
            Some(2)
        );
        assert_eq!(
            narrow_scalar(None, None, "cpu", PolicyLayer::Machine).0,
            None
        );
    }
}
