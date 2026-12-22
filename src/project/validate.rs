//! Validate and normalize parsed manifests in stable diagnostic order.

use super::API_VERSION;
use super::LoadError;
use super::PolicyLayer;
use super::ProjectDocument;
use super::Violation;
use super::normalize::normalize;
use super::schema::MachineRaw;
use super::schema::ProjectDocumentRaw;
use super::schema::RouteRaw;
use super::topology::validate_dependencies;

/// Validate an already-parsed raw document (also the unit-test seam).
pub(super) fn validate(raw: ProjectDocumentRaw) -> Result<ProjectDocument, LoadError> {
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
        validate_identity(machine, &prefix, &mut seen, &mut violations);
        validate_settings(machine, &prefix, &mut violations);
        validate_target_and_edges(machine, &prefix, &mut violations);
    }
    validate_dependencies(&raw.machines, &mut violations);
    validate_routes(&raw.machines, &raw.routes, &mut violations);
    if !violations.is_empty() {
        return Err(LoadError::Invalid(violations));
    }
    Ok(normalize(raw))
}

fn validate_identity<'a>(
    machine: &'a MachineRaw,
    prefix: &str,
    seen: &mut Vec<&'a str>,
    violations: &mut Vec<Violation>,
) {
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
    validate_driver(machine, prefix, violations);
}

fn validate_settings(machine: &MachineRaw, prefix: &str, violations: &mut Vec<Violation>) {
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
    validate_policy(machine, prefix, violations);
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

fn validate_target_and_edges(machine: &MachineRaw, prefix: &str, violations: &mut Vec<Violation>) {
    if let Some(target) = &machine.target {
        // The schema only knows the vocabulary. A well-formed target that
        // is not a claimed profile on this host is refused later, typed
        // `unsupported` (exit 3); a target the format does not define is
        // an invalid spec here.
        if !matches!(target.os.as_str(), "linux" | "macos" | "windows") {
            violations.push(Violation::new(
                format!("{prefix}.target.os"),
                "unknown_target_os",
                PolicyLayer::Project,
            ));
        }
        if !matches!(target.arch.as_str(), "arm64" | "x86_64") {
            violations.push(Violation::new(
                format!("{prefix}.target.arch"),
                "unknown_target_arch",
                PolicyLayer::Project,
            ));
        }
    }
    let mut seen_dependencies: Vec<&str> = Vec::new();
    for dependency in &machine.depends_on {
        if crate::security::check_vm_name(dependency).is_err() {
            violations.push(Violation::new(
                format!("{prefix}.dependsOn"),
                "invalid_dependency_name",
                PolicyLayer::Project,
            ));
        } else if seen_dependencies.contains(&dependency.as_str()) {
            violations.push(Violation::new(
                format!("{prefix}.dependsOn"),
                "duplicate_dependency",
                PolicyLayer::Project,
            ));
        } else if dependency == &machine.name {
            violations.push(Violation::new(
                format!("{prefix}.dependsOn"),
                "self_dependency",
                PolicyLayer::Project,
            ));
        }
        seen_dependencies.push(dependency);
    }
    validate_services(machine, prefix, violations);
}

fn validate_routes(machines: &[MachineRaw], routes: &[RouteRaw], violations: &mut Vec<Violation>) {
    let mut seen_routes: Vec<(&str, &str, &str)> = Vec::new();
    for (index, route) in routes.iter().enumerate() {
        let field = format!("routes[{index}]");
        if route.from == route.to {
            violations.push(Violation::new(
                field.clone(),
                "route_not_directional",
                PolicyLayer::Project,
            ));
        }
        for (side, endpoint) in [("from", &route.from), ("to", &route.to)] {
            if crate::security::check_vm_name(endpoint).is_err() {
                violations.push(Violation::new(
                    format!("{field}.{side}"),
                    "invalid_route_endpoint",
                    PolicyLayer::Project,
                ));
            } else if !machines.iter().any(|machine| &machine.name == endpoint) {
                violations.push(Violation::new(
                    format!("{field}.{side}"),
                    "unknown_route_machine",
                    PolicyLayer::Project,
                ));
            }
        }
        let registered = machines
            .iter()
            .find(|machine| machine.name == route.to)
            .is_some_and(|destination| {
                destination
                    .services
                    .iter()
                    .any(|service| service.name == route.service)
            });
        if !registered {
            violations.push(Violation::new(
                format!("{field}.service"),
                "unknown_route_service",
                PolicyLayer::Project,
            ));
        }
        let key = (
            route.from.as_str(),
            route.to.as_str(),
            route.service.as_str(),
        );
        if seen_routes.contains(&key) {
            violations.push(Violation::new(
                field,
                "duplicate_route",
                PolicyLayer::Project,
            ));
        }
        seen_routes.push(key);
    }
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

fn validate_driver(machine: &MachineRaw, prefix: &str, violations: &mut Vec<Violation>) {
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
        } else if known.is_none() && driver != "utm" {
            violations.push(Violation::new(
                format!("{prefix}.driver"),
                "unknown_driver",
                PolicyLayer::Project,
            ));
        }
    }
}

fn validate_policy(machine: &MachineRaw, prefix: &str, violations: &mut Vec<Violation>) {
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
}

fn validate_services(machine: &MachineRaw, prefix: &str, violations: &mut Vec<Violation>) {
    let mut seen_services: Vec<&str> = Vec::new();
    for service in &machine.services {
        let field = format!("{prefix}.services");
        let name = &service.name;
        let name_valid = !name.is_empty()
            && name.len() <= 32
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && name
                .bytes()
                .last()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !name_valid {
            violations.push(Violation::new(
                format!("{field}.name"),
                "invalid_service_name",
                PolicyLayer::Project,
            ));
        } else if seen_services.contains(&name.as_str()) {
            violations.push(Violation::new(
                format!("{field}.name"),
                "duplicate_service",
                PolicyLayer::Project,
            ));
        }
        seen_services.push(name);
        if !(1..=65_535).contains(&service.port) {
            violations.push(Violation::new(
                format!("{field}.port"),
                "invalid_service_port",
                PolicyLayer::Project,
            ));
        }
        if service.protocol != "tcp" {
            violations.push(Violation::new(
                format!("{field}.protocol"),
                "unsupported_service_protocol",
                PolicyLayer::Host,
            ));
        }
    }
}
