use super::LoadError;
use super::MachineSpec;
use super::PolicyLayer;
use super::ProjectDocument;
use super::Violation;
use super::decode::decode_document;
use super::load_str;
use super::policy::narrow_scalar;
use super::start_order;
use super::topology::has_dependency_cycle;

fn doc(yaml: &str) -> Result<ProjectDocument, LoadError> {
    load_str(yaml)
}

/// The golden shape: every documented field parses; unknown fields are
/// refused by the strict schema before validation runs.
#[test]
fn golden_document_parses_with_every_documented_field() {
    let parsed = doc(r#"
apiVersion: veltile.dev/v1alpha1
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
fn optional_machine_mappings_accept_null_but_not_scalars() {
    const PREFIX: &str =
        "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: a\n";
    for field in ["resources", "policy", "target"] {
        assert!(
            doc(&format!("{PREFIX}    {field}: null\n")).is_ok(),
            "{field}"
        );
        let result = doc(&format!("{PREFIX}    {field}: 12\n"));
        let expected = format!("machines[0].{field} must be a mapping");
        assert!(matches!(result, Err(LoadError::Parse(message)) if message == expected));
    }
}

#[test]
fn service_port_parse_error_identifies_the_exact_entry() {
    let result = doc(r#"
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: a
    services:
      - { name: http, port: 80, protocol: tcp }
      - { name: other, port: "443", protocol: tcp }
"#);
    assert!(matches!(result, Err(LoadError::Parse(message))
        if message == "machines[0].services[1].port must be an integer"));
}

#[test]
fn unknown_fields_and_wrong_headers_are_refused() {
    // Unknown field: the strict decoder refuses the whole document and
    // names the field and its location.
    let LoadError::Parse(message) = doc(
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: a\n    nickname: a\n",
        )
        .expect_err("unknown fields must fail") else {
            panic!("expected Parse");
        };
    assert!(message.contains("unknown field 'nickname'"), "{message}");
    assert!(message.contains("machines[0]"), "{message}");
    // Wrong apiVersion: a Project-layer violation with the field path.
    let LoadError::Invalid(violations) =
        doc("apiVersion: veltile.dev/v1beta9\nkind: Project\nmachines:\n  - name: a\n")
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
    assert!(doc("apiVersion: veltile.dev/v1alpha1\nkind: Cluster\nmachines: []\n").is_err());
}

#[test]
fn document_level_violations_name_field_paths_and_codes() {
    let LoadError::Invalid(violations) = doc(r#"
apiVersion: veltile.dev/v1alpha1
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

fn codes_of(yaml: &str) -> Vec<(&'static str, String)> {
    let LoadError::Invalid(violations) = doc(yaml).expect_err("must fail") else {
        panic!("expected Invalid");
    };
    let mut codes: Vec<_> = violations
        .into_iter()
        .map(|v| (v.code, v.field_path))
        .collect();
    codes.sort();
    codes
}

#[test]
fn target_dependencies_services_and_routes_parse_and_roundtrip() {
    let parsed = doc(
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  \
             - name: cache\n  \
             - name: api\n    dependsOn: [db, cache]\n    target: { os: linux, arch: arm64 }\n  \
             - name: db\n    services: [{ name: http, port: 8080, protocol: tcp }]\nroutes:\n  - { from: api, to: db, service: http }\n",
        )
        .unwrap();
    assert_eq!(parsed.machines[1].depends_on, ["db", "cache"]);
    assert_eq!(
        parsed.machines[1].target.as_ref().map(|t| t.arch.as_str()),
        Some("arm64")
    );
    assert_eq!(parsed.machines[2].services[0].port, 8080);
    assert_eq!(parsed.routes.len(), 1);
    assert_eq!(parsed.routes[0].service, "http");
    // `api` follows both dependencies; the independent ones keep name order.
    assert_eq!(start_order(&parsed.machines), Some(vec![0, 2, 1]));
}

#[test]
fn dependency_faults_name_the_field_and_code() {
    let codes = codes_of(
        "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  \
             - name: a\n    dependsOn: [a, a, ghost, bad/name]\n  \
             - name: b\n    dependsOn: [a]\n    target: { os: windows, arch: riscv }\n",
    );
    assert!(codes.contains(&("self_dependency", "machines[0].dependsOn".into())));
    assert!(codes.contains(&("duplicate_dependency", "machines[0].dependsOn".into())));
    assert!(codes.contains(&("unknown_dependency", "machines[0].dependsOn".into())));
    assert!(codes.contains(&("invalid_dependency_name", "machines[0].dependsOn".into())));
    assert!(codes.contains(&("unknown_target_arch", "machines[1].target.arch".into())));
    assert!(!codes.contains(&("unknown_target_os", "machines[1].target.os".into())));
}

#[test]
fn dependency_cycles_are_refused() {
    assert!(codes_of(
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: a\n    dependsOn: [c]\n  \
             - name: b\n    dependsOn: [a]\n  - name: c\n    dependsOn: [b]\n"
        )
        .contains(&("dependency_cycle", "machines.dependsOn".into())));
    // A self-dependency is reported precisely, not as a cycle.
    assert!(!codes_of(
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: a\n    dependsOn: [a]\n"
        )
        .contains(&("dependency_cycle", "machines.dependsOn".into())));
}

#[test]
fn routes_are_directional_registered_and_unique() {
    let base = "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  \
                    - name: a\n  - name: b\n    services: [{ name: http, port: 80, protocol: tcp }]\n";
    // A route is refused unless the destination owner registered the service.
    assert_eq!(
        codes_of(&format!(
            "{base}routes: [{{ from: a, to: b, service: ssh }}]\n"
        )),
        vec![("unknown_route_service", "routes[0].service".into())]
    );
    // The registered service parses; a duplicate grant, a self-route and an
    // unknown endpoint do not.
    let codes = codes_of(&format!(
        "{base}routes: [{{ from: a, to: b, service: http }}, {{ from: a, to: b, service: http }}, \
             {{ from: b, to: b, service: http }}, {{ from: ghost, to: b, service: http }}]\n"
    ));
    assert_eq!(codes.len(), 3, "{codes:?}");
    assert!(codes.contains(&("duplicate_route", "routes[1]".into())));
    assert!(codes.contains(&("route_not_directional", "routes[2]".into())));
    assert!(codes.contains(&("unknown_route_machine", "routes[3].from".into())));
    let codes = codes_of(concat!(
        "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: a\n  - name: b\n",
        "    services: [{ name: http, port: 80, protocol: tcp }, { name: http, port: 81, protocol: tcp }, ",
        "{ name: dns, port: 53, protocol: udp }, { name: Bad_Name, port: 1, protocol: tcp }, ",
        "{ name: db, port: 0, protocol: tcp }]\n"
    ));
    assert!(codes.contains(&("duplicate_service", "machines[1].services.name".into())));
    assert!(codes.contains(&(
        "unsupported_service_protocol",
        "machines[1].services.protocol".into()
    )));
    assert!(codes.contains(&("invalid_service_name", "machines[1].services.name".into())));
    assert!(codes.contains(&("invalid_service_port", "machines[1].services.port".into())));
    assert_eq!(codes.len(), 4, "{codes:?}");
    // An address is not an endpoint identity: whatever YAML makes of it,
    // it names no machine and the document is refused.
    assert!(
        doc(&format!(
            "{base}routes: [{{ from: a, to: 10.0.0.5, service: http }}]\n"
        ))
        .is_err()
    );
    assert_eq!(
        codes_of(&format!(
            "{base}routes: [{{ from: a, to: '10.0.0.5', service: http }}]\n"
        )),
        vec![
            ("unknown_route_machine", "routes[0].to".into()),
            ("unknown_route_service", "routes[0].service".into()),
        ]
    );
    assert!(
        doc(&format!(
            "{base}routes: [{{ from: a, to: b, service: http, ttl: 5m }}]\n"
        ))
        .is_err()
    );
}

#[test]
fn start_order_refuses_a_cycle_instead_of_looping() {
    let text = "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: a\n    dependsOn: [b]\n  \
                    - name: b\n    dependsOn: [a]\n";
    let mut docs = yaml_rust2::YamlLoader::load_from_str(text).unwrap();
    let raw = decode_document(&docs.pop().unwrap()).unwrap();
    assert!(has_dependency_cycle(&raw.machines));
    // Feed the cycle straight into the ordering as a defensive check.
    let a = MachineSpec {
        name: "a".into(),
        depends_on: vec!["b".into()],
        services: vec![],
        target: None,
        mode: None,
        driver: None,
        profile: None,
        image: None,
        image_digest: None,
        cpu: None,
        memory_mib: None,
        disk_gb: None,
        readiness: None,
        policy_network: None,
        policy_transfer: None,
        policy_exec: None,
        policy_tty: None,
        ttl: None,
    };
    let b = MachineSpec {
        name: "b".into(),
        depends_on: vec!["a".into()],
        ..a.clone()
    };
    assert_eq!(start_order(&[a, b]), None);
}

const MIXED_VALIDATION_MANIFEST: &str = r"
apiVersion: ignored/v0
kind: Project
machines:
  - name: images
    mode: unspecified
    resources: { cpu: 0 }
    target: { os: unsupported, arch: x86_64 }
    dependsOn: [ghost]
  - name: y
    driver: qemu
routes:
  - from: other
    to: y
    service: nonexistent
";

const ORDERED_VIOLATIONS: &[(&str, &str, PolicyLayer)] = &[
    (
        "apiVersion",
        "unsupported_api_version",
        PolicyLayer::Project,
    ),
    (
        "machines[0].name",
        "reserved_machine_name",
        PolicyLayer::Host,
    ),
    ("machines[0].mode", "unknown_mode", PolicyLayer::Project),
    (
        "machines[0].resources.cpu",
        "invalid_resource_value",
        PolicyLayer::Project,
    ),
    (
        "machines[0].target.os",
        "unknown_target_os",
        PolicyLayer::Project,
    ),
    ("machines[1].driver", "driver_reserved", PolicyLayer::Host),
    (
        "machines[0].dependsOn",
        "unknown_dependency",
        PolicyLayer::Project,
    ),
    (
        "routes[0].from",
        "unknown_route_machine",
        PolicyLayer::Project,
    ),
    (
        "routes[0].service",
        "unknown_route_service",
        PolicyLayer::Project,
    ),
];

#[test]
fn ordered_diagnostics_cross_validation_boundaries() -> Result<(), String> {
    let Err(LoadError::Invalid(violations)) = load_str(MIXED_VALIDATION_MANIFEST) else {
        return Err("mixed validation failures must report ordered diagnostics".into());
    };
    let locations: Vec<_> = violations
        .iter()
        .map(|v| (v.field_path.as_str(), v.code, v.layer))
        .collect();
    assert_eq!(locations.as_slice(), ORDERED_VIOLATIONS);
    Ok(())
}
