use super::{
    BrokerExpected, BrokerManifestError, validate_broker_manifest,
    validate_broker_manifest_with_exec,
};
use sha2::{Digest as _, Sha256};
use std::fmt::Write as _;

const MANIFEST: &str = r"
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: builder
    mode: micro
    driver: micro
    target: { os: linux, arch: arm64 }
    image: images/base
    imageDigest: sha256:1111111111111111111111111111111111111111111111111111111111111111
    resources: { cpu: 2, memory_mib: 512, disk_gb: 2 }
    readiness: agent
    policy:
      network: { mode: deny }
      transfer: { mode: deny }
      exec: { mode: deny }
      tty: { mode: deny }
";

fn expected(text: &str) -> BrokerExpected<'static> {
    BrokerExpected {
        machine: "builder",
        manifest_rel: "projects/demo/project.yaml",
        image_rel: "projects/demo/images/base",
        manifest_sha256: Sha256::digest(text.as_bytes()).into(),
        image_sha256: [0x11; 32],
        cpu: 2,
        memory_mib: 512,
    }
}

fn reject(text: &str, error: BrokerManifestError) {
    assert_eq!(
        validate_broker_manifest(text.as_bytes(), &expected(text)),
        Err(error)
    );
}

#[test]
fn exact_held_manifest_binds_canonical_worker_spec() {
    let witness = expected(MANIFEST);
    let worker = validate_broker_manifest(MANIFEST.as_bytes(), &witness).unwrap();
    assert_eq!(worker.machine(), witness.machine);
    assert_eq!(worker.image_rel(), witness.image_rel);
    assert_eq!(worker.manifest_sha256(), witness.manifest_sha256);
    assert_eq!(worker.image_sha256(), witness.image_sha256);
    assert_eq!(worker.cpu(), 2);
    assert_eq!(worker.memory_mib(), 512);
    assert_eq!(worker.disk_gb(), 2);
    assert_eq!(
        worker.canonical_sha256(),
        [
            0x3a, 0x75, 0x6b, 0x6f, 0x03, 0x4a, 0x26, 0x72, 0x6d, 0xfe, 0x3b, 0x42, 0x7f, 0xaa,
            0xfe, 0x14, 0x10, 0xc4, 0xbd, 0x7e, 0x86, 0x63, 0xb5, 0x52, 0x3a, 0xf1, 0xf3, 0xde,
            0x93, 0x65, 0x27, 0x07
        ]
    );
    let changed = format!("{MANIFEST}\n# exact raw byte change\n");
    let updated = validate_broker_manifest(changed.as_bytes(), &expected(&changed)).unwrap();
    assert_eq!(updated.machine(), worker.machine());
    assert_ne!(updated.canonical_sha256(), worker.canonical_sha256());
    assert_eq!(
        validate_broker_manifest(changed.as_bytes(), &witness),
        Err(BrokerManifestError::ManifestDigest)
    );
}

#[test]
fn invalid_backend_architecture_and_implicit_target_are_refused() {
    for changed in [
        MANIFEST.replace("driver: micro", "driver: tart"),
        MANIFEST.replace("arch: arm64", "arch: x86_64"),
        MANIFEST.replace("os: linux", "os: macos"),
        MANIFEST.replace("mode: micro", "mode: vm"),
        MANIFEST.replace("    target: { os: linux, arch: arm64 }\n", ""),
        MANIFEST.replace("readiness: agent", "readiness: none"),
    ] {
        assert!(
            validate_broker_manifest(changed.as_bytes(), &expected(&changed)).is_err(),
            "unsupported target accepted"
        );
    }
}

#[test]
fn unknown_and_duplicate_schema_keys_are_refused() {
    for changed in [
        MANIFEST.replace("mode: micro", "mode: micro\n    authority: true"),
        MANIFEST.replace("cpu: 2", "cpu: 2, cpu: 4"),
        MANIFEST.replace("driver: micro", "driver: micro\n    driver: micro"),
        format!("{MANIFEST}\n---\n{MANIFEST}"),
    ] {
        reject(&changed, BrokerManifestError::Malformed);
    }
}

#[test]
fn all_four_explicit_denials_are_mandatory() {
    for rule in ["network", "transfer", "exec", "tty"] {
        let changed = MANIFEST.replace(
            &format!("{rule}: {{ mode: deny }}"),
            &format!("{rule}: {{ mode: allow }}"),
        );
        reject(&changed, BrokerManifestError::UnsupportedPolicy);
        let changed = MANIFEST.replace(&format!("      {rule}: {{ mode: deny }}\n"), "");
        reject(&changed, BrokerManifestError::UnsupportedPolicy);
    }
    for feature in [
        "    profile: managed\n",
        "    ttl: 30m\n",
        "    services: [{ name: http, port: 8080, protocol: tcp }]\n",
    ] {
        reject(
            &format!("{MANIFEST}{feature}"),
            BrokerManifestError::UnsupportedPolicy,
        );
    }
}

#[test]
fn image_relative_path_must_match_held_manifest_parent() {
    for path in [
        "../base",
        "/images/base",
        "./images/base",
        "images//base",
        "images/../base",
        "other/base",
    ] {
        reject(
            &MANIFEST.replace("image: images/base", &format!("image: {path}")),
            BrokerManifestError::ImagePath,
        );
    }
    let witness = BrokerExpected {
        manifest_rel: "projects/another/project.yaml",
        ..expected(MANIFEST)
    };
    assert_eq!(
        validate_broker_manifest(MANIFEST.as_bytes(), &witness),
        Err(BrokerManifestError::ImagePath)
    );
}

#[test]
fn digest_and_resources_must_match_independent_witness() {
    for witness in [
        BrokerExpected {
            image_sha256: [0x12; 32],
            ..expected(MANIFEST)
        },
        BrokerExpected {
            cpu: 3,
            ..expected(MANIFEST)
        },
        BrokerExpected {
            memory_mib: 513,
            ..expected(MANIFEST)
        },
    ] {
        assert_eq!(
            validate_broker_manifest(MANIFEST.as_bytes(), &witness),
            Err(BrokerManifestError::Mismatch)
        );
    }
    reject(
        &MANIFEST.replace("disk_gb: 2", "disk_gb: 3"),
        BrokerManifestError::UnsupportedPolicy,
    );
    let changed = MANIFEST.replace("1111111111", "AAAAAAAAAA");
    assert!(validate_broker_manifest(changed.as_bytes(), &expected(&changed)).is_err());
}

#[test]
fn yaml_expansion_and_unbounded_input_never_enter_normal_decoder() {
    for changed in [
        MANIFEST.replace("image: images/base", "image: &image images/base"),
        MANIFEST.replace("image: images/base", "image: !!str images/base"),
        MANIFEST.replace("image: images/base", "image: *image"),
    ] {
        assert!(validate_broker_manifest(changed.as_bytes(), &expected(&changed)).is_err());
    }
    let nested = format!("{}name{}", "[".repeat(17), "]".repeat(17));
    reject(&nested, BrokerManifestError::Bounds);
    reject(
        &format!("name: {}", "x".repeat(4097)),
        BrokerManifestError::Bounds,
    );
    reject(&"x".repeat(1024 * 1024 + 1), BrokerManifestError::Bounds);
    let mut inventory = MANIFEST.to_owned();
    for index in 0..64 {
        writeln!(inventory, "  - name: sibling{index}").unwrap();
    }
    reject(&inventory, BrokerManifestError::Bounds);
    let events = format!("[{}]", "x,".repeat(10_001));
    reject(&events, BrokerManifestError::Bounds);
}

#[test]
fn exact_selected_machine_and_all_sibling_declarations_are_checked() {
    let sibling = MANIFEST
        .split_once("  - name:")
        .unwrap()
        .1
        .replace("builder", "sibling");
    let changed = format!("{MANIFEST}  - name:{sibling}");
    assert!(validate_broker_manifest(changed.as_bytes(), &expected(&changed)).is_ok());
    let foreign = format!(
        "{MANIFEST}  - name:{}",
        sibling.replace("exec: { mode: deny }", "exec: { mode: allow }")
    );
    reject(&foreign, BrokerManifestError::UnsupportedPolicy);
    let depends = format!("{changed}    dependsOn: [builder]\n");
    reject(&depends, BrokerManifestError::UnsupportedPolicy);
    let routed = format!(
        "{changed}    services: [{{ name: http, port: 8080, protocol: tcp }}]\nroutes: [{{ from: builder, to: sibling, service: http }}]\n"
    );
    assert!(crate::load_str(&routed).is_ok());
    reject(&routed, BrokerManifestError::UnsupportedPolicy);
    let witness = BrokerExpected {
        machine: "missing",
        ..expected(MANIFEST)
    };
    assert_eq!(
        validate_broker_manifest(MANIFEST.as_bytes(), &witness),
        Err(BrokerManifestError::Target)
    );
    let name = "n".repeat(41);
    reject(
        &MANIFEST.replace("builder", &name),
        BrokerManifestError::Target,
    );
    reject(
        &MANIFEST.replace("builder", "locks"),
        BrokerManifestError::Malformed,
    );
}

#[test]
fn explicit_exec_requires_exact_independent_enrollment_and_distinct_digest() {
    let allowed = MANIFEST.replace("exec: { mode: deny }", "exec: { mode: allow }");
    let witness = expected(&allowed);
    assert_eq!(
        validate_broker_manifest(allowed.as_bytes(), &witness),
        Err(BrokerManifestError::UnsupportedPolicy)
    );
    let worker = validate_broker_manifest_with_exec(allowed.as_bytes(), &witness, true).unwrap();
    assert!(worker.exec_allowed());
    assert_eq!(
        worker.canonical_sha256(),
        [
            0x80, 0xf8, 0x9e, 0x02, 0x98, 0xf5, 0x71, 0x66, 0x7b, 0x41, 0x8f, 0xcd, 0x7e, 0x45,
            0x83, 0xdf, 0x5e, 0x38, 0x9e, 0xde, 0xf9, 0x36, 0x29, 0xe6, 0x0d, 0x9b, 0x53, 0x38,
            0x40, 0xb3, 0xcc, 0xcf
        ]
    );
    assert!(
        validate_broker_manifest_with_exec(MANIFEST.as_bytes(), &expected(MANIFEST), true).is_err()
    );
    let denied =
        validate_broker_manifest_with_exec(MANIFEST.as_bytes(), &expected(MANIFEST), false)
            .unwrap();
    assert!(!denied.exec_allowed());
}

#[test]
fn enrolled_exec_never_grants_routes_transfer_tty_or_siblings() {
    let allowed = MANIFEST.replace("exec: { mode: deny }", "exec: { mode: allow }");
    for rule in ["network", "transfer", "tty"] {
        let changed = allowed.replace(
            &format!("{rule}: {{ mode: deny }}"),
            &format!("{rule}: {{ mode: allow }}"),
        );
        assert_eq!(
            validate_broker_manifest_with_exec(changed.as_bytes(), &expected(&changed), true),
            Err(BrokerManifestError::UnsupportedPolicy)
        );
    }
    let sibling = MANIFEST
        .split_once("  - name:")
        .unwrap()
        .1
        .replace("builder", "sibling");
    let good = format!("{allowed}  - name:{sibling}");
    assert!(validate_broker_manifest_with_exec(good.as_bytes(), &expected(&good), true).is_ok());
    let foreign = format!(
        "{allowed}  - name:{}",
        sibling.replace("exec: { mode: deny }", "exec: { mode: allow }")
    );
    assert_eq!(
        validate_broker_manifest_with_exec(foreign.as_bytes(), &expected(&foreign), true),
        Err(BrokerManifestError::UnsupportedPolicy)
    );
}
