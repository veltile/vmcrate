//! No test opens real administrator paths or starts a worker/provider.
use super::*;
use crate::v3::schema::{WORKSPACE_BYTES, disk_charge, memory_charge};
use crate::v3::storage::anchor::dispatcher::admission::{
    AuthenticatedCreate, CatalogDeclaration, CreateSubject, EnrollmentDeclaration, RootJournal,
    derive_create, requested_target_matches,
};

const PATH: &str = "/home/test/projects/demo/project.yaml";
const GENERATION: &str = "11111111111111111111111111111111";
const ATTEMPT: &str = "22222222222222222222222222222222";

fn enrollment_value() -> serde_json::Value {
    serde_json::json!({
        "schema":"veltile.dev/root-worker-enrollment/v3-catalog",
        "policy":policy(),
        "worker_sha256":([9u8;32]),
        "tool_sha256":[hash(b"firecracker"),hash(b"jailer"),hash(b"mkfs.ext4")],
        "firecracker_version":"1.19.0","jail_uid":1002,"jail_gid":1002,"log_limit_bytes":33554432,
        "floor":{"cpu_milli":FLOOR.cpu_milli,"memory_bytes":FLOOR.memory_bytes,"disk_bytes":FLOOR.disk_bytes}
    })
}
fn enrollment() -> Decision<EnrollmentDeclaration> {
    EnrollmentDeclaration::parse(&canonical(&enrollment_value())?)
}
fn subject<'a>(owner: &'a str, spec: &'a CanonicalWorkerSpec) -> CreateSubject<'a> {
    CreateSubject {
        uid: 1001,
        canonical_manifest_path: PATH,
        owner,
        generation: GENERATION,
        attempt: ATTEMPT,
        boot_id: BOOT,
        spec,
    }
}

#[test]
fn canonical_root_enrollment_rejects_unknown_legacy_and_alias_pins() -> Decision<()> {
    let raw = canonical(&enrollment_value())?;
    EnrollmentDeclaration::parse(&raw)?;
    assert!(EnrollmentDeclaration::parse(&[raw.as_slice(), b"\n"].concat()).is_err());
    for (key, value) in [
        (
            "schema",
            serde_json::json!("veltile.dev/root-worker-enrollment/v2"),
        ),
        ("worker_sha256", serde_json::json!(([10u8; 32]))),
        ("unexpected", serde_json::json!(true)),
        ("firecracker_version", serde_json::json!("0.0.0")),
        ("jail_uid", serde_json::json!(1001)),
        ("tool_sha256", serde_json::json!(([[9u8; 32]; 3]))),
    ] {
        let mut document = enrollment_value();
        document[key] = value;
        assert!(EnrollmentDeclaration::parse(&canonical(&document)?).is_err());
    }
    let mut empty_floor = enrollment_value();
    empty_floor["floor"]["disk_bytes"] = serde_json::json!(0);
    assert!(EnrollmentDeclaration::parse(&canonical(&empty_floor)?).is_err());
    Ok(())
}

#[test]
fn enrollment_pins_must_match_actual_held_admission() -> Decision<()> {
    let fixture = Fixture::new()?;
    let mut target = fixture.target()?;
    let raw = canonical(&enrollment_value())?;
    let declaration = EnrollmentDeclaration::parse(&raw)?;
    assert!(declaration.require_matching(&target).is_err());
    target.policy.enrollment_sha256 = hash(&raw);
    declaration.require_matching(&target)?;
    target.policy.tools.digests[0] = [0x55; 32];
    assert!(declaration.require_matching(&target).is_err());
    Ok(())
}

fn semantic_catalog(
    fixture: &Fixture,
    root: &HeldRootScope,
    source: &AuthorizedTarget,
    owner: &str,
) -> Decision<Vec<u8>> {
    let view = fixture.view()?;
    canonical(&serde_json::json!({
        "schema":"veltile.dev/root-worker-catalog/v1", "uid":1001,"owner":owner,"machine":"alpha","exec_allowed":false,"manifest_rel":"projects/demo/project.yaml","image_rel":"projects/demo/images/base",
        "manifest_sha256":source.spec.manifest_sha256(),"manifest_bytes":source.staged_assets.manifest.file.metadata()?.len(),"image_sha256":source.spec.image_sha256(),
        "kernel_sha256":source.staged_assets.kernel_sha256,"rootfs_sha256":source.staged_assets.rootfs_sha256,
        "kernel_bytes":14,"rootfs_bytes":14,"firecracker_bytes":11,"cpu":1,"memory_mib":256,"scope_key":root.key,"runtime_id":root.runtime_id,
        "scope":root.scope.seal,"runtime_parent":root.runtime_parent.seal,"engine":root.engine.seal,"dispatch":root.dispatch.seal,
        "store":view.store.seal,"resource_scope_sha256":([0x77u8;32]),"allocation_cgroup_rel":"veltile/provider","allocation_cgroup_seal":CgroupSeal{device:9,inode:98,mount:44},"provider_cgroup_rel":"veltile/provider/catalog","provider_cgroup_seal":CgroupSeal{device:9,inode:99,mount:44},"management_cgroup_rel":"veltile/management","management_cgroup_seal":CgroupSeal{device:9,inode:100,mount:44},"provider_limits":provider_limits(1,256)
    }))
}
fn actual_assets(fixture: &Fixture, source: &mut AuthorizedTarget) -> Decision<()> {
    let mut sha = Sha256::new();
    sha.update(b"vmicro-image-v1");
    for bytes in [b"fixture kernel", b"fixture rootfs"] {
        sha.update((bytes.len() as u64).to_le_bytes());
        sha.update(bytes);
    }
    let bundle: Digest = sha.finalize().into();
    let manifest = MANIFEST.replace(&"11".repeat(32), &hex(bundle));
    fs::write(fixture.path.join("scope/manifest"), manifest.as_bytes())?;
    source.staged_assets.manifest = fixture.held_file("scope/manifest")?.freeze_asset()?;
    source.staged_assets.manifest_sha256 = hash(manifest.as_bytes());
    source.staged_assets.image_sha256 = bundle;
    source.spec = project_spec::validate_broker_manifest(
        manifest.as_bytes(),
        &project_spec::BrokerExpected {
            machine: "alpha",
            manifest_rel: "projects/demo/project.yaml",
            image_rel: "projects/demo/images/base",
            manifest_sha256: source.staged_assets.manifest_sha256,
            image_sha256: bundle,
            cpu: 1,
            memory_mib: 256,
        },
    )
    .map_err(|_| Refusal::Identity)?;
    Ok(())
}
#[test]
fn derive_create_binds_uid_owner_scope_and_exact_held_assets() -> Decision<()> {
    let fixture = Fixture::new()?;
    let mut source = fixture.target()?;
    actual_assets(&fixture, &mut source)?;
    let owner = format!("p{}", hex(hash(PATH.as_bytes())));
    let initial = enrollment()?;
    let subject = subject(&owner, &source.spec);
    source.root_scope.key = subject.scope_key(&initial)?;
    let raw_catalog = semantic_catalog(&fixture, &source.root_scope, &source, &owner)?;
    let mut document = enrollment_value();
    document["policy"]["catalog_sha256"] = serde_json::json!(hash(&raw_catalog));
    let enrollment = EnrollmentDeclaration::parse(&canonical(&document)?)?;
    let catalog = CatalogDeclaration::parse(&raw_catalog, &enrollment)?;
    let actual = derive_create(
        &enrollment,
        &subject,
        &catalog,
        &source.root_scope,
        &source.staged_assets,
    )?;
    assert_eq!(actual.binding.key.uid, 1001);
    assert_eq!(actual.binding.key.owner, owner);
    assert_eq!(actual.binding.disk_id, actual.attempt);
    assert_eq!(actual.binding.compute, CHARGE);
    assert_eq!(actual.workspace_bytes, WORKSPACE_BYTES);
    assert_eq!(
        actual.spec_sha256,
        hash(&canonical_spawn(&actual, &source.root_scope)?)
    );
    source.staged_assets.image_sha256 = [0x77; 32];
    assert!(
        derive_create(
            &enrollment,
            &subject,
            &catalog,
            &source.root_scope,
            &source.staged_assets
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn subject_path_and_uid_aliases_cannot_select_a_root_scope() -> Decision<()> {
    let fixture = Fixture::new()?;
    let target = fixture.target()?;
    let owner = format!("p{}", hex(hash(PATH.as_bytes())));
    let enrollment = enrollment()?;
    let mut subject = subject(&owner, &target.spec);
    assert_ne!(subject.scope_key(&enrollment)?, target.root_scope.key);
    subject.uid = 1002;
    assert!(subject.scope_key(&enrollment).is_err());
    subject.uid = 1001;
    subject.canonical_manifest_path = "/home/test/projects/../projects/demo/project.yaml";
    assert!(subject.scope_key(&enrollment).is_err());
    subject.canonical_manifest_path = "/home/test/projects/other/project.yaml";
    assert!(subject.scope_key(&enrollment).is_err());
    Ok(())
}

#[test]
fn physical_asset_charge_does_not_equal_declared_workspace() -> Decision<()> {
    let workspace = WORKSPACE_BYTES;
    assert_eq!(
        disk_charge(workspace, 10, 20, 11)?,
        workspace + (64 << 20) + 101
    );
    assert_eq!(disk_charge(workspace, 0, 20, 11), Err(Refusal::Capacity));
    assert_eq!(disk_charge(u64::MAX, 10, 20, 11), Err(Refusal::Capacity));
    assert_eq!(
        disk_charge(workspace, u64::MAX, 20, 11),
        Err(Refusal::Capacity)
    );
    Ok(())
}

#[test]
fn native_enrollment_adapter_is_compile_only_without_root_effects() {
    let _open: fn() -> Decision<RootJournal> = RootJournal::open;
    let _revalidate: fn(&mut RootJournal) -> Decision<()> = RootJournal::revalidate;
}

#[test]
fn provider_max_is_charged_separately_from_guest_ram() -> Decision<()> {
    assert_eq!(memory_charge(256, (256 << 20) + 1)?, 257);
    assert_eq!(memory_charge(256, 255 << 20), Err(Refusal::Capacity));
    assert_eq!(memory_charge(u64::MAX, u64::MAX), Err(Refusal::Capacity));
    let mut limits = provider_limits(1, 256);
    limits.memory_max_bytes = (256 << 20) + 1;
    assert!(limits.require_budget(CHARGE, 256).is_err());
    limits.require_budget(
        Budget {
            memory_mib: 257,
            ..CHARGE
        },
        256,
    )?;
    Ok(())
}

#[test]
fn wrong_enrolled_resource_scope_never_charges_generation() -> Decision<()> {
    let fixture = Fixture::new()?;
    let mut target = fixture.target()?;
    target.policy.provider.resource_scope_sha256 = [33; 32];
    let gate = Gate::default();
    let clock = FixtureClock(Cell::new(100));
    let mut journal = fixture.open()?;
    let before = fixture.bytes()?;
    assert!(matches!(
        prepare(&mut journal, target, fixture.view()?, &gate, &clock),
        Err(Refusal::Identity)
    ));
    assert_eq!(journal.summary()?.charged, Budget::default());
    assert_eq!(fixture.bytes()?, before);
    Ok(())
}

#[test]
fn requested_machine_and_disk_are_bound_before_native_admission() -> Decision<()> {
    let fixture = Fixture::new()?;
    let target = fixture.target()?;
    let owner = format!("p{}", hex(hash(PATH.as_bytes())));
    let mut request = AuthenticatedCreate {
        uid: 1001,
        manifest_path: PATH,
        owner: &owner,
        machine: "alpha",
        disk_id: ATTEMPT,
        generation: GENERATION,
        attempt: ATTEMPT,
        boot_id: BOOT,
        manifest_sha256: target.spec.manifest_sha256(),
    };
    let before = fixture.bytes()?;
    assert!(requested_target_matches(&request, &target.spec));
    request.machine = "other";
    assert!(!requested_target_matches(&request, &target.spec));
    request.machine = "alpha";
    request.disk_id = GENERATION;
    assert!(!requested_target_matches(&request, &target.spec));
    assert_eq!(fixture.bytes()?, before);
    Ok(())
}
