//! Synthetic isolated nonroot fixtures. No native worker process or host
//! sampler invocation, no real root or provider path.
mod admission;
use super::custody::Held;
use super::*;
use crate::ledger::{Binding, LeaseKey, Provider, Scope};
use crate::v3::schema::SCHEMA as JOURNAL_SCHEMA;
use std::cell::{Cell, RefCell};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const BOOT: &str = "11111111-1111-1111-1111-111111111111";
const MANIFEST: &str = r"
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: alpha
    mode: micro
    driver: micro
    target: { os: linux, arch: arm64 }
    image: images/base
    imageDigest: sha256:1111111111111111111111111111111111111111111111111111111111111111
    resources: { cpu: 1, memory_mib: 256, disk_gb: 2 }
    readiness: agent
    policy:
      network: { mode: deny }
      transfer: { mode: deny }
      exec: { mode: deny }
      tty: { mode: deny }
";

const CHARGE: Budget = Budget {
    vcpu: 1,
    memory_mib: 256,
    disk_bytes: (2 << 30) + (64 << 20) + 3 * (14 + 14) + 11,
};
const FLOOR: ResourceCapacity = ResourceCapacity {
    cpu_milli: 100,
    memory_bytes: 1024,
    disk_bytes: 1024,
};
static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    path: PathBuf,
    uid: u32,
}
impl Fixture {
    fn new() -> Decision<Self> {
        let path = std::env::temp_dir().join(format!(
            "veltile-dispatch-a2-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        make_dir(&path)?;
        // SAFETY: read-only effective credential; no privileges change.
        let uid = unsafe { libc::geteuid() };
        let fixture = Self { path, uid };
        for rel in [
            "scope",
            "runtime",
            "runtime/1234567890abcdefabcd",
            "scope/dispatch",
            "store",
            "tools",
        ] {
            make_dir(&fixture.path.join(rel))?;
        }
        for (name, data) in [
            ("scope/manifest", MANIFEST.as_bytes()),
            ("scope/vmlinux", b"fixture kernel".as_slice()),
            ("scope/rootfs.ext4", b"fixture rootfs".as_slice()),
        ] {
            let mut file = create(&fixture.path.join(name))?;
            file.write_all(data)?;
            file.sync_all()?;
        }
        for name in ["firecracker", "jailer", "mkfs.ext4"] {
            let path = fixture.path.join("tools").join(name);
            let mut file = create(&path)?;
            file.write_all(name.as_bytes())?;
            file.sync_all()?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o500))?;
        }
        let mut j = create(&fixture.path.join("store/journal"))?;
        let mut a = create(&fixture.path.join("store/ledger-tip"))?;
        Journal::initialize(&mut j, &mut a, &policy())?;
        Ok(fixture)
    }
    fn held_dir(&self, path: &str) -> Decision<Held> {
        Held::inspect(File::open(self.path.join(path))?, self.uid, 0o700, true)
    }
    fn held_file(&self, path: &str) -> Decision<Held> {
        Held::inspect(File::open(self.path.join(path))?, self.uid, 0o600, false)
    }
    fn tools(&self) -> Decision<HeldTools> {
        let open = |name: &str| -> Decision<Held> {
            Held::inspect(
                File::open(self.path.join("tools").join(name))?,
                self.uid,
                0o500,
                false,
            )?
            .freeze_tool()
        };
        Ok(HeldTools {
            parent: self.held_dir("tools")?,
            files: [open("firecracker")?, open("jailer")?, open("mkfs.ext4")?],
            digests: [hash(b"firecracker"), hash(b"jailer"), hash(b"mkfs.ext4")],
        })
    }
    fn target(&self) -> Decision<AuthorizedTarget> {
        let root = HeldRootScope {
            custody: custody::ScopeCustody::Synthetic,
            scope: self.held_dir("scope")?,
            engine: self.held_dir("runtime/1234567890abcdefabcd")?,
            runtime_parent: self.held_dir("runtime")?,
            runtime_id: "1234567890abcdefabcd".into(),
            dispatch: self.held_dir("scope/dispatch")?,
            key: "a".repeat(64),
            path_sha256: hash(custody::runtime_path("1234567890abcdefabcd")?.as_bytes()),
        };
        let assets = HeldAssets {
            manifest: self.held_file("scope/manifest")?.freeze_asset()?,
            kernel: self.held_file("scope/vmlinux")?.freeze_asset()?,
            image: self.held_file("scope/rootfs.ext4")?.freeze_asset()?,
            manifest_sha256: hash(MANIFEST.as_bytes()),
            image_sha256: [0x11; 32],
            kernel_sha256: hash(b"fixture kernel"),
            rootfs_sha256: hash(b"fixture rootfs"),
        };
        let p = policy();
        let e = root.engine.seal;
        let scope = Scope {
            installation: p.installation,
            uid: 1001,
            coordinator_sha256: p.coordinator_sha256,
            engine_sha256: p.engine_sha256,
            provider: p.provider,
            canonical_state_path_sha256: root.path_sha256,
            state_device: e.device,
            state_inode: e.inode,
            state_mount_id: e.mount,
            state_birth_identity: hash(&canonical(&e)?),
        };
        let mut target = Target {
            binding: Binding {
                key: LeaseKey {
                    uid: 1001,
                    owner: format!("p{}", "a".repeat(64)),
                    machine: "alpha".into(),
                    generation: "1".repeat(32),
                },
                scope,
                disk_id: "2".repeat(32),
                manifest_sha256: assets.manifest_sha256,
                image_sha256: assets.image_sha256,
                compute: CHARGE,
            },
            attempt: "2".repeat(32),
            spec_sha256: [0; 32],
            boot_id: BOOT.into(),
            workspace_bytes: 2 << 30,
            kernel_bytes: 14,
            rootfs_bytes: 14,
            firecracker_bytes: 11,
            guest_memory_mib: CHARGE.memory_mib,
            provider_memory_max_bytes: CHARGE.memory_mib * (1 << 20),
        };
        target.spec_sha256 = hash(&canonical_spawn(&target, &root)?);
        Ok(AuthorizedTarget {
            binding: target,
            root_scope: root,
            allowed_op: AllowedOp::CreateOnly,
            spec: project_spec::validate_broker_manifest(
                MANIFEST.as_bytes(),
                &project_spec::BrokerExpected {
                    machine: "alpha",
                    manifest_rel: "projects/demo/project.yaml",
                    image_rel: "projects/demo/images/base",
                    manifest_sha256: assets.manifest_sha256,
                    image_sha256: assets.image_sha256,
                    cpu: CHARGE.vcpu,
                    memory_mib: CHARGE.memory_mib,
                },
            )
            .map_err(|_| Refusal::Identity)?,
            staged_assets: assets,
            policy: VerifiedEnrollment {
                policy: p,
                enrollment_sha256: [13; 32],
                worker_sha256: [9; 32],
                broker: process(10),
                broker_hold: PeerHold::Synthetic,
                tools: self.tools()?,
                floor: FLOOR,
                provider: provider_binding(1, 256),
            },
            session: SessionSeal {
                boot_id: BOOT.into(),
                broker_incarnation: [15; 32],
                session_nonce: [16; 32],
                dispatch_id: [17; 32],
                deadline_ms: 1100,
            },
        })
    }
    fn open(&self) -> Decision<Journal> {
        Journal::open(
            existing(&self.path.join("store/journal"))?,
            existing(&self.path.join("store/ledger-tip"))?,
            &policy(),
        )
    }
    fn view(&self) -> Decision<ReadOnlyView> {
        Ok(ReadOnlyView {
            store: self.held_dir("store")?,
            journal: self.held_file("store/journal")?,
            anchor: self.held_file("store/ledger-tip")?,
            policy: policy(),
        })
    }
    fn record_path(&self) -> PathBuf {
        self.path
            .join("scope/dispatch")
            .join(format!("{}.json", hex([17; 32])))
    }
    fn bytes(&self) -> Decision<(Vec<u8>, Vec<u8>)> {
        Ok((
            fs::read(self.path.join("store/journal"))?,
            fs::read(self.path.join("store/ledger-tip"))?,
        ))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
fn make_dir(path: &Path) -> Decision<()> {
    Ok(fs::DirBuilder::new().mode(0o700).create(path)?)
}
fn create(path: &Path) -> Decision<File> {
    Ok(OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)?)
}
fn existing(path: &Path) -> Decision<File> {
    Ok(OpenOptions::new().read(true).write(true).open(path)?)
}
fn policy() -> Policy {
    Policy {
        installation: [7; 16],
        schema: JOURNAL_SCHEMA.into(),
        host_arch: "aarch64".into(),
        certified_fresh: true,
        enabled: true,
        authorized_uids: vec![1001],
        coordinator_sha256: [8; 32],
        engine_sha256: [9; 32],
        broker_sha256: [10; 32],
        catalog_sha256: [11; 32],
        provider: Provider::LinuxFirecracker,
        limit: CHARGE,
    }
}
fn provider_limits(cpu: u32, memory_mib: u64) -> ProviderLimits {
    ProviderLimits {
        cpu_quota_micros: u64::from(cpu) * 100000,
        cpu_period_micros: 100000,
        memory_max_bytes: memory_mib * (1 << 20),
        memory_high_bytes: memory_mib * (1 << 20),
        memory_swap_max_bytes: 0,
        pids_max: 256,
        cpuset_cpus_effective: if cpu == 1 { "0".into() } else { "0-1".into() },
    }
}
fn provider_binding(cpu: u32, memory: u64) -> ProviderBinding {
    ProviderBinding {
        allocation_cgroup_rel: "veltile/provider".into(),
        allocation_cgroup_seal: CgroupSeal {
            device: 9,
            inode: 98,
            mount: 44,
        },
        provider_cgroup_rel: "veltile/provider/catalog".into(),
        provider_cgroup_seal: CgroupSeal {
            device: 9,
            inode: 99,
            mount: 44,
        },
        management_cgroup_rel: "veltile/management".into(),
        management_cgroup_seal: CgroupSeal {
            device: 9,
            inode: 100,
            mount: 44,
        },
        limits: provider_limits(cpu, memory),
        resource_scope_sha256: [32; 32],
    }
}
fn process(n: u32) -> ProcessSeal {
    ProcessSeal {
        pid: n,
        birth: u64::from(n) + 1,
        pidfd_device: 3,
        pidfd_inode: u64::from(n) + 100,
    }
}
fn worker() -> VerifiedWorker {
    VerifiedWorker {
        process: process(20),
        hold: PeerHold::Synthetic,
        executable_sha256: [9; 32],
        challenge: [18; 32],
        dispatch_id: [17; 32],
    }
}
struct FixtureClock(Cell<u64>);
impl Clock for FixtureClock {
    fn now_ms(&self) -> Decision<u64> {
        Ok(self.0.get())
    }
}
#[derive(Default)]
struct Gate {
    calls: RefCell<Vec<Budget>>,
    fail_at: Cell<usize>,
    deny_store: Cell<bool>,
    store_checks: Cell<usize>,
}
impl Gate {
    fn step(&self, total: Budget, floor: ResourceCapacity) -> Decision<usize> {
        assert_eq!(floor, FLOOR);
        let mut calls = self.calls.borrow_mut();
        calls.push(total);
        let n = calls.len();
        if n == self.fail_at.get() {
            return Err(Refusal::Pressure);
        }
        Ok(n)
    }
}
impl CapacityGate for Gate {
    fn require_scope(&self, expected: Digest) -> Decision<()> {
        if expected != [32; 32] {
            return Err(Refusal::Identity);
        }
        Ok(())
    }

    type Sample = usize;
    fn require_store(&self, store: &File, allocation: &File) -> Decision<()> {
        self.store_checks.set(self.store_checks.get() + 1);
        if self.deny_store.get() || store.metadata()?.dev() != allocation.metadata()?.dev() {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    fn sample(&self, total: Budget, floor: ResourceCapacity) -> Decision<usize> {
        self.step(total, floor)
    }
    fn revalidate(
        &self,
        previous: &usize,
        total: Budget,
        floor: ResourceCapacity,
    ) -> Decision<usize> {
        assert_eq!(*previous, self.calls.borrow().len());
        self.step(total, floor)
    }
}

#[test]
fn dispatch_a2_anchored_one_shot_and_independent_ro_replay() -> Decision<()> {
    let f = Fixture::new()?;
    let gate = Gate::default();
    let clock = FixtureClock(Cell::new(100));
    let mut j = f.open()?;
    let t = prepare(&mut j, f.target()?, f.view()?, &gate, &clock)?;
    let snapshot = t.snapshot;
    let event = t.event_sha256;
    let target = t.target.binding.clone();
    let calls = Cell::new(0);
    t.dispatch(worker(), |record, envelope_raw, view, peer| {
        view.verify_independent(snapshot, event, &target)?;
        assert_eq!(peer.process, process(20));
        let bytes = record.bytes()?;
        let parsed: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| Refusal::Corrupt)?;
        assert_eq!(parsed["schema"], SCHEMA);
        assert_eq!(parsed["stage"], "dispatch_reserved");
        assert_eq!(parsed["journal_index"], 1);
        assert_eq!(parsed["challenge"], serde_json::json!(vec![18_u8; 32]));
        assert_eq!(record.digest, hash(&bytes));
        let envelope: serde_json::Value =
            serde_json::from_slice(envelope_raw).map_err(|_| Refusal::Corrupt)?;
        assert_eq!(envelope["schema"], ENVELOPE_SCHEMA);
        assert_eq!(envelope["record_sha256"], serde_json::json!(record.digest));
        assert_eq!(envelope["session_nonce"], parsed["session_nonce"]);
        assert_eq!(
            envelope["worker_target_sha256"],
            parsed["worker_target_sha256"]
        );
        assert_eq!(
            parsed["engine_spawn_sha256"],
            parsed["target"]["spec_sha256"]
        );
        assert_ne!(parsed["declaration_sha256"], parsed["engine_spawn_sha256"]);
        calls.set(calls.get() + 1);
        Ok(())
    })?;
    assert_eq!(calls.get(), 1);
    assert_eq!(gate.calls.borrow().as_slice(), [CHARGE; 4]);
    assert_eq!(j.summary()?.charged, CHARGE);
    assert_eq!(fs::metadata(f.record_path())?.mode() & 0o7777, 0o400);
    let original = f.bytes()?;
    let record = fs::read(f.record_path())?;
    assert!(prepare(&mut j, f.target()?, f.view()?, &gate, &clock).is_err());
    assert_eq!(f.bytes()?, original);
    assert_eq!(fs::read(f.record_path())?, record);
    Ok(())
}

#[test]
fn dispatch_a2_capacity_failure_before_and_after_anchor_retains_correct_charge() -> Decision<()> {
    let f = Fixture::new()?;
    let gate = Gate::default();
    let clock = FixtureClock(Cell::new(100));
    let mut j = f.open()?;
    let initial = f.bytes()?;
    gate.fail_at.set(1);
    assert!(matches!(
        prepare(&mut j, f.target()?, f.view()?, &gate, &clock),
        Err(Refusal::Pressure)
    ));
    assert_eq!(f.bytes()?, initial);
    assert_eq!(j.summary()?.charged, Budget::default());
    gate.calls.borrow_mut().clear();
    gate.fail_at.set(2);
    assert!(matches!(
        prepare(&mut j, f.target()?, f.view()?, &gate, &clock),
        Err(Refusal::Stale)
    ));
    assert_ne!(f.bytes()?, initial);
    assert_eq!(j.summary()?.charged, CHARGE);
    assert!(!f.record_path().exists());
    drop(j);
    assert_eq!(f.open()?.summary()?.charged, CHARGE);
    Ok(())
}

#[test]
fn dispatch_a2_expiry_wrong_peer_and_post_record_pressure_never_deliver() -> Decision<()> {
    for case in ["expiry", "worker", "pressure"] {
        let f = Fixture::new()?;
        let gate = Gate::default();
        let clock = FixtureClock(Cell::new(100));
        let mut j = f.open()?;
        let t = prepare(&mut j, f.target()?, f.view()?, &gate, &clock)?;
        let mut peer = worker();
        let called = Cell::new(false);
        match case {
            "expiry" => clock.0.set(1100),
            "worker" => peer.challenge = [0; 32],
            "pressure" => gate.fail_at.set(4),
            _ => return Err(Refusal::Invalid),
        }
        assert!(
            t.dispatch(peer, |_, _, _, _| {
                called.set(true);
                Ok(())
            })
            .is_err(),
            "{case}"
        );
        assert!(!called.get());
        assert_eq!(j.summary()?.charged, CHARGE);
        assert_eq!(f.record_path().exists(), case == "pressure");
        let original = f.bytes()?;
        assert!(prepare(&mut j, f.target()?, f.view()?, &gate, &clock).is_err());
        assert_eq!(f.bytes()?, original);
    }
    Ok(())
}

#[test]
fn dispatch_a2_foreign_manifest_and_legacy_scope_refuse_before_anchor() -> Decision<()> {
    let f = Fixture::new()?;
    let gate = Gate::default();
    let clock = FixtureClock(Cell::new(100));
    let mut j = f.open()?;
    let initial = f.bytes()?;
    let mut target = f.target()?;
    target.binding.binding.manifest_sha256 = [99; 32];
    assert!(prepare(&mut j, target, f.view()?, &gate, &clock).is_err());
    let mut target = f.target()?;
    target.binding.binding.scope.state_inode += 1;
    assert!(prepare(&mut j, target, f.view()?, &gate, &clock).is_err());
    let mut view = f.view()?;
    view.policy.broker_sha256 = [55; 32];
    assert!(prepare(&mut j, f.target()?, view, &gate, &clock).is_err());
    assert_eq!(f.bytes()?, initial);
    assert_eq!(j.summary()?.charged, Budget::default());
    assert!(gate.calls.borrow().is_empty());
    Ok(())
}

#[test]
fn dispatch_a2_existing_record_or_delivery_uncertainty_retains_charge_and_no_retry() -> Decision<()>
{
    for reused in [false, true] {
        let f = Fixture::new()?;
        let gate = Gate::default();
        let clock = FixtureClock(Cell::new(100));
        let mut j = f.open()?;
        if reused {
            let mut record = create(&f.record_path())?;
            record.write_all(b"prior record")?;
        }
        let t = prepare(&mut j, f.target()?, f.view()?, &gate, &clock)?;
        let called = Cell::new(false);
        assert!(
            t.dispatch(worker(), |_, _, _, _| {
                called.set(true);
                Err(Refusal::Uncertain)
            })
            .is_err()
        );
        assert_eq!(called.get(), !reused);
        let before = fs::read(f.record_path())?;
        if reused {
            assert_eq!(before, b"prior record");
        }
        assert_eq!(j.summary()?.charged, CHARGE);
        assert!(prepare(&mut j, f.target()?, f.view()?, &gate, &clock).is_err());
        assert_eq!(fs::read(f.record_path())?, before);
    }
    Ok(())
}

#[test]
fn dispatch_a2_changed_named_asset_after_reserve_never_delivers() -> Decision<()> {
    let f = Fixture::new()?;
    let gate = Gate::default();
    let clock = FixtureClock(Cell::new(100));
    let mut j = f.open()?;
    let t = prepare(&mut j, f.target()?, f.view()?, &gate, &clock)?;
    // Fixture owns these files; replace by name only to prove held mismatch.
    fs::rename(
        f.path.join("scope/manifest"),
        f.path.join("scope/old-manifest"),
    )?;
    create(&f.path.join("scope/manifest"))?.write_all(b"foreign")?;
    let called = Cell::new(false);
    assert!(
        t.dispatch(worker(), |_, _, _, _| {
            called.set(true);
            Ok(())
        })
        .is_err()
    );
    assert!(!called.get());
    assert!(!f.record_path().exists());
    assert_eq!(j.summary()?.charged, CHARGE);
    Ok(())
}

#[test]
fn dispatch_a2_native_capacity_api_has_exact_typed_methods_without_host_access() {
    let _: fn(File) -> PeerHold = PeerHold::Native;
    let _: fn(&NativeCapacity<'static, 'static>, Digest) -> Decision<()> =
        <NativeCapacity<'static, 'static> as CapacityGate>::require_scope;
    let _: fn(&NativeCapacity<'static, 'static>, &File, &File) -> Decision<()> =
        <NativeCapacity<'static, 'static> as CapacityGate>::require_store;
    let _: fn(&NativeCapacity<'static, 'static>, Budget, ResourceCapacity) -> Decision<HostSample> =
        <NativeCapacity<'static, 'static> as CapacityGate>::sample;
    let _: fn(
        &NativeCapacity<'static, 'static>,
        &HostSample,
        Budget,
        ResourceCapacity,
    ) -> Decision<HostSample> = <NativeCapacity<'static, 'static> as CapacityGate>::revalidate;
}

#[test]
fn dispatch_a2_fixed_runtime_id_never_truncates_scope_and_fits_uds() -> Decision<()> {
    let id = "1234567890abcdefabcd";
    let path = custody::runtime_path(id)?;
    assert_eq!(path, format!("/var/lib/veltile/r/{id}"));
    assert!(format!("{path}/firecracker/{}/root/run/vsock.sock", "f".repeat(16)).len() <= 107);
    for invalid in [
        "00000000000000000000",
        "1234567890abcdefabc",
        "1234567890abcdeFabcd",
        "../1234567890abcdef",
        &"a".repeat(64),
    ] {
        assert!(custody::runtime_path(invalid).is_err());
    }
    Ok(())
}

#[test]
fn dispatch_a2_canonical_spawn_uses_only_fixed_root_runtime_and_typed_tuple() -> Decision<()> {
    let f = Fixture::new()?;
    let authorized = f.target()?;
    let raw = canonical_spawn(&authorized.binding, &authorized.root_scope)?;
    let parsed: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| Refusal::Corrupt)?;
    assert_eq!(
        parsed["image"],
        format!("/var/lib/veltile/scopes/{}", "a".repeat(64))
    );
    assert_eq!(
        parsed["overlay"],
        "/var/lib/veltile/r/1234567890abcdefabcd/alpha/overlay.img"
    );
    assert_eq!(
        parsed["vsock_socket"],
        "/var/lib/veltile/r/1234567890abcdefabcd/alpha/rpc.sock"
    );
    assert_eq!(parsed["disk_id"], parsed["attempt_id"]);
    assert_eq!(hash(&raw), authorized.binding.spec_sha256);
    assert_ne!(hash(&raw), authorized.spec.canonical_sha256());
    Ok(())
}

#[test]
fn dispatch_a2_wrong_physical_store_refuses_before_candidate_and_charge() -> Decision<()> {
    let f = Fixture::new()?;
    let gate = Gate::default();
    gate.deny_store.set(true);
    let clock = FixtureClock(Cell::new(100));
    let mut journal = f.open()?;
    let initial = f.bytes()?;
    assert!(matches!(
        prepare(&mut journal, f.target()?, f.view()?, &gate, &clock),
        Err(Refusal::Identity)
    ));
    assert_eq!(gate.store_checks.get(), 1);
    assert!(gate.calls.borrow().is_empty());
    assert_eq!(journal.summary()?.charged, Budget::default());
    assert_eq!(f.bytes()?, initial);
    Ok(())
}

fn golden_record<'a>(
    target: &'a Target,
    declaration: Digest,
    snapshot: Snapshot,
    event_sha256: Digest,
    provider: &'a ProviderBinding,
) -> Decision<DispatchRecord<'a>> {
    let worker_target = ProjectedWorkerTarget::derive(target, GOLD_SCOPE, GOLD_RUNTIME);
    let worker_target_sha256 = worker_target.digest()?;
    Ok(DispatchRecord {
        schema: SCHEMA,
        stage: "dispatch_reserved",
        installation: [1; 16],
        boot_id: &target.boot_id,
        broker_incarnation: [7; 32],
        session_nonce: [8; 32],
        dispatch_id: [9; 32],
        event_sha256,
        journal_index: snapshot.tip.index,
        ledger_tip_sha256: snapshot.tip.tip,
        journal_sha256: snapshot.tip.prefix,
        anchor_sha256: snapshot.anchor_sha256,
        v3_target_sha256: hash(&serde_json::to_vec(target).map_err(|_| Refusal::Corrupt)?),
        declaration_sha256: declaration,
        engine_spawn_sha256: target.spec_sha256,
        worker_target,
        worker_target_sha256,
        worker_sha256: [3; 32],
        tool_paths: TOOL_PATHS,
        tool_sha256: [[11; 32], [12; 32], [13; 32]],
        tool_seals: [Seal::fixture(11), Seal::fixture(12), Seal::fixture(13)],
        broker_sha256: [14; 32],
        enrollment_sha256: [15; 32],
        catalog_sha256: [31; 32],
        allocation_cgroup_rel: &provider.allocation_cgroup_rel,
        allocation_cgroup_seal: provider.allocation_cgroup_seal,
        provider_cgroup_rel: &provider.provider_cgroup_rel,
        provider_cgroup_seal: provider.provider_cgroup_seal,
        management_cgroup_rel: &provider.management_cgroup_rel,
        management_cgroup_seal: provider.management_cgroup_seal,
        provider_limits: &provider.limits,
        resource_scope_sha256: provider.resource_scope_sha256,
        kernel_sha256: [16; 32],
        rootfs_sha256: [17; 32],
        root_scope_key: GOLD_SCOPE,
        runtime_id: GOLD_RUNTIME,
        runtime_parent_seal: Seal::fixture(29),
        seals: std::array::from_fn(|i| Seal::fixture(i as u64 + 2)),
        engine_seal: Seal::fixture(30),
        dispatch_dir_seal: Seal::fixture(31),
        broker: ProcessSeal {
            pid: 100,
            birth: 1,
            pidfd_device: 1,
            pidfd_inode: 40,
        },
        worker: ProcessSeal {
            pid: 101,
            birth: 2,
            pidfd_device: 1,
            pidfd_inode: 41,
        },
        challenge: [18; 32],
        deadline_ms: 1000,
        target,
    })
}
const GOLD_SCOPE: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const GOLD_RUNTIME: &str = "77777777777777777777";

#[test]
fn dispatch_a2_shared_golden_record_projection_and_envelope_are_distinct_and_exact() -> Decision<()>
{
    const TARGET: &[u8] = include_bytes!("golden/v3-target.json");
    const EVENT: &[u8] = include_bytes!("golden/v3-event.json");
    const RECORD: &[u8] = include_bytes!("golden/dispatch-record.json");
    const ENVELOPE: &[u8] = include_bytes!("golden/dispatch-envelope.json");
    const JOURNAL: &[u8] = include_bytes!("golden/journal");
    const ANCHOR: &[u8] = include_bytes!("golden/ledger-tip");
    const MANIFEST: &[u8] = include_bytes!("golden/manifest.yaml");
    let target: Target = serde_json::from_slice(TARGET).map_err(|_| Refusal::Corrupt)?;
    assert_eq!(
        serde_json::to_vec(&target).map_err(|_| Refusal::Corrupt)?,
        TARGET
    );
    assert_eq!(
        serde_json::to_vec(&Event::ReserveAndDispatch(target.clone()))
            .map_err(|_| Refusal::Corrupt)?,
        EVENT
    );
    assert_eq!(
        canonical_spawn_for(&target, GOLD_SCOPE, GOLD_RUNTIME)?.as_slice(),
        include_bytes!("golden/engine-spawn.json")
    );
    let parser = project_spec::validate_broker_manifest(
        MANIFEST,
        &project_spec::BrokerExpected {
            machine: "alpha",
            manifest_rel: "projects/demo/project.yaml",
            image_rel: "projects/demo/images/base",
            manifest_sha256: hash(MANIFEST),
            image_sha256: [5; 32],
            cpu: 2,
            memory_mib: 512,
        },
    )
    .map_err(|_| Refusal::Identity)?;
    let genesis = JOURNAL
        .split(|b| *b == b'\n')
        .next()
        .ok_or(Refusal::Corrupt)?;
    let policy: Policy = serde_json::from_slice(genesis).map_err(|_| Refusal::Corrupt)?;
    let f = Fixture::new()?;
    fs::write(f.path.join("store/journal"), JOURNAL)?;
    fs::write(f.path.join("store/ledger-tip"), ANCHOR)?;
    let mut journal = Journal::open(
        existing(&f.path.join("store/journal"))?,
        existing(&f.path.join("store/ledger-tip"))?,
        &policy,
    )?;
    let mut view = f.view()?;
    view.policy = policy;
    let snapshot = view.verify(&mut journal, hash(EVENT), &target)?;
    view.verify_independent(snapshot, hash(EVENT), &target)?;
    let provider = provider_binding(2, 512);
    let record = golden_record(
        &target,
        parser.canonical_sha256(),
        snapshot,
        hash(EVENT),
        &provider,
    )?;
    assert_eq!(
        canonical(&record.worker_target)?.as_slice(),
        include_bytes!("golden/worker-target.json")
    );
    assert_ne!(record.v3_target_sha256, record.worker_target_sha256);
    assert_ne!(record.declaration_sha256, record.engine_spawn_sha256);
    assert_eq!(canonical(&record)?, RECORD);
    let envelope = DispatchEnvelope::for_record(&record, RECORD)?;
    assert_eq!(canonical(&envelope)?, ENVELOPE);
    envelope.require(&record, RECORD)?;
    let mut altered = DispatchEnvelope::for_record(&record, RECORD)?;
    altered.session_nonce = [0; 32];
    assert!(altered.require(&record, RECORD).is_err());
    let mut altered = DispatchEnvelope::for_record(&record, RECORD)?;
    altered.record_sha256 = [0; 32];
    assert!(altered.require(&record, RECORD).is_err());
    let mut altered = DispatchEnvelope::for_record(&record, RECORD)?;
    altered.worker_target_sha256 = [0; 32];
    assert!(altered.require(&record, RECORD).is_err());
    assert_eq!(journal.summary()?.charged, target.binding.compute);
    Ok(())
}

#[test]
fn dispatch_a2_anchor_replay_bound_exceeds_obsolete_64k_without_truncation() -> Decision<()> {
    use super::super::{HEADER, MAGIC, MAX_BYTES, ROW, Tip, verify};
    let mut raw = [MAGIC.as_slice(), &[1; 16]].concat();
    let mut previous = hash(&raw);
    let mut history = Vec::new();
    for index in 0_u32..610 {
        let tip = Tip {
            index,
            len: u64::from(index) + 1,
            tip: hash(&index.to_be_bytes()),
            prefix: hash(&index.to_le_bytes()),
        };
        let row = tip.encode(previous);
        previous = hash(&row);
        history.push(tip);
        raw.extend(row);
    }
    assert_eq!(raw.len(), HEADER + ROW * history.len());
    assert!(raw.len() > 64 * 1024);
    assert_eq!(MAX_BYTES, 24 + 108 * 65_537);
    let f = Fixture::new()?;
    let leaf = f.path.join("anchor-over64k");
    fs::write(&leaf, &raw)?;
    let held = File::open(&leaf)?;
    assert!(custody::read_bytes(&held, 64 * 1024).is_err());
    assert_eq!(custody::read_bytes(&held, MAX_BYTES as u64)?, raw);
    assert_eq!(verify(&raw, &history)?, previous);
    Ok(())
}
