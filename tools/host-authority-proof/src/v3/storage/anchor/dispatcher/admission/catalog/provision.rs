//! Explicit administrator provisioning. Root-owned staged bytes are moved,
//! never uploaded/copied by an ordinary app request. Any failure after the
//! exclusive pending marker is a retained incomplete installation.
use super::super::super::{
    CgroupSeal, HeldAssets, HeldTools, Journal, ProviderLimits,
    custody::{Held, read_bytes},
    hex,
};
use super::super::{Document, Floor, SCHEMA as ENROLLMENT_SCHEMA, ScopeKey};
use super::{
    Catalog, CatalogDeclaration, EnrollmentDeclaration, SCHEMA as CATALOG_SCHEMA, canonical, hash,
};
use crate::{
    Decision, Refusal,
    custody::{
        ManagementSeal, PendingProvision, PinnedWorkerImage, ProvisionCustody,
        VerifiedBrokerProcess,
    },
    ledger::{Budget, Digest, Provider},
    v3::{
        host_resources::{OwnedAllocation, observe_catalog_cgroups},
        schema::Policy,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::CStr,
    os::unix::fs::MetadataExt as _,
    time::{Duration, Instant},
};

const PLAN_SCHEMA: &str = "veltile.dev/root-worker-provision/v1";
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    installation: [u8; 16],
    uid: u32,
    canonical_manifest_path: String,
    owner: String,
    machine: String,
    manifest_rel: String,
    image_rel: String,
    manifest_sha256: Digest,
    image_sha256: Digest,
    kernel_sha256: Digest,
    rootfs_sha256: Digest,
    coordinator_sha256: Digest,
    engine_sha256: Digest,
    broker_sha256: Digest,
    tool_sha256: [Digest; 3],
    jail_uid: u32,
    jail_gid: u32,
    cpu: u32,
    memory_mib: u64,
    exec_allowed: bool,
    floor: Floor,
    limit: Budget,
    provider_limits: ProviderLimits,
}
impl Plan {
    fn parse(raw: &[u8]) -> Decision<Self> {
        if raw.is_empty() || raw.len() > 64 * 1024 {
            return Err(Refusal::Invalid);
        }
        let p: Self = serde_json::from_slice(raw).map_err(|_| Refusal::Corrupt)?;
        if canonical(&p)? != raw
            || p.schema != PLAN_SCHEMA
            || p.installation == [0; 16]
            || p.uid == 0
            || p.jail_uid == 0
            || p.jail_gid == 0
            || p.jail_uid == p.uid
            || p.owner != format!("p{}", hex(hash(p.canonical_manifest_path.as_bytes())))
        {
            return Err(Refusal::Identity);
        }
        let path = &p.canonical_manifest_path;
        if path.len() > 4096
            || !path.starts_with('/')
            || path.chars().any(char::is_control)
            || path
                .split('/')
                .skip(1)
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err(Refusal::Identity);
        }
        if !p.policy([1; 32]).valid()
            || !crate::v3::schema::unique_hashes([
                p.coordinator_sha256,
                p.engine_sha256,
                p.broker_sha256,
                p.tool_sha256[0],
                p.tool_sha256[1],
                p.tool_sha256[2],
            ])
        {
            return Err(Refusal::Identity);
        }
        p.floor.capacity()?;
        let memory =
            crate::v3::schema::memory_charge(p.memory_mib, p.provider_limits.memory_max_bytes)?;
        p.provider_limits.require_budget(
            Budget {
                vcpu: p.cpu,
                memory_mib: memory,
                disk_bytes: 1,
            },
            p.memory_mib,
        )?;
        Ok(p)
    }
    fn policy(&self, catalog_sha256: Digest) -> Policy {
        Policy {
            installation: self.installation,
            schema: crate::v3::schema::SCHEMA.into(),
            host_arch: "aarch64".into(),
            certified_fresh: true,
            enabled: true,
            authorized_uids: vec![self.uid],
            coordinator_sha256: self.coordinator_sha256,
            engine_sha256: self.engine_sha256,
            broker_sha256: self.broker_sha256,
            catalog_sha256,
            provider: Provider::LinuxFirecracker,
            limit: self.limit,
        }
    }
    fn document(&self, policy: Policy) -> Document {
        Document {
            schema: ENROLLMENT_SCHEMA.into(),
            policy,
            worker_sha256: self.engine_sha256,
            tool_sha256: self.tool_sha256,
            firecracker_version: "1.19.0".into(),
            jail_uid: self.jail_uid,
            jail_gid: self.jail_gid,
            log_limit_bytes: 32 << 20,
            floor: self.floor,
        }
    }
    fn scope_key(&self) -> Decision<String> {
        Ok(hex(hash(&canonical(&ScopeKey {
            domain: "veltile.dev/root-project-scope/v1",
            installation: self.installation,
            uid: self.uid,
            owner: &self.owner,
        })?)))
    }
    fn controls(&self) -> [(&'static CStr, String); 6] {
        self.provider_limits.controls()
    }
}

struct Inputs {
    assets: HeldAssets,
    tools: HeldTools,
    scope_key: String,
    runtime_id: String,
    seals: [[u64; 3]; 3],
    broker: VerifiedBrokerProcess,
    worker: PinnedWorkerImage,
}
fn preflight(p: &Plan, guard: &ProvisionCustody) -> Decision<Inputs> {
    let [manifest, kernel, image] = guard.incoming_assets().map_err(|_| Refusal::Identity)?;
    let assets = HeldAssets {
        manifest: Held::inspect(manifest, 0, 0o600, false)?.freeze_asset()?,
        kernel: Held::inspect(kernel, 0, 0o600, false)?.freeze_asset()?,
        image: Held::inspect(image, 0, 0o600, false)?.freeze_asset()?,
        manifest_sha256: p.manifest_sha256,
        image_sha256: p.image_sha256,
        kernel_sha256: p.kernel_sha256,
        rootfs_sha256: p.rootfs_sha256,
    };
    let [parent, fc, jailer, mkfs] = guard.installed_tools().map_err(|_| Refusal::Identity)?;
    let mode = parent.metadata()?.mode() & 0o7777;
    let tools = HeldTools {
        parent: Held::inspect(parent, 0, mode, true)?,
        files: [
            Held::inspect(fc, 0, 0o755, false)?.freeze_tool()?,
            Held::inspect(jailer, 0, 0o755, false)?.freeze_tool()?,
            Held::inspect(mkfs, 0, 0o755, false)?.freeze_tool()?,
        ],
        digests: p.tool_sha256,
    };
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(20))
        .ok_or(Refusal::Stale)?;
    assets.verify_native_bundle(deadline)?;
    tools.verify_native_pins(deadline)?;
    let raw = read_bytes(&assets.manifest.file, 1024 * 1024)?;
    project_spec::validate_broker_manifest_with_exec(
        &raw,
        &project_spec::BrokerExpected {
            machine: &p.machine,
            manifest_rel: &p.manifest_rel,
            image_rel: &p.image_rel,
            manifest_sha256: p.manifest_sha256,
            image_sha256: p.image_sha256,
            cpu: p.cpu,
            memory_mib: p.memory_mib,
        },
        p.exec_allowed,
    )
    .map_err(|_| Refusal::Identity)?;
    let baseline = assets
        .manifest
        .file
        .metadata()?
        .len()
        .checked_add(assets.kernel.file.metadata()?.len())
        .and_then(|n| n.checked_add(assets.image.file.metadata().ok()?.len()))
        .ok_or(Refusal::Capacity)?;
    if p.floor.disk_bytes < baseline {
        return Err(Refusal::Capacity);
    }
    let charge = crate::v3::schema::disk_charge(
        crate::v3::schema::WORKSPACE_BYTES,
        assets.kernel.file.metadata()?.len(),
        assets.image.file.metadata()?.len(),
        tools.files[0].file.metadata()?.len(),
    )?;
    let budget = Budget {
        vcpu: p.cpu,
        memory_mib: crate::v3::schema::memory_charge(
            p.memory_mib,
            p.provider_limits.memory_max_bytes,
        )?,
        disk_bytes: charge,
    };
    p.provider_limits.require_budget(budget, p.memory_mib)?;
    if p.limit.available(budget).is_none() {
        return Err(Refusal::Capacity);
    }
    let seals = observe_catalog_cgroups(&p.controls())?;
    let management = seals[2];
    let broker = VerifiedBrokerProcess::open(
        p.broker_sha256,
        ManagementSeal {
            device: management[0],
            inode: management[1],
            mount: management[2],
        },
    )
    .map_err(|_| Refusal::Identity)?;
    let worker = PinnedWorkerImage::open(p.engine_sha256).map_err(|_| Refusal::Identity)?;
    let nonce = super::super::super::native::random_challenge()?;
    let runtime_id = hex(nonce)[..20].to_owned();
    super::super::super::custody::runtime_path(&runtime_id)?;
    Ok(Inputs {
        assets,
        tools,
        scope_key: p.scope_key()?,
        runtime_id,
        seals,
        broker,
        worker,
    })
}
fn seal_of(value: [u64; 3]) -> CgroupSeal {
    CgroupSeal {
        device: value[0],
        inode: value[1],
        mount: value[2],
    }
}
fn derive_catalog(p: &Plan, inputs: &Inputs, pending: &PendingProvision) -> Decision<Catalog> {
    let [scope, runtime_parent, engine, dispatch, store] =
        pending.roots().map_err(|_| Refusal::Identity)?;
    let store_held = Held::inspect(store.try_clone()?, 0, 0o700, true)?;
    let held_allocation = OwnedAllocation::open(store, inputs.seals[0])?;
    if observe_catalog_cgroups(&p.controls())? != inputs.seals {
        return Err(Refusal::Identity);
    }
    let scope_digest = held_allocation.scope_digest()?;
    let a = &inputs.assets;
    Ok(Catalog {
        schema: CATALOG_SCHEMA.into(),
        uid: p.uid,
        owner: p.owner.clone(),
        machine: p.machine.clone(),
        exec_allowed: p.exec_allowed,
        manifest_rel: p.manifest_rel.clone(),
        image_rel: p.image_rel.clone(),
        manifest_sha256: p.manifest_sha256,
        manifest_bytes: a.manifest.file.metadata()?.len(),
        image_sha256: p.image_sha256,
        kernel_sha256: p.kernel_sha256,
        rootfs_sha256: p.rootfs_sha256,
        kernel_bytes: a.kernel.file.metadata()?.len(),
        rootfs_bytes: a.image.file.metadata()?.len(),
        firecracker_bytes: inputs.tools.files[0].file.metadata()?.len(),
        cpu: p.cpu,
        memory_mib: p.memory_mib,
        scope_key: inputs.scope_key.clone(),
        runtime_id: inputs.runtime_id.clone(),
        scope: Held::inspect(scope, 0, 0o700, true)?.seal,
        runtime_parent: Held::inspect(runtime_parent, 0, 0o700, true)?.seal,
        engine: Held::inspect(engine, 0, 0o700, true)?.seal,
        dispatch: Held::inspect(dispatch, 0, 0o700, true)?.seal,
        store: store_held.seal,
        resource_scope_sha256: scope_digest,
        allocation_cgroup_rel: "veltile/provider".into(),
        allocation_cgroup_seal: seal_of(inputs.seals[0]),
        provider_cgroup_rel: "veltile/provider/catalog".into(),
        provider_cgroup_seal: seal_of(inputs.seals[1]),
        management_cgroup_rel: "veltile/management".into(),
        management_cgroup_seal: seal_of(inputs.seals[2]),
        provider_limits: p.provider_limits.clone(),
    })
}

pub(crate) fn initialize_root() -> Decision<()> {
    let guard = ProvisionCustody::open().map_err(|_| Refusal::Identity)?;
    let plan = Plan::parse(guard.plan_bytes().map_err(|_| Refusal::Identity)?)?;
    let inputs = preflight(&plan, &guard)?;
    inputs.broker.require().map_err(|_| Refusal::Identity)?;
    inputs.worker.revalidate().map_err(|_| Refusal::Identity)?;
    let pending = guard
        .reserve(&inputs.scope_key, &inputs.runtime_id)
        .map_err(|_| Refusal::Uncertain)?;
    let catalog = derive_catalog(&plan, &inputs, &pending)?;
    let private = canonical(&catalog)?;
    let public = canonical(&plan.document(plan.policy(hash(&private))))?;
    let enrollment = EnrollmentDeclaration::parse(&public)?;
    let verified = CatalogDeclaration::parse(&private, &enrollment)?;
    let _reopened = verified.bind_native(&enrollment)?;
    let [mut journal, mut anchor] = pending.writable_pair().map_err(|_| Refusal::Uncertain)?;
    Journal::initialize(&mut journal, &mut anchor, &enrollment.document.policy)?;
    let mut checked = Journal::open(journal, anchor, &enrollment.document.policy)?;
    if checked.summary()?.charged != Budget::default() {
        return Err(Refusal::Uncertain);
    }
    drop(checked);
    inputs.broker.require().map_err(|_| Refusal::Uncertain)?;
    inputs.worker.revalidate().map_err(|_| Refusal::Uncertain)?;
    if observe_catalog_cgroups(&plan.controls())? != inputs.seals {
        return Err(Refusal::Uncertain);
    }
    pending
        .finish(&public, &private)
        .map_err(|_| Refusal::Uncertain)
}
