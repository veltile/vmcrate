//! One pre-enrolled immutable catalog scope for the first qualified root
//! broker. No user asset copying, dynamic allocation or pathname adoption.
use super::super::custody::{Held, Seal, runtime_path};
mod provision;
use super::{CreateSubject, EnrollmentDeclaration, HeldAssets, HeldRootScope, canonical, hash};
use crate::ledger::Digest;
use crate::v3::schema::{Target, WORKSPACE_BYTES, disk_charge, memory_charge, valid_digest};
use crate::{Decision, Refusal};
pub(crate) use provision::initialize_root;
use serde::{Deserialize, Serialize};

const MAX_CATALOG: usize = 64 * 1024;
const SCHEMA: &str = "veltile.dev/root-worker-catalog/v1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    schema: String,
    uid: u32,
    owner: String,
    machine: String,
    exec_allowed: bool,
    manifest_rel: String,
    image_rel: String,
    manifest_sha256: Digest,
    manifest_bytes: u64,
    image_sha256: Digest,
    kernel_sha256: Digest,
    rootfs_sha256: Digest,
    kernel_bytes: u64,
    rootfs_bytes: u64,
    firecracker_bytes: u64,
    cpu: u32,
    memory_mib: u64,
    scope_key: String,
    runtime_id: String,
    scope: Seal,
    runtime_parent: Seal,
    engine: Seal,
    dispatch: Seal,
    store: Seal,
    resource_scope_sha256: Digest,
    allocation_cgroup_rel: String,
    allocation_cgroup_seal: super::super::CgroupSeal,
    provider_cgroup_rel: String,
    provider_cgroup_seal: super::super::CgroupSeal,
    management_cgroup_rel: String,
    management_cgroup_seal: super::super::CgroupSeal,
    provider_limits: super::super::ProviderLimits,
}

pub(in crate::v3::storage::anchor::dispatcher) struct CatalogDeclaration {
    catalog: Catalog,
    pub(super) digest: Digest,
}
impl CatalogDeclaration {
    pub(in crate::v3::storage::anchor::dispatcher) fn parse(
        raw: &[u8],
        enrollment: &EnrollmentDeclaration,
    ) -> Decision<Self> {
        if raw.is_empty() || raw.len() > MAX_CATALOG {
            return Err(Refusal::Invalid);
        }
        let catalog: Catalog = serde_json::from_slice(raw).map_err(|_| Refusal::Corrupt)?;
        let digest = hash(raw);
        if canonical(&catalog)? != raw
            || digest != enrollment.document.policy.catalog_sha256
            || catalog.schema != SCHEMA
        {
            return Err(Refusal::Identity);
        }
        catalog.require_shape(enrollment)?;
        let parsed = Self { catalog, digest };
        let c = &parsed.catalog;
        parsed.provider_binding().require(
            crate::ledger::Budget {
                vcpu: c.cpu,
                memory_mib: memory_charge(c.memory_mib, c.provider_limits.memory_max_bytes)?,
                disk_bytes: disk_charge(
                    WORKSPACE_BYTES,
                    c.kernel_bytes,
                    c.rootfs_bytes,
                    c.firecracker_bytes,
                )?,
            },
            c.memory_mib,
        )?;
        Ok(parsed)
    }
    pub(super) fn provider_binding(&self) -> super::super::ProviderBinding {
        super::super::ProviderBinding {
            allocation_cgroup_rel: self.catalog.allocation_cgroup_rel.clone(),
            allocation_cgroup_seal: self.catalog.allocation_cgroup_seal,
            provider_cgroup_rel: self.catalog.provider_cgroup_rel.clone(),
            provider_cgroup_seal: self.catalog.provider_cgroup_seal,
            management_cgroup_rel: self.catalog.management_cgroup_rel.clone(),
            management_cgroup_seal: self.catalog.management_cgroup_seal,
            limits: self.catalog.provider_limits.clone(),
            resource_scope_sha256: self.catalog.resource_scope_sha256,
        }
    }
    pub(super) fn require_public_target(
        &self,
        uid: u32,
        key: &host_command::TargetKey,
        target: &Target,
    ) -> Decision<()> {
        let c = &self.catalog;
        let b = &target.binding;
        if uid != c.uid
            || uid != b.key.uid
            || key.owner != c.owner
            || key.owner != b.key.owner
            || key.machine != c.machine
            || key.machine != b.key.machine
            || key.manifest_rel != c.manifest_rel
            || key.manifest_sha256 != super::super::hex(c.manifest_sha256)
            || key.generation != b.key.generation
            || key.attempt != target.attempt
            || key.disk_id != b.disk_id
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    pub(super) const fn firecracker_bytes(&self) -> u64 {
        self.catalog.firecracker_bytes
    }
    pub(super) fn require_store(&self, store: &Held) -> Decision<()> {
        store.require()?;
        if store.seal != self.catalog.store {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    pub(super) fn require(
        &self,
        enrollment: &EnrollmentDeclaration,
        subject: &CreateSubject<'_>,
        root: &HeldRootScope,
        assets: &HeldAssets,
    ) -> Decision<()> {
        let c = &self.catalog;
        if self.digest != enrollment.document.policy.catalog_sha256
            || c.uid != subject.uid
            || c.owner != subject.owner
            || c.machine != subject.spec.machine()
            || c.exec_allowed != subject.spec.exec_allowed()
            || c.image_rel != subject.spec.image_rel()
            || c.manifest_sha256 != subject.spec.manifest_sha256()
            || c.image_sha256 != subject.spec.image_sha256()
            || c.cpu != subject.spec.cpu()
            || c.memory_mib != subject.spec.memory_mib()
        {
            return Err(Refusal::Identity);
        }
        c.require_root(root)?;
        c.require_assets(assets)?;
        assets.verify_native_bundle(
            std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(20))
                .ok_or(Refusal::Stale)?,
        )
    }
}
impl Catalog {
    fn require_shape(&self, enrollment: &EnrollmentDeclaration) -> Decision<()> {
        let identity = [
            &self.scope,
            &self.runtime_parent,
            &self.engine,
            &self.dispatch,
            &self.store,
        ];
        let baseline = self
            .kernel_bytes
            .checked_add(self.rootfs_bytes)
            .and_then(|v| v.checked_add(self.manifest_bytes))
            .ok_or(Refusal::Capacity)?;
        if self.manifest_bytes == 0
            || self.manifest_bytes > 1024 * 1024
            || enrollment.floor.disk_bytes < baseline
            || self.uid == 0
            || enrollment
                .document
                .policy
                .authorized_uids
                .binary_search(&self.uid)
                .is_err()
            || self.cpu == 0
            || self.memory_mib == 0
            || !valid_digest(self.resource_scope_sha256)
            || !self.provider_cgroup_seal.valid()
            || ![
                self.manifest_sha256,
                self.image_sha256,
                self.kernel_sha256,
                self.rootfs_sha256,
            ]
            .into_iter()
            .all(valid_digest)
            || identity
                .iter()
                .any(|seal| !seal.valid() || seal.mount != self.store.mount)
            || identity
                .iter()
                .enumerate()
                .any(|(index, seal)| identity[..index].contains(seal))
        {
            return Err(Refusal::Identity);
        }
        runtime_path(&self.runtime_id)?;
        let charged = disk_charge(
            WORKSPACE_BYTES,
            self.kernel_bytes,
            self.rootfs_bytes,
            self.firecracker_bytes,
        )?;
        self.provider_limits.require_budget(
            crate::ledger::Budget {
                vcpu: self.cpu,
                memory_mib: memory_charge(self.memory_mib, self.provider_limits.memory_max_bytes)?,
                disk_bytes: charged,
            },
            self.memory_mib,
        )?;
        Ok(())
    }
    fn require_root(&self, root: &HeldRootScope) -> Decision<()> {
        if self.scope_key != root.key
            || self.runtime_id != root.runtime_id
            || self.scope != root.scope.seal
            || self.runtime_parent != root.runtime_parent.seal
            || self.engine != root.engine.seal
            || self.dispatch != root.dispatch.seal
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    fn require_assets(&self, assets: &HeldAssets) -> Decision<()> {
        if assets.manifest_sha256 != self.manifest_sha256
            || assets.manifest.file.metadata()?.len() != self.manifest_bytes
            || assets.image_sha256 != self.image_sha256
            || assets.kernel_sha256 != self.kernel_sha256
            || assets.rootfs_sha256 != self.rootfs_sha256
            || assets.kernel.file.metadata()?.len() != self.kernel_bytes
            || assets.image.file.metadata()?.len() != self.rootfs_bytes
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
}

/// A complete descriptor-held root input bundle, constructed exclusively
/// from the immutable admin catalog and fixed already-enrolled root paths.
/// No asset is copied or executable invoked by this constructor.
pub(super) struct NativeInputs {
    pub(super) root: HeldRootScope,
    pub(super) assets: HeldAssets,
    pub(super) tools: super::super::HeldTools,
    pub(super) spec: project_spec::CanonicalWorkerSpec,
}
impl CatalogDeclaration {
    pub(super) fn bind_native(&self, enrollment: &EnrollmentDeclaration) -> Decision<NativeInputs> {
        let c = &self.catalog;
        if self.digest != enrollment.document.policy.catalog_sha256 {
            return Err(Refusal::Identity);
        }
        let paths = crate::custody::CatalogPaths::open(&c.scope_key, &c.runtime_id)
            .map_err(|_| Refusal::Identity)?;
        let assets = c.open_assets(&paths)?;
        let tools = Catalog::open_tools(&paths, enrollment.document.tool_sha256)?;
        let root = c.open_root(paths)?;
        let deadline = std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(20))
            .ok_or(Refusal::Stale)?;
        tools.verify_native_pins(deadline)?;
        let spec = c.verify_native(&root, &assets, &tools, deadline)?;
        Ok(NativeInputs {
            root,
            assets,
            tools,
            spec,
        })
    }
}
impl Catalog {
    fn open_root(&self, paths: crate::custody::CatalogPaths) -> Decision<HeldRootScope> {
        use super::super::custody::ScopeCustody;
        let [scope, runtime_parent, engine, dispatch] =
            paths.roots().map_err(|_| Refusal::Identity)?;
        Ok(HeldRootScope {
            custody: ScopeCustody::Native(paths),
            scope: Held::inspect(scope, 0, 0o700, true)?,
            runtime_parent: Held::inspect(runtime_parent, 0, 0o700, true)?,
            engine: Held::inspect(engine, 0, 0o700, true)?,
            dispatch: Held::inspect(dispatch, 0, 0o700, true)?,
            key: self.scope_key.clone(),
            runtime_id: self.runtime_id.clone(),
            path_sha256: hash(runtime_path(&self.runtime_id)?.as_bytes()),
        })
    }
    fn open_assets(&self, paths: &crate::custody::CatalogPaths) -> Decision<HeldAssets> {
        let [manifest, kernel, image] = paths.assets().map_err(|_| Refusal::Identity)?;
        Ok(HeldAssets {
            manifest: Held::inspect(manifest, 0, 0o600, false)?.freeze_asset()?,
            kernel: Held::inspect(kernel, 0, 0o600, false)?.freeze_asset()?,
            image: Held::inspect(image, 0, 0o600, false)?.freeze_asset()?,
            manifest_sha256: self.manifest_sha256,
            image_sha256: self.image_sha256,
            kernel_sha256: self.kernel_sha256,
            rootfs_sha256: self.rootfs_sha256,
        })
    }
    fn open_tools(
        paths: &crate::custody::CatalogPaths,
        digests: [Digest; 3],
    ) -> Decision<super::super::HeldTools> {
        use super::super::HeldTools;
        use std::os::unix::fs::MetadataExt as _;
        let [parent, fc, jailer, mkfs] = paths.tools().map_err(|_| Refusal::Identity)?;
        let mode = parent.metadata()?.mode() & 0o7777;
        Ok(HeldTools {
            parent: Held::inspect(parent, 0, mode, true)?,
            files: [
                Held::inspect(fc, 0, 0o755, false)?.freeze_tool()?,
                Held::inspect(jailer, 0, 0o755, false)?.freeze_tool()?,
                Held::inspect(mkfs, 0, 0o755, false)?.freeze_tool()?,
            ],
            digests,
        })
    }
    fn verify_native(
        &self,
        root: &HeldRootScope,
        assets: &HeldAssets,
        tools: &super::super::HeldTools,
        deadline: std::time::Instant,
    ) -> Decision<project_spec::CanonicalWorkerSpec> {
        use super::super::custody::read_bytes;
        if tools.files[0].file.metadata()?.len() != self.firecracker_bytes {
            return Err(Refusal::Identity);
        }
        root.require()?;
        self.require_root(root)?;
        assets.require_named(&root.scope)?;
        self.require_assets(assets)?;
        assets.verify_native_bundle(deadline)?;
        let raw = read_bytes(&assets.manifest.file, 1024 * 1024)?;
        project_spec::validate_broker_manifest_with_exec(
            &raw,
            &project_spec::BrokerExpected {
                machine: &self.machine,
                manifest_rel: &self.manifest_rel,
                image_rel: &self.image_rel,
                manifest_sha256: self.manifest_sha256,
                image_sha256: self.image_sha256,
                cpu: self.cpu,
                memory_mib: self.memory_mib,
            },
            self.exec_allowed,
        )
        .map_err(|_| Refusal::Identity)
    }
}
