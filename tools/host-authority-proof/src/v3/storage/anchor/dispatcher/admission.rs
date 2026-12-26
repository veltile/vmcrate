//! Semantic Create admission for an already authenticated request. Parsing
//! this administrator document and deriving a target are not native authority.
//! Kept under the test-only dispatcher until root pathname custody, allocation,
//! process identity, physical staging charge and genuine worker are qualified.
use super::{AuthorizedTarget, HeldAssets, HeldRootScope, canonical, canonical_spawn, hash, hex};
use crate::ledger::{Binding, Budget, Digest, LeaseKey, Scope};
use crate::v3::host_resources::ResourceCapacity;
use crate::v3::schema::{Policy, Target, disk_charge, memory_charge, unique_hashes};
mod catalog;
use crate::{Decision, Refusal};
pub(super) use catalog::CatalogDeclaration;
use catalog::NativeInputs;
pub(crate) use catalog::initialize_root;
use project_spec::CanonicalWorkerSpec;
use serde::{Deserialize, Serialize};

const MAX_ENROLLMENT: usize = 64 * 1024;
const SCHEMA: &str = "veltile.dev/root-worker-enrollment/v3-catalog";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Floor {
    cpu_milli: u64,
    memory_bytes: u64,
    disk_bytes: u64,
}
impl Floor {
    fn capacity(self) -> Decision<ResourceCapacity> {
        if self.cpu_milli == 0 || self.memory_bytes == 0 || self.disk_bytes == 0 {
            return Err(Refusal::Capacity);
        }
        Ok(ResourceCapacity {
            cpu_milli: self.cpu_milli,
            memory_bytes: self.memory_bytes,
            disk_bytes: self.disk_bytes,
        })
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    schema: String,
    policy: Policy,
    worker_sha256: Digest,
    tool_sha256: [Digest; 3],
    firecracker_version: String,
    jail_uid: u32,
    jail_gid: u32,
    log_limit_bytes: u64,
    floor: Floor,
}

/// Parsed, immutable semantics. No filesystem or process authorization is
/// asserted here: a future held root reader must supply and revalidate bytes.
pub(super) struct EnrollmentDeclaration {
    document: Document,
    digest: Digest,
    floor: ResourceCapacity,
}
impl EnrollmentDeclaration {
    pub(super) fn parse(raw: &[u8]) -> Decision<Self> {
        if raw.is_empty() || raw.len() > MAX_ENROLLMENT {
            return Err(Refusal::Invalid);
        }
        let document: Document = serde_json::from_slice(raw).map_err(|_| Refusal::Corrupt)?;
        let p = &document.policy;
        let [fc, jailer, mkfs] = document.tool_sha256;
        if canonical(&document)? != raw
            || document.schema != SCHEMA
            || !p.valid()
            || document.worker_sha256 != p.engine_sha256
            || document.firecracker_version != "1.19.0"
            || document.jail_uid == 0
            || document.jail_gid == 0
            || document.log_limit_bytes != 32 << 20
            || p.authorized_uids.binary_search(&document.jail_uid).is_ok()
            || !unique_hashes([
                p.coordinator_sha256,
                p.engine_sha256,
                p.broker_sha256,
                fc,
                jailer,
                mkfs,
            ])
        {
            return Err(Refusal::Identity);
        }
        let floor = document.floor.capacity()?;
        Ok(Self {
            document,
            digest: hash(raw),
            floor,
        })
    }

    /// Compare with the actual admitted enrollment before using the derived
    /// target. Native custody still belongs to the separate trusted adapter.
    pub(super) fn require_matching(&self, actual: &AuthorizedTarget) -> Decision<()> {
        if self.document.policy != actual.policy.policy
            || self.document.worker_sha256 != actual.policy.worker_sha256
            || self.document.tool_sha256 != actual.policy.tools.digests
            || self.digest != actual.policy.enrollment_sha256
            || self.floor != actual.policy.floor
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
}

/// Only after same-stream native peer authentication and independent named
/// manifest custody may the adapter supply `canonical_manifest_path`.
/// A caller-provided string or UID alone does not satisfy that prerequisite.
pub(super) struct CreateSubject<'a> {
    pub(super) uid: u32,
    pub(super) canonical_manifest_path: &'a str,
    pub(super) owner: &'a str,
    pub(super) generation: &'a str,
    pub(super) attempt: &'a str,
    pub(super) boot_id: &'a str,
    pub(super) spec: &'a CanonicalWorkerSpec,
}
#[derive(Serialize)]
struct ScopeKey<'a> {
    domain: &'static str,
    installation: [u8; 16],
    uid: u32,
    owner: &'a str,
}
impl CreateSubject<'_> {
    pub(super) fn scope_key(&self, enrolled: &EnrollmentDeclaration) -> Decision<String> {
        let path = self.canonical_manifest_path;
        if path.len() > 4096
            || !path.starts_with('/')
            || path.chars().any(char::is_control)
            || path
                .split('/')
                .skip(1)
                .any(|part| part.is_empty() || part == "." || part == "..")
            || self.owner != format!("p{}", hex(hash(path.as_bytes())))
            || enrolled
                .document
                .policy
                .authorized_uids
                .binary_search(&self.uid)
                .is_err()
        {
            return Err(Refusal::Identity);
        }
        Ok(hex(hash(&canonical(&ScopeKey {
            domain: "veltile.dev/root-project-scope/v1",
            installation: enrolled.document.policy.installation,
            uid: self.uid,
            owner: self.owner,
        })?)))
    }
}

/// Derive rather than deserialize the native v3 Target and its exact engine
/// Spawn digest. This cannot reserve or launch; no host side effects occur.
pub(super) fn derive_create(
    enrollment: &EnrollmentDeclaration,
    subject: &CreateSubject<'_>,
    catalog: &CatalogDeclaration,
    root: &HeldRootScope,
    assets: &HeldAssets,
) -> Decision<Target> {
    root.require()?;
    assets.require()?;
    assets.require_named(&root.scope)?;
    if subject.scope_key(enrollment)? != root.key
        || assets.manifest_sha256 != subject.spec.manifest_sha256()
        || assets.image_sha256 != subject.spec.image_sha256()
    {
        return Err(Refusal::Identity);
    }
    catalog.require(enrollment, subject, root, assets)?;
    let p = &enrollment.document.policy;
    let workspace_bytes = u64::from(subject.spec.disk_gb())
        .checked_mul(1 << 30)
        .ok_or(Refusal::Capacity)?;
    let kernel_bytes = assets.kernel.file.metadata()?.len();
    let rootfs_bytes = assets.image.file.metadata()?.len();
    let firecracker_bytes = catalog.firecracker_bytes();
    let guest_memory_mib = subject.spec.memory_mib();
    let provider_memory_max_bytes = catalog.provider_binding().limits.memory_max_bytes;
    let compute = Budget {
        vcpu: subject.spec.cpu(),
        memory_mib: memory_charge(guest_memory_mib, provider_memory_max_bytes)?,
        disk_bytes: disk_charge(
            workspace_bytes,
            kernel_bytes,
            rootfs_bytes,
            firecracker_bytes,
        )?,
    };
    if p.limit.available(compute).is_none() {
        return Err(Refusal::Capacity);
    }
    let mut target = Target {
        binding: Binding {
            key: LeaseKey {
                uid: subject.uid,
                owner: subject.owner.into(),
                machine: subject.spec.machine().into(),
                generation: subject.generation.into(),
            },
            scope: scope_seal(p, subject.uid, root)?,
            disk_id: subject.attempt.into(),
            manifest_sha256: subject.spec.manifest_sha256(),
            image_sha256: subject.spec.image_sha256(),
            compute,
        },
        attempt: subject.attempt.into(),
        spec_sha256: [0; 32],
        boot_id: subject.boot_id.into(),
        workspace_bytes,
        kernel_bytes,
        rootfs_bytes,
        firecracker_bytes,
        guest_memory_mib,
        provider_memory_max_bytes,
    };
    target.spec_sha256 = hash(&canonical_spawn(&target, root)?);
    if !target.valid_create(p) {
        return Err(Refusal::Identity);
    }
    Ok(target)
}

fn scope_seal(policy: &Policy, uid: u32, root: &HeldRootScope) -> Decision<Scope> {
    Ok(Scope {
        installation: policy.installation,
        uid,
        coordinator_sha256: policy.coordinator_sha256,
        engine_sha256: policy.engine_sha256,
        provider: policy.provider,
        canonical_state_path_sha256: root.path_sha256,
        state_device: root.engine.seal.device,
        state_inode: root.engine.seal.inode,
        state_mount_id: root.engine.seal.mount,
        state_birth_identity: hash(&canonical(&root.engine.seal)?),
    })
}

/// Exact authenticated request observations, not a deserializable IPC DTO.
/// Transport must derive UID and manifest path from independently held peer,
/// named manifest and exact one-shot session before invoking this adapter.
pub(crate) struct AuthenticatedCreate<'a> {
    pub(crate) uid: u32,
    pub(crate) manifest_path: &'a str,
    pub(crate) owner: &'a str,
    pub(crate) machine: &'a str,
    pub(crate) disk_id: &'a str,
    pub(crate) generation: &'a str,
    pub(crate) attempt: &'a str,
    pub(crate) boot_id: &'a str,
    pub(crate) manifest_sha256: Digest,
}
pub(super) fn requested_target_matches(
    request: &AuthenticatedCreate<'_>,
    spec: &CanonicalWorkerSpec,
) -> bool {
    request.manifest_sha256 == spec.manifest_sha256()
        && request.machine == spec.machine()
        && request.disk_id == request.attempt
}
/// Still no authority: native broker process, management/provider cgroup and
/// worker challenge must be attached by the actual transport constructor.
pub(super) struct NativeCreate {
    target: Target,
    inputs: NativeInputs,
    provider: super::ProviderBinding,
}
/// The real source-shaped adapter pins the entire root custody guard for
/// the lifetime of the journal. No permit, worker or provider is invoked.
/// Its constructor is compile-checked only, never called by normal tests.
pub(super) struct NativePrepare<'a, G, C> {
    pub(super) proof: &'a crate::custody::VerifiedBrokerProcess,
    pub(super) accepted: &'a crate::custody::V3Accepted,
    pub(super) capacity: &'a G,
    pub(super) clock: &'a C,
    pub(super) attempted: &'a std::cell::Cell<bool>,
}
pub(crate) struct RootJournal {
    // Drop journal and view before releasing the global enrollment guard.
    journal: super::Journal,
    view: super::ReadOnlyView,
    declaration: EnrollmentDeclaration,
    catalog: CatalogDeclaration,
    custody: crate::custody::EnrollmentCustody,
}
impl RootJournal {
    pub(crate) fn open() -> Decision<Self> {
        let custody = crate::custody::EnrollmentCustody::open().map_err(|_| Refusal::Identity)?;
        let declaration =
            EnrollmentDeclaration::parse(custody.policy_bytes().map_err(|_| Refusal::Identity)?)?;
        let catalog = CatalogDeclaration::parse(
            custody.catalog_bytes().map_err(|_| Refusal::Identity)?,
            &declaration,
        )?;
        let [store, journal_ro, anchor_ro] = custody.read_only().map_err(|_| Refusal::Identity)?;
        let [journal_rw, anchor_rw] = custody.writable_pair().map_err(|_| Refusal::Identity)?;
        let policy = &declaration.document.policy;
        let journal = super::Journal::open(journal_rw, anchor_rw, policy)?;
        let view = super::ReadOnlyView {
            store: super::custody::Held::inspect(store, 0, 0o700, true)?,
            journal: super::custody::Held::inspect(journal_ro, 0, 0o600, false)?,
            anchor: super::custody::Held::inspect(anchor_ro, 0, 0o600, false)?,
            policy: policy.clone(),
        };
        let mut held = Self {
            custody,
            declaration,
            catalog,
            journal,
            view,
        };
        held.revalidate()?;
        Ok(held)
    }

    pub(super) fn verify_native_create(
        &mut self,
        request: &AuthenticatedCreate<'_>,
    ) -> Decision<NativeCreate> {
        self.revalidate()?;
        // First scoped catalog is single-generation, no automatic reuse or
        // restart recovery even after a terminal record.
        if self.journal.loaded.index != 0 {
            return Err(Refusal::Uncertain);
        }
        let inputs = self.catalog.bind_native(&self.declaration)?;
        if !requested_target_matches(request, &inputs.spec) {
            return Err(Refusal::Identity);
        }
        let subject = CreateSubject {
            uid: request.uid,
            canonical_manifest_path: request.manifest_path,
            owner: request.owner,
            generation: request.generation,
            attempt: request.attempt,
            boot_id: request.boot_id,
            spec: &inputs.spec,
        };
        let target = derive_create(
            &self.declaration,
            &subject,
            &self.catalog,
            &inputs.root,
            &inputs.assets,
        )?;
        let provider = self.catalog.provider_binding();
        self.revalidate()?;
        Ok(NativeCreate {
            target,
            inputs,
            provider,
        })
    }

    pub(crate) fn jail_identity(&self) -> (u32, u32) {
        (
            self.declaration.document.jail_uid,
            self.declaration.document.jail_gid,
        )
    }
    pub(crate) fn custody(&self) -> &crate::custody::EnrollmentCustody {
        &self.custody
    }
    pub(crate) fn transport_identity(&self) -> crate::custody::V3TransportIdentity {
        let p = &self.declaration.document.policy;
        crate::custody::V3TransportIdentity {
            installation: p.installation,
            authorized_uids: p.authorized_uids.clone(),
            coordinator_sha256: p.coordinator_sha256,
            broker_sha256: p.broker_sha256,
            enrollment_sha256: self.declaration.digest,
        }
    }
    pub(super) fn allocation(&self) -> Decision<crate::v3::host_resources::OwnedAllocation> {
        let [store, _, _] = self.custody.read_only().map_err(|_| Refusal::Identity)?;
        let p = self.catalog.provider_binding();
        let s = p.allocation_cgroup_seal;
        let owned =
            crate::v3::host_resources::OwnedAllocation::open(store, [s.device, s.inode, s.mount])?;
        owned.with_resources(|resource| resource.require_scope(p.resource_scope_sha256))?;
        Ok(owned)
    }

    pub(crate) fn verify_broker(&mut self) -> Decision<crate::custody::VerifiedBrokerProcess> {
        self.revalidate()?;
        let expected = self.catalog.provider_binding().management_cgroup_seal;
        crate::custody::VerifiedBrokerProcess::open(
            self.declaration.document.policy.broker_sha256,
            crate::custody::ManagementSeal {
                device: expected.device,
                inode: expected.inode,
                mount: expected.mount,
            },
        )
        .map_err(|_| Refusal::Identity)
    }

    /// Construct actual typed authorized input only from independently
    /// authenticated native broker and catalog, never a raw process seal.
    pub(super) fn authorize_native(
        &mut self,
        pending: NativeCreate,
        proof: &crate::custody::VerifiedBrokerProcess,
        session: super::SessionSeal,
    ) -> Decision<AuthorizedTarget> {
        self.revalidate()?;
        let NativeCreate {
            target,
            inputs,
            provider,
        } = pending;
        let NativeInputs {
            root,
            assets,
            tools,
            spec,
        } = inputs;
        let observed = proof.identity().map_err(|_| Refusal::Identity)?;
        let pidfd = proof.pidfd_clone().map_err(|_| Refusal::Identity)?;
        let policy = super::VerifiedEnrollment {
            policy: self.declaration.document.policy.clone(),
            enrollment_sha256: self.declaration.digest,
            worker_sha256: self.declaration.document.worker_sha256,
            broker: super::ProcessSeal {
                pid: observed.pid,
                birth: observed.birth,
                pidfd_device: observed.pidfd_device,
                pidfd_inode: observed.pidfd_inode,
            },
            broker_hold: super::PeerHold::Native(pidfd),
            tools,
            floor: self.declaration.floor,
            provider,
        };
        let authorized = AuthorizedTarget {
            binding: target,
            root_scope: root,
            allowed_op: super::AllowedOp::CreateOnly,
            spec,
            staged_assets: assets,
            policy,
            session,
        };
        self.declaration.require_matching(&authorized)?;
        if self.catalog.provider_binding() != authorized.policy.provider {
            return Err(Refusal::Identity);
        }
        super::require_native_broker(proof, &authorized)?;
        self.revalidate()?;
        Ok(authorized)
    }

    pub(super) fn prepare_authorized<'a, G: super::CapacityGate, C: super::Clock>(
        &'a mut self,
        target: AuthorizedTarget,
        native: NativePrepare<'a, G, C>,
    ) -> Decision<super::DispatchTicket<'a, G, C>> {
        self.revalidate()?;
        if self.journal.loaded.index != 0 {
            return Err(Refusal::Uncertain);
        }
        self.declaration.require_matching(&target)?;
        if self.catalog.provider_binding() != target.policy.provider {
            return Err(Refusal::Identity);
        }
        let [store, journal, anchor] = self.custody.read_only().map_err(|_| Refusal::Identity)?;
        let view = super::ReadOnlyView {
            store: super::custody::Held::inspect(store, 0, 0o700, true)?,
            journal: super::custody::Held::inspect(journal, 0, 0o600, false)?,
            anchor: super::custody::Held::inspect(anchor, 0, 0o600, false)?,
            policy: self.declaration.document.policy.clone(),
        };
        super::prepare_inner(
            &mut self.journal,
            target,
            view,
            super::PrepareContext {
                capacity: native.capacity,
                clock: native.clock,
                enrollment: Some(&self.custody),
                broker_proof: Some(native.proof),
                accepted: Some(native.accepted),
                append_attempted: Some(native.attempted),
            },
        )
    }

    pub(super) fn authorize_owned_operation<'a>(
        &'a mut self,
        accepted: &'a crate::custody::V3Accepted,
        worker: &'a super::NativeWorkerCustody,
        broker: &crate::custody::VerifiedBrokerProcess,
    ) -> Decision<super::AuthorizedExisting<'a>> {
        self.revalidate()?;
        accepted
            .revalidate(&self.custody, broker, true)
            .map_err(|_| Refusal::Identity)?;
        self.catalog
            .require_public_target(accepted.uid(), accepted.target(), worker.target())?;
        let inputs = self.catalog.bind_native(&self.declaration)?;
        let original = worker.scope();
        if inputs.root.scope.seal != original.scope.seal
            || inputs.root.engine.seal != original.engine.seal
            || inputs.root.runtime_parent.seal != original.runtime_parent.seal
            || inputs.root.dispatch.seal != original.dispatch.seal
            || inputs.spec.exec_allowed() != worker.admin_exec_allowed()
        {
            return Err(Refusal::Identity);
        }
        let [store, journal, anchor] = self.custody.read_only().map_err(|_| Refusal::Identity)?;
        let view = super::ReadOnlyView {
            store: super::custody::Held::inspect(store, 0, 0o700, true)?,
            journal: super::custody::Held::inspect(journal, 0, 0o600, false)?,
            anchor: super::custody::Held::inspect(anchor, 0, 0o600, false)?,
            policy: self.declaration.document.policy.clone(),
        };
        super::AuthorizedExisting::new(
            super::runtime::operation_auth::OperationContext {
                journal: &mut self.journal,
                enrollment: &self.custody,
                worker,
                accepted,
                assets: inputs.assets,
                view,
                broker_sha256: self.declaration.document.policy.broker_sha256,
                worker_sha256: self.declaration.document.worker_sha256,
            },
            broker,
        )
    }

    pub(super) fn require_current_ready(
        &mut self,
        worker: &super::NativeWorkerCustody,
        broker: &crate::custody::VerifiedBrokerProcess,
    ) -> Decision<()> {
        self.revalidate()?;
        worker.require_original_live(broker)?;
        let commit = worker.verify_current_provider()?;
        if self
            .journal
            .loaded
            .ledger
            .committed_proof(worker.target())?
            != commit
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    pub(super) fn require_current_stopped(
        &mut self,
        worker: &super::NativeWorkerCustody,
        terminal: &crate::v3::schema::TerminalProof,
    ) -> Decision<()> {
        self.revalidate()?;
        if self.journal.loaded.ledger.stopped_proof(worker.target())? != terminal {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    pub(super) fn require_cache_stage(
        &mut self,
        worker: &super::NativeWorkerCustody,
        terminal: &crate::v3::schema::TerminalProof,
        broker: &crate::custody::VerifiedBrokerProcess,
    ) -> Decision<()> {
        self.require_current_stopped(worker, terminal)?;
        worker.require_retained_normal_wait(broker)?;
        worker.scope().require()?;
        worker.original_record()?.require()?;
        self.require_empty_provider(broker)
    }

    pub(super) fn require_empty_provider(
        &mut self,
        broker: &crate::custody::VerifiedBrokerProcess,
    ) -> Decision<()> {
        self.revalidate()?;
        broker.require().map_err(|_| Refusal::Identity)?;
        if broker.sha256() != self.declaration.document.policy.broker_sha256 {
            return Err(Refusal::Identity);
        }
        let expected = self.catalog.provider_binding();
        let actual =
            crate::v3::host_resources::observe_catalog_cgroups(&expected.limits.controls())?;
        let seals = [
            expected.allocation_cgroup_seal,
            expected.provider_cgroup_seal,
            expected.management_cgroup_seal,
        ];
        if actual != seals.map(|s| [s.device, s.inode, s.mount]) {
            return Err(Refusal::Identity);
        }
        self.revalidate()
    }

    pub(super) fn observe_retired(
        &mut self,
        accepted: &crate::custody::V3Accepted,
        worker: &super::NativeWorkerCustody,
        proof: &crate::v3::schema::PurgeProof,
        broker: &crate::custody::VerifiedBrokerProcess,
    ) -> Decision<()> {
        accepted
            .revalidate(&self.custody, broker, true)
            .map_err(|_| Refusal::Identity)?;
        self.catalog
            .require_public_target(accepted.uid(), accepted.target(), worker.target())?;
        self.require_empty_provider(broker)?;
        worker.require_retained_normal_wait(broker)?;
        if self.journal.loaded.ledger.purged_proof(worker.target())? != proof {
            return Err(Refusal::Identity);
        }
        Ok(())
    }

    pub(super) fn append_verified_purged(
        &mut self,
        worker: &super::NativeWorkerCustody,
        context: &super::cache_retirement::CacheContext<'_>,
        cache: &super::cache_retirement::VerifiedCacheRetirement,
        broker: &crate::custody::VerifiedBrokerProcess,
    ) -> Decision<crate::v3::schema::PurgeProof> {
        use crate::v3::{
            ledger::Outcome,
            schema::{Event, PurgeProof},
        };
        let prior = context.prior;
        let engine = context.purge;
        if context.target != worker.target()
            || context.dispatch.digest != worker.original_record()?.digest
        {
            return Err(Refusal::Identity);
        }
        self.require_cache_stage(worker, prior, broker)?;
        cache.revalidate(context)?;
        let proof = PurgeProof {
            retired: vec![engine.retired()],
            released_cids: vec![engine.released()],
            last_terminal_v3_sha256: prior.terminal_v3_sha256,
            plan_sha256: engine.plan_sha256(),
            ledger_tip_sha256: engine.ledger_tip_sha256(),
            completion_sha256: engine.completion_sha256(),
            cid_release_sha256: engine.cid_release_sha256(),
            cache_retirement_sha256: cache.sha256(),
        };
        let event = Event::Purge {
            target: worker.target().clone(),
            proof: proof.clone(),
        };
        let mut candidate = self.journal.loaded.ledger.clone();
        if candidate.apply(&event)? != Outcome::Changed {
            return Err(Refusal::Identity);
        }
        self.journal
            .append(event, candidate)
            .map_err(|_| Refusal::Uncertain)?;
        self.require_empty_provider(broker)
            .map_err(|_| Refusal::Uncertain)?;
        worker
            .require_retained_normal_wait(broker)
            .map_err(|_| Refusal::Uncertain)?;
        cache.revalidate(context).map_err(|_| Refusal::Uncertain)?;
        if self.journal.loaded.ledger.purged_proof(worker.target())? != &proof {
            return Err(Refusal::Uncertain);
        }
        Ok(proof)
    }

    pub(super) fn append_verified_ready(
        &mut self,
        worker: &super::NativeWorkerCustody,
        proof: &super::receipt_proof::VerifiedReady,
        marker: &super::custody::SealedRecord,
        broker: &crate::custody::VerifiedBrokerProcess,
    ) -> Decision<()> {
        use crate::v3::{ledger::Outcome, schema::Event};
        self.revalidate()?;
        marker.require()?;
        worker.require_original_live(broker)?;
        proof.revalidate(
            worker.scope(),
            worker.target(),
            worker.original_record()?,
            worker.admin_exec_allowed(),
        )?;
        let event = Event::Commit {
            target: worker.target().clone(),
            proof: proof.commit().clone(),
        };
        let mut candidate = self.journal.loaded.ledger.clone();
        if candidate.apply(&event)? != Outcome::Changed {
            return Err(Refusal::Identity);
        }
        self.journal
            .append(event, candidate)
            .map_err(|_| Refusal::Uncertain)?;
        self.revalidate().map_err(|_| Refusal::Uncertain)?;
        if self
            .journal
            .loaded
            .ledger
            .committed_proof(worker.target())?
            != proof.commit()
        {
            return Err(Refusal::Uncertain);
        }
        marker.require()?;
        worker
            .require_original_live(broker)
            .map_err(|_| Refusal::Uncertain)?;
        proof
            .revalidate(
                worker.scope(),
                worker.target(),
                worker.original_record()?,
                worker.admin_exec_allowed(),
            )
            .map_err(|_| Refusal::Uncertain)
    }
    pub(super) fn append_verified_stopped(
        &mut self,
        worker: &super::NativeWorkerCustody,
        proof: &super::receipt_proof::VerifiedStopped,
        broker: &crate::custody::VerifiedBrokerProcess,
    ) -> Decision<()> {
        use crate::v3::{ledger::Outcome, schema::Event};
        self.revalidate()?;
        worker.require_retained_normal_wait(broker)?;
        let prior = worker.retained_commit()?;
        if self
            .journal
            .loaded
            .ledger
            .committed_proof(worker.target())?
            != prior
        {
            return Err(Refusal::Identity);
        }
        proof.revalidate(worker.scope(), worker.target(), prior)?;
        let event = Event::Stop {
            target: worker.target().clone(),
            proof: proof.terminal().clone(),
        };
        let mut candidate = self.journal.loaded.ledger.clone();
        if candidate.apply(&event)? != Outcome::Changed {
            return Err(Refusal::Identity);
        }
        self.journal
            .append(event, candidate)
            .map_err(|_| Refusal::Uncertain)?;
        self.revalidate().map_err(|_| Refusal::Uncertain)?;
        worker
            .require_retained_normal_wait(broker)
            .map_err(|_| Refusal::Uncertain)?;
        if self.journal.loaded.ledger.stopped_proof(worker.target())? != proof.terminal() {
            return Err(Refusal::Uncertain);
        }
        proof
            .revalidate(worker.scope(), worker.target(), prior)
            .map_err(|_| Refusal::Uncertain)
    }
    pub(crate) fn revalidate(&mut self) -> Decision<()> {
        self.custody.revalidate().map_err(|_| Refusal::Identity)?;
        let bytes = self.custody.policy_bytes().map_err(|_| Refusal::Identity)?;
        if hash(bytes) != self.declaration.digest
            || hash(
                self.custody
                    .catalog_bytes()
                    .map_err(|_| Refusal::Identity)?,
            ) != self.catalog.digest
        {
            return Err(Refusal::Identity);
        }
        self.catalog.require_store(&self.view.store)?;
        self.view.before(&mut self.journal)
    }
}
