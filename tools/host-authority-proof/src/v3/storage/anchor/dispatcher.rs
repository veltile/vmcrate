//! Private v3 broker dispatch transaction. No public constructor, caller
//! deserialization, process launch, positive reply or provider activation.
//! Module remains test-only until trusted root enrollment/staging/peer and
//! registered runtime namespace adapters are independently qualified.
mod custody;
mod replay;
#[cfg(test)]
mod tests;

use self::custody::{HeldAssets, HeldRootScope, HeldTools, Seal, SealedRecord, TOOL_PATHS};
use self::replay::{ReadOnlyView, Snapshot};
use super::super::Journal;
use crate::ledger::{Budget, Digest};
use crate::v3::host_resources::{HostResources, HostSample, ResourceCapacity};
use crate::v3::ledger::Outcome;
use crate::v3::schema::{Event, Policy, Target, valid_digest};
use crate::{Decision, Refusal};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::fs::File;
use std::mem::MaybeUninit;
use std::os::{fd::AsRawFd as _, unix::fs::MetadataExt as _};

const MAX_SPEC: usize = 16 * 1024;
const MAX_DEADLINE_MS: u64 = 20_000;
const SCHEMA: &str = "veltile.dev/private-worker-dispatch/v1";
const ENVELOPE_SCHEMA: &str = "veltile.dev/private-worker-dispatch-envelope/v1";

// The shared A1 parser result is opaque and independently derived from
// exact manifest bytes. It does not authorize a provider or engine path.
use project_spec::CanonicalWorkerSpec;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
struct ProcessSeal {
    pid: u32,
    birth: u64,
    pidfd_device: u64,
    pidfd_inode: u64,
}
impl ProcessSeal {
    fn valid(self) -> bool {
        self.pid >= 2 && self.birth > 0 && self.pidfd_device > 0 && self.pidfd_inode > 0
    }
}

// Native PIDFD custody cannot be reconstructed from a numeric PID. The
// native verifier/launcher must supply the actual held descriptor; tests
// carry a separate explicit synthetic variant and never fake a native fd.
enum PeerHold {
    Native(File),
    #[cfg(test)]
    Synthetic,
}
impl PeerHold {
    fn require(&self, seal: ProcessSeal) -> Decision<()> {
        match self {
            Self::Native(pidfd) => {
                let meta = pidfd.metadata()?;
                let mut fs = MaybeUninit::<libc::statfs>::uninit();
                // SAFETY: retained fd, writable output; no process effect.
                if unsafe { libc::fstatfs(pidfd.as_raw_fd(), fs.as_mut_ptr()) } != 0 {
                    return Err(Refusal::Identity);
                }
                // SAFETY: successful fstatfs initialized output.
                let fs = unsafe { fs.assume_init() };
                if i128::from(fs.f_type) != 0x5049_4446
                    || meta.dev() != seal.pidfd_device
                    || meta.ino() != seal.pidfd_inode
                {
                    return Err(Refusal::Identity);
                }
                let mut poll = libc::pollfd {
                    fd: pidfd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: valid single held descriptor, nonblocking liveness observation.
                if unsafe { libc::poll(&raw mut poll, 1, 0) } != 0 || poll.revents != 0 {
                    return Err(Refusal::Uncertain);
                }
                Ok(())
            }
            #[cfg(test)]
            Self::Synthetic => Ok(()),
        }
    }
}

/// Must be derived from a verified enrolled root process/executable and
/// immutable policy, not from the old HOLD-only v2 Enrollment or raw DTO.
struct VerifiedEnrollment {
    policy: Policy,
    enrollment_sha256: Digest,
    worker_sha256: Digest,
    broker: ProcessSeal,
    broker_hold: PeerHold,
    tools: HeldTools,
    floor: ResourceCapacity,
}

struct SessionSeal {
    boot_id: String,
    broker_incarnation: Digest,
    session_nonce: Digest,
    dispatch_id: Digest,
    deadline_ms: u64,
}
impl SessionSeal {
    fn require_fresh(&self, now_ms: u64) -> Decision<()> {
        if ![
            self.broker_incarnation,
            self.session_nonce,
            self.dispatch_id,
        ]
        .into_iter()
        .all(valid_digest)
            || self.deadline_ms <= now_ms
            || self.deadline_ms - now_ms > MAX_DEADLINE_MS
        {
            return Err(Refusal::Stale);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum AllowedOp {
    CreateOnly,
}

/// No Deserialize, Clone or external constructor. A production adapter must
/// independently verify the parser, root-owned fixed scope, staged assets,
/// short runtime namespace and genuine enrolled peer before constructing it.
struct AuthorizedTarget {
    binding: Target,
    root_scope: HeldRootScope,
    allowed_op: AllowedOp,
    spec: CanonicalWorkerSpec,
    staged_assets: HeldAssets,
    policy: VerifiedEnrollment,
    session: SessionSeal,
}
impl AuthorizedTarget {
    fn require(&self, now_ms: u64) -> Decision<()> {
        self.session.require_fresh(now_ms)?;
        self.root_scope.require()?;
        self.policy.broker_hold.require(self.policy.broker)?;
        self.policy.tools.require()?;
        self.staged_assets.require()?;
        self.staged_assets.require_named(&self.root_scope.scope)?;
        self.require_binding()?;
        self.require_spec()
    }

    fn require_seals(&self, view: &ReadOnlyView) -> Decision<()> {
        let seals = [
            self.root_scope.scope.seal,
            self.staged_assets.manifest.seal,
            self.staged_assets.kernel.seal,
            self.staged_assets.image.seal,
            view.store.seal,
            view.journal.seal,
            view.anchor.seal,
            self.root_scope.engine.seal,
            self.root_scope.dispatch.seal,
            self.root_scope.runtime_parent.seal,
        ];
        let root_mount = self.root_scope.scope.seal.mount;
        for (i, seal) in seals.iter().enumerate() {
            if seal.mount != root_mount
                || seals[..i]
                    .iter()
                    .any(|old| old.device == seal.device && old.inode == seal.inode)
            {
                return Err(Refusal::Identity);
            }
        }
        for tool in self.policy.tools.seals() {
            if seals
                .iter()
                .any(|held| held.device == tool.device && held.inode == tool.inode)
            {
                return Err(Refusal::Identity);
            }
        }
        Ok(())
    }

    fn require_binding(&self) -> Decision<()> {
        let binding = &self.binding.binding;
        let scope = binding.scope;
        let engine = self.root_scope.engine.seal;
        if !matches!(self.allowed_op, AllowedOp::CreateOnly)
            || !self.binding.valid_create(&self.policy.policy)
            || self.binding.boot_id != self.session.boot_id
            || scope.state_device != engine.device
            || scope.state_inode != engine.inode
            || scope.state_mount_id != engine.mount
            || scope.state_birth_identity != hash(&canonical(&engine)?)
            || scope.canonical_state_path_sha256 != self.root_scope.path_sha256
            || !self.policy.broker.valid()
            || !valid_digest(self.policy.enrollment_sha256)
            || !valid_digest(self.policy.worker_sha256)
            || self.policy.worker_sha256 != scope.engine_sha256
            || self.policy.worker_sha256 == self.policy.policy.broker_sha256
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }

    fn require_spec(&self) -> Decision<()> {
        let binding = &self.binding.binding;
        let spec = &self.spec;
        let disk = u64::from(spec.disk_gb())
            .checked_mul(1 << 30)
            .ok_or(Refusal::Capacity)?;
        let spawn = canonical_spawn(&self.binding, &self.root_scope)?;
        if !valid_digest(spec.canonical_sha256())
            || spawn.is_empty()
            || spawn.len() > MAX_SPEC
            || hash(&spawn) != self.binding.spec_sha256
            || spec.machine() != binding.key.machine
            || spec.manifest_sha256() != binding.manifest_sha256
            || spec.image_sha256() != binding.image_sha256
            || spec.cpu() != binding.compute.vcpu
            || spec.memory_mib() != binding.compute.memory_mib
            || disk != binding.compute.disk_bytes
            || self.staged_assets.manifest_sha256 != spec.manifest_sha256()
            || self.staged_assets.image_sha256 != spec.image_sha256()
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
}

// Rebuild exact engine Spawn from independently held root scope and typed
// ledger target. No raw Spawn supplied by app or caller is accepted.
fn canonical_spawn(target: &Target, root: &HeldRootScope) -> Decision<Vec<u8>> {
    canonical_spawn_for(target, &root.key, &root.runtime_id)
}
fn canonical_spawn_for(target: &Target, scope_key: &str, runtime_id: &str) -> Decision<Vec<u8>> {
    let state = custody::runtime_path(runtime_id)?;
    let key = &target.binding.key;
    let slot = format!("{state}/{}", key.machine);
    let bundle = format!("/var/lib/veltile/scopes/{scope_key}");
    canonical(&serde_json::json!({
        "attempt_id":target.attempt,
        "cpu":target.binding.compute.vcpu,
        "disk_id":target.binding.disk_id,
        "generation":key.generation,
        "image":bundle,
        "image_digest":format!("sha256:{}",hex(target.binding.image_sha256)),
        "intent":"create",
        "memory_mb":target.binding.compute.memory_mib,
        "name":key.machine,
        "overlay":format!("{slot}/overlay.img"),
        "owner_run_id":key.owner,
        "vsock_port_id":1024,
        "vsock_socket":format!("{slot}/rpc.sock")
    }))
}

/// A genuine native adapter obtains the identity from retained PIDFD,
/// executable pin and authenticated same-stream challenge. No production
/// constructor exists here; synthetic tests cannot create a live authority.
struct VerifiedWorker {
    process: ProcessSeal,
    hold: PeerHold,
    executable_sha256: Digest,
    challenge: Digest,
    dispatch_id: Digest,
}
impl VerifiedWorker {
    fn require(&self, target: &AuthorizedTarget) -> Decision<()> {
        self.hold.require(self.process)?;
        if !self.process.valid()
            || self.process == target.policy.broker
            || self.executable_sha256 != target.policy.worker_sha256
            || self.dispatch_id != target.session.dispatch_id
            || !valid_digest(self.challenge)
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
}

/// Independent monotonic clock; no caller-supplied wall time authorizes a
/// dispatch. Native clock and launcher integration remain a separate gate.
trait Clock {
    fn now_ms(&self) -> Decision<u64>;
}
trait CapacityGate {
    type Sample;
    fn require_store(&self, store: &File, allocation: &File) -> Decision<()>;
    fn sample(&self, complete: Budget, floor: ResourceCapacity) -> Decision<Self::Sample>;
    fn revalidate(
        &self,
        previous: &Self::Sample,
        complete: Budget,
        floor: ResourceCapacity,
    ) -> Decision<Self::Sample>;
}
struct NativeCapacity<'a, 'b>(&'a HostResources<'b>);
impl CapacityGate for NativeCapacity<'_, '_> {
    type Sample = HostSample;
    fn require_store(&self, store: &File, allocation: &File) -> Decision<()> {
        self.0.require_store_mount(store)?;
        self.0.require_store_mount(allocation)
    }
    fn sample(&self, complete: Budget, floor: ResourceCapacity) -> Decision<Self::Sample> {
        self.0.sample_and_check(complete, floor)
    }
    fn revalidate(
        &self,
        previous: &Self::Sample,
        complete: Budget,
        floor: ResourceCapacity,
    ) -> Decision<Self::Sample> {
        self.0.revalidate(previous, complete, floor)
    }
}

/// Exclusive Journal borrow survives the entire transaction. Neither a
/// duplicate request nor dropping this ticket can refund the generation.
/// No Clone/Deserialize; a ticket cannot be reconstructed after restart.
struct DispatchTicket<'a, G: CapacityGate, C: Clock> {
    journal: &'a mut Journal,
    target: AuthorizedTarget,
    view: ReadOnlyView,
    capacity: &'a G,
    clock: &'a C,
    sample: G::Sample,
    complete: Budget,
    event_sha256: Digest,
    snapshot: Snapshot,
}

fn prepare<'a, G: CapacityGate, C: Clock>(
    journal: &'a mut Journal,
    target: AuthorizedTarget,
    view: ReadOnlyView,
    capacity: &'a G,
    clock: &'a C,
) -> Decision<DispatchTicket<'a, G, C>> {
    target.require(clock.now_ms()?)?;
    journal.require_unchanged()?;
    view.before(journal)?;
    if target.policy.policy != view.policy {
        return Err(Refusal::Identity);
    }
    target.require_seals(&view)?;
    capacity.require_store(&view.store.file, &target.root_scope.engine.file)?;
    let event = Event::ReserveAndDispatch(target.binding.clone());
    let event_sha256 = hash(&serde_json::to_vec(&event).map_err(|_| Refusal::Corrupt)?);
    let mut candidate = journal.loaded.ledger.clone();
    if candidate.apply(&event)? != Outcome::Changed {
        return Err(Refusal::Identity);
    }
    let complete = candidate.summary()?.charged;
    let sample = capacity.sample(complete, target.policy.floor)?;
    target.require(clock.now_ms()?)?;
    journal.require_unchanged()?;
    view.require_same(journal)?;
    capacity.require_store(&view.store.file, &target.root_scope.engine.file)?;
    journal.append(event, candidate)?;
    capacity
        .require_store(&view.store.file, &target.root_scope.engine.file)
        .map_err(|_| Refusal::Stale)?;
    // From this point any failure is uncertainty/stale, never a free retry.
    let sample = capacity
        .revalidate(&sample, complete, target.policy.floor)
        .map_err(|_| Refusal::Stale)?;
    target
        .require(clock.now_ms()?)
        .map_err(|_| Refusal::Stale)?;
    let snapshot = view.verify(journal, event_sha256, &target.binding)?;
    Ok(DispatchTicket {
        journal,
        target,
        view,
        capacity,
        clock,
        sample,
        complete,
        event_sha256,
        snapshot,
    })
}

/// Canonical worker-facing projection is distinct from native serde-order
/// v3 Target and the earlier v2 HOLD-only DTO. Derived only from exact
/// typed target and fixed independently enrolled root/runtime identifiers.
#[derive(Debug, Eq, PartialEq, Serialize)]
struct ProjectedWorkerTarget<'a> {
    root_scope_key: &'a str,
    runtime_id: &'a str,
    name: &'a str,
    generation: &'a str,
    attempt: &'a str,
    disk: &'a str,
    owner: &'a str,
    image_sha256: String,
    cpu: u32,
    memory_mib: u64,
    disk_bytes: u64,
    engine_spawn_sha256: String,
}
impl<'a> ProjectedWorkerTarget<'a> {
    fn derive(target: &'a Target, scope_key: &'a str, runtime_id: &'a str) -> Self {
        let binding = &target.binding;
        Self {
            root_scope_key: scope_key,
            runtime_id,
            name: &binding.key.machine,
            generation: &binding.key.generation,
            attempt: &target.attempt,
            disk: &binding.disk_id,
            owner: &binding.key.owner,
            image_sha256: hex(binding.image_sha256),
            cpu: binding.compute.vcpu,
            memory_mib: binding.compute.memory_mib,
            disk_bytes: binding.compute.disk_bytes,
            engine_spawn_sha256: hex(target.spec_sha256),
        }
    }
    fn digest(&self) -> Decision<Digest> {
        Ok(hash(&canonical(self)?))
    }
}

#[derive(Serialize)]
struct DispatchRecord<'a> {
    schema: &'static str,
    stage: &'static str,
    installation: [u8; 16],
    boot_id: &'a str,
    broker_incarnation: Digest,
    session_nonce: Digest,
    dispatch_id: Digest,
    event_sha256: Digest,
    journal_index: u32,
    ledger_tip_sha256: Digest,
    journal_sha256: Digest,
    anchor_sha256: Digest,
    v3_target_sha256: Digest,
    declaration_sha256: Digest,
    engine_spawn_sha256: Digest,
    worker_target: ProjectedWorkerTarget<'a>,
    worker_target_sha256: Digest,
    worker_sha256: Digest,
    tool_paths: [&'static str; 3],
    tool_sha256: [Digest; 3],
    tool_seals: [Seal; 3],
    broker_sha256: Digest,
    enrollment_sha256: Digest,
    kernel_sha256: Digest,
    rootfs_sha256: Digest,
    root_scope_key: &'a str,
    runtime_id: &'a str,
    runtime_parent_seal: Seal,
    seals: [Seal; 7],
    engine_seal: Seal,
    dispatch_dir_seal: Seal,
    broker: ProcessSeal,
    worker: ProcessSeal,
    challenge: Digest,
    deadline_ms: u64,
    target: &'a Target,
}

/// Separate one-shot private dispatch envelope; never an old v2 observation
/// or authority by itself. Its digest bindings must match an independently
/// reopened immutable record and same-stream enrolled worker challenge.
#[derive(Debug, Eq, PartialEq, Serialize)]
struct DispatchEnvelope {
    schema: &'static str,
    stage: &'static str,
    dispatch_id: Digest,
    event_sha256: Digest,
    record_sha256: Digest,
    worker_target_sha256: Digest,
    session_nonce: Digest,
    challenge: Digest,
    deadline_ms: u64,
}
impl DispatchEnvelope {
    fn for_record(record: &DispatchRecord<'_>, raw: &[u8]) -> Decision<Self> {
        if canonical(record)? != raw {
            return Err(Refusal::Identity);
        }
        Ok(Self {
            schema: ENVELOPE_SCHEMA,
            stage: "dispatch_reserved",
            dispatch_id: record.dispatch_id,
            event_sha256: record.event_sha256,
            record_sha256: hash(raw),
            worker_target_sha256: record.worker_target_sha256,
            session_nonce: record.session_nonce,
            challenge: record.challenge,
            deadline_ms: record.deadline_ms,
        })
    }
    fn require(&self, record: &DispatchRecord<'_>, raw: &[u8]) -> Decision<()> {
        if *self != Self::for_record(record, raw)? {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
}

impl<'a, G: CapacityGate, C: Clock> DispatchTicket<'a, G, C> {
    fn require(&mut self) -> Decision<()> {
        self.target
            .require(self.clock.now_ms()?)
            .map_err(|_| Refusal::Stale)?;
        self.target.require_seals(&self.view)?;
        self.capacity
            .require_store(&self.view.store.file, &self.target.root_scope.engine.file)
            .map_err(|_| Refusal::Stale)?;
        let observed = self
            .view
            .verify(self.journal, self.event_sha256, &self.target.binding)?;
        if observed != self.snapshot || self.journal.summary()?.charged != self.complete {
            return Err(Refusal::Uncertain);
        }
        self.sample = self
            .capacity
            .revalidate(&self.sample, self.complete, self.target.policy.floor)
            .map_err(|_| Refusal::Stale)?;
        Ok(())
    }

    fn record(&self, worker: &VerifiedWorker) -> Decision<DispatchRecord<'_>> {
        worker.require(&self.target)?;
        let t = &self.target;
        let tip = self.snapshot.tip;
        let worker_target =
            ProjectedWorkerTarget::derive(&t.binding, &t.root_scope.key, &t.root_scope.runtime_id);
        let worker_target_sha256 = worker_target.digest()?;
        Ok(DispatchRecord {
            schema: SCHEMA,
            stage: "dispatch_reserved",
            installation: t.policy.policy.installation,
            boot_id: &t.session.boot_id,
            broker_incarnation: t.session.broker_incarnation,
            session_nonce: t.session.session_nonce,
            dispatch_id: t.session.dispatch_id,
            event_sha256: self.event_sha256,
            journal_index: tip.index,
            ledger_tip_sha256: tip.tip,
            journal_sha256: tip.prefix,
            anchor_sha256: self.snapshot.anchor_sha256,
            v3_target_sha256: hash(&serde_json::to_vec(&t.binding).map_err(|_| Refusal::Corrupt)?),
            declaration_sha256: t.spec.canonical_sha256(),
            engine_spawn_sha256: t.binding.spec_sha256,
            worker_target,
            worker_target_sha256,
            worker_sha256: t.policy.worker_sha256,
            tool_paths: TOOL_PATHS,
            tool_sha256: t.policy.tools.digests,
            tool_seals: t.policy.tools.seals(),
            broker_sha256: t.policy.policy.broker_sha256,
            enrollment_sha256: t.policy.enrollment_sha256,
            kernel_sha256: t.staged_assets.kernel_sha256,
            rootfs_sha256: t.staged_assets.rootfs_sha256,
            root_scope_key: &t.root_scope.key,
            runtime_id: &t.root_scope.runtime_id,
            runtime_parent_seal: t.root_scope.runtime_parent.seal,
            seals: [
                t.root_scope.scope.seal,
                t.staged_assets.manifest.seal,
                t.staged_assets.kernel.seal,
                t.staged_assets.image.seal,
                self.view.store.seal,
                self.view.journal.seal,
                self.view.anchor.seal,
            ],
            engine_seal: t.root_scope.engine.seal,
            dispatch_dir_seal: t.root_scope.dispatch.seal,
            broker: t.policy.broker,
            worker: worker.process,
            challenge: worker.challenge,
            deadline_ms: t.session.deadline_ms,
            target: &t.binding,
        })
    }

    /// Consumes the one-shot ticket. The callback is a *private test-only*
    /// seam in this quarantined module, not a production launcher/permit.
    /// Once the record exists, timeout/failure leaves both charge and record.
    fn dispatch(
        mut self,
        worker: VerifiedWorker,
        deliver: impl FnOnce(&SealedRecord, &[u8], &ReadOnlyView, &VerifiedWorker) -> Decision<()>,
    ) -> Decision<()> {
        self.require()?;
        let raw = canonical(&self.record(&worker)?)?;
        let envelope = DispatchEnvelope::for_record(&self.record(&worker)?, &raw)?;
        let envelope_raw = canonical(&envelope)?;
        let record = self
            .target
            .root_scope
            .seal_record(self.target.session.dispatch_id, &raw)?;
        record.require()?;
        self.view
            .verify_independent(self.snapshot, self.event_sha256, &self.target.binding)?;
        self.require()?;
        record.require()?;
        worker.require(&self.target)?;
        self.target.session.require_fresh(self.clock.now_ms()?)?;
        let sealed_raw = record.bytes()?;
        if record.digest != envelope.record_sha256 || sealed_raw != raw {
            return Err(Refusal::Uncertain);
        }
        envelope.require(&self.record(&worker)?, &sealed_raw)?;
        self.target.session.require_fresh(self.clock.now_ms()?)?;
        deliver(&record, &envelope_raw, &self.view, &worker).map_err(|_| Refusal::Uncertain)
    }
}

fn hash(bytes: &[u8]) -> Digest {
    Sha256::digest(bytes).into()
}
fn canonical(value: &impl Serialize) -> Decision<Vec<u8>> {
    let value = serde_json::to_value(value).map_err(|_| Refusal::Corrupt)?;
    serde_json::to_vec(&value).map_err(|_| Refusal::Corrupt)
}
fn hex(bytes: Digest) -> String {
    use std::fmt::Write as _;
    let mut name = String::with_capacity(64);
    for byte in bytes {
        // Writing to String cannot fail.
        let _ = write!(name, "{byte:02x}");
    }
    name
}
