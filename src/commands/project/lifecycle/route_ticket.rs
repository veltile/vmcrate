//! Exact actual project scope and staged spawn fingerprint read-only ticket.
//! Holds only existing app operation guards. No account/root permit or
//! route/provider authority; no entry point exposes this ticket yet.
#![allow(dead_code, reason = "Private route coordinator not yet wired")]
use super::{DesiredMachine, Phase, ProjectScope, decide_machine, manifest_snapshot_bytes};
use crate::{
    application::{
        admission::authority::PlannedStart,
        routes::{read_route_manifest, read_route_registry},
    },
    backends::micro::{RouteSpawnExpectation, RouteSpawnPin, route_spawn_pin},
    operation_lock::{AdmissionMode, OperationLocks},
};
use anyhow::{Context as _, Result, bail};
use sha2::{Digest as _, Sha256};
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
    time::Duration,
};

fn open_root(path: &Path) -> Result<File> {
    if path.canonicalize()? != path {
        bail!("HOLD: route project root not canonical");
    }
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?)
}
fn verify_scope(scope: &ProjectScope) -> Result<()> {
    if scope.manifest.canonicalize()? != scope.manifest
        || format!(
            "p{:x}",
            Sha256::digest(scope.manifest.as_os_str().as_encoded_bytes())
        ) != scope.owner
    {
        bail!("HOLD: route project canonical owner differs");
    }
    Ok(())
}

/// Real exclusive admission.lock + sorted VM locks. Original root and
/// original lock directory are retained *before* acquisition and checked
/// afterwards; no account quota or physical growth permission is implied.
struct GuardOnly<'a> {
    scope: &'a ProjectScope,
    root: File,
    lock_directory: File,
    locks: OperationLocks,
}
impl<'a> GuardOnly<'a> {
    fn hold(scope: &'a ProjectScope, names: &[String; 2]) -> Result<Self> {
        verify_scope(scope)?;
        if names[0] == names[1] {
            bail!("HOLD: route peer names identical");
        }
        let root = open_root(&scope.ctx.state.dir)?;
        let lock_directory = OperationLocks::open_existing_route_lock_directory(&root)?;
        let locks = OperationLocks::acquire(
            &scope.ctx.state,
            AdmissionMode::Exclusive,
            names,
            Duration::ZERO,
        )?;
        let held = Self {
            scope,
            root,
            lock_directory,
            locks,
        };
        held.verify()?;
        Ok(held)
    }
    fn verify(&self) -> Result<()> {
        verify_scope(self.scope)?;
        OperationLocks::verify_same_route_root(&self.root, &open_root(&self.scope.ctx.state.dir)?)?;
        self.locks
            .verify_held_route_locks(&self.root, &self.lock_directory)
    }
}

/// Root-coordinator-approved planned pair. No constructor until E's actual
/// P1/P2 authenticated session and independent anchor can supply it. Do not
/// derive authority from the mutable manifest/registry or CLI argument.
struct ApprovedRoutePair {
    starts: [PlannedStart; 2], // directional source,destination
    service: String,
    owner: String,
    fingerprint: String,
    staged_registry: [u8; 32],
    staged_peers: [ApprovedPeerPin; 2],
    engine_sha256: [u8; 32],
}
struct ApprovedPeerPin {
    image_digest: String,
    metadata: [u8; 32],
    spawn: [u8; 32],
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct PeerPin {
    name: String,
    generation: String,
    attempt: String,
    desired: DesiredMachine,
    metadata: [u8; 32],
    spawn: [u8; 32],
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct ExactProjectPins {
    owner: String,
    manifest: String,
    registry: [u8; 32],
    source: PeerPin,
    destination: PeerPin,
    engine: [u8; 32],
    service_port: u16,
}

fn checked_id(value: &str) -> bool {
    value.len() == 32
        && value.bytes().any(|b| b != b'0')
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn peer_pin(
    scope: &ProjectScope,
    document: &crate::project::ProjectDocument,
    registry: &super::ProjectState,
    planned: &PlannedStart,
) -> Result<PeerPin> {
    if !checked_id(&planned.generation) || !checked_id(&planned.attempt) {
        bail!("HOLD: route planned identity invalid");
    }
    let spec = document
        .machines
        .iter()
        .find(|spec| spec.name == planned.name)
        .context("route peer missing from manifest")?;
    let root = scope
        .manifest
        .parent()
        .context("route manifest parent missing")?;
    // Use the actual existing individual machine compiler, not desired_of
    // (which correctly refuses public route application in this release).
    let (_, desired) = decide_machine(root, spec.clone())?;
    let expected_memory_mib = planned.memory_mib;
    if desired.backend != "micro"
        || desired.network
        || desired.cpu != planned.cpu
        || desired.memory != expected_memory_mib
    {
        bail!("HOLD: route peer desired profile/resources differ");
    }
    let run = registry
        .machines
        .get(&planned.name)
        .context("route staged project record missing")?;
    let expected_attempt_id = planned.attempt.as_str();
    if run.generation != planned.generation
        || run.attempt_id != expected_attempt_id
        || run.phase != Phase::CreatePending
        || run.operation.as_deref() != Some("create")
        || run.disk_id.is_some()
        || run.desired != desired
        || run.utm_import.is_some()
    {
        bail!("HOLD: route peer is not the exact fresh staged project run");
    }
    let expected = RouteSpawnExpectation {
        name: &planned.name,
        owner_run_id: &scope.owner,
        generation: &planned.generation,
        attempt: &planned.attempt,
        image: &desired.image,
        image_digest: &desired.digest,
        cpu: desired.cpu,
        memory: desired.memory,
    };
    let pin: RouteSpawnPin = route_spawn_pin(&scope.ctx.cfg, &expected)?;
    Ok(PeerPin {
        name: planned.name.clone(),
        generation: planned.generation.clone(),
        attempt: planned.attempt.clone(),
        desired,
        metadata: pin.metadata(),
        spawn: pin.spawn(),
    })
}
fn route_service_port(
    manifest: &super::ManifestSnapshot,
    approved: &ApprovedRoutePair,
) -> Result<u16> {
    let a = &approved.starts[0];
    let b = &approved.starts[1];
    if !manifest
        .document
        .routes
        .iter()
        .any(|r| r.from == a.name && r.to == b.name && r.service == approved.service)
    {
        bail!("HOLD: exact directional service absent from route manifest");
    }
    manifest
        .document
        .machines
        .iter()
        .find(|m| m.name == b.name)
        .and_then(|m| {
            m.services
                .iter()
                .find(|s| s.name == approved.service && s.protocol == "tcp")
        })
        .map(|s| s.port)
        .context("route destination TCP service absent")
}
fn snapshot(guards: &GuardOnly<'_>, approved: &ApprovedRoutePair) -> Result<ExactProjectPins> {
    guards.verify()?;
    if approved.engine_sha256 == [0; 32]
        || approved.staged_registry == [0; 32]
        || approved.starts[0].attempt == approved.starts[1].attempt
    {
        bail!("HOLD: route pair/engine independent pin absent");
    }
    let scope = guards.scope;
    // Parse/hash the exact same bounded held bytes. Never call ordinary
    // path-read helpers first (or at all) on the private route ticket path.
    let manifest = manifest_snapshot_bytes(read_route_manifest(&scope.manifest)?)?;
    let registry_bytes = read_route_registry(&guards.root)?;
    let registry_hash: [u8; 32] = Sha256::digest(&registry_bytes).into();
    let registry = scope.decode_state(Ok(registry_bytes))?;
    if scope.owner != approved.owner
        || manifest.fingerprint != approved.fingerprint
        || registry_hash != approved.staged_registry
    {
        bail!("HOLD: live project scope differs from independent staged approval");
    }
    let a = &approved.starts[0];
    let b = &approved.starts[1];
    let port = route_service_port(&manifest, approved)?;
    let source = peer_pin(scope, &manifest.document, &registry, a)?;
    let destination = peer_pin(scope, &manifest.document, &registry, b)?;
    for (peer, pin) in [&source, &destination]
        .into_iter()
        .zip(&approved.staged_peers)
    {
        if peer.desired.digest != pin.image_digest
            || peer.metadata != pin.metadata
            || peer.spawn != pin.spawn
            || pin.metadata == [0; 32]
            || pin.spawn == [0; 32]
        {
            bail!("HOLD: staged image/metadata/spawn differ from independently approved peer");
        }
    }
    // Recheck actual snapshot fingerprint after reading both held metadata
    // bindings. Engine verifies the actual retained Binding before any boot.
    if manifest_snapshot_bytes(read_route_manifest(&scope.manifest)?)?.fingerprint
        != manifest.fingerprint
        || <[u8; 32]>::from(Sha256::digest(read_route_registry(&guards.root)?)) != registry_hash
    {
        bail!("HOLD: project changed during route pin capture");
    }
    guards.verify()?;
    Ok(ExactProjectPins {
        owner: scope.owner.clone(),
        manifest: manifest.fingerprint,
        registry: registry_hash,
        source,
        destination,
        engine: approved.engine_sha256,
        service_port: port,
    })
}

/// Opaque read-only ticket: not a host/account/route permit. A future
/// coordinator retains it through all anchor handoffs.
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct HeldRouteProjectTicket<'a> {
    guards: GuardOnly<'a>,
    approved: &'a ApprovedRoutePair,
    expected: ExactProjectPins,
}
impl<'a> HeldRouteProjectTicket<'a> {
    fn hold(scope: &'a ProjectScope, approved: &'a ApprovedRoutePair) -> Result<Self> {
        let names = [
            approved.starts[0].name.clone(),
            approved.starts[1].name.clone(),
        ];
        let guards = GuardOnly::hold(scope, &names)?;
        let expected = snapshot(&guards, approved)?;
        Ok(Self {
            guards,
            approved,
            expected,
        })
    }
    pub(crate) fn verify(&self) -> Result<()> {
        if snapshot(&self.guards, self.approved)? != self.expected {
            bail!("HOLD: actual route project ticket changed");
        }
        Ok(())
    }
    pub(crate) const fn root(&self) -> &File {
        &self.guards.root
    }
    pub(crate) const fn engine_sha256(&self) -> [u8; 32] {
        self.expected.engine
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{backends::BackendKind, config::Config, ctx::Ctx, state::State};
    use std::fs;

    #[test]
    fn real_project_guard_only_holds_actual_admission_without_quota_or_provider() -> Result<()> {
        let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "route-project-guard");
        let manifest = fixture.join("veltile.yaml");
        fs::write(
            &manifest,
            b"apiVersion: veltile.dev/v1alpha1\nkind: Project\n",
        )?;
        let cfg = Config {
            tart_bin: "/missing/tart".into(),
            micro_bin: "/missing/vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Micro,
            locale: crate::i18n::Locale::En,
            default_cpu: "1".into(),
            default_memory_mb: "512".into(),
            state_dir: fixture.join("state"),
        };
        let ctx = Ctx {
            state: State::new(cfg.state_dir.clone()),
            cfg,
        };
        let scope = ProjectScope::open(&ctx, &manifest)?;
        // Existing real project admission lock and root provisioning only.
        let ordinary = scope.lock()?;
        drop(ordinary);
        let names = ["beta".to_owned(), "alpha".to_owned()];
        let guard = GuardOnly::hold(&scope, &names)?;
        guard.verify()?;
        assert_eq!(guard.locks.names(), &["alpha", "beta"]);
        assert!(
            OperationLocks::acquire(
                &scope.ctx.state,
                AdmissionMode::Exclusive,
                &[],
                Duration::ZERO
            )
            .is_err()
        );
        // Changing the canonical manifest path owner refuses; no ticket or
        // fake account pressure/physical permit was ever constructed.
        fs::rename(&manifest, fixture.join("moved.yaml"))?;
        assert!(guard.verify().is_err());
        drop(guard);
        Ok(())
    }
}
