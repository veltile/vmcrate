//! Host-admitted delegation into the existing micro backend spawn path.
use crate::{
    api,
    backends::BackendKind,
    ctx::Ctx,
    delegation::{DelegationJournal, DelegationReaper, IssueOutcome, Lease, LeasePhase},
    delegation_policy::{DelegationPolicy, DelegationRequest},
};

enum ProofVerdict {
    Valid,
    Missing,
    Invalid(String),
    Unknown(String),
}

fn classify_stop_result(result: Result<Option<Result<()>>>) -> ProofVerdict {
    match result {
        Ok(None) => ProofVerdict::Missing,
        Ok(Some(Ok(()))) => ProofVerdict::Valid,
        Ok(Some(Err(error))) => ProofVerdict::Invalid(format!("{error:#}")),
        Err(error) => ProofVerdict::Unknown(format!("{error:#}")),
    }
}

fn require_valid_stop(verdict: ProofVerdict, context: &str) -> Result<()> {
    match verdict {
        ProofVerdict::Valid => Ok(()),
        ProofVerdict::Missing => bail!("{context}: proof is missing"),
        ProofVerdict::Invalid(reason) => bail!("{context}: invalid proof: {reason}"),
        ProofVerdict::Unknown(reason) => bail!("{context}: proof outcome is unknown: {reason}"),
    }
}
use anyhow::{Context, Result, bail};
use std::path::PathBuf;

fn policy_path() -> Result<PathBuf> {
    Ok(crate::platform::home_dir().join(".config/vmcrate/delegation.toml"))
}

/// A delegated image source resolved to materializable bytes, before any
/// mutation. The allowlisted digest is the authorization identity; the
/// runtime needs a concrete bundle to clone.
enum ResolvedImage {
    /// A local bundle directory (`vmlinux` + `rootfs.ext4`), the only form
    /// the micro backend can clone today.
    LocalBundle(PathBuf),
}

/// `LocalBundle` from `--image`, or a digest resolved through the vmicro
/// image manifest. A provider-image variant stays unresolvable: no provider
/// store exists that could map such an identity to bytes, so it fails
/// closed instead of cloning a name that can never boot.
fn resolve_image(
    cfg: &crate::config::Config,
    image: Option<&str>,
    digest: &str,
) -> Result<ResolvedImage> {
    if let Some(image) = image {
        return resolve_local_bundle(image, digest);
    }
    // Digest-only: ask the pinned runtime's manifest. The lookup is bounded
    // and read-only; a miss stays a refusal with the actionable pointer.
    let mut command = crate::backends::micro::vmicro_command(cfg)?;
    command.args(["image", "resolve", "--digest", digest]);
    let out = crate::backends::run_bounded(
        &mut command,
        api::backend_query_timeout()?.min(std::time::Duration::from_secs(5)),
        "vmicro image resolve",
    )
    .context("cannot resolve the delegation digest through vmicro")?;
    if out.status.success() {
        let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return resolve_local_bundle(&path, digest).context(format!(
            "the vmicro manifest recorded an unusable bundle for {digest}"
        ));
    }
    bail!(
        "digest-only delegation cannot be resolved: the vmicro image manifest has no \
         usable entry for {digest}; record one with `vmicro image add --path <bundle>` \
         or pass --image with a local bundle directory (see docs/micro/contract.md)"
    );
}

/// The bytes at hand must hash to the admitted digest before anything is
/// cloned: an allowlisted digest string is authorization, never proof.
fn resolve_local_bundle(image: &str, digest: &str) -> Result<ResolvedImage> {
    let path = PathBuf::from(image);
    if !path.is_dir() {
        bail!(
            "delegated image '{}' is not a local bundle directory",
            path.display()
        );
    }
    for required in ["vmlinux", "rootfs.ext4"] {
        if !path.join(required).is_file() {
            bail!(
                "delegated image '{}' is missing required file '{required}'",
                path.display()
            );
        }
    }
    let actual = api::micro_bundle_digest(&path)?;
    if actual != digest {
        bail!(
            "delegated image '{}' holds digest {actual}, but the request admits {digest}; \
             refusing to clone unverified bytes",
            path.display()
        );
    }
    Ok(ResolvedImage::LocalBundle(path))
}

/// Report a replayed lease. A replay never launches: the recorded lease is
/// history or a live record, and it is permission for nothing. It is
/// reported as-is when the instance it names can still be read or when the
/// record is settled (revoked or past expiry); a live record naming a
/// missing instance is an unconfirmed state and is refused with a concrete
/// reason — no automatic re-spawn, no automatic cleanup.
fn report_replay(
    cfg: &crate::config::Config,
    req: &DelegationRequest,
    lease: Lease,
) -> Result<i32> {
    let key = &req.idempotency_key;
    if lease.owner_run_id != req.owner_run_id {
        bail!("delegation replay belongs to another owner");
    }
    let name = lease.micro_id.clone();
    let now = crate::delegation_policy::unix_now()?;
    let expired = lease.expiry_unix <= now;
    if lease.phase != LeasePhase::Active || lease.revoked || expired {
        bail!(
            "delegation replay for key '{key}' is {:?}; refusing success",
            lease.phase
        );
    }
    if observe_lease(cfg, &lease)?.as_deref() != Some("running") {
        bail!(
            "delegation replay for key '{key}' holds lease '{name}' whose runtime binding is unconfirmed; \
             nothing was spawned or deleted"
        );
    }
    print_lease(&lease)?;
    Ok(0)
}

fn print_lease(lease: &Lease) -> Result<()> {
    println!("lease: {}", serde_json::to_string(lease)?);
    println!("guest socket: {}", lease.guest_socket_path);
    Ok(())
}

/// Run a command through the host-admitted delegation path.
#[allow(clippy::too_many_arguments)] // one admitted request aggregate; splitting would scatter the policy inputs
pub fn run(
    ctx: &Ctx,
    raw_vm: &str,
    digest: &str,
    image: Option<&str>,
    command: &str,
    cpu: u32,
    memory: u32,
    idem: &str,
) -> Result<i32> {
    let vm = ctx.normalize_name(raw_vm)?;
    let owner = ctx
        .state
        .read_conf(&vm)?
        .get("RUN_ID")
        .cloned()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "VM '{vm}' has no managed run identity; delegation requires vmcrate run"
            )
        })?;
    let path = policy_path()?;
    let policy = DelegationPolicy::load(&path).with_context(|| {
        format!(
            "delegation policy unavailable; configure {}",
            path.display()
        )
    })?;
    let req = DelegationRequest {
        idempotency_key: idem.into(),
        image_digest: digest.into(),
        // Keep the command as one opaque host-side string: it authorizes and
        // audits the delegation but never crosses the spawn wire (the vmicro
        // spawn contract has no command field).
        cmd: vec![command.to_owned()],
        cpu,
        memory_mb: memory,
        owner_run_id: owner,
    };
    // Refuse inadmissible requests before opening or mutating the journal.
    // In particular, an empty allowlist means every digest is not allowlisted.
    policy.validate_request(&req)?;
    let mut cfg = ctx.cfg.clone();
    cfg.backend = BackendKind::Micro;
    let journal_path = ctx.state.dir.join("delegation-journal.json");
    let journal = DelegationJournal::open(journal_path)?;
    // Lazy production reaper: without a daemon, every delegation admission
    // first settles expired leases (stop what still runs, mark them revoked)
    // so the concurrency quota counts only live work. A lease whose stop
    // fails stays unrevoked and is retried on the next admission.
    reap_expired(&cfg, &journal);
    // The idempotency key is read without writing. A known key goes through
    // the replay contract, which never launches; only an unknown key reaches
    // the admission below.
    if let Some(recorded) = journal.lookup_verified(&policy, &req)? {
        return report_replay(&cfg, &req, recorded);
    }
    // Fresh request: the image resolves and its bytes verify against the
    // admitted digest BEFORE any journal mutation — a damaged, changed, or
    // missing image must not create a lease or consume quota.
    let resolved = resolve_image(&cfg, image, &req.image_digest)?;
    api::require_backend(&cfg)?;
    crate::backends::micro::require_delegation_capabilities(&cfg)?;
    let ResolvedImage::LocalBundle(bundle_path) = resolved;
    let name = format!("micro-{}", req.idempotency_key);
    if api::vm_backend_kind(&cfg, &name)? != BackendKind::Micro {
        bail!("conflicting backend for delegated instance '{name}'");
    }
    if api::vm_exists(&cfg, &name)? {
        bail!(
            "micro instance '{name}' already exists; refusing delegation without creating a journal lease"
        );
    }
    let (spec, lease, outcome) = journal.issue(&policy, &req)?;
    let name = lease.micro_id.clone();
    match outcome {
        // A concurrent admission with the same key won the race; report
        // through the same replay contract (never launch).
        IssueOutcome::Replay => return report_replay(&cfg, &req, lease),
        // An instance marker without a journal record is partial state from
        // an earlier attempt: never a silent success, and never cleaned up
        // automatically.
        IssueOutcome::Fresh => {}
    }
    journal.set_phase(&req.idempotency_key, LeasePhase::Starting)?;
    if let Err(error) = api::clone_with_digest(
        &cfg,
        &name,
        &bundle_path.to_string_lossy(),
        &spec.cpu.to_string(),
        &spec.memory_mb.to_string(),
        Some(&req.image_digest),
    ) {
        let marker = cfg
            .state_dir
            .join("micro")
            .join(&name)
            .join("instance.conf")
            .exists();
        let phase = if marker {
            LeasePhase::Unknown
        } else {
            LeasePhase::FailedBeforeStart
        };
        journal.set_phase(&req.idempotency_key, phase)?;
        return Err(error);
    }
    let started = (|| -> Result<()> {
        api::set_resources(
            &cfg,
            &name,
            &spec.cpu.to_string(),
            &spec.memory_mb.to_string(),
        )?;
        crate::backends::micro::set_delegation(
            &cfg,
            &name,
            &spec.owner_run_id,
            lease_generation(&lease)?,
            &spec.cmd,
        )?;
        let mut args = api::build_run_args(&cfg, false, "linux", "no", &[], &ctx.state.dir)?;
        args.push(name.clone());
        api::run_detached(&cfg, &args, &ctx.state.log_file(&name))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            if crate::delegation_policy::unix_now()? >= lease.expiry_unix {
                bail!("lease '{name}' expired before guest readiness was confirmed");
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                bail!("guest readiness not confirmed for lease '{name}'");
            }
            let status = crate::backends::micro::observe_delegated(
                &cfg,
                &name,
                &lease.owner_run_id,
                lease_generation(&lease)?,
                remaining.min(std::time::Duration::from_secs(2)),
            )?;
            match status.as_deref() {
                Some("running") => break,
                None | Some("agent_unreachable") => {
                    std::thread::sleep(remaining.min(std::time::Duration::from_millis(100)));
                }
                other => bail!("unexpected runtime state for starting lease '{name}': {other:?}"),
            }
        }
        Ok(())
    })();
    if let Err(error) = started {
        journal.set_phase(&req.idempotency_key, LeasePhase::Unknown)?;
        return Err(error);
    }
    let lease = journal
        .set_phase(&req.idempotency_key, LeasePhase::Active)?
        .unwrap_or(lease);
    print_lease(&lease)?;
    Ok(0)
}

pub(crate) fn stop_owned(ctx: &Ctx, owner: &str) -> Result<()> {
    let mut cfg = ctx.cfg.clone();
    cfg.backend = BackendKind::Micro;
    let journal = DelegationJournal::open(ctx.state.dir.join("delegation-journal.json"))?;
    for (key, lease) in journal.leases_for_owner(owner)? {
        prepare_stop(&journal, &key, &lease)?;
        stop_lease(&cfg, &lease)?;
        journal.revoke(&key)?;
    }
    Ok(())
}

/// Stop every expired, not-yet-revoked lease and mark it revoked. Warnings
/// never fail the caller: one broken instance must not block a new
/// admission, and an unrevoked record is retried on the next pass.
fn reap_expired(cfg: &crate::config::Config, journal: &DelegationJournal) {
    let now = match crate::delegation_policy::unix_now() {
        Ok(now) => now,
        Err(error) => {
            crate::ui::warn(format!("delegate: cannot read the clock: {error:#}"));
            return;
        }
    };
    let expired = match journal.expired_leases(now) {
        Ok(expired) => expired,
        Err(error) => {
            crate::ui::warn(format!("delegate: cannot read the journal: {error:#}"));
            return;
        }
    };
    let mut leases: Vec<Lease> = expired.iter().map(|(_, lease)| lease.clone()).collect();
    let reaper = DelegationReaper {
        poll_interval: std::time::Duration::from_secs(30),
    };
    let provider = |lease: &Lease| stop_lease(cfg, lease);
    for (index, (key, lease)) in expired.iter().enumerate() {
        if let Err(error) = prepare_stop(journal, key, lease) {
            crate::ui::warn(format!(
                "delegate: cannot mark expired lease '{}' StopPending: {error:#}",
                lease.micro_id
            ));
            continue;
        }
        if let Err(error) =
            reaper.reap_with_provider(std::slice::from_mut(&mut leases[index]), now, &provider)
        {
            crate::ui::warn(format!(
                "delegate: expired lease '{}' was not stopped and remains for reconciliation: {error:#}",
                lease.micro_id
            ));
        } else if leases[index].phase == LeasePhase::Released
            && let Err(error) = journal.revoke(key)
        {
            crate::ui::warn(format!(
                "delegate: stopped '{}' but could not mark Released: {error:#}",
                lease.micro_id
            ));
        }
    }
}

fn lease_generation(lease: &Lease) -> Result<&str> {
    lease
        .generation
        .as_deref()
        .context("lease has no confirmed generation; reconciliation required")
}

fn observe_lease(cfg: &crate::config::Config, lease: &Lease) -> Result<Option<String>> {
    crate::backends::micro::observe_delegated(
        cfg,
        &lease.micro_id,
        &lease.owner_run_id,
        lease_generation(lease)?,
        std::time::Duration::from_secs(5),
    )
}

fn stop_lease(cfg: &crate::config::Config, lease: &Lease) -> Result<()> {
    let result = crate::backends::micro::stop_delegated(
        cfg,
        &lease.micro_id,
        &lease.owner_run_id,
        lease_generation(lease)?,
    );
    require_valid_stop(
        classify_stop_result(result.map(|()| Some(Ok(())))),
        &format!("lease '{}': stop not confirmed", lease.micro_id),
    )
}

fn prepare_stop(journal: &DelegationJournal, key: &str, lease: &Lease) -> Result<()> {
    if matches!(lease.phase, LeasePhase::Reserved | LeasePhase::Starting) {
        bail!("lease launch is unconfirmed; reconciliation required before stopping");
    }
    lease_generation(lease)?;
    journal
        .set_phase(key, LeasePhase::StopPending)?
        .context("lease disappeared from journal")?;
    Ok(())
}
