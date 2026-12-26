//! Declarative project lifecycle for the claimed release profiles. State is
//! private to the manifest path, so nothing outside a project can address its
//! machines. Every command admits the whole mutable set before the first
//! effect, journals each phase before its provider step, and reports every
//! object — a partial application is shown, never masked.

mod observation;
#[cfg(target_os = "linux")]
mod route_ticket;
#[cfg(target_os = "linux")]
#[allow(
    unused_imports,
    clippy::redundant_pub_crate,
    reason = "Keep the dormant ticket crate-private through the project facade"
)]
pub(crate) use route_ticket::HeldRouteProjectTicket;
mod tart;
mod utm;

use observation::project_machine_report;
use observation::utm_manifest_rows;

use crate::application::admission::authority::{AccountAuthority, PlannedStart};
use crate::application::project::Binding;
use crate::{
    api::{self, BackendKind},
    application::exec::{ExecResult, GuestExit},
    application::exit::{self, Failure, FailureContext as _},
    application::out,
    application::profile::{self, Profile},
    application::project::{
        MachineKey as LogsMachineKey, ProbeBudget as LogsBudget, ProjectPlan, ProjectPlanRow,
        ProjectScopeKey,
    },
    backends::tart as tart_backend,
    cli::{ProjectAction, ProjectOutput},
    commands::project::format,
    ctx::Ctx,
    operation_lock::{AdmissionMode, OperationLocks},
    project::{MachineSpec, ProjectDocument},
    state::State,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Read, Write as _},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DesiredMachine {
    image: String,
    digest: String,
    cpu: u32,
    memory: u32,
    exec: bool,
    /// An explicit `network: allow` grant. Only the Tart profile has a
    /// network device to grant; every other profile refuses it.
    #[serde(default)]
    network: bool,
    /// The driver that implements the machine (`micro` or `tart`). Records
    /// written before this field existed were all micro.
    #[serde(default = "micro_backend")]
    backend: String,
}

fn micro_backend() -> String {
    "micro".to_owned()
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Prepared,
    CreatePending,
    ResumePending,
    Starting,
    Ready,
    ProviderStarted,
    Stopping,
    Stopped,
    Destroying,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::commands) struct MachineRun {
    desired: DesiredMachine,
    generation: String,
    #[serde(default)]
    attempt_id: String,
    #[serde(default)]
    disk_id: Option<String>,
    #[serde(default)]
    operation: Option<String>,
    phase: Phase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    utm_import: Option<crate::backends::utm::OwnedImport>,
    #[serde(default)]
    launch_events: crate::metrics::LaunchEvents,
}

impl MachineRun {
    fn is_utm(&self) -> bool {
        self.desired.backend == "utm"
    }
}

/// A UTM manifest with an empty registry has nothing registered to stop,
/// start or delete: the mutation commands refuse with the prepare guidance
/// instead of silently reporting zero machines.
fn refuse_unregistered_utm(scope: &ProjectScope, current: &ProjectState) -> Result<()> {
    if !current.machines.is_empty() {
        return Ok(());
    }
    if manifest_snapshot(scope)?
        .document
        .machines
        .iter()
        .any(crate::backends::utm::requested)
    {
        return exit::fail(
            Failure::Unsupported,
            crate::backends::utm::UNREGISTERED.to_owned(),
        );
    }
    Ok(())
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectState {
    owner: String,
    machines: BTreeMap<String, MachineRun>,
}

/// Borrow one admitted machine record for mutation. The apply/stop/destroy
/// flows only address records that the manifest admission just listed, so a
/// missing entry is corrupt state: refuse, never panic.
fn machine_mut<'a>(current: &'a mut ProjectState, name: &str) -> Result<&'a mut MachineRun> {
    current
        .machines
        .get_mut(name)
        .with_context(|| format!("{name}: machine record is missing from the project state"))
}

pub(in crate::commands) struct ProjectScope {
    ctx: Ctx,
    manifest: PathBuf,
    owner: String,
    observation: std::sync::Arc<dyn crate::application::project::ProjectRuntimeObservation>,
}

fn reject_utm_manifest_mutation(scope: &ProjectScope, current: &ProjectState) -> Result<()> {
    refuse_unregistered_utm(scope, current)
}

struct ProviderObservation {
    cfg: crate::config::Config,
    owner: String,
}

impl crate::application::project::ProjectRuntimeObservation for ProviderObservation {
    fn observe(
        &self,
        _key: &ProjectScopeKey,
        run: &crate::application::project::MachineKey,
        generation: &str,
        attempt_id: &str,
        budget: crate::application::project::ProbeBudget,
    ) -> std::result::Result<
        Option<crate::application::project::RuntimeObservation>,
        crate::application::project::Diagnostic,
    > {
        use crate::application::project::{Diagnostic, ProbeBudget, RuntimeObservation};
        api::observe_project_run_detail_until(
            &self.cfg,
            &run.machine,
            &self.owner,
            generation,
            attempt_id,
            budget.deadline,
        )
        .map(|observation| {
            observation.map(|o| RuntimeObservation {
                state: o.state,
                attempt_id: o.attempt_id,
            })
        })
        .map_err(|error| {
            if api::is_backend_query_timeout(&error) {
                ProbeBudget::deadline_diagnostic()
            } else {
                Diagnostic {
                    code: "runtime_observation_failed",
                    message: format!("{error:#}"),
                }
            }
        })
    }
}

impl crate::application::project::ProjectQueries for ProjectScope {
    fn project_report(
        &self,
        scope_key: &ProjectScopeKey,
        budget: crate::application::project::ProbeBudget,
    ) -> std::result::Result<
        crate::application::project::ProjectReport,
        crate::application::project::Diagnostic,
    > {
        use crate::application::project::{Diagnostic, Freshness, MachineKey, ProjectReport};
        if scope_key.0 != self.manifest {
            return Err(Diagnostic {
                code: "scope_disagreement",
                message: "requested project scope does not match opened manifest".into(),
            });
        }
        let state = self.read().map_err(|error| Diagnostic {
            code: "project_read_failed",
            message: format!("{error:#}"),
        })?;
        let now = std::time::SystemTime::now();
        let mut machines = Vec::with_capacity(state.machines.len());
        if state.machines.is_empty()
            && let Ok(snapshot) = manifest_snapshot(self)
        {
            machines.extend(utm_manifest_rows(&snapshot.document, scope_key, now));
        }
        for (name, run) in state.machines {
            let key = MachineKey {
                scope: scope_key.clone(),
                machine: name,
            };
            let observation = self.observe_run_until(scope_key, &key, &run, budget);
            machines.push(project_machine_report(
                key,
                &run,
                observation,
                now,
                "project_registry_and_provider",
            ));
        }
        Ok(ProjectReport {
            scope: scope_key.clone(),
            machines,
            freshness: Freshness {
                observed_at: now,
                source: "project_registry_and_provider",
            },
        })
    }

    fn guest_sample(
        &self,
        exact_run: &crate::application::project::VerifiedRunKey,
        _budget: crate::application::project::ProbeBudget,
    ) -> std::result::Result<
        crate::application::project::GuestSampleReport,
        crate::application::project::Diagnostic,
    > {
        use crate::application::project::{Binding, Diagnostic, GuestSampleReport};
        Ok(GuestSampleReport { run: exact_run.clone(), binding: Binding::Unknown("binding_unconfirmed".into()),
            diagnostics: vec![Diagnostic { code: "binding_unconfirmed", message: "legacy observation does not prove the current attempt; guest query was not issued".into() }] })
    }
}

/// Classification used at lifecycle proof and provider-action boundaries.
/// Provider errors remain unknown because this layer cannot inspect the
/// provider's receipt without changing the existing command contract.
enum ProofVerdict {
    Valid,
    Missing,
    Invalid(String),
    Unknown(String),
}

fn classify_provider_result(result: Result<()>) -> ProofVerdict {
    match result {
        Ok(()) => ProofVerdict::Valid,
        Err(error) => ProofVerdict::Unknown(format!("{error:#}")),
    }
}

fn classify_ownership_result(result: Option<Result<()>>) -> ProofVerdict {
    match result {
        None => ProofVerdict::Missing,
        Some(Ok(())) => ProofVerdict::Valid,
        Some(Err(error)) => ProofVerdict::Invalid(format!("{error:#}")),
    }
}

fn require_valid(verdict: ProofVerdict, context: &str) -> Result<()> {
    match verdict {
        ProofVerdict::Valid => Ok(()),
        ProofVerdict::Missing => bail!("{context}: proof is missing"),
        ProofVerdict::Invalid(reason) => bail!("{context}: invalid proof: {reason}"),
        ProofVerdict::Unknown(reason) => bail!("{context}: proof outcome is unknown: {reason}"),
    }
}

impl ProjectScope {
    fn open(parent: &Ctx, file: impl AsRef<Path>) -> Result<Self> {
        let file = file.as_ref();
        let manifest = file
            .canonicalize()
            .with_context(|| format!("cannot open project manifest {}", file.display()))?;
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let mut cfg = parent.cfg.clone();
        cfg.backend = BackendKind::Micro;
        cfg.state_dir = cfg.state_dir.join("p").join(&owner[..25]);
        let observation = std::sync::Arc::new(ProviderObservation { cfg, owner });
        Self::open_with_observation(parent, manifest, observation)
    }

    fn open_with_observation(
        parent: &Ctx,
        manifest: PathBuf,
        observation: std::sync::Arc<dyn crate::application::project::ProjectRuntimeObservation>,
    ) -> Result<Self> {
        if !manifest.is_file() {
            bail!("project manifest must be a file");
        }
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let mut cfg = parent.cfg.clone();
        cfg.backend = BackendKind::Micro;
        cfg.state_dir = cfg.state_dir.join("p").join(&owner[..25]);
        for path in [
            cfg.state_dir
                .parent()
                .context("project state path has no parent directory")?,
            cfg.state_dir.as_path(),
        ] {
            match fs::symlink_metadata(path) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => bail!("project state path must be a directory, not a link"),
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let state = State::new(cfg.state_dir.clone());
        Ok(Self {
            ctx: Ctx { cfg, state },
            manifest,
            owner,
            observation,
        })
    }

    fn read(&self) -> Result<ProjectState> {
        self.decode_state(fs::read(self.ctx.state.dir.join("project.json")))
    }

    fn decode_state(&self, bytes: std::io::Result<Vec<u8>>) -> Result<ProjectState> {
        let state: ProjectState = match bytes {
            Ok(bytes) => serde_json::from_slice(&bytes).context("invalid project state")?,
            Err(error) if error.kind() == ErrorKind::NotFound => ProjectState {
                owner: self.owner.clone(),
                machines: BTreeMap::new(),
            },
            Err(error) => return Err(error.into()),
        };
        if state.owner != self.owner {
            bail!("project state is owned by a different manifest");
        }
        for (name, run) in &state.machines {
            check_name(name)?;
            if !matches!(run.desired.backend.as_str(), "micro" | "tart" | "utm")
                || (!run.is_utm() && run.utm_import.is_some())
            {
                bail!("invalid stored driver or UTM ownership receipt for {name}");
            }
            if run.generation.len() != 32 || !run.generation.bytes().all(|b| b.is_ascii_hexdigit())
            {
                bail!("invalid stored run generation for {name}");
            }
            if run.attempt_id.len() != 32 || !run.attempt_id.bytes().all(|b| b.is_ascii_hexdigit())
            {
                bail!("invalid stored start attempt ID for {name}");
            }
        }
        Ok(state)
    }

    fn save(&self, state: &ProjectState) -> Result<()> {
        crate::fsx::write_atomic(
            &self.ctx.state.dir.join("project.json"),
            &serde_json::to_string_pretty(state)?,
            0o600,
        )
    }

    fn lock(&self) -> Result<OperationLocks> {
        self.ctx.state.ensure()?;
        OperationLocks::acquire_from_env(&self.ctx.state, AdmissionMode::Exclusive, &[])
    }

    fn observe(&self, name: &str, run: &MachineRun) -> Result<Option<String>> {
        api::observe_project_run(
            &self.ctx.cfg,
            name,
            &self.owner,
            &run.generation,
            &run.attempt_id,
        )
    }

    /// Observe a machine through its own profile: the pinned vmicro binary
    /// for a microVM, the kernel identity and Tart registry for the full
    /// profile. `None` means "no runtime record", never "stopped".
    fn observe_run(&self, name: &str, run: &MachineRun) -> Result<Option<String>> {
        if run.is_utm() {
            return utm::observe_run(self, name, run);
        }
        if tart::is_tart(run) {
            Ok(tart::observe(self, name, run)?.map(str::to_owned))
        } else {
            self.observe(name, run)
        }
    }

    /// The same observation under the caller's shared budget, in the shape
    /// the report model expects.
    fn observe_run_until(
        &self,
        scope_key: &ProjectScopeKey,
        key: &crate::application::project::MachineKey,
        run: &MachineRun,
        budget: crate::application::project::ProbeBudget,
    ) -> std::result::Result<
        Option<crate::application::project::RuntimeObservation>,
        crate::application::project::Diagnostic,
    > {
        use crate::application::project::{Diagnostic, RuntimeObservation};
        if run.is_utm() {
            budget.require_remaining()?;
            return utm::observe_run_until(self, &key.machine, run, budget.deadline)
                .map(|state| {
                    Some(RuntimeObservation {
                        state: state.to_owned(),
                        attempt_id: None,
                    })
                })
                .map_err(|error| Diagnostic {
                    code: "utm_observation_unconfirmed",
                    message: format!("{error:#}"),
                });
        }
        if !tart::is_tart(run) {
            return self.observation.observe(
                scope_key,
                key,
                &run.generation,
                &run.attempt_id,
                budget,
            );
        }
        budget.require_remaining()?;
        tart::observe(self, &key.machine, run)
            .map(|state| {
                state.map(|state| RuntimeObservation {
                    state: state.to_owned(),
                    attempt_id: (state == "running").then(|| run.attempt_id.clone()),
                })
            })
            .map_err(|error| Diagnostic {
                code: "runtime_observation_failed",
                message: format!("{error:#}"),
            })
    }
}

fn check_name(name: &str) -> Result<()> {
    crate::security::check_vm_name(name)?;
    if name.len() > 24 || name != name.to_ascii_lowercase() {
        bail!("local project machine names must be lowercase and at most 24 bytes");
    }
    // These are runtime-owned entries, not usable guest names.
    if matches!(
        name,
        "images" | "logs" | "reservations" | "locks" | "receipts"
    ) {
        bail!("project machine name '{name}' is reserved");
    }
    Ok(())
}

fn generation() -> Result<String> {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(hex, "{byte:02x}").context("cannot format a project generation byte")?;
    }
    Ok(hex)
}

fn attempt_id() -> Result<String> {
    generation()
}

fn event_time_ms() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
}

/// Firecracker's immutable per-generation retirement record has a bounded
/// filename. Refuse an oversized name before any app metadata is staged.
fn validate_profile_machine_name(name: &str, profile: Profile) -> Result<()> {
    if profile == Profile::FirecrackerMicro && name.len() > 40 {
        bail!("{name}: Firecracker machine names are limited to 40 characters");
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn firecracker_name_limit_is_applied_before_provider_effects() {
    assert!(validate_profile_machine_name(&"a".repeat(40), Profile::FirecrackerMicro).is_ok());
    assert!(validate_profile_machine_name(&"a".repeat(41), Profile::FirecrackerMicro).is_err());
    assert!(validate_profile_machine_name(&"a".repeat(41), Profile::VzMicro).is_ok());
}

/// Read-only admission of one machine: resolve its release profile, check the
/// policy against what that profile can enforce, and resolve the image. No
/// provider is contacted; the image is only read (micro) or parsed (tart).
// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
fn decide_machine(root: &Path, spec: MachineSpec) -> Result<(String, DesiredMachine)> {
    check_name(&spec.name)?;
    let profile = profile::resolve(
        spec.mode.as_deref(),
        spec.driver.as_deref(),
        spec.target.as_ref(),
    )?;
    validate_profile_machine_name(&spec.name, profile)?;
    if spec.profile.is_some() || spec.ttl.is_some() || spec.disk_gb.is_some() {
        bail!(
            "{}: profile, ttl and disk_gb are not enforced by this release",
            spec.name
        );
    }
    if spec
        .readiness
        .as_deref()
        .is_some_and(|value| value != "agent")
    {
        bail!("{}: only guest-agent readiness is supported", spec.name);
    }
    let rule = |value: Option<Option<String>>, label: &str, default: bool| -> Result<bool> {
        match value {
            None => Ok(default),
            Some(Some(mode)) if mode == "allow" => Ok(true),
            Some(Some(mode)) if mode == "deny" => Ok(false),
            _ => bail!(
                "{}: explicit empty {label} rule is not supported",
                spec.name
            ),
        }
    };
    let network = rule(spec.policy_network, "network", false)?;
    let transfer = rule(spec.policy_transfer, "transfer", false)?;
    let tty = rule(spec.policy_tty, "tty", false)?;
    if transfer || tty {
        bail!(
            "{}: this release grants no host transfer or TTY access",
            spec.name
        );
    }
    if network && profile != Profile::TartFull {
        bail!(
            "{}: the {} profile has no network device, so `network: allow` cannot be enforced and is refused",
            spec.name,
            profile.label()
        );
    }
    let exec = rule(spec.policy_exec, "exec", false)?;
    let requested = spec.image.context("image is required")?;
    let digest = spec.image_digest.context("imageDigest is required")?;
    let (image, digest) = if profile == Profile::TartFull {
        (
            tart_backend::pinned_image_reference(&requested, &digest)?,
            digest,
        )
    } else {
        let image = root
            .join(&requested)
            .canonicalize()
            .with_context(|| format!("{}: local image bundle required", spec.name))?;
        let image = image
            .to_str()
            .filter(|path| !path.contains(['\r', '\n']))
            .context("unsupported local image path")?
            .to_owned();
        for file in ["vmlinux", "rootfs.ext4"] {
            if !fs::metadata(Path::new(&image).join(file))?.is_file() {
                bail!("image requires regular files vmlinux and rootfs.ext4");
            }
        }
        (image, digest)
    };
    let cpu = spec.cpu.unwrap_or(1);
    let memory = spec.memory_mib.unwrap_or(512);
    if cpu > 8 || !(256..=8192).contains(&memory) {
        bail!(
            "{}: admission limits are 1–8 vCPUs and 256–8192 MiB RAM",
            spec.name
        );
    }
    let backend = match profile {
        Profile::TartFull => "tart",
        Profile::VzMicro | Profile::FirecrackerMicro => "micro",
    };
    Ok((
        spec.name,
        DesiredMachine {
            image,
            digest,
            cpu,
            memory,
            exec,
            network,
            backend: backend.to_owned(),
        },
    ))
}

/// An invalid-spec failure with its typed kind attached.
fn invalid(message: String) -> anyhow::Error {
    exit::CommandError {
        failure: Failure::Invalid,
        message,
    }
    .into()
}

/// One parsed manifest plus the fingerprint over its exact bytes. Every
/// derivation of a command works on this single snapshot, so an editor
/// autosave between two reads can no longer split the composition, the
/// start order and the plan fingerprint across different file contents
/// (the previous code read the manifest three to four times per command,
/// panicked on an index into a stale map, or mismatched its own hash).
struct ManifestSnapshot {
    document: ProjectDocument,
    fingerprint: String,
}

/// Read the manifest exactly once, parse the exact bytes (`String`, not a
/// lossy conversion — an invalid-UTF-8 file is a refused project), and hash
/// those same bytes. Read-only: this touches one file and nothing else.
fn manifest_snapshot(scope: &ProjectScope) -> Result<ManifestSnapshot> {
    manifest_snapshot_bytes(fs::read(&scope.manifest)?)
}

/// Parse and hash one exact byte sequence. Route custody supplies bounded
/// held nofollow regular-file bytes, without invoking ordinary path reads.
fn manifest_snapshot_bytes(bytes: Vec<u8>) -> Result<ManifestSnapshot> {
    let fingerprint = format!("sha256:{:x}", Sha256::digest(&bytes));
    let text = String::from_utf8(bytes)
        .map_err(|error| invalid(format!("invalid project YAML: {error}")))?;
    let document = crate::project::load_str(&text).map_err(|error| match error {
        crate::project::LoadError::Invalid(violations) => {
            let issues = violations
                .into_iter()
                .map(|issue| format!("{}: {}", issue.field_path, issue.code))
                .collect::<Vec<_>>()
                .join("; ");
            invalid(format!("invalid project: {issues}"))
        }
        crate::project::LoadError::Parse(message) => {
            invalid(format!("invalid project YAML: {message}"))
        }
        crate::project::LoadError::Io(error) => error.into(),
    })?;
    Ok(ManifestSnapshot {
        document,
        fingerprint,
    })
}

fn desired_of(document: &ProjectDocument, root: &Path) -> Result<BTreeMap<String, DesiredMachine>> {
    let ProjectDocument {
        machines, routes, ..
    } = document;
    if !routes.is_empty() {
        return exit::fail(
            Failure::Unsupported,
            format!(
                "the project declares {} guest-to-guest route(s); no runtime in this release serves routes, so nothing is applied",
                routes.len()
            ),
        );
    }
    // A UTM project is admitted as a whole before any other image is
    // resolved: it cannot be mixed with other backends, and each machine is
    // admitted by the UTM spec check, never by the profile table.
    let has_utm = machines.iter().any(crate::backends::utm::requested);
    let has_other = machines
        .iter()
        .any(|spec| !crate::backends::utm::requested(spec));
    if has_utm && has_other {
        return exit::fail(
            Failure::Unsupported,
            "a UTM project cannot be mixed with other backends or routes",
        );
    }
    let desired: BTreeMap<_, _> = machines
        .clone()
        .into_iter()
        .map(|spec| {
            if crate::backends::utm::requested(&spec) {
                utm::decide(root, &spec).map(|desired| (spec.name.clone(), desired))
            } else {
                decide_machine(root, spec)
            }
        })
        .collect::<Result<_>>()?;
    if desired.values().map(|m| u64::from(m.cpu)).sum::<u64>() > 8
        || desired.values().map(|m| u64::from(m.memory)).sum::<u64>() > 8192
    {
        bail!("combined project limit is 8 vCPUs and 8192 MiB");
    }
    Ok(desired)
}

/// The manifest's machines in start order: every machine follows all of its
/// `dependsOn` entries; independent machines start in name order (the
/// registry order), so the result is deterministic for every document.
fn order_of(document: &ProjectDocument) -> Result<Vec<String>> {
    let order = crate::project::start_order(&document.machines)
        .context("the project has a dependency cycle")?;
    Ok(order
        .into_iter()
        .map(|index| document.machines[index].name.clone())
        .collect())
}

fn changed_machine_spec(name: &str, run: &MachineRun) -> anyhow::Error {
    if tart::is_tart(run) {
        invalid(format!(
            "'{name}' has a changed machine specification; preserve the original Tart record and disk; Apply will not replace them"
        ))
    } else {
        invalid(format!(
            "'{name}' has a changed machine specification; stop and destroy before replacing it"
        ))
    }
}

fn removed_machine_spec(name: &str, run: &MachineRun) -> anyhow::Error {
    if tart::is_tart(run) {
        invalid(format!(
            "removing '{name}' would replace the existing Tart project scope; preserve the project record and disk"
        ))
    } else {
        invalid(format!(
            "removing '{name}' requires explicit project stop and destroy"
        ))
    }
}

/// Unlike a held process, a parked VM in Tart's shared registry is only
/// addressed by name. Neither a local project record nor a successful stop
/// gives the controller a stable identity for that persistent provider object.
fn unverified_tart_resume(name: &str) -> anyhow::Error {
    exit::error(
        Failure::Unsupported,
        format!(
            "{name}: apply cannot verify the identity of the parked Tart VM; no resume is attempted"
        ),
    )
}

/// Verify every runtime the project needs, before the first effect. Each
/// profile checks only what its own driver requires; a mixed project checks
/// both, and neither is contacted when no machine uses it.
fn verify_runtimes(scope: &ProjectScope, desired: &BTreeMap<String, DesiredMachine>) -> Result<()> {
    if desired
        .values()
        .any(|machine| !matches!(machine.backend.as_str(), "tart" | "utm"))
    {
        // The host is already a claimed profile (checked in `decide_machine`);
        // the pinned vmicro binary must advertise the project contract.
        // Linux capability admission resolves, externally pins and checks the
        // candidate before executing it. Other hosts keep the existing probe.
        #[cfg(not(target_os = "linux"))]
        crate::backends::Backend::require(&crate::backends::micro::MICRO, &scope.ctx.cfg)
            .kind_with(Failure::Unsupported, || "vmicro runtime".to_owned())?;
        crate::backends::micro::require_project_capabilities(&scope.ctx.cfg)
            .kind_with(Failure::Unsupported, || "vmicro runtime".to_owned())?;
    }
    if desired.values().any(|machine| machine.backend == "tart") {
        tart_backend::verified_tart(&scope.ctx.cfg)
            .kind_with(Failure::Unsupported, || "Tart".to_owned())?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Create,
    Start,
    Keep,
    UpdatePolicy,
    Recover,
}

impl Action {
    const fn label(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Start => "start",
            Self::Keep => "unchanged",
            Self::UpdatePolicy => "update-policy",
            Self::Recover => "record-ready",
        }
    }
}

fn preflight_purge_markers(
    scope: &ProjectScope,
    desired: &BTreeMap<String, DesiredMachine>,
) -> Result<()> {
    for (name, machine) in desired {
        if !tart::is_tart_backend(machine) && machine.backend != "utm" {
            api::require_project_purge_marker_absent(&scope.ctx.cfg, name)?;
        }
    }
    Ok(())
}

// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
fn plan(
    scope: &ProjectScope,
    current: &ProjectState,
    desired: &BTreeMap<String, DesiredMachine>,
    order: &[String],
) -> Result<Vec<(String, Action)>> {
    // Re-observe after earlier checks (and, on apply, under the project
    // lock). This check never replaces the runtime provider lock.
    preflight_purge_markers(scope, desired)?;
    for (name, run) in &current.machines {
        if !desired.contains_key(name) {
            return Err(removed_machine_spec(name, run));
        }
    }
    let mut actions = Vec::new();
    for name in order {
        // Defense in depth: `order` and `desired` derive from the SAME
        // manifest snapshot (one `manifest_snapshot` read per command), and
        // `order_of` maps `start_order` indices back onto that document's
        // own machines, so every name in the start order is a machine of
        // this map. The lookup below is therefore unreachable while that
        // holds — it exists so a future second manifest read becomes a
        // typed refusal instead of the stale-snapshot panic the review
        // found (`&desired[&name]` on a newer machine).
        let spec = desired.get(name).ok_or_else(|| {
            invalid(format!(
                "{name}: plan snapshot is inconsistent: the start order names a machine this snapshot does not define"
            ))
        })?;
        let socket = scope
            .ctx
            .state
            .dir
            .join("micro")
            .join(name)
            .join("rpc.sock");
        if !tart::is_tart_backend(spec)
            && spec.backend != "utm"
            && socket.as_os_str().as_encoded_bytes().len() >= 104
        {
            bail!("'{name}': project socket path is too long; choose a shorter VMCRATE_STATE_DIR");
        }
        let action = match current.machines.get(name) {
            None if tart::is_tart_backend(spec) => {
                tart::admit_create(scope, name, spec)?;
                Action::Create
            }
            // A UTM machine is never created through apply: only the exact
            // package prepared by `prepare --confirm` may ever be launched.
            None if spec.backend == "utm" => {
                return exit::fail(
                    Failure::Unsupported,
                    format!("{name}: {}", crate::backends::utm::UNREGISTERED),
                );
            }
            None => {
                if !api::project_slot_vacant(&scope.ctx.cfg, name)? {
                    bail!("'{name}' has unowned runtime state; refusing adoption");
                }
                api::require_project_create_history_absent(&scope.ctx.cfg, name, &scope.owner)?;
                Action::Create
            }
            Some(run) if run.is_utm() => utm::plan_arm(scope, name, run, spec)?,
            Some(run) if tart::is_tart(run) => {
                let mut previous = run.desired.clone();
                previous.exec = spec.exec;
                if &previous != spec {
                    return Err(changed_machine_spec(name, run));
                }
                // The machine already has a record, so a failed observation
                // leaves the outcome of its earlier effects unknown: that
                // error is Uncertain, never a pre-effect Invalid. A
                // successful observation apply cannot act on keeps its
                // refusal in the match below.
                let observed = tart::observe(scope, name, run)
                    .kind_with(Failure::Uncertain, || {
                        format!("{name}: apply could not observe the recorded machine")
                    })?;
                match (run.phase, observed) {
                    (Phase::Ready, Some("running")) if run.desired.exec != spec.exec => {
                        Action::UpdatePolicy
                    }
                    (Phase::Ready, Some("running")) => Action::Keep,
                    (Phase::Starting, Some("running")) => Action::Recover,
                    (Phase::Prepared | Phase::CreatePending, None) => {
                        tart::admit_create(scope, name, spec)?;
                        Action::Create
                    }
                    (Phase::Prepared | Phase::CreatePending | Phase::Stopped, Some("stopped")) => {
                        return Err(unverified_tart_resume(name));
                    }
                    (Phase::Starting | Phase::Stopping, Some("stopped")) => bail!(
                        "'{name}': reconciliation_required: an interrupted {:?} left the VM stopped without a recorded receipt; run `project stop` to record it",
                        run.phase
                    ),
                    // Agreeing that no VM is listed is not an authorization
                    // to retire its durable record or recreate in its place.
                    (_, Some("unlisted")) => bail!(
                        "'{name}': Tart no longer lists its VM (it was removed outside vmcrate); preserve the project record and any disk; Apply will not replace it"
                    ),
                    _ => bail!(
                        "'{name}' has unconfirmed state ({:?}); inspect project status",
                        run.phase
                    ),
                }
            }
            Some(run) => {
                let mut previous = run.desired.clone();
                previous.exec = spec.exec;
                if &previous != spec {
                    return Err(changed_machine_spec(name, run));
                }
                // Same as the Tart arm: the recorded machine's state could
                // not be confirmed, so the outcome of its earlier effects
                // is unknown (exit 6), while the refusals on a successful
                // observation below stay Invalid.
                let observed = scope.observe(name, run).kind_with(Failure::Uncertain, || {
                    format!("{name}: apply could not observe the recorded machine")
                })?;
                match (run.phase, observed.as_deref()) {
                    #[cfg(target_os = "linux")]
                    (Phase::Stopped, Some("stopped")) => {
                        api::verify_linux_stopped(
                            &scope.ctx.cfg,
                            &linux_stop_key(scope, name, run)?,
                        )?;
                        Action::Start
                    }
                    #[cfg(target_os = "linux")]
                    (Phase::Stopped, None) => {
                        bail!("'{name}': retained Linux terminal is missing; refusing resume")
                    }
                    (Phase::Stopping, None) => {
                        bail!("'{name}' has no matching stop receipt; refusing resume")
                    }
                    (Phase::Starting, None) => {
                        // The disk alone cannot prove that the prior attempt
                        // has terminated. An attempt the runtime never
                        // recorded has no receipt either, so the bound stop
                        // refuses the same way; name the state and the way
                        // out instead of a receipt that cannot exist.
                        bail!(
                            "'{name}': reconciliation_required: the runtime has no record of the interrupted start, so project stop cannot confirm it; see https://github.com/veltile/vmcrate#unrecorded-start"
                        );
                    }
                    #[cfg(not(target_os = "linux"))]
                    (Phase::Stopped, None) => Action::Start,
                    (Phase::Prepared | Phase::CreatePending | Phase::ResumePending, None) => {
                        Action::Start
                    }
                    (Phase::Ready, Some("running")) if run.desired.exec != spec.exec => {
                        Action::UpdatePolicy
                    }
                    (Phase::Ready, Some("running")) => Action::Keep,
                    (Phase::Starting, Some("running")) => Action::Recover,
                    _ => bail!(
                        "'{name}' has unconfirmed state ({:?}, {observed:?}); inspect project status",
                        run.phase
                    ),
                }
            }
        };
        actions.push((name.clone(), action));
    }
    Ok(actions)
}

fn verify_images(desired: &BTreeMap<String, DesiredMachine>) -> Result<()> {
    let mut hashes = BTreeMap::new();
    for (name, spec) in desired
        .iter()
        .filter(|&(_, spec)| !tart::is_tart_backend(spec) && spec.backend != "utm")
    {
        let actual = match hashes.entry(spec.image.as_str()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(api::micro_bundle_digest(Path::new(&spec.image))?)
            }
        };
        if actual != &spec.digest {
            bail!(
                "project image digest mismatch for '{name}': the manifest pins {}, the bundle at {} hashes to {actual}; refusing to start any machines",
                spec.digest,
                spec.image
            );
        }
    }
    Ok(())
}

fn guest_ready(
    capabilities: crate::backends::micro::AgentCapabilities,
    exec_allowed: bool,
) -> std::result::Result<(), String> {
    if !capabilities.peer_v2 {
        return Err("capability missing: v2 peer".into());
    }
    if !capabilities.flush {
        return Err("capability missing: flush".into());
    }
    if exec_allowed && !capabilities.exec2 {
        return Err("capability missing: exec2".into());
    }
    Ok(())
}

/// Poll only the already-launched attempt. All calls and sleeps share the
/// original readiness deadline; a pending reply cannot restart the budget.
// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
fn wait_for_starting_guest(
    name: &str,
    exec_allowed: bool,
    deadline: Instant,
    mut observe: impl FnMut(Instant) -> Result<api::ProjectStartObservation>,
    now: impl Fn() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> Result<()> {
    use api::ProjectStartObservation;
    let mut reason = "guest agent did not become ready".to_owned();
    loop {
        if now() >= deadline {
            bail!("{name}: {reason}; state remains Starting");
        }
        let observation = observe(deadline).map_err(|error| {
            // A final status probe can time out within the shared budget.
            // Preserve the latest readiness finding (e.g. missing EXEC2)
            // while still returning the timeout without any extra retries.
            if api::is_backend_query_timeout(&error) {
                error.context(format!("{name}: {reason}; state remains Starting"))
            } else {
                error
            }
        })?;
        if now() >= deadline {
            bail!("{name}: {reason}; state remains Starting");
        }
        match observation {
            ProjectStartObservation::PendingSpawn => {
                reason = "spawn reservation did not hand off before the readiness deadline".into();
            }
            ProjectStartObservation::Runtime(Some(runtime)) if runtime.state == "running" => {
                match guest_ready(runtime.capabilities, exec_allowed) {
                    Ok(()) => return Ok(()),
                    Err(unready) => reason = unready,
                }
            }
            ProjectStartObservation::Runtime(None) => {
                reason = "guest agent did not become ready (runtime not yet reported)".into();
            }
            ProjectStartObservation::Runtime(Some(runtime))
                if runtime.state == "agent_unreachable" =>
            {
                reason = "guest agent did not become ready (agent_unreachable)".into();
            }
            ProjectStartObservation::Runtime(Some(runtime)) => {
                bail!(
                    "{name}: guest agent did not become ready ({:?}); use project status",
                    runtime.state
                );
            }
        }
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            bail!("{name}: {reason}; state remains Starting");
        }
        sleep(remaining.min(Duration::from_millis(250)));
    }
}

/// Complete a start only after the caller has confirmed the guest agent.
fn complete_start_after_agent(
    run: &mut MachineRun,
    resolve_created_disk: impl FnOnce() -> Result<Option<String>>,
    mut event_time: impl FnMut() -> Option<u64>,
) -> Result<()> {
    // For a fresh start, do not change the run or emit success timestamps
    // until the required on-disk identity can actually be read and parsed.
    if let Some(disk_id) = resolve_created_disk()? {
        run.disk_id = Some(disk_id);
        run.launch_events.disk_attached_ms = event_time();
    }
    let completed_at = event_time();
    run.launch_events.agent_negotiated_ms = completed_at;
    run.launch_events.ready_ms = completed_at;
    run.phase = Phase::Ready;
    Ok(())
}

fn read_created_disk_id(disk_path: &Path, name: &str) -> Result<String> {
    let disk: serde_json::Value = serde_json::from_slice(
        &fs::read(disk_path)
            .with_context(|| format!("{name}: create did not produce disk.json"))?,
    )?;
    Ok(disk
        .get("disk_id")
        .and_then(serde_json::Value::as_str)
        .context("disk.json missing disk_id")?
        .to_owned())
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn prepare_utm(_scope: &ProjectScope, _confirm: bool) -> Result<i32> {
    exit::fail(
        Failure::Unsupported,
        "UTM prepare requires a macOS/arm64 host",
    )
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn prepare_utm(scope: &ProjectScope, confirm: bool) -> Result<i32> {
    prepare_utm_with(scope, confirm, crate::backends::utm::prepare::preflight_app)
}

// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn prepare_utm_with(
    scope: &ProjectScope,
    confirm: bool,
    preflight: impl FnOnce() -> Result<crate::backends::utm::prepare::ImportAdmission>,
) -> Result<i32> {
    crate::application::admission::authority::fence_host_mode()?;
    use crate::backends::utm;
    let snapshot = manifest_snapshot(scope)?;
    let document = &snapshot.document;
    if !document.routes.is_empty()
        || document.machines.len() != 1
        || !utm::requested(&document.machines[0])
        || !document.machines[0].depends_on.is_empty()
    {
        return exit::fail(
            Failure::Unsupported,
            "prepare admits exactly one UTM machine with no routes or dependencies",
        );
    }
    let spec = &document.machines[0];
    utm::check_spec(spec)?;
    check_name(&spec.name)?;
    if !confirm {
        return exit::fail(
            Failure::Denied,
            "prepare requires --confirm to register one new stopped UTM machine; nothing was imported",
        );
    }
    let deny_existing = |state: &ProjectState| -> Result<()> {
        if !state.machines.is_empty() {
            return exit::fail(
                Failure::Uncertain,
                "UTM prepare will not retry, replace or adopt an existing or previously reserved run",
            );
        }
        Ok(())
    };
    let read_reservation = || {
        let bytes = crate::state::read_vm_metadata(&scope.ctx.state.dir.join("project.json"))?
            .map(String::into_bytes)
            .ok_or_else(|| std::io::Error::from(ErrorKind::NotFound));
        scope.decode_state(bytes)
    };
    deny_existing(&read_reservation()?)?;
    let spec_image = spec
        .image
        .as_deref()
        .context("UTM boot input is not specified")?;
    let source = scope
        .manifest
        .parent()
        .context("UTM manifest has no parent")?
        .join(spec_image);
    // Refuse indirect user paths instead of acquiring or following any
    // outside disk. The input is verified again while held and staged.
    if source.canonicalize()? != source {
        return exit::fail(
            Failure::Invalid,
            "UTM boot input must be a canonical directory in this project",
        );
    }
    let digest = spec
        .image_digest
        .as_deref()
        .context("UTM boot digest is not specified")?;
    let source_name = source
        .to_str()
        .context("UTM boot input path is not UTF-8")?;
    let cpu = spec.cpu.unwrap_or(2);
    let memory = spec.memory_mib.unwrap_or(512);
    utm::prepare::state_root(&scope.ctx.state.dir)?;
    let app = preflight().kind_with(Failure::Unsupported, || {
        "UTM platform or registered Documents custody is unavailable; no VM was imported or reserved".into()
    })?;
    let _guard = scope.lock()?;
    crate::application::admission::authority::fence_host_mode()?;
    let mut current = read_reservation()?;
    deny_existing(&current)?;
    if manifest_snapshot(scope)?.fingerprint != snapshot.fingerprint {
        return exit::fail(
            Failure::Invalid,
            "UTM preparation manifest changed before staging",
        );
    }
    let generation = generation()?;
    let attempt = attempt_id()?;
    let reservation = attempt_id()?;
    // Random exact per-operation UUID; UTM changing it is an uncertain
    // outcome and never authorizes a retry.
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        &generation[0..8],
        &generation[8..12],
        &generation[12..16],
        &generation[16..20],
        &generation[20..]
    )
    .to_ascii_uppercase();
    let staged = utm::prepare::stage(
        &scope.ctx.state.dir,
        &source,
        &reservation,
        &uuid,
        digest,
        (cpu, memory),
    )?;
    if manifest_snapshot(scope)?.fingerprint != snapshot.fingerprint {
        return exit::fail(
            Failure::Invalid,
            "UTM preparation manifest changed during staging; no import was requested",
        );
    }
    current.machines.insert(
        spec.name.clone(),
        MachineRun {
            desired: DesiredMachine {
                image: source_name.into(),
                digest: digest.into(),
                cpu,
                memory,
                exec: false,
                network: false,
                backend: "utm".into(),
            },
            generation: generation.clone(),
            attempt_id: attempt.clone(),
            disk_id: None,
            operation: Some(reservation.clone()),
            phase: Phase::CreatePending,
            utm_import: None,
            launch_events: crate::metrics::LaunchEvents::default(),
        },
    );
    // State uses an atomic fsynced write and directory fsync. Never dispatch
    // an app operation if persistence failed or uncertain.
    scope.save(&current)?;
    utm::prepare::sync_state_tree(&scope.ctx.state.dir)?;
    let pending = || {
        "UTM stopped import is not confirmed: the private reservation was kept; do not retry, adopt, or delete".to_owned()
    };
    let receipt = utm::prepare::import_stopped(
        app,
        &staged,
        utm::prepare::RunScope {
            owner: &scope.owner,
            machine: &spec.name,
            generation: &generation,
            attempt: &attempt,
            reservation: &reservation,
        },
    )
    .kind_with(Failure::Uncertain, pending)?;
    receipt
        .check_binding(
            &scope.owner,
            &spec.name,
            &generation,
            &attempt,
            Some(&reservation),
        )
        .kind_with(Failure::Uncertain, pending)?;
    let run = current
        .machines
        .get_mut(&spec.name)
        .context("missing in-memory UTM reservation")?;
    run.utm_import = Some(receipt);
    run.phase = Phase::Stopped;
    scope
        .save(&current)
        .kind_with(Failure::Uncertain, pending)?;
    out::line(format!(
        "{}\tregistered-stopped (UTM; not booted)",
        spec.name
    ))?;
    Ok(0)
}

fn apply(scope: &ProjectScope) -> Result<i32> {
    crate::application::admission::authority::fence_host_mode()?;
    let snapshot = manifest_snapshot(scope)?;
    let root = scope.manifest.parent().context("manifest has no parent")?;
    let desired = desired_of(&snapshot.document, root)?;
    // Before the lock: an unregistered UTM project has nothing to apply,
    // and the refusal must not create any project state.
    utm::refuse_unregistered_apply(scope, &desired)?;
    preflight_purge_markers(scope, &desired)?;
    // Account authority spans every project for this account and is always
    // acquired before the project operation lock on both Apply routes.
    let authority = AccountAuthority::discover()?;
    verify_runtimes(scope, &desired)?;
    verify_images(&desired)?;
    let _guard = scope.lock()?;
    let mut current = scope.read()?;
    let order = order_of(&snapshot.document)?;
    let actions = plan(scope, &current, &desired, &order)?;
    apply_actions(scope, &mut current, &desired, actions, authority)
}

#[derive(Debug, Eq, PartialEq)]
pub(in crate::commands) struct ProjectApplyRow {
    pub(crate) machine: String,
    pub(crate) action: &'static str,
}

/// A single-use approval candidate. The UI must display rows from this value,
/// then transfer the same value on an explicit confirmation.
pub(in crate::commands) struct ProjectApplyPreview {
    scope: ProjectScopeKey,
    rows: Vec<ProjectApplyRow>,
    state_dir: PathBuf,
    runtime_bins: (String, String),
    manifest_fingerprint: String,
    registry_fingerprint: Option<[u8; 32]>,
    actions: Vec<(String, Action)>,
    tart_proofs: TartApplyProofs,
}

impl ProjectApplyPreview {
    pub(crate) const fn scope(&self) -> &ProjectScopeKey {
        &self.scope
    }

    pub(crate) fn rows(&self) -> &[ProjectApplyRow] {
        &self.rows
    }
}

pub(in crate::commands) struct ProjectApplyOutcome {
    /// At most one static-label row per admitted machine, in execution order.
    pub(crate) rows: Vec<ProjectApplyRow>,
    pub(crate) result: Result<i32>,
}

fn apply_registry(scope: &ProjectScope) -> Result<(ProjectState, Option<[u8; 32]>)> {
    let bytes = fs::read(scope.ctx.state.dir.join("project.json"));
    let fingerprint = bytes.as_ref().ok().map(|raw| Sha256::digest(raw).into());
    Ok((scope.decode_state(bytes)?, fingerprint))
}

/// Reject interrupted starts and policy changes rather than implicitly
/// confirming them through a create/resume dialog. Registration and runtime
/// proofs are read-only here; the backend repeats its own checks at execution.
type TartApplyProofs = BTreeMap<String, tart::ApplyProof>;

// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
fn fence_apply_actions(
    scope: &ProjectScope,
    current: &ProjectState,
    desired: &BTreeMap<String, DesiredMachine>,
    actions: &[(String, Action)],
) -> Result<(Vec<ProjectApplyRow>, TartApplyProofs)> {
    let mut rows = Vec::with_capacity(actions.len());
    let mut tart_proofs = BTreeMap::new();
    for (name, action) in actions {
        let existing = current.machines.get(name);
        let label = match (action, existing) {
            (Action::Create, None) => "create",
            (Action::Start | Action::Keep, Some(run)) if run.is_utm() => {
                utm::fence_label(scope, name, run, *action)?
            }
            (Action::Keep, Some(run)) if run.phase == Phase::Ready && tart::is_tart(run) => {
                tart_proofs.insert(name.clone(), tart::apply_proof(scope, name, run)?);
                "unchanged"
            }
            (Action::Start, Some(run)) if run.phase == Phase::Stopped && tart::is_tart(run) => {
                return exit::fail(
                    Failure::Unsupported,
                    format!(
                        "{name}: dashboard resume cannot verify the identity of the parked Tart VM"
                    ),
                );
            }
            (Action::Start, Some(run)) if run.phase == Phase::Stopped && !tart::is_tart(run) => {
                let disk_id = run
                    .disk_id
                    .as_deref()
                    .filter(|id| !id.is_empty())
                    .with_context(|| {
                        format!("{name}: stopped run has no recorded disk identity")
                    })?;
                api::require_project_disk(
                    &scope.ctx.cfg,
                    name,
                    &scope.owner,
                    &desired
                        .get(name)
                        .context("fenced action missing validated specification")?
                        .digest,
                    &run.generation,
                )?;
                let disk_path = scope
                    .ctx
                    .state
                    .dir
                    .join("micro")
                    .join(name)
                    .join("disk.json");
                if read_created_disk_id(&disk_path, name)? != disk_id {
                    return Err(invalid(format!("{name}: retained disk identity changed")));
                }
                "resume"
            }
            (Action::Keep, Some(run)) if run.phase == Phase::Ready && !tart::is_tart(run) => {
                "unchanged"
            }
            _ => {
                return exit::fail(
                    Failure::Unsupported,
                    format!(
                        "{name}: '{}' lacks a supported dashboard apply proof; inspect state and use project CLI recovery if appropriate",
                        action.label()
                    ),
                );
            }
        };
        rows.push(ProjectApplyRow {
            machine: name.clone(),
            action: label,
        });
    }
    Ok((rows, tart_proofs))
}

pub(in crate::commands) fn project_apply_preview(
    parent: &Ctx,
    file: &Path,
) -> Result<ProjectApplyPreview> {
    crate::application::admission::authority::fence_host_mode()?;
    let scope = ProjectScope::open(parent, file)?;
    let snapshot = manifest_snapshot(&scope)?;
    let root = scope.manifest.parent().context("manifest has no parent")?;
    let desired = desired_of(&snapshot.document, root)?;
    let order = order_of(&snapshot.document)?;
    preflight_purge_markers(&scope, &desired)?;
    verify_runtimes(&scope, &desired)?;
    verify_images(&desired)?;
    let (current, registry_fingerprint) = apply_registry(&scope)?;
    let actions = plan(&scope, &current, &desired, &order)?;
    let (rows, tart_proofs) = fence_apply_actions(&scope, &current, &desired, &actions)?;
    Ok(ProjectApplyPreview {
        scope: ProjectScopeKey(scope.manifest),
        rows,
        state_dir: scope.ctx.state.dir,
        runtime_bins: (scope.ctx.cfg.tart_bin, scope.ctx.cfg.micro_bin),
        manifest_fingerprint: snapshot.fingerprint,
        registry_fingerprint,
        actions,
        tart_proofs,
    })
}

impl ProjectApplyPreview {
    fn accepts(
        &self,
        scope: &ProjectScope,
        snapshot: &ManifestSnapshot,
        registry_fingerprint: Option<[u8; 32]>,
    ) -> Result<()> {
        if scope.manifest != self.scope.0
            || scope.ctx.state.dir != self.state_dir
            || scope.ctx.cfg.tart_bin != self.runtime_bins.0
            || scope.ctx.cfg.micro_bin != self.runtime_bins.1
            || snapshot.fingerprint != self.manifest_fingerprint
            || registry_fingerprint != self.registry_fingerprint
        {
            return Err(invalid(
                "stale apply confirmation: project scope, manifest, or registry changed; preview again"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

pub(in crate::commands) fn project_apply_confirm(
    parent: &Ctx,
    approval: &ProjectApplyPreview,
) -> ProjectApplyOutcome {
    let mut rows = Vec::new();
    let result = (|| {
        let scope = ProjectScope::open(parent, &approval.scope.0)?;
        // Opening a different scope must not even acquire its mutation lock.
        if scope.manifest != approval.scope.0 || scope.ctx.state.dir != approval.state_dir {
            return Err(invalid(
                "stale apply confirmation: project scope changed".to_owned(),
            ));
        }
        // Reject an already-stale approval read-only before asking any
        // authority or creating a project lock. Repeat under the existing
        // lock, so this first observation cannot grant a dispatch.
        let observed_snapshot = manifest_snapshot(&scope)?;
        let (_, observed_fingerprint) = apply_registry(&scope)?;
        approval.accepts(&scope, &observed_snapshot, observed_fingerprint)?;
        let authority = AccountAuthority::discover()?;
        let _guard = scope.lock()?;
        let snapshot = manifest_snapshot(&scope)?;
        let (mut current, registry_fingerprint) = apply_registry(&scope)?;
        approval.accepts(&scope, &snapshot, registry_fingerprint)?;
        let root = scope.manifest.parent().context("manifest has no parent")?;
        let desired = desired_of(&snapshot.document, root)?;
        let order = order_of(&snapshot.document)?;
        preflight_purge_markers(&scope, &desired)?;
        verify_runtimes(&scope, &desired)?;
        verify_images(&desired)?;
        let actions = plan(&scope, &current, &desired, &order)?;
        let (new_rows, new_tart_proofs) =
            fence_apply_actions(&scope, &current, &desired, &actions)?;
        if actions != approval.actions
            || new_rows != approval.rows
            || new_tart_proofs != approval.tart_proofs
        {
            return Err(invalid(
                "stale apply confirmation: actions changed; preview again".to_owned(),
            ));
        }
        apply_actions_report(
            &scope,
            &mut current,
            &desired,
            actions,
            ApplyAuthority {
                tart_proofs: Some(&approval.tart_proofs),
                account: authority,
            },
            |progress| {
                if let ApplyProgress::Machine { name, label, .. } = progress {
                    rows.push(ProjectApplyRow {
                        machine: name.to_owned(),
                        action: label,
                    });
                }
                Ok(())
            },
        )
    })();
    ProjectApplyOutcome { rows, result }
}

#[cfg(test)]
mod enrolled_apply_tests {
    use super::*;

    fn machine(backend: &str) -> DesiredMachine {
        DesiredMachine {
            image: "fixture".into(),
            digest: "fixture".into(),
            cpu: 3,
            memory: 512,
            exec: false,
            network: false,
            backend: backend.into(),
        }
    }

    #[test]
    fn account_apply_batch_captures_resources_and_exact_qualified_create_ids() {
        let desired = [
            ("alpha".into(), machine("micro")),
            ("beta".into(), machine("micro")),
        ]
        .into_iter()
        .collect();
        let actions = [
            ("alpha".into(), Action::Create),
            ("beta".into(), Action::Create),
        ];
        let planned = planned_account_creates(&desired, &actions, true).unwrap();
        assert_eq!(planned[0].name, "alpha");
        assert_eq!((planned[0].cpu, planned[0].memory_mib), (3, 512));
        assert_eq!(planned[0].generation.len(), 32);
        assert_eq!(planned[0].attempt.len(), 32);
        assert_ne!(planned[0].attempt, planned[1].attempt);
    }

    #[test]
    fn account_apply_rejects_whole_mixed_batch_and_unqualified_restart() {
        let desired = [
            ("alpha".into(), machine("micro")),
            ("beta".into(), machine("utm")),
        ]
        .into_iter()
        .collect();
        let mixed = [
            ("alpha".into(), Action::Create),
            ("beta".into(), Action::Create),
        ];
        assert_eq!(
            exit::exit_code(&planned_account_creates(&desired, &mixed, true).unwrap_err()),
            Failure::Denied.code()
        );
        assert!(planned_account_creates(&desired, &mixed[..1], false).is_err());
        assert!(
            planned_account_creates(&desired, &[("alpha".into(), Action::Start)], true,).is_err()
        );
        assert!(
            planned_account_creates(
                &desired,
                &[
                    ("alpha".into(), Action::Keep),
                    ("beta".into(), Action::Recover)
                ],
                false,
            )
            .unwrap()
            .is_empty()
        );
    }
}

#[cfg(test)]
mod fenced_apply_tests {
    use super::*;

    fn fixture() -> (crate::testutil::TempDir, Ctx, PathBuf) {
        let scratch = crate::testutil::TempDir::new(&std::env::temp_dir(), "fence-apply");
        let manifest = scratch.join("veltile.yaml");
        fs::write(
            &manifest,
            b"apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: dev\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        )
        .unwrap();
        let cfg = crate::config::Config {
            tart_bin: "/missing/tart".into(),
            micro_bin: "/missing/vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Micro,
            locale: crate::i18n::Locale::En,
            default_cpu: "1".into(),
            default_memory_mb: "512".into(),
            state_dir: scratch.join("state"),
        };
        let ctx = Ctx {
            state: State::new(cfg.state_dir.clone()),
            cfg,
        };
        (scratch, ctx, manifest)
    }

    fn approval(scope: &ProjectScope) -> ProjectApplyPreview {
        let snapshot = manifest_snapshot(scope).unwrap();
        let (current, registry_fingerprint) = apply_registry(scope).unwrap();
        let actions = vec![("dev".to_owned(), Action::Create)];
        let (rows, tart_proofs) =
            fence_apply_actions(scope, &current, &BTreeMap::new(), &actions).unwrap();
        ProjectApplyPreview {
            scope: ProjectScopeKey(scope.manifest.clone()),
            rows,
            state_dir: scope.ctx.state.dir.clone(),
            runtime_bins: (
                scope.ctx.cfg.tart_bin.clone(),
                scope.ctx.cfg.micro_bin.clone(),
            ),
            manifest_fingerprint: snapshot.fingerprint,
            registry_fingerprint,
            actions,
            tart_proofs,
        }
    }

    #[test]
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn utm_platform_denial_precedes_staging_journal_and_native_dispatch() {
        use std::os::unix::fs::DirBuilderExt as _;
        let (scratch, ctx, manifest) = fixture();
        fs::write(&manifest, "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: test\n    mode: full\n    driver: utm\n    image: test.utm\n    imageDigest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n").unwrap();
        fs::create_dir(scratch.join("test.utm")).unwrap();
        let base = ctx
            .cfg
            .state_dir
            .canonicalize()
            .unwrap_or_else(|_| scratch.path().canonicalize().unwrap().join("state"));
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        let mut local = ctx.cfg;
        local.state_dir = base.clone();
        let ctx = Ctx {
            state: State::new(base.clone()),
            cfg: local,
        };
        let scope = ProjectScope::open(&ctx, &manifest).unwrap();
        let called = std::cell::Cell::new(false);
        let outcome = prepare_utm_with(&scope, true, || {
            called.set(true);
            Err(std::io::Error::from_raw_os_error(libc::EPERM).into())
        });
        assert!(called.get());
        assert_eq!(
            exit::exit_code(&outcome.unwrap_err()),
            Failure::Unsupported.code()
        );
        assert!(!scope.ctx.state.dir.exists());
        assert_eq!(fs::read_dir(base).unwrap().count(), 0);
    }

    #[test]
    fn confirmation_binds_original_manifest_and_refuses_edit_before_provider_checks() {
        let (_scratch, ctx, manifest) = fixture();
        let scope = ProjectScope::open(&ctx, &manifest).unwrap();
        let approved = approval(&scope);
        assert_eq!(approved.scope().0, manifest.canonicalize().unwrap());
        assert_eq!(
            approved.rows(),
            [ProjectApplyRow {
                machine: "dev".into(),
                action: "create"
            }]
        );
        let snapshot = manifest_snapshot(&scope).unwrap();
        assert!(approved.accepts(&scope, &snapshot, None).is_ok());
        let mut changed = fs::read(&manifest).unwrap();
        changed.extend_from_slice(b"# approved bytes have changed\n");
        fs::write(&manifest, changed).unwrap();
        let result = project_apply_confirm(&ctx, &approved);
        assert_eq!(result.rows, [] as [ProjectApplyRow; 0]);
        assert!(
            result
                .result
                .unwrap_err()
                .to_string()
                .contains("stale apply confirmation")
        );
        assert!(!scope.ctx.state.dir.join("project.json").exists());
        assert!(!scope.ctx.state.dir.join("micro").exists());
    }

    #[test]
    fn confirmation_rejects_registry_rewrite_even_with_same_decoded_state() {
        let (_scratch, ctx, manifest) = fixture();
        let scope = ProjectScope::open(&ctx, &manifest).unwrap();
        scope.ctx.state.ensure().unwrap();
        scope.save(&scope.read().unwrap()).unwrap();
        let approved = approval(&scope);
        let registry = scope.ctx.state.dir.join("project.json");
        let mut changed = fs::read(&registry).unwrap();
        changed.push(b'\n');
        fs::write(&registry, &changed).unwrap();
        assert!(scope.read().unwrap().machines.is_empty());
        let result = project_apply_confirm(&ctx, &approved);
        assert_eq!(result.rows, [] as [ProjectApplyRow; 0]);
        assert!(
            result
                .result
                .unwrap_err()
                .to_string()
                .contains("stale apply confirmation")
        );
        assert_eq!(fs::read(registry).unwrap(), changed);
        assert!(!scope.ctx.state.dir.join("micro").exists());
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    fn tart_fixture(phase: Phase) -> (crate::testutil::TempDir, Ctx, PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;

        let (scratch, mut ctx, manifest) = fixture();
        fs::write(
            &manifest,
            b"apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: dev\n    mode: full\n    driver: tart\n    image: ghcr.io/cirruslabs/ubuntu\n    imageDigest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        )
        .unwrap();
        let shim = scratch.join("tart");
        ctx.cfg.tart_bin = shim.to_str().unwrap().to_owned();
        let scope = ProjectScope::open(&ctx, &manifest).unwrap();
        let vm_name = tart_backend::project_vm_name(&scope.owner, "dev").unwrap();
        fs::write(&shim, format!(
            "#!/bin/sh\ncase \"$1\" in\n  --version) echo 2.42.0;;\n  list) echo '[{{\"Source\":\"local\",\"Name\":\"{vm_name}\",\"State\":\"stopped\"}}]';;\n  *) exit 99;;\nesac\n"
        )).unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
        let snapshot = manifest_snapshot(&scope).unwrap();
        let mut specs = desired_of(&snapshot.document, manifest.parent().unwrap()).unwrap();
        let spec = specs.remove("dev").unwrap();
        let generation = "a".repeat(32);
        let attempt = "b".repeat(32);
        let run = MachineRun {
            desired: spec.clone(),
            generation: generation.clone(),
            attempt_id: attempt.clone(),
            disk_id: None,
            operation: Some("start".into()),
            phase,
            utm_import: None,
            launch_events: crate::metrics::LaunchEvents::default(),
        };
        scope.ctx.state.ensure().unwrap();
        scope
            .save(&ProjectState {
                owner: scope.owner.clone(),
                machines: BTreeMap::from([("dev".into(), run)]),
            })
            .unwrap();

        let mut identity = tart_backend::process_identity(std::process::id()).unwrap();
        if phase == Phase::Stopped {
            identity.start_seconds -= 1; // models a parked attempt whose PID is already reused.
        }
        let slot = scope.ctx.state.dir.join("full/dev");
        fs::create_dir_all(&slot).unwrap();
        let record = slot.join("instance.conf");
        fs::write(&record, format!(
            "BACKEND=tart\nOWNER_RUN_ID={}\nGENERATION={generation}\nATTEMPT_ID={attempt}\nTART_NAME={vm_name}\nIMAGE={}\nIMAGE_DIGEST={}\nCPU={}\nMEMORY_MB={}\nNETWORK={}\nPID={}\nPROC_START={}\n",
            scope.owner, spec.image, spec.digest, spec.cpu, spec.memory,
            if spec.network { "allow" } else { "deny" }, identity.pid, identity.start_seconds
        )).unwrap();
        fs::write(
            slot.join("runtime.json"),
            serde_json::to_vec(&identity).unwrap(),
        )
        .unwrap();
        (scratch, ctx, manifest, record)
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn tart_unchanged_confirms_without_rewriting_the_registry() {
        let (_fixture, ctx, manifest, record) = tart_fixture(Phase::Ready);
        let registry = record.parent().unwrap().join("../../project.json");
        let before = fs::read(&registry).unwrap();
        let preview = project_apply_preview(&ctx, &manifest).unwrap();
        assert_eq!(
            preview.rows(),
            [ProjectApplyRow {
                machine: "dev".into(),
                action: "unchanged"
            }]
        );
        let outcome = project_apply_confirm(&ctx, &preview);
        assert_eq!(outcome.result.unwrap(), 0);
        assert_eq!(outcome.rows[0].action, "unchanged");
        assert_eq!(fs::read(registry).unwrap(), before);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn tart_parked_name_is_not_sufficient_for_dashboard_resume() {
        let (_fixture, ctx, manifest, record) = tart_fixture(Phase::Stopped);
        let registry = record.parent().unwrap().join("../../project.json");
        let before = fs::read(&registry).unwrap();
        let error = project_apply_preview(&ctx, &manifest).err().unwrap();
        assert_eq!(exit::exit_code(&error), Failure::Unsupported.code());
        assert!(error.to_string().contains("cannot verify the identity"));
        assert_eq!(fs::read(registry).unwrap(), before);
    }

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn tart_unchanged_confirmation_refuses_a_changed_attempt_record() {
        let (_fixture, ctx, manifest, record) = tart_fixture(Phase::Ready);
        let preview = project_apply_preview(&ctx, &manifest).unwrap();
        let registry = record.parent().unwrap().join("../../project.json");
        let before = fs::read(&registry).unwrap();
        let changed = fs::read_to_string(&record).unwrap().replace(
            &format!("ATTEMPT_ID={}\n", "b".repeat(32)),
            &format!("ATTEMPT_ID={}\n", "c".repeat(32)),
        );
        fs::write(record, changed).unwrap();
        let outcome = project_apply_confirm(&ctx, &preview);
        assert_eq!(outcome.rows, [] as [ProjectApplyRow; 0]);
        assert!(
            format!("{:#}", outcome.result.unwrap_err())
                .contains("Tart record is bound to another attempt")
        );
        assert_eq!(fs::read(registry).unwrap(), before);
    }

    #[test]
    fn interrupted_or_unproven_starts_are_not_dashboard_actions() {
        let (_scratch, ctx, manifest) = fixture();
        let scope = ProjectScope::open(&ctx, &manifest).unwrap();
        let current = scope.read().unwrap();
        let error = fence_apply_actions(
            &scope,
            &current,
            &BTreeMap::new(),
            &[("dev".into(), Action::Recover)],
        )
        .unwrap_err();
        assert_eq!(exit::exit_code(&error), Failure::Unsupported.code());
    }
}

enum ApplyProgress<'a> {
    Machine {
        name: &'a str,
        label: &'static str,
        code: Option<i32>,
    },
    Summary(&'a str),
}

/// Apply the planned actions in start order, one object at a time, and stop
/// at the first failure. Every object is reported on stdout (`<machine>
/// <outcome>`), so a partial application is visible instead of masked;
/// machines after the failing one are never touched.
fn apply_actions(
    scope: &ProjectScope,
    current: &mut ProjectState,
    desired: &BTreeMap<String, DesiredMachine>,
    actions: Vec<(String, Action)>,
    account: Option<AccountAuthority>,
) -> Result<i32> {
    apply_actions_report(
        scope,
        current,
        desired,
        actions,
        ApplyAuthority {
            tart_proofs: None,
            account,
        },
        |progress| match progress {
            ApplyProgress::Machine {
                name,
                label,
                code: Some(code),
            } => out::line(format!("{name}\t{label}\t{code}")),
            ApplyProgress::Machine {
                name,
                label,
                code: None,
            } => out::line(format!("{name}\t{label}")),
            ApplyProgress::Summary(summary) => {
                out::rescue(summary);
                Ok(())
            }
        },
    )
}

struct ApplyAuthority<'a> {
    tart_proofs: Option<&'a TartApplyProofs>,
    account: Option<AccountAuthority>,
}

#[derive(Clone, Copy)]
struct ApplyAction<'a> {
    name: &'a str,
    action: Action,
    spec: &'a DesiredMachine,
}

type StartPermit<'a> = Option<(&'a AccountAuthority, &'a PlannedStart)>;

impl ApplyAuthority<'_> {
    fn reserve_batch(
        &mut self,
        owner: &str,
        desired: &BTreeMap<String, DesiredMachine>,
        actions: &[(String, Action)],
    ) -> Result<BTreeMap<String, PlannedStart>> {
        let Some(account) = &mut self.account else {
            return Ok(BTreeMap::new());
        };
        let batch = planned_account_creates(
            desired,
            actions,
            cfg!(all(target_os = "macos", target_arch = "aarch64")),
        )?;
        account.reserve(owner, &batch)?;
        Ok(batch
            .into_iter()
            .map(|start| (start.name.clone(), start))
            .collect())
    }

    fn apply_admitted(
        &mut self,
        scope: &ProjectScope,
        current: &mut ProjectState,
        planned: ApplyAction<'_>,
        start: Option<&PlannedStart>,
    ) -> Result<&'static str> {
        if let Some(proof) = self.tart_proofs.and_then(|proofs| proofs.get(planned.name)) {
            let run = current
                .machines
                .get(planned.name)
                .context("Tart Apply run disappeared")?;
            if tart::apply_proof(scope, planned.name, run)? != *proof {
                return Err(invalid(format!(
                    "{}: stale Tart Apply proof; preview again",
                    planned.name
                )));
            }
            if planned.action == Action::Keep {
                return Ok("unchanged");
            }
        }
        let label = apply_one(scope, current, planned, self.account.as_ref().zip(start))?;
        if let Some((account, start)) = self.account.as_mut().zip(start) {
            confirm_reserved_start(account, scope, current, start)?;
        }
        Ok(label)
    }
}

fn confirm_reserved_start(
    account: &mut AccountAuthority,
    scope: &ProjectScope,
    current: &ProjectState,
    start: &PlannedStart,
) -> Result<()> {
    let ready = current.machines.get(&start.name).is_some_and(|run| {
        run.phase == Phase::Ready
            && run.generation == start.generation
            && run.attempt_id == start.attempt
            && run.disk_id.is_some()
    });
    if !ready {
        return exit::fail(Failure::Uncertain, "reserved startup is still unconfirmed");
    }
    account.commit(&scope.owner, start)
}

/// Issue this whole batch's IDs before the first mutation. Restarts are
/// blocked until the previous runtime has an independently checked receipt
/// granting quota credit. An observed running attempt can still be recovered
/// without allocating anything.
fn planned_account_creates(
    desired: &BTreeMap<String, DesiredMachine>,
    actions: &[(String, Action)],
    macos_vz: bool,
) -> Result<Vec<PlannedStart>> {
    actions
        .iter()
        .filter_map(|(name, action)| match action {
            Action::Create | Action::Start => Some((name, *action)),
            _ => None,
        })
        .map(|(name, action)| {
            let spec = desired.get(name).context("missing account Apply machine")?;
            if action != Action::Create || spec.backend != "micro" || !macos_vz {
                return exit::fail(
                    Failure::Denied,
                    format!("{name}: enrolled account can only allocate a fresh macOS microVM; restart or this backend has no verified quota transition"),
                );
            }
            Ok(PlannedStart {
                name: name.clone(),
                generation: generation()?,
                attempt: attempt_id()?,
                cpu: spec.cpu,
                memory_mib: spec.memory,
            })
        })
        .collect()
}

// Structural debt (r11-s4c inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief / the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
#[allow(clippy::too_many_arguments)]
fn apply_actions_report(
    scope: &ProjectScope,
    current: &mut ProjectState,
    desired: &BTreeMap<String, DesiredMachine>,
    actions: Vec<(String, Action)>,
    mut authority: ApplyAuthority<'_>,
    mut report: impl FnMut(ApplyProgress<'_>) -> Result<()>,
) -> Result<i32> {
    // An inconsistent plan is a pure input refusal, never an authority
    // transaction or partial reservation. Validate the entire action set
    // before entering either quota or provider dispatch.
    if let Some((name, _)) = actions.iter().find(|(name, _)| !desired.contains_key(name)) {
        return Err(invalid(format!(
            "{name}: plan snapshot is inconsistent: the start order names a machine this snapshot does not define"
        )));
    }
    crate::application::admission::authority::fence_host_mode()?;
    let starts = authority.reserve_batch(&scope.owner, desired, &actions)?;
    let total = actions.len();
    let mut completed = 0usize;
    for (index, (name, action)) in actions.into_iter().enumerate() {
        // Defense in depth: the actions come from `plan`, which walked the
        // start order of the same manifest snapshot `desired` derives from,
        // so every action name is a machine of this map and the lookup is
        // unreachable. It keeps a future second manifest read a typed
        // refusal instead of a stale-snapshot panic.
        let spec = desired.get(&name).ok_or_else(|| {
            invalid(format!(
                "{name}: plan snapshot is inconsistent: the start order names a machine this snapshot does not define"
            ))
        })?;
        let result = crate::application::admission::authority::fence_host_mode().and_then(|()| {
            authority.apply_admitted(
                scope,
                current,
                ApplyAction {
                    name: &name,
                    action,
                    spec,
                },
                starts.get(&name),
            )
        });
        match result {
            Ok(label) => {
                report(ApplyProgress::Machine {
                    name: &name,
                    label,
                    code: None,
                })?;
                completed += 1;
            }
            Err(error) => {
                let code = exit::exit_code(&error);
                report(ApplyProgress::Machine {
                    name: &name,
                    label: "failed",
                    code: Some(code),
                })?;
                let pending = total - index - 1;
                let summary = format!(
                    "apply stopped at '{name}' (exit {code}); {completed} machine(s) completed, {pending} not changed"
                );
                report(ApplyProgress::Summary(&summary))?;
                return Err(error.context(summary));
            }
        }
    }
    report(ApplyProgress::Summary(&format!(
        "apply: {completed} machine(s) completed"
    )))?;
    Ok(0)
}

fn apply_one(
    scope: &ProjectScope,
    current: &mut ProjectState,
    planned: ApplyAction<'_>,
    permit: StartPermit<'_>,
) -> Result<&'static str> {
    let ApplyAction { name, action, spec } = planned;
    if spec.backend == "utm" {
        utm::apply_one(scope, current, name, action, spec)
    } else if tart::is_tart_backend(spec) {
        apply_tart_one(scope, current, name, action, spec)
    } else {
        apply_micro_one(scope, current, planned, permit)
    }
}

/// The Tart branch of one apply action. Each phase is saved before the
/// provider step it precedes, so an interrupted run leaves a state the next
/// `plan` refuses to guess about.
// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
fn apply_tart_one(
    scope: &ProjectScope,
    current: &mut ProjectState,
    name: &str,
    action: Action,
    spec: &DesiredMachine,
) -> Result<&'static str> {
    let requires_running = matches!(
        action,
        Action::Keep | Action::UpdatePolicy | Action::Recover
    );
    if requires_running {
        let run = &current.machines[name];
        if tart::observe(scope, name, run)? != Some("running") {
            bail!(
                "{name}: the recorded Tart process is not running; state remains {:?}",
                run.phase
            );
        }
        if matches!(action, Action::Recover) {
            let run = &current.machines[name];
            tart::wait_ready(scope, name, run)?;
        }
        let run = machine_mut(current, name)?;
        run.phase = Phase::Ready;
        run.desired.exec = spec.exec;
        run.launch_events.agent_negotiated_ms = event_time_ms();
        run.launch_events.ready_ms = event_time_ms();
        scope.save(current)?;
        return Ok(action.label());
    }
    if !matches!(action, Action::Create) {
        // A future planner must never route a by-name resume to the launch
        // path. Only a fresh clone admitted during this operation may start.
        return Err(unverified_tart_resume(name));
    }
    current.machines.insert(
        name.to_owned(),
        MachineRun {
            desired: spec.clone(),
            generation: generation()?,
            attempt_id: attempt_id()?,
            disk_id: None,
            operation: Some("create".into()),
            phase: Phase::CreatePending,
            utm_import: None,
            launch_events: crate::metrics::LaunchEvents::default(),
        },
    );
    scope.save(current)?;
    let run = &current.machines[name];
    tart::create(scope, name, run)?;
    let run = machine_mut(current, name)?;
    run.launch_events = crate::metrics::LaunchEvents {
        admitted_ms: event_time_ms(),
        image_verified_ms: event_time_ms(),
        disk_attached_ms: event_time_ms(),
        ..Default::default()
    };
    // Durable intent before the effect: a crash from here on leaves Starting.
    run.phase = Phase::Starting;
    scope.save(current)?;
    let run = &current.machines[name];
    tart::launch(scope, name, run)?;
    machine_mut(current, name)?
        .launch_events
        .provider_started_ms = event_time_ms();
    scope.save(current)?;
    let run = &current.machines[name];
    tart::wait_ready(scope, name, run)?;
    let run = machine_mut(current, name)?;
    run.launch_events.agent_negotiated_ms = event_time_ms();
    run.launch_events.ready_ms = event_time_ms();
    run.phase = Phase::Ready;
    scope.save(current)?;
    Ok("running")
}

/// The microVM branch of one apply action (Apple Virtualization and
/// Firecracker through the pinned vmicro binary).
// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
fn apply_micro_one(
    scope: &ProjectScope,
    current: &mut ProjectState,
    planned: ApplyAction<'_>,
    permit: StartPermit<'_>,
) -> Result<&'static str> {
    let ApplyAction { name, action, spec } = planned;
    let name = name.to_owned();
    if matches!(action, Action::Keep | Action::UpdatePolicy) {
        let run_snapshot = &current.machines[&name];
        let observation = api::observe_project_run_detail(
            &scope.ctx.cfg,
            &name,
            &scope.owner,
            &run_snapshot.generation,
            &run_snapshot.attempt_id,
        )?;
        let Some(observation) = observation else {
            bail!(
                "{name}: guest is not running; state remains {:?}",
                run_snapshot.phase
            );
        };
        if observation.state != "running" {
            bail!(
                "{name}: guest is not running; state remains {:?}",
                run_snapshot.phase
            );
        }
        guest_ready(observation.capabilities, spec.exec)
            .map_err(|reason| anyhow::anyhow!("{name}: {reason}; state remains Ready"))?;
        let run = machine_mut(current, &name)?;
        run.phase = Phase::Ready;
        run.desired.exec = spec.exec;
        scope.save(current)?;
        return Ok(action.label());
    }
    if matches!(action, Action::Recover) {
        let run = &current.machines[&name];
        let observed = api::observe_project_run_detail(
            &scope.ctx.cfg,
            &name,
            &scope.owner,
            &run.generation,
            &run.attempt_id,
        )?;
        let observation = observed
            .as_ref()
            .filter(|o| o.state == "running")
            .context("recovery guest is not running; state remains Starting")?;
        guest_ready(observation.capabilities, spec.exec)
            .map_err(|reason| anyhow::anyhow!("{name}: {reason}; state remains Starting"))?;
        api::require_project_disk(
            &scope.ctx.cfg,
            &name,
            &scope.owner,
            &spec.digest,
            &run.generation,
        )
        .with_context(|| format!("{name}: recovery disk proof failed; state remains Starting"))?;
        let disk_path = scope
            .ctx
            .state
            .dir
            .join("micro")
            .join(&name)
            .join("disk.json");
        let disk: serde_json::Value =
            serde_json::from_slice(&fs::read(&disk_path).with_context(|| {
                format!("{name}: recovery disk.json missing; state remains Starting")
            })?)?;
        let disk_id = disk
            .get("disk_id")
            .and_then(serde_json::Value::as_str)
            .context("recovery disk.json missing disk_id; state remains Starting")?
            .to_owned();
        if current.machines[&name]
            .disk_id
            .as_deref()
            .is_some_and(|old| old != disk_id)
        {
            bail!("{name}: recovery disk identity mismatch; state remains Starting");
        }
        let run = machine_mut(current, &name)?;
        run.disk_id = Some(disk_id);
        run.phase = Phase::Ready;
        run.launch_events
            .disk_attached_ms
            .get_or_insert_with(|| event_time_ms().unwrap_or(0));
        run.launch_events.ready_ms = event_time_ms();
        run.desired.exec = spec.exec;
        scope.save(current)?;
        return Ok(action.label());
    }
    if action == Action::Create {
        stage_fresh_project_run(scope, current, planned, permit)?;
    }
    let prior_phase = current.machines[&name].phase;
    let create_intent = prior_phase == Phase::CreatePending
        || prior_phase == Phase::Prepared && current.machines[&name].disk_id.is_none();
    let resuming = matches!(prior_phase, Phase::Stopped | Phase::ResumePending)
        || (prior_phase == Phase::Prepared && current.machines[&name].disk_id.is_some());
    if resuming {
        api::require_project_disk(
            &scope.ctx.cfg,
            &name,
            &scope.owner,
            &spec.digest,
            &current.machines[&name].generation,
        )
        .with_context(|| format!("{name}: disk proof failed; state preserved"))?;
        let disk_path = scope
            .ctx
            .state
            .dir
            .join("micro")
            .join(&name)
            .join("disk.json");
        let disk: serde_json::Value = serde_json::from_slice(
            &fs::read(&disk_path)
                .with_context(|| format!("{name}: disk.json missing; state preserved"))?,
        )?;
        let expected_disk_id = current.machines[&name].disk_id.clone();
        if disk.get("disk_id").and_then(serde_json::Value::as_str) != expected_disk_id.as_deref() {
            bail!("{name}: disk identity mismatch; state preserved");
        }
    }
    let run = machine_mut(current, &name)?;
    run.desired.exec = spec.exec;
    if !matches!(action, Action::Create) {
        run.attempt_id = attempt_id()?;
    }
    if create_intent {
        run.phase = Phase::CreatePending;
        run.operation = Some("create".into());
    }
    run.launch_events = crate::metrics::LaunchEvents {
        admitted_ms: event_time_ms(),
        image_verified_ms: event_time_ms(),
        disk_attached_ms: run.disk_id.as_ref().and_then(|_| event_time_ms()),
        ..Default::default()
    };
    if resuming {
        run.phase = Phase::ResumePending;
        run.operation = Some("resume".into());
    }
    scope.save(current)?;
    let cfg = &scope.ctx.cfg;
    if create_intent && (matches!(action, Action::Create) || api::project_slot_vacant(cfg, &name)?)
    {
        api::clone_with_digest(
            cfg,
            &name,
            &spec.image,
            &spec.cpu.to_string(),
            &spec.memory.to_string(),
            Some(&spec.digest),
        )?;
    }
    api::set_project_spawn_intent(cfg, &name, if resuming { "resume" } else { "create" })?;
    api::set_project_attempt(cfg, &name, &current.machines[&name].attempt_id)?;
    #[cfg(target_os = "linux")]
    if create_intent {
        // The staged workspace identity is the exact allocated Create
        // attempt. The engine must not infer one from a missing field.
        api::set_expected_disk_id(cfg, &name, &current.machines[&name].attempt_id)?;
    }
    if resuming {
        api::set_expected_disk_id(
            cfg,
            &name,
            current.machines[&name]
                .disk_id
                .as_deref()
                .context("resume has no recorded disk_id")?,
        )?;
    }
    api::set_resources(cfg, &name, &spec.cpu.to_string(), &spec.memory.to_string())?;
    api::bind_project_run(
        cfg,
        &name,
        &scope.owner,
        &current.machines[&name].generation,
    )?;
    let mut args = api::build_run_args(cfg, false, "linux", "no", &[], &scope.ctx.state.dir)?;
    args.push(name.clone());
    machine_mut(current, &name)?.phase = Phase::Starting;
    scope.save(current)?;
    // This is the first VM start effect. Everything from the spawn call on runs
    // with the machine possibly starting: an unconfirmed outcome there is
    // Uncertain (6) — the provider may have started something — never an
    // Invalid refusal of an effect that already happened.
    authorize_account_dispatch(scope, permit)?;
    let confirm_start = (|| -> Result<()> {
        api::run_detached(cfg, &args, &scope.ctx.state.log_file(&name))
            .kind_with(Failure::Uncertain, || {
                format!("{name}: start not confirmed; inspect project status and its log")
            })?;
        machine_mut(current, &name)?
            .launch_events
            .provider_started_ms = event_time_ms();
        scope.save(current)?;
        let run = &current.machines[&name];
        if run.phase != Phase::Starting {
            bail!("{name}: startup observation requires a recorded Starting attempt");
        }
        let expected = api::StartingProjectRun {
            name: &name,
            owner: &scope.owner,
            generation: &run.generation,
            attempt_id: &run.attempt_id,
            disk_id: run.disk_id.as_deref(),
        };
        wait_for_starting_guest(
            &name,
            spec.exec,
            Instant::now() + Duration::from_secs(35),
            |deadline| api::observe_starting_project_run(&scope.ctx.cfg, &expected, deadline),
            Instant::now,
            std::thread::sleep,
        )?;
        #[cfg(target_os = "linux")]
        let expected_created_disk = current.machines[&name].attempt_id.clone();
        complete_start_after_agent(
            machine_mut(current, &name)?,
            || {
                if resuming {
                    return Ok(None);
                }
                let disk_path = scope
                    .ctx
                    .state
                    .dir
                    .join("micro")
                    .join(&name)
                    .join("disk.json");
                let disk_id = read_created_disk_id(&disk_path, &name)?;
                #[cfg(target_os = "linux")]
                if disk_id != expected_created_disk {
                    bail!("{name}: created Linux disk is not bound to this exact attempt");
                }
                Ok(Some(disk_id))
            },
            event_time_ms,
        )?;
        scope.save(current)?;
        Ok(())
    })();
    confirm_start.map_err(|error| exit::error(Failure::Uncertain, format!("{error:#}")))?;
    Ok("running")
}

fn authorize_account_dispatch(scope: &ProjectScope, permit: StartPermit<'_>) -> Result<()> {
    permit.map_or(Ok(()), |(account, start)| {
        account.check_dispatch(&scope.owner, start)
    })
}

fn stage_fresh_project_run(
    scope: &ProjectScope,
    current: &mut ProjectState,
    planned: ApplyAction<'_>,
    permit: StartPermit<'_>,
) -> Result<()> {
    let ApplyAction { name, spec, .. } = planned;
    authorize_account_dispatch(scope, permit)?;
    // Never turn a fresh create into adoption if the slot changed after
    // planning. Only the CLI's explicitly reconciled Start path may
    // continue its own already-prepared create.
    if !api::project_slot_vacant(&scope.ctx.cfg, name)? {
        return Err(invalid(format!(
            "{name}: create slot changed after admission; refusing adoption"
        )));
    }
    let (generation, attempt_id) = match permit {
        Some((_, start)) => (start.generation.clone(), start.attempt.clone()),
        None => (generation()?, attempt_id()?),
    };
    current.machines.insert(
        name.to_owned(),
        MachineRun {
            desired: spec.clone(),
            generation,
            attempt_id,
            disk_id: None,
            operation: Some("create".into()),
            phase: Phase::CreatePending,
            utm_import: None,
            launch_events: crate::metrics::LaunchEvents::default(),
        },
    );
    scope.save(current)
}

/// Whole-project confirmation created only by the lifecycle adapter.
#[derive(Debug)]
pub(in crate::commands) struct ProjectStopPreview {
    pub scope: ProjectScopeKey,
    pub targets: Vec<String>,
    proof: StopProof,
}

#[derive(Debug)]
struct StopProof {
    scope: ProjectScopeKey,
    state_dir: PathBuf,
    manifest_fingerprint: String,
    registry_fingerprint: [u8; 32],
    targets: Vec<StopTarget>,
}

pub(in crate::commands) struct ProjectStopOutcome {
    pub rows: Vec<String>,
    pub result: Result<i32>,
}

#[derive(Debug, PartialEq, Eq)]
struct StopTarget {
    name: String,
    observed: Option<String>,
    tart_identity: Option<tart_backend::ProcessIdentity>,
    stop_runtime: bool,
}

fn registry_fingerprint(current: &ProjectState) -> Result<[u8; 32]> {
    Ok(Sha256::digest(serde_json::to_vec(current)?).into())
}

fn manifest_fingerprint(scope: &ProjectScope) -> Result<String> {
    Ok(format!(
        "sha256:{:x}",
        Sha256::digest(fs::read(&scope.manifest)?)
    ))
}

fn stale_stop_preview() -> anyhow::Error {
    invalid("project changed after Stop preview; open a new preview".to_owned())
}

pub(in crate::commands) fn project_stop_preview(
    parent: &Ctx,
    manifest: &Path,
) -> Result<ProjectStopPreview> {
    project_stop_preview_with_utm(parent, manifest, utm::observe_run)
}

/// The production preview always supplies the owned UTM provider readback.
/// Keeping that dependency internal also permits a no-provider regression
/// to exercise the exact ticket construction without a live UTM registry.
fn project_stop_preview_with_utm(
    parent: &Ctx,
    manifest: &Path,
    observe_utm: impl Fn(&ProjectScope, &str, &MachineRun) -> Result<Option<String>>,
) -> Result<ProjectStopPreview> {
    let scope = ProjectScope::open(parent, manifest)?;
    let key = ProjectScopeKey(scope.manifest.clone());
    let manifest_fingerprint = manifest_fingerprint(&scope)?;
    let current = scope.read()?;
    let registry_fingerprint = registry_fingerprint(&current)?;
    let targets = stop_targets_with_utm(&scope, &current, true, observe_utm)?;
    if !targets.iter().any(|target| target.stop_runtime) {
        return Err(invalid("no verified live machine to stop".to_owned()));
    }
    Ok(ProjectStopPreview {
        scope: key.clone(),
        targets: targets.iter().map(|target| target.name.clone()).collect(),
        proof: StopProof {
            scope: key,
            state_dir: scope.ctx.state.dir,
            manifest_fingerprint,
            registry_fingerprint,
            targets,
        },
    })
}

pub(in crate::commands) fn project_stop_confirm(
    parent: &Ctx,
    preview: &ProjectStopPreview,
) -> ProjectStopOutcome {
    let mut output = StopOutput::Captured(Vec::new());
    let result = confirm_stop(parent, &preview.proof, &mut output);
    let StopOutput::Captured(rows) = output else {
        unreachable!("TUI uses a captured reporter")
    };
    ProjectStopOutcome { rows, result }
}

fn confirm_stop(parent: &Ctx, proof: &StopProof, output: &mut StopOutput) -> Result<i32> {
    let scope = ProjectScope::open(parent, &proof.scope.0)?;
    if scope.manifest != proof.scope.0 || scope.ctx.state.dir != proof.state_dir {
        return Err(stale_stop_preview());
    }
    let _guard = scope.lock()?;
    let mut current = scope.read()?;
    let targets = confirm_stop_targets_with_utm(&scope, &current, proof, utm::observe_run)?;
    stop_admitted(&scope, &mut current, targets, false, output)
}

/// Revalidate the exact ticket before any Stop dispatch. Production always
/// supplies the native owned readback, and the caller retains the lock.
fn confirm_stop_targets_with_utm(
    scope: &ProjectScope,
    current: &ProjectState,
    proof: &StopProof,
    observe_utm: impl Fn(&ProjectScope, &str, &MachineRun) -> Result<Option<String>>,
) -> Result<Vec<StopTarget>> {
    verify_stop_snapshot(scope, current, proof)?;
    let targets = stop_targets_with_utm(scope, current, true, observe_utm)?;
    if targets != proof.targets || manifest_fingerprint(scope)? != proof.manifest_fingerprint {
        return Err(stale_stop_preview());
    }
    Ok(targets)
}

fn verify_stop_snapshot(
    scope: &ProjectScope,
    current: &ProjectState,
    proof: &StopProof,
) -> Result<()> {
    if manifest_fingerprint(scope)? != proof.manifest_fingerprint
        || registry_fingerprint(current)? != proof.registry_fingerprint
    {
        return Err(stale_stop_preview());
    }
    Ok(())
}

enum StopOutput {
    Cli,
    Captured(Vec<String>),
}

impl StopOutput {
    fn line(&mut self, line: String) -> Result<()> {
        match self {
            Self::Cli => out::line(line),
            Self::Captured(rows) => {
                const ROW_LIMIT: usize = 128;
                if rows.len() < ROW_LIMIT {
                    rows.push(line);
                } else if rows.len() == ROW_LIMIT {
                    rows.push("Additional stop output omitted".into());
                }
                Ok(())
            }
        }
    }

    fn rescue(&self, summary: String) {
        if matches!(self, Self::Cli) {
            out::rescue(summary);
        }
    }
}

fn stop(scope: &ProjectScope, force: bool) -> Result<i32> {
    reject_utm_manifest_mutation(scope, &scope.read()?)?;
    let _guard = scope.lock()?;
    let mut current = scope.read()?;
    #[cfg(target_os = "linux")]
    if force
        && current
            .machines
            .values()
            .any(|run| run.desired.backend == "micro")
    {
        bail!("managed Linux Stop cannot skip guest flush and shutdown");
    }
    let targets = stop_targets(scope, &current, false)?;
    if force
        && targets
            .iter()
            .any(|target| target.stop_runtime && tart::is_tart(&current.machines[&target.name]))
    {
        return Err(exit::error(Failure::Unsupported, tart::FORCE_UNSUPPORTED));
    }
    stop_admitted(scope, &mut current, targets, force, &mut StopOutput::Cli)
}

fn stop_targets(
    scope: &ProjectScope,
    current: &ProjectState,
    verified_only: bool,
) -> Result<Vec<StopTarget>> {
    stop_targets_with_utm(scope, current, verified_only, utm::observe_run)
}

/// The confirmation path always calls `stop_targets` again under the lock.
#[allow(clippy::excessive_nesting)]
#[allow(clippy::too_many_lines)]
fn stop_targets_with_utm(
    scope: &ProjectScope,
    current: &ProjectState,
    verified_only: bool,
    observe_utm: impl Fn(&ProjectScope, &str, &MachineRun) -> Result<Option<String>>,
) -> Result<Vec<StopTarget>> {
    reject_utm_manifest_mutation(scope, current)?;
    // Every machine is admitted before the first effect: one that cannot be
    // confirmed stops the whole command with nothing changed.
    let mut targets = Vec::new();
    for (name, run) in &current.machines {
        let (observed, tart_identity) = if !verified_only {
            (scope.observe_run(name, run)?, None)
        } else if run.is_utm() {
            (observe_utm(scope, name, run)?, None)
        } else if tart::is_tart(run) {
            let (observed, identity) = tart::observe_stop_target(scope, name, run)?;
            (observed.map(str::to_owned), identity)
        } else {
            (
                api::observe_project_run_detail(
                    &scope.ctx.cfg,
                    name,
                    &scope.owner,
                    &run.generation,
                    &run.attempt_id,
                )?
                .map(|proof| {
                    if proof.attempt_id.as_deref() != Some(run.attempt_id.as_str()) {
                        return Err(invalid(format!(
                            "{name}: cannot verify the live start attempt"
                        )));
                    }
                    Ok(proof.state)
                })
                .transpose()?,
                None,
            )
        };
        let stop_runtime = if run.is_utm() {
            utm::stop_required(name, run.phase, observed.as_deref())?
        } else if tart::is_tart(run) {
            match (run.phase, observed.as_deref()) {
                // Kernel and provider agree nothing is there (a VM removed
                // outside vmcrate, or a stopped runtime on a stopped phase):
                // no process to stop and no provider stop to spend. Recording
                // `Stopped` is what lets destroy retire the record through
                // the ordinary admission.
                (Phase::Stopped, Some("stopped"))
                | (
                    Phase::Starting | Phase::Ready | Phase::Stopping | Phase::Stopped,
                    Some("unlisted"),
                ) => false,
                (Phase::Ready | Phase::Starting | Phase::Stopping, Some("running" | "stopped")) => {
                    true
                }
                _ => {
                    bail!(
                        "{name}: cannot safely confirm the runtime binding; retained VM and state"
                    )
                }
            }
        } else {
            match (run.phase, observed.as_deref()) {
                #[cfg(target_os = "linux")]
                (Phase::Stopped, Some("stopped")) => {
                    api::verify_linux_stopped(&scope.ctx.cfg, &linux_stop_key(scope, name, run)?)?;
                    false
                }
                #[cfg(target_os = "linux")]
                (Phase::Stopped, None) => {
                    bail!("{name}: retained Linux terminal is missing; preserving stopped record")
                }
                (Phase::Starting, None)
                    if run.disk_id.as_deref().is_some_and(|id| !id.is_empty()) =>
                {
                    true
                }
                // An attempt the runtime never recorded can never obtain the
                // stop receipt the bound stop requires, so nothing on this
                // surface can confirm it. Say what is true and where to read
                // instead of the generic binding refusal.
                (Phase::Starting, None) => {
                    let attempt = &run.attempt_id;
                    bail!(
                        "{name}: the runtime has no record of start attempt {attempt}; no stop receipt can prove it ended, so stop cannot confirm it. Nothing was changed. See https://github.com/veltile/vmcrate#unrecorded-start."
                    )
                }
                // No runtime record and no live phase can require a stop:
                // a stopped/prepared record and a stopped-phase record both
                // need no provider stop to be spent.
                #[cfg(not(target_os = "linux"))]
                (Phase::Stopped, None) => false,
                (Phase::Prepared | Phase::CreatePending, None) => false,
                // A stopping phase and a runtime-recorded live state both
                // mean a stop is provably still required.
                (
                    Phase::Ready | Phase::Starting | Phase::Stopping,
                    Some("running" | "stopped" | "agent_unreachable"),
                )
                | (Phase::Stopping, None) => true,
                _ => {
                    bail!(
                        "{name}: cannot safely confirm the runtime binding; retained disk and state"
                    )
                }
            }
        };
        #[cfg(target_os = "linux")]
        if stop_runtime && run.desired.backend == "micro" {
            api::admit_linux_stop(&scope.ctx.cfg, &linux_stop_key(scope, name, run)?)?;
        }
        if verified_only
            && !stop_preview_target_admitted(
                run.is_utm(),
                run.phase,
                observed.as_deref(),
                stop_runtime,
            )
        {
            return Err(invalid(format!(
                "{name}: Stop preview requires a verified live or stopped run"
            )));
        }
        targets.push(StopTarget {
            name: name.clone(),
            observed,
            tart_identity,
            stop_runtime,
        });
    }
    Ok(targets)
}

/// Only stable, previously admitted outcomes may enter a dashboard Stop
/// ticket. UTM intentionally has no guest-ready binding: its owned provider
/// readback is a distinct proof, not an alias for another backend's Ready.
fn stop_preview_target_admitted(
    is_utm: bool,
    phase: Phase,
    observed: Option<&str>,
    stop_runtime: bool,
) -> bool {
    if is_utm {
        matches!(
            (phase, observed, stop_runtime),
            (Phase::ProviderStarted, Some("utm_provider_started"), true)
                | (Phase::Stopped, Some("utm_provider_stopped"), false)
        )
    } else {
        matches!(
            (phase, observed, stop_runtime),
            (Phase::Ready, Some("running" | "agent_unreachable"), true)
                | (Phase::Stopped, Some("stopped" | "unlisted") | None, false)
        )
    }
}

fn stop_admitted(
    scope: &ProjectScope,
    current: &mut ProjectState,
    targets: Vec<StopTarget>,
    force: bool,
    output: &mut StopOutput,
) -> Result<i32> {
    let total = targets.len();
    let mut stopped = 0usize;
    for (
        index,
        StopTarget {
            name,
            stop_runtime,
            tart_identity,
            ..
        },
    ) in targets.into_iter().enumerate()
    {
        if let Err(error) = stop_one(scope, current, &name, stop_runtime, force, tart_identity) {
            let code = exit::exit_code(&error);
            output.line(format!("{name}\tfailed\t{code}"))?;
            let pending = total - index - 1;
            output.rescue(format!(
                "stop stopped at '{name}' (exit {code}); {stopped} machine(s) stopped, {pending} not changed"
            ));
            return Err(error.context(format!(
                "stop stopped at '{name}' (exit {code}); {stopped} machine(s) stopped, {pending} not changed"
            )));
        }
        output.line(format!("{name}\tstopped"))?;
        stopped += 1;
    }
    output.rescue(format!("stop: {stopped} machine(s) stopped"));
    Ok(0)
}

/// Stop one admitted machine and record `Stopped` only once the runtime and
/// the kernel agree that nothing runs.
// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
fn stop_one(
    scope: &ProjectScope,
    current: &mut ProjectState,
    name: &str,
    stop_runtime: bool,
    force: bool,
    tart_identity: Option<tart_backend::ProcessIdentity>,
) -> Result<()> {
    if current.machines[name].is_utm() {
        return utm::stop_one(scope, current, name, stop_runtime, force);
    }
    if stop_runtime {
        if current.machines[name].phase != Phase::Stopping {
            machine_mut(current, name)?.phase = Phase::Stopping;
            scope.save(current)?;
        }
        let run = &current.machines[name];
        if tart::is_tart(run) {
            tart::stop(scope, name, run, force, tart_identity)?;
        } else {
            #[cfg(target_os = "linux")]
            let outcome = classify_provider_result(api::stop_linux_project_run(
                &scope.ctx.cfg,
                &linux_stop_key(scope, name, run)?,
                force,
            ));
            #[cfg(not(target_os = "linux"))]
            let outcome = classify_provider_result(api::stop_project_run(
                &scope.ctx.cfg,
                name,
                &scope.owner,
                &run.generation,
                &run.attempt_id,
                force,
            ));
            require_valid(
                outcome,
                &format!(
                    "{name}: stop not confirmed; --force skips guest flush and may lose writes"
                ),
            )
            .kind_with(Failure::Uncertain, String::new)?;
            #[cfg(target_os = "linux")]
            if run.disk_id.is_none() {
                let disk = linux_stop_key(scope, name, run)?.disk;
                machine_mut(current, name)?.disk_id = Some(disk);
            }
        }
    }
    machine_mut(current, name)?.phase = Phase::Stopped;
    scope.save(current)
}

fn tart_destroy_unsupported(name: &str) -> anyhow::Error {
    // A local generation proves the previous run, not the current object
    // at its Tart name. Absence also lacks durable, recoverable retirement.
    exit::error(
        Failure::Unsupported,
        format!(
            "{name}: project destroy is unsupported for Tart; Tart deletes by name and ownership cannot be verified"
        ),
    )
}

#[cfg(target_os = "macos")]
fn exact_destroy_recovery(scope: &ProjectScope, name: &str, run: &MachineRun) -> Result<bool> {
    // A never-Ready start can have its disk ID only in disk.json. This
    // candidate gains authority only through the exact typed Stop proof.
    let resolved;
    let disk = if let Some(disk) = run.disk_id.as_deref() {
        disk
    } else {
        resolved = read_created_disk_id(
            &scope
                .ctx
                .state
                .dir
                .join("micro")
                .join(name)
                .join("disk.json"),
            name,
        )
        .context("VZ purge requires exact recorded disk identity")?;
        &resolved
    };
    let recovery = api::project_purge_recovery(
        &scope.ctx.cfg,
        name,
        &scope.owner,
        &run.generation,
        &run.attempt_id,
        disk,
    )?;
    if recovery && run.disk_id.is_none() {
        bail!("VZ partial purge requires a previously persisted disk identity");
    }
    Ok(recovery)
}

fn confirmed_stopped(scope: &ProjectScope, name: &str, run: &MachineRun) -> Result<bool> {
    if run.is_utm() {
        return utm::confirm_stopped(scope, name, run);
    }
    if tart::is_tart(run) {
        return Err(tart_destroy_unsupported(name));
    }
    #[cfg(target_os = "macos")]
    if matches!(run.phase, Phase::Stopped | Phase::Destroying) {
        let recovery = exact_destroy_recovery(scope, name, run)?;
        if recovery && run.phase == Phase::Destroying {
            return Ok(true);
        }
        if recovery {
            bail!("VZ purge history conflicts with the Stopped project phase");
        }
    }
    Ok(scope.observe(name, run)?.is_none())
}

#[cfg(target_os = "linux")]
fn linux_stop_key(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
) -> Result<api::LinuxRetirementKey> {
    // Create's workspace ID is its exact attempt. A first launch interrupted
    // after commitment but before app readiness can still have a bound Stop.
    let disk = run
        .disk_id
        .clone()
        .or_else(|| (run.operation.as_deref() == Some("create")).then(|| run.attempt_id.clone()))
        .context("managed Linux Stop requires prior disk identity")?;
    Ok(api::LinuxRetirementKey {
        name: name.to_owned(),
        owner: scope.owner.clone(),
        generation: run.generation.clone(),
        attempt: run.attempt_id.clone(),
        disk,
        image_digest: run.desired.digest.clone(),
    })
}

#[cfg(target_os = "linux")]
fn linux_retirement_key(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
) -> Result<api::LinuxRetirementKey> {
    if !matches!(run.phase, Phase::Stopped | Phase::Destroying) {
        return Err(invalid(format!(
            "{name}: a confirmed stopped attempt is required for retirement"
        )));
    }
    Ok(api::LinuxRetirementKey {
        name: name.to_owned(),
        owner: scope.owner.clone(),
        generation: run.generation.clone(),
        attempt: run.attempt_id.clone(),
        disk: run
            .disk_id
            .clone()
            .context("Linux retirement requires recorded disk identity")?,
        image_digest: run.desired.digest.clone(),
    })
}

#[cfg(target_os = "linux")]
fn linux_retirement_preview(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
) -> Result<api::LinuxRetirementSnapshot> {
    let key = linux_retirement_key(scope, name, run)?;
    api::preview_linux_retirement(&scope.ctx.cfg, &key, run.phase == Phase::Destroying)
        .kind_with(Failure::Unsupported, || {
            format!("{name}: Linux typed retirement is on HOLD")
        })
}

#[cfg(target_os = "linux")]
fn require_linux_retirement_path(scope: &ProjectScope, current: &ProjectState) -> Result<()> {
    if let Some((name, _)) = current.machines.iter().find(|(_, run)| tart::is_tart(run)) {
        return Err(tart_destroy_unsupported(name));
    }
    for (name, run) in &current.machines {
        if run.desired.backend == "micro" {
            linux_retirement_preview(scope, name, run)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn destroy_linux(
    scope: &ProjectScope,
    current: &mut ProjectState,
    name: &str,
    expected: Option<&DestroyRevision>,
) -> Result<()> {
    let run = &current.machines[name];
    let key = linux_retirement_key(scope, name, run)?;
    let proof = linux_retirement_preview(scope, name, run)?;
    if let Some(expected) = expected {
        match expected {
            DestroyRevision::Linux {
                run: seen,
                proof: expected_proof,
            } if *seen == serde_json::to_vec(run)? && *expected_proof == proof => {}
            _ => return Err(invalid("Linux retirement preview is stale".into())),
        }
    }
    finish_linux_retirement(scope, current, name, &key, &proof)
}

#[cfg(target_os = "linux")]
fn finish_linux_retirement(
    scope: &ProjectScope,
    current: &mut ProjectState,
    name: &str,
    key: &api::LinuxRetirementKey,
    proof: &api::LinuxRetirementSnapshot,
) -> Result<()> {
    if current.machines[name].phase != Phase::Destroying {
        machine_mut(current, name)?.phase = Phase::Destroying;
        scope.save(current)?;
    }
    api::purge_linux_retirement(&scope.ctx.cfg, key, proof)
        .kind_with(Failure::Uncertain, || {
            format!("{name}: exact Purge or app archive unconfirmed; state retained")
        })?;
    current.machines.remove(name);
    scope.save(current)
}

fn destroy_cli_admission(scope: &ProjectScope, current: &ProjectState) -> Result<()> {
    for (name, run) in &current.machines {
        #[cfg(target_os = "linux")]
        if run.desired.backend == "micro" {
            continue;
        }
        let confirmed = confirmed_stopped(scope, name, run)?;
        if !matches!(run.phase, Phase::Stopped | Phase::Destroying) || !confirmed {
            return Err(invalid(format!(
                "{name}: stop and confirm the project is stopped before destroy"
            )));
        }
        require_disk_ownership(scope, name, run, "disk ownership proof")?;
    }
    Ok(())
}

fn destroy(scope: &ProjectScope, confirmed: bool) -> Result<i32> {
    // Fail without touching provider or project state for known Tart
    // targets, then repeat under the normal mutation lock for mixed races.
    let reject_tart = |state: &ProjectState| -> Result<()> {
        if let Some((name, _)) = state.machines.iter().find(|(_, run)| tart::is_tart(run)) {
            return Err(tart_destroy_unsupported(name));
        }
        Ok(())
    };
    let before = scope.read()?;
    reject_utm_manifest_mutation(scope, &before)?;
    reject_tart(&before)?;
    #[cfg(target_os = "linux")]
    require_linux_retirement_path(scope, &before)?;
    let _guard = scope.lock()?;
    let mut current = scope.read()?;
    reject_tart(&current)?;
    #[cfg(target_os = "linux")]
    require_linux_retirement_path(scope, &current)?;
    // The whole set is admitted before the first effect. The runtime
    // admission runs before the phase refusal, so a record bound to another
    // owner is reported as such, whatever the phase says.
    destroy_cli_admission(scope, &current)?;
    let total = current.machines.len();
    let mut destroyed = 0usize;
    let names: Vec<String> = current.machines.keys().cloned().collect();
    for (index, name) in names.into_iter().enumerate() {
        if !confirmed {
            let object = if current.machines[&name].is_utm() {
                "would delete its registered UTM package"
            } else {
                "would delete its virtual disk"
            };
            out::line(format!("{name}\t{object}"))?;
            continue;
        }
        let Some((code, error)) = destroy_one(scope, &mut current, &name)
            .err()
            .map(|error| (exit::exit_code(&error), error))
        else {
            out::line(format!("{name}\tdestroyed"))?;
            destroyed += 1;
            continue;
        };
        out::line(format!("{name}\tfailed\t{code}"))?;
        let pending = total - index - 1;
        out::rescue(format!(
            "destroy stopped at '{name}' (exit {code}); {destroyed} machine(s) destroyed, {pending} not changed"
        ));
        return Err(error.context(format!(
            "destroy stopped at '{name}' (exit {code}); {destroyed} machine(s) destroyed, {pending} not changed"
        )));
    }
    out::rescue(format!("destroy: {destroyed} machine(s) destroyed"));
    Ok(0)
}

/// Single-use capability. Display rows are not used to authorize deletion.
pub(in crate::commands) struct ProjectDestroyPreview {
    pub scope: ProjectScopeKey,
    pub targets: Vec<String>,
    proof: DestroyProof,
}

pub(in crate::commands) struct ProjectDestroyOutcome {
    pub rows: Vec<String>,
    pub result: Result<i32>,
}

const DESTROY_TARGET_LIMIT: usize = 128;

#[derive(PartialEq, Eq)]
struct DestroyProof {
    scope: PathBuf,
    state_root: PathBuf,
    micro_bin: String,
    fingerprint: String,
    revisions: Vec<(String, DestroyRevision)>,
}

/// One target's preview proof. A micro machine pins its run record and the
/// exact disk/instance files; a UTM machine pins its run record and the
/// exact registered-package identity (path, device, inode, configuration
/// digest) the CLI destroy admission proves — re-proven against the live
/// package before the ticket may confirm.
#[derive(Debug, PartialEq, Eq)]
enum DestroyRevision {
    #[cfg(target_os = "linux")]
    Linux {
        run: Vec<u8>,
        proof: api::LinuxRetirementSnapshot,
    },
    Micro {
        run: Vec<u8>,
        disk_id: String,
        disk_record: DestroyFile,
        instance_record: DestroyFile,
        disk: DestroyFile,
    },
    Utm {
        run: Vec<u8>,
        package: crate::backends::utm::PackageIdentity,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct DestroyFile {
    identity: Vec<u64>,
    content: Vec<u8>,
}

#[cfg(unix)]
fn destroy_file(
    path: &Path,
    read_record: bool,
    firecracker_workspace: bool,
) -> Result<DestroyFile> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    const MAX_DESTROY_RECORD: u64 = 1024 * 1024;
    // The vector is a change fingerprint compared for equality only; the
    // sign-losing i64 -> u64 casts stay injective, which is all it needs.
    #[allow(clippy::cast_sign_loss)]
    let signature = |m: fs::Metadata| -> Result<Vec<u64>> {
        if !m.is_file()
            || m.len() == 0
            || m.nlink() == 0
            || (!firecracker_workspace && m.nlink() != 1)
        {
            bail!("destroy requires a non-empty regular file with an expected link count");
        }
        Ok(vec![
            m.dev(),
            m.ino(),
            m.nlink(),
            m.mode().into(),
            m.uid().into(),
            m.gid().into(),
            m.len(),
            m.mtime() as u64,
            m.mtime_nsec() as u64,
            m.ctime() as u64,
            m.ctime_nsec() as u64,
        ])
    };
    let before = signature(fs::symlink_metadata(path)?)?;
    if !read_record {
        return Ok(DestroyFile {
            identity: before,
            content: Vec::new(),
        });
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if signature(file.metadata()?)? != before {
        bail!("destroy file changed while opening");
    }
    let mut content = Vec::new();
    (&mut file)
        .take(MAX_DESTROY_RECORD + 1)
        .read_to_end(&mut content)?;
    if content.len() as u64 > MAX_DESTROY_RECORD
        || signature(file.metadata()?)? != before
        || signature(fs::symlink_metadata(path)?)? != before
    {
        bail!("destroy file changed or exceeded the record size limit");
    }
    Ok(DestroyFile {
        identity: before,
        content,
    })
}

#[cfg(not(unix))]
fn destroy_file(
    _path: &Path,
    _read_record: bool,
    _firecracker_workspace: bool,
) -> Result<DestroyFile> {
    bail!("dashboard destroy requires stable local file identity")
}

fn destroy_revision(scope: &ProjectScope, name: &str, run: &MachineRun) -> Result<DestroyRevision> {
    #[cfg(target_os = "linux")]
    if run.desired.backend == "micro" {
        return Ok(DestroyRevision::Linux {
            run: serde_json::to_vec(run)?,
            proof: linux_retirement_preview(scope, name, run)?,
        });
    }

    if tart::is_tart(run) {
        return Err(tart_destroy_unsupported(name));
    }
    if run.is_utm() {
        return Ok(DestroyRevision::Utm {
            run: serde_json::to_vec(run)?,
            package: utm::registered_package_identity(scope, name, run)?,
        });
    }
    destroy_micro_revision(scope, name, run)
}

fn destroy_micro_revision(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
) -> Result<DestroyRevision> {
    if !matches!(run.desired.backend.as_str(), "micro") {
        return Err(invalid(format!(
            "{name}: dashboard destroy has no exact disk proof for this backend"
        )));
    }
    if !matches!(run.phase, Phase::Stopped | Phase::Destroying) {
        return Err(invalid(format!(
            "{name}: stop and confirm the project is stopped before destroy"
        )));
    }
    let micro = scope.ctx.state.dir.join("micro");
    let instance = micro.join(name);
    for dir in [&micro, &instance] {
        if !fs::symlink_metadata(dir)?.is_dir() {
            bail!("{name}: destroy requires a local registry directory");
        }
    }
    let disk_record = destroy_file(&instance.join("disk.json"), true, false)?;
    let disk_document: serde_json::Value = serde_json::from_slice(&disk_record.content)?;
    let disk_id = disk_document["disk_id"]
        .as_str()
        .context("missing recorded disk identity")?;
    if disk_id.len() != 32
        || !disk_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || run.disk_id.as_deref().is_some_and(|id| id != disk_id)
    {
        return Err(invalid(format!(
            "{name}: disk identity does not match the project registry"
        )));
    }
    let firecracker_workspace = cfg!(target_os = "linux");
    let disk_path = if firecracker_workspace {
        micro.join(format!("workspace-{name}-{}.ext4", run.generation))
    } else {
        instance.join("overlay.img")
    };
    Ok(DestroyRevision::Micro {
        run: serde_json::to_vec(run)?,
        disk_id: disk_id.to_owned(),
        disk_record,
        instance_record: destroy_file(
            &crate::backends::micro::app_instance_path(&scope.ctx.cfg, name),
            true,
            false,
        )?,
        // Firecracker deliberately hard-links this generation's authoritative
        // workspace into its jail. Bind the link count as well as dev/inode;
        // only the provider's existing bound purge can remove its jail files.
        disk: destroy_file(&disk_path, false, firecracker_workspace)?,
    })
}

fn destroy_proof(scope: &ProjectScope, current: &ProjectState) -> Result<DestroyProof> {
    if current.machines.len() > DESTROY_TARGET_LIMIT {
        return Err(invalid(format!(
            "dashboard destroy is limited to {DESTROY_TARGET_LIMIT} targets"
        )));
    }
    let fingerprint = manifest_snapshot(scope)?.fingerprint;
    let revisions = current
        .machines
        .iter()
        .map(|(name, run)| Ok((name.clone(), destroy_revision(scope, name, run)?)))
        .collect::<Result<_>>()?;
    Ok(DestroyProof {
        scope: scope.manifest.clone(),
        state_root: scope.ctx.state.dir.canonicalize()?,
        micro_bin: scope.ctx.cfg.micro_bin.clone(),
        fingerprint,
        revisions,
    })
}

fn destroy_admission(scope: &ProjectScope, current: &ProjectState) -> Result<()> {
    destroy_admission_with_utm(scope, current, utm::confirm_stopped)
}

fn destroy_admission_with_utm(
    scope: &ProjectScope,
    current: &ProjectState,
    confirm_utm: impl Fn(&ProjectScope, &str, &MachineRun) -> Result<bool>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    require_linux_retirement_path(scope, current)?;
    for (name, run) in &current.machines {
        #[cfg(target_os = "linux")]
        if run.desired.backend == "micro" {
            continue;
        }
        // For UTM this is the CLI destroy admission's own guard: the bound
        // receipt's owned readback must confirm the exact package stopped.
        let stopped = if run.is_utm() {
            confirm_utm(scope, name, run)?
        } else {
            confirmed_stopped(scope, name, run)?
        };
        if !stopped {
            return Err(invalid(format!(
                "{name}: stop and confirm the project is stopped before destroy"
            )));
        }
        require_disk_ownership(scope, name, run, "disk ownership proof")?;
    }
    Ok(())
}

pub(in crate::commands) fn project_destroy_preview(
    parent: &Ctx,
    manifest: &Path,
) -> Result<ProjectDestroyPreview> {
    project_destroy_preview_with_utm(parent, manifest, utm::confirm_stopped)
}

fn project_destroy_preview_with_utm(
    parent: &Ctx,
    manifest: &Path,
    confirm_utm: impl Fn(&ProjectScope, &str, &MachineRun) -> Result<bool>,
) -> Result<ProjectDestroyPreview> {
    let scope = ProjectScope::open(parent, manifest)?;
    let current = scope.read()?;
    if current.machines.is_empty() {
        return Err(invalid("no managed machines to destroy".into()));
    }
    #[cfg(target_os = "linux")]
    require_linux_retirement_path(&scope, &current)?;
    let proof = destroy_proof(&scope, &current)?;
    destroy_admission_with_utm(&scope, &current, confirm_utm)?;
    if destroy_proof(&scope, &scope.read()?)? != proof {
        return Err(invalid(
            "destroy preview changed while checking ownership".into(),
        ));
    }
    Ok(ProjectDestroyPreview {
        scope: ProjectScopeKey(scope.manifest),
        targets: proof
            .revisions
            .iter()
            .map(|(name, _)| name.clone())
            .collect(),
        proof,
    })
}

// Structural debt (r11-s4c inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
#[allow(clippy::excessive_nesting)]
pub(in crate::commands) fn project_destroy_confirm(
    parent: &Ctx,
    preview: &ProjectDestroyPreview,
) -> ProjectDestroyOutcome {
    let mut rows = Vec::new();
    let result = (|| {
        let scope = ProjectScope::open(parent, &preview.proof.scope)?;
        let _guard = scope.lock()?;
        let mut current = scope.read()?;
        let check = |state: &ProjectState| -> Result<()> {
            if destroy_proof(&scope, state)? != preview.proof {
                return Err(invalid(
                    "destroy preview is stale; review a new preview".into(),
                ));
            }
            Ok(())
        };
        check(&current)?;
        destroy_admission(&scope, &current)?;
        check(&current)?;
        let total = preview.proof.revisions.len();
        for (index, (name, expected)) in preview.proof.revisions.iter().enumerate() {
            let result = (|| {
                if manifest_snapshot(&scope)?.fingerprint != preview.proof.fingerprint
                    || destroy_revision(&scope, name, &current.machines[name])? != *expected
                {
                    return Err(invalid(
                        "destroy preview is stale; review a new preview".into(),
                    ));
                }
                destroy_one_with_disk(&scope, &mut current, name, Some(expected))
            })();
            if let Err(error) = result {
                let code = exit::exit_code(&error);
                rows.push(format!("{name}\tfailed\t{code}"));
                return Err(error.context(format!(
                    "destroy stopped at '{name}' (exit {code}); {index} machine(s) destroyed, {} not changed",
                    total - index - 1
                )));
            }
            rows.push(format!("{name}\tdestroyed"));
        }
        Ok(0)
    })();
    ProjectDestroyOutcome { rows, result }
}

#[cfg(all(test, unix))]
#[path = "lifecycle/destroy_preview_tests.rs"]
mod destroy_preview_tests;

#[cfg(all(test, unix))]
#[path = "lifecycle/utm_stop_tests.rs"]
mod utm_stop_tests;

fn require_disk_ownership(
    scope: &ProjectScope,
    name: &str,
    run: &MachineRun,
    context: &str,
) -> Result<()> {
    if tart::is_tart(run) || run.is_utm() {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    if run.phase == Phase::Destroying && exact_destroy_recovery(scope, name, run)? {
        return Ok(());
    }
    require_valid(
        classify_ownership_result(Some(api::validate_project_disk(
            &scope.ctx.cfg,
            name,
            &scope.owner,
            &run.desired.digest,
        ))),
        &format!("{name}: {context}"),
    )
}

/// Destroy one stopped machine and drop it from the registry. A refusal
/// before the phase change leaves the machine unchanged; the purge itself is
/// the only step that can leave it registered in its `Destroying` phase.
fn destroy_one(scope: &ProjectScope, current: &mut ProjectState, name: &str) -> Result<()> {
    destroy_one_with_disk(scope, current, name, None)
}

// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
fn destroy_one_with_disk(
    scope: &ProjectScope,
    current: &mut ProjectState,
    name: &str,
    expected: Option<&DestroyRevision>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    if current.machines[name].desired.backend == "micro" {
        return destroy_linux(scope, current, name, expected);
    }
    let run = &current.machines[name];
    if run.is_utm() {
        // The dashboard ticket pinned and re-proved the exact registered
        // package identity; the deletion admission itself (receipt binding,
        // owned stopped readback, compare-and-delete) is the CLI guard.
        return utm::destroy_one(scope, current, name);
    }
    let confirmed = confirmed_stopped(scope, name, run)?;
    if !matches!(run.phase, Phase::Stopped | Phase::Destroying) || !confirmed {
        bail!("{name}: destroy changed during operation");
    }
    require_disk_ownership(scope, name, run, "destroy binding changed")?;
    // The purge is proven against the disk identity, but a start that never
    // completed records it only in the provider's disk.json — the runtime
    // writes it before the VM starts, so it exists even when no start ever
    // reached Ready. Resolve it BEFORE the phase changes: refusing a
    // Destroying machine here would leave it stuck between stop and destroy.
    let disk_id = match expected {
        #[cfg(target_os = "linux")]
        Some(DestroyRevision::Linux { .. }) => {
            return Err(invalid("wrong platform retirement ticket".into()));
        }
        Some(revision @ DestroyRevision::Micro { disk_id, .. }) => {
            if destroy_revision(scope, name, run)? != *revision {
                return Err(invalid(
                    "destroy preview is stale; review a new preview".into(),
                ));
            }
            Some(disk_id.clone())
        }
        // A UTM target returns through the deletion admission above, so no
        // UTM revision reaches this arm; the CLI destroy carries no ticket
        // and resolves the identity from the record or the runtime's
        // disk.json for a start that never completed.
        Some(DestroyRevision::Utm { .. }) | None => {
            if let Some(disk_id) = run.disk_id.clone() {
                Some(disk_id)
            } else {
                let disk_path = scope
                    .ctx
                    .state
                    .dir
                    .join("micro")
                    .join(name)
                    .join("disk.json");
                match read_created_disk_id(&disk_path, name) {
                    Ok(disk_id) => Some(disk_id),
                    Err(error) => {
                        return Err(exit::error(
                            Failure::Invalid,
                            format!(
                                "{name}: destroy could not read the disk identity from {}: {error:#}; nothing was changed",
                                disk_path.display()
                            ),
                        ));
                    }
                }
            }
        }
    };
    let disk_id = disk_id.context("missing recorded disk identity")?;
    // The phase and resolved disk are one durable write, before any effect.
    if current.machines[name].phase != Phase::Destroying || current.machines[name].disk_id.is_none()
    {
        let run = machine_mut(current, name)?;
        run.phase = Phase::Destroying;
        run.disk_id = Some(disk_id.clone());
        scope.save(current)?;
    }
    let run = &current.machines[name];
    let attempt = run.attempt_id.clone();
    let generation = run.generation.clone();
    let completion = api::purge_project_run(
        &scope.ctx.cfg,
        name,
        &scope.owner,
        &generation,
        &attempt,
        &disk_id,
    )
    .map_err(|error| {
        exit::error(
            Failure::Provider,
            format!("{name}: purge refused: {error:#}"),
        )
    })?;
    #[cfg(target_os = "macos")]
    completion.recheck().map_err(|error| {
        exit::error(
            Failure::Provider,
            format!("{name}: purge proof changed: {error:#}"),
        )
    })?;
    // The exact VZ lifecycle lock stays held through the registry write.
    #[cfg(target_os = "macos")]
    let _completion = completion;
    #[cfg(not(target_os = "macos"))]
    let _ = completion;
    current.machines.remove(name);
    scope.save(current)
}

/// Print one JSON document, pretty, followed by a newline.
fn emit_json(document: &serde_json::Value) -> Result<()> {
    out::text(serde_json::to_string_pretty(document)?)?;
    out::line("")
}

/// The manifest's file name: what the JSON documents call the project. No
/// host path leaves the process.
fn project_name(scope: &ProjectScope) -> Result<&str> {
    scope
        .manifest
        .file_name()
        .and_then(|name| name.to_str())
        .context("project manifest has no file name")
}

/// `project plan`: static by contract. The schema, the profiles, the policy,
/// the dependencies, the local images and the filesystem-visible history are
/// checked; no provider is contacted and no runtime state is promised.
/// `apply` repeats the admission under the project lock before the first
/// effect.
// CLI console contract: this function writes the pinned stderr protocol line.
#[allow(clippy::print_stderr)]
fn plan_command(plan: &ProjectPlan, output: Option<ProjectOutput>) -> Result<i32> {
    let rows = || {
        plan.rows
            .iter()
            .map(|row| (row.machine.as_str(), row.action))
    };
    match output {
        Some(ProjectOutput::Human) => format::plan_human(rows())?,
        Some(ProjectOutput::Json) => emit_json(&serde_json::json!({
            "schema": "veltile.dev/plan/v1",
            "project": plan.scope.0.file_name().and_then(|name| name.to_str()).context("project manifest has no file name")?,
            "fingerprint": plan.fingerprint,
            "static": true,
            "profiles": plan.profiles,
            "machines": plan.rows.iter().map(|row| serde_json::json!({
                "machine_id": row.machine,
                "action": row.action,
                "profile": row.profile,
                "runtime_evidence": row.runtime_evidence,
            })).collect::<Vec<_>>(),
        }))?,
        None => {
            for (name, action) in rows() {
                out::line(format!("{name}\t{action}"))?;
            }
        }
    }
    if plan.needs_runtime && !matches!(output, Some(ProjectOutput::Json)) {
        eprintln!(
            "vmcrate: plan is static: `verify` means apply decides from an observation of the machine (`project status` shows it now); `create` and `start` are re-admitted under the project lock before the first effect"
        );
    }
    Ok(0)
}

/// The observed facts of one registered machine.
// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
fn status_facts(
    observed: &crate::application::project::MachineReport,
    run: Option<&MachineRun>,
) -> format::StatusFacts {
    use crate::application::project::{
        Binding, Condition, ProviderRuntimePhase, RecordedPhase, RuntimePhase,
    };
    let phase = match observed.phase {
        RecordedPhase::Prepared => "prepared",
        RecordedPhase::CreatePending => "create_pending",
        RecordedPhase::ResumePending => "resume_pending",
        RecordedPhase::Starting => "starting",
        RecordedPhase::Ready => "ready",
        RecordedPhase::ProviderStarted => "provider_started",
        RecordedPhase::Stopping => "stopping",
        RecordedPhase::Stopped => "stopped",
        RecordedPhase::Destroying => "destroying",
    };
    let has = |condition: &Condition| observed.conditions.contains(condition);
    let diagnostic = |code: &str| observed.diagnostics.iter().any(|d| d.code == code);
    let runtime = if has(&Condition::ProviderRuntime(ProviderRuntimePhase::Started)) {
        "utm_provider_started"
    } else if has(&Condition::ProviderRuntime(ProviderRuntimePhase::Stopped)) {
        "utm_provider_stopped"
    } else if has(&Condition::ProviderRuntime(
        ProviderRuntimePhase::Transition,
    )) {
        "utm_provider_transition"
    } else if has(&Condition::Runtime(RuntimePhase::Running)) {
        "running"
    } else if has(&Condition::Runtime(RuntimePhase::Stopped)) {
        "stopped"
    } else if diagnostic("agent_unreachable") {
        "agent_unreachable"
    } else if diagnostic("tart_vm_unlisted") {
        "unlisted"
    } else if diagnostic("runtime_observation_absent") {
        "unknown (no runtime record)"
    } else {
        "unknown"
    };
    let binding = match &observed.binding {
        Binding::Verified(_) => "verified".to_owned(),
        Binding::Missing => "missing".to_owned(),
        Binding::Unknown(reason) => format!("unknown:{reason}"),
        Binding::Invalid(reason) => format!("invalid:{reason}"),
    };
    let profile = run
        .and_then(|run| {
            profile::resolve(
                Some(if tart::is_tart(run) { "full" } else { "micro" }),
                Some(run.desired.backend.as_str()),
                None,
            )
            .ok()
        })
        .map_or("", Profile::label);
    format::StatusFacts {
        machine: observed.key.machine.clone(),
        profile: if run.is_some_and(MachineRun::is_utm) || diagnostic("utm_prepare_required") {
            crate::backends::utm::LABEL
        } else {
            profile
        },
        phase,
        runtime,
        binding,
        attempt_id: run.map_or(String::new(), |run| run.attempt_id.clone()),
        generation: run.map_or(String::new(), |run| run.generation.clone()),
        exec: run.is_some_and(|run| !run.is_utm() && run.desired.exec),
        launch: run.map_or(serde_json::Value::Null, |run| {
            let progress =
                crate::metrics::launch_progress(&run.launch_events, event_time_ms().unwrap_or(0));
            serde_json::json!({
                "age_ms": progress.age_ms,
                "last_stage": progress.last_successful_stage,
            })
        }),
        diagnostics: observed
            .diagnostics
            .iter()
            .map(|d| (d.code.to_owned(), d.message.clone()))
            .collect(),
    }
}

/// `project status` in its three renderings, from one observation pass.
/// Exit 0 only when every admitted machine is in a confirmed steady state.
fn status(scope: &ProjectScope, output: Option<ProjectOutput>) -> Result<i32> {
    let report = query_project_report(scope)?;
    let current = scope.read()?;
    let machines: Vec<format::StatusFacts> = report
        .machines
        .iter()
        .map(|observed| status_facts(observed, current.machines.get(&observed.key.machine)))
        .collect();
    let steady = machines.iter().all(format::StatusFacts::is_steady);
    match output {
        Some(ProjectOutput::Human) => format::status_human(&machines)?,
        Some(ProjectOutput::Json) => emit_json(&format::status_json(
            project_name(scope)?,
            &machines,
            report.freshness.observed_at,
            report.freshness.source,
        ))?,
        None if machines.is_empty() => out::line("no machines applied")?,
        None => {
            for facts in &machines {
                out::line(format!(
                    "{}\t{}\t{}",
                    facts.machine, facts.runtime, facts.phase
                ))?;
            }
        }
    }
    Ok(i32::from(!steady))
}

/// Admit and run one guest command on an admitted machine.
// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief / long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
fn exec_admitted(
    scope: &ProjectScope,
    machine: &str,
    timeout: Duration,
    command: Vec<String>,
    expected: Option<&crate::application::project::RunKey>,
) -> Result<ExecResult> {
    let _guard = if expected.is_some() {
        scope.ctx.state.ensure()?;
        OperationLocks::acquire(
            &scope.ctx.state,
            AdmissionMode::Exclusive,
            &[],
            Duration::from_secs(2),
        )?
    } else {
        scope.lock()?
    };
    let current = scope.read()?;
    if let Some(expected) = expected
        && (expected.machine.scope.0 != scope.manifest
            || expected.machine.machine != machine
            || !current.machines.get(machine).is_some_and(|run| {
                // `attempt` is the target's recorded receipt; the machine
                // record field is `attempt_id`. The names genuinely differ.
                let attempt_matches = run.attempt_id == expected.attempt;
                run.generation == expected.generation && attempt_matches
            }))
    {
        return Err(invalid(
            "guest changed after Exec selection; select the current run".into(),
        ));
    }
    let run = ready_machine(scope, &current, machine)?;
    // The last admitted rules are authoritative until the manifest is
    // applied; changed/un-applied documents cannot grant rights.
    let snapshot = manifest_snapshot(scope)?;
    let root = scope.manifest.parent().context("manifest has no parent")?;
    if !run.desired.exec
        || !desired_of(&snapshot.document, root)?
            .get(machine)
            .is_some_and(|s| s.exec)
    {
        return exit::fail(
            Failure::Denied,
            format!("exec denied by project policy for '{machine}'"),
        );
    }
    if tart::is_tart(run) {
        return tart::exec(scope, machine, run, command, timeout);
    }
    let observed = api::observe_project_run_detail(
        &scope.ctx.cfg,
        machine,
        &scope.owner,
        &run.generation,
        &run.attempt_id,
    )?
    .with_context(|| format!("{machine}: project runtime binding is missing"))?;
    if expected.is_some() && observed.attempt_id.as_deref() != Some(run.attempt_id.as_str()) {
        return Err(invalid(format!(
            "{machine}: guest attempt binding is unconfirmed"
        )));
    }
    let permission = api::admit_guest_operation(
        u128::from_str_radix(&run.attempt_id, 16).unwrap_or_default(),
        Some(u128::from_str_radix(&run.attempt_id, 16).unwrap_or_default()),
        api::NegotiatedAgent {
            protocol: if observed.capabilities.peer_v2 { 2 } else { 1 },
            can_flush: observed.capabilities.flush,
            can_exec2: observed.capabilities.exec2,
            can_stats: true,
        },
        api::GuestOperation::Exec,
        run.desired.exec,
    );
    if observed.state != "running" {
        return exit::fail(
            Failure::Invalid,
            format!("{machine}: the machine is not running"),
        );
    }
    let refusal = match permission {
        api::GuestPermission::Unsupported => Some((
            Failure::Unsupported,
            "requires a running v2 exec2 peer".to_owned(),
        )),
        api::GuestPermission::UnverifiedAttempt => Some((
            Failure::Invalid,
            "attempt binding is unconfirmed".to_owned(),
        )),
        api::GuestPermission::PolicyDenied => {
            Some((Failure::Denied, "exec denied by project policy".to_owned()))
        }
        api::GuestPermission::Allowed => None,
    };
    if let Some((failure, message)) = refusal {
        return exit::fail(failure, format!("{machine}: {message}"));
    }
    // The runtime re-reads both bindings at its own authorization boundary
    // (`--owner`, `--attempt`): name-based status alone does not prove that
    // this attempt still owns the slot.
    crate::commands::remote::exec_project_named(
        &scope.ctx,
        machine,
        timeout.as_secs(),
        command,
        &scope.owner,
        &run.attempt_id,
    )
}

/// `project exec`. By default the guest streams are passed through and the
/// guest's own exit status is the process status; a management failure is
/// reported by the dispatcher as `EXIT_MANAGEMENT`. With `-o json` the
/// streams and the status travel in one document.
fn exec_command(
    scope: &ProjectScope,
    machine: &str,
    timeout: u64,
    output: Option<ProjectOutput>,
    command: Vec<String>,
) -> Result<i32> {
    check_name(machine)?;
    let json = matches!(output, Some(ProjectOutput::Json));
    let result = exec_admitted(scope, machine, Duration::from_secs(timeout), command, None)?;
    let code = result.exit.pass_through();
    if json {
        emit_json(&serde_json::json!({
            "schema": "veltile.dev/exec/v2",
            "machine_id": machine,
            "exit": match result.exit {
                GuestExit::Code(code) => serde_json::json!({"code": code, "signal": null}),
                GuestExit::Signal(signal) => serde_json::json!({"code": null, "signal": signal}),
            },
            "stdout": exec_stream_json(&result.stdout),
            "stderr": exec_stream_json(&result.stderr),
        }))?;
        return Ok(code);
    }
    out::bytes(&result.stdout)?;
    std::io::stderr()
        .write_all(&result.stderr)
        .kind_with(Failure::Uncertain, || {
            "cannot write guest stderr".to_owned()
        })?;
    Ok(code)
}

fn exec_stream_json(bytes: &[u8]) -> serde_json::Value {
    std::str::from_utf8(bytes).map_or_else(
        |_| serde_json::json!({"encoding": "base64", "data": encode_exec_bytes(bytes)}),
        |text| serde_json::json!({"encoding": "utf-8", "data": text}),
    )
}

fn encode_exec_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or_default();
        let c = chunk.get(2).copied().unwrap_or_default();
        result.push(char::from(DIGITS[usize::from(a >> 2)]));
        result.push(char::from(DIGITS[usize::from((a & 3) << 4 | b >> 4)]));
        result.push(if chunk.len() > 1 {
            char::from(DIGITS[usize::from((b & 15) << 2 | c >> 6)])
        } else {
            '='
        });
        result.push(if chunk.len() > 2 {
            char::from(DIGITS[usize::from(c & 63)])
        } else {
            '='
        });
    }
    result
}

pub(in crate::commands) fn tui_exec(
    parent: &Ctx,
    expected: &crate::application::project::RunKey,
    command: Vec<String>,
) -> Result<ExecResult> {
    let scope = ProjectScope::open(parent, &expected.machine.scope.0)?;
    check_name(&expected.machine.machine)?;
    exec_admitted(
        &scope,
        &expected.machine.machine,
        Duration::from_secs(15),
        command,
        Some(expected),
    )
}

/// The guest half of one stats sample, shared verbatim by `project stats`
/// and the dashboard's metrics lane: a run that is not recorded Ready or
/// not observed running is `not_ready` without touching the guest channel;
/// a failed sample fetch is `unreachable`; a parsed document whose status
/// is not ok is `unavailable`. The `Err` arm is the observation failure,
/// which must keep failing the CLI command exactly as before.
pub(in crate::commands) fn stats_sample(
    scope: &ProjectScope,
    machine: &str,
    run: &MachineRun,
) -> Result<(serde_json::Value, &'static str)> {
    if run.is_utm() {
        return Err(utm::guest_refusal(machine));
    }
    let (guest, status) = if run.phase != Phase::Ready
        || scope.observe_run(machine, run)?.as_deref() != Some("running")
    {
        (
            serde_json::json!({"status":"not_ready","sample":null}),
            "not_ready",
        )
    } else {
        match guest_stats(scope, machine, run) {
            Ok(value) => {
                let status = format!("{:?}", value.status).to_ascii_lowercase();
                let guest = serde_json::json!({"status":status,"sample":value.sample});
                (
                    guest,
                    if value.status == crate::metrics::GuestStatsStatus::Ok {
                        "ok"
                    } else {
                        "unavailable"
                    },
                )
            }
            Err(_) => (
                serde_json::json!({"status":"unreachable","sample":null}),
                "unreachable",
            ),
        }
    };
    Ok((guest, status))
}

/// `project stats`: one `veltile.dev/stats/v1` document by default and with
/// `-o json`; `-o human` renders the same sample as text.
fn stats(scope: &ProjectScope, machine: &str, output: Option<ProjectOutput>) -> Result<i32> {
    check_name(machine)?;
    let current = scope.read()?;
    let sampled_at = event_time_ms();
    let run = current.machines.get(machine).ok_or_else(|| {
        invalid(format!(
            "{machine}: machine is not admitted in this project"
        ))
    })?;
    if run.is_utm() {
        return Err(utm::guest_refusal(machine));
    }
    let (guest, guest_status) = stats_sample(scope, machine, run)?;
    let document = serde_json::json!({
        "schema": "veltile.dev/stats/v1",
        "machine_id": machine,
        "guest": {"sampled_at_ms":sampled_at,"age_ms":sampled_at.map(|_| 0_u64),"status":guest_status,"observation":guest},
        "host": {"sampled_at_ms":null,"age_ms":null,"status":"unsupported","sample":null}
    });
    match output {
        Some(ProjectOutput::Human) => format::stats_human(&document)?,
        _ => emit_json(&document)?,
    }
    Ok(i32::from(guest_status != "ok"))
}

pub(in crate::commands) struct ProjectLogs {
    pub provider: Option<String>,
    pub agent: api::AgentLogs,
}

const PROJECT_LOGS_BUDGET: Duration = Duration::from_secs(4);

pub(in crate::commands) fn project_logs_budget() -> LogsBudget {
    LogsBudget {
        deadline: Instant::now() + PROJECT_LOGS_BUDGET,
    }
}

fn logs_deadline(budget: LogsBudget) -> Result<()> {
    if budget.remaining().is_zero() {
        return exit::fail(Failure::Uncertain, "project logs read deadline elapsed");
    }
    Ok(())
}

/// TUI entry to the same scoped selector, byte limits and permissions as CLI.
pub(in crate::commands) fn tui_project_logs(
    parent: &Ctx,
    machine: &LogsMachineKey,
    binding: &Binding,
    budget: LogsBudget,
) -> Result<ProjectLogs> {
    logs_deadline(budget)?;
    let scope = ProjectScope::open(parent, &machine.scope.0)?;
    if scope.manifest != machine.scope.0 {
        return exit::fail(
            Failure::Uncertain,
            "project scope changed before reading logs",
        );
    }
    read_project_logs(&scope, &machine.machine, Some(binding), budget)
}

// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
fn read_project_logs(
    scope: &ProjectScope,
    machine: &str,
    binding: Option<&Binding>,
    budget: LogsBudget,
) -> Result<ProjectLogs> {
    logs_deadline(budget)?;
    check_name(machine)?;
    let current = scope.read()?;
    let run = current.machines.get(machine).ok_or_else(|| {
        invalid(format!(
            "{machine}: machine is not admitted in this project"
        ))
    })?;
    if let Some(Binding::Verified(expected)) = binding
        && (expected.machine.machine != machine
            || expected.machine.scope.0 != scope.manifest
            || run.generation != expected.generation
            || run.attempt_id != expected.attempt)
    {
        return exit::fail(
            Failure::Uncertain,
            "selected run changed before reading logs",
        );
    }
    logs_deadline(budget)?;
    if run.is_utm() {
        return Err(utm::guest_refusal(machine));
    }
    let (log, read_ok) = if tart::is_tart(run) {
        match tart::log_tail(scope, machine, run, budget) {
            Ok(tart::LogTail::Text(log)) => (log, true),
            Ok(tart::LogTail::NoneYet) => (String::new(), false),
            Err(error) => {
                return exit::fail(
                    Failure::Uncertain,
                    format!("cannot read the provider log for '{machine}': tart {error:#}"),
                );
            }
        }
    } else {
        match crate::logging::read_provider_tail(&scope.ctx.state.log_file(machine), 32 * 1024) {
            Ok(log) => (log, true),
            Err(error) if is_not_found(&error) => (String::new(), false),
            Err(error) => {
                let path = scope.ctx.state.log_file(machine);
                return exit::fail(
                    Failure::Uncertain,
                    format!(
                        "cannot read the provider log for '{machine}': {}: {error:#}",
                        path.display()
                    ),
                );
            }
        }
    };
    logs_deadline(budget)?;
    let agent = read_current_agent_logs(scope, machine, run, binding, budget);
    logs_deadline(budget)?;
    // Do not display a tail under a stale selection after this machine was
    // stopped/recreated or replaced while the file was being read.
    let latest = scope.read()?;
    if !latest.machines.get(machine).is_some_and(|latest| {
        latest.generation == run.generation
            && latest.attempt_id == run.attempt_id
            && latest.desired.backend == run.desired.backend
    }) {
        return exit::fail(
            Failure::Uncertain,
            "selected run changed while reading logs",
        );
    }
    logs_deadline(budget)?;
    Ok(ProjectLogs {
        agent,
        provider: read_ok.then(|| {
            crate::secrets::redact(&log)
                .chars()
                .filter(|ch| !ch.is_control() || matches!(ch, '\n' | '\t'))
                .collect()
        }),
    })
}

/// Optional live source may not consume the provider-tail and final scope
/// revalidation budget. TUI uses its existing observed row; CLI probes once.
fn read_current_agent_logs(
    scope: &ProjectScope,
    machine: &str,
    run: &MachineRun,
    binding: Option<&Binding>,
    budget: LogsBudget,
) -> api::AgentLogs {
    use api::AgentLogs;
    if tart::is_tart(run) {
        return AgentLogs::NoJournal;
    }
    if run.phase != Phase::Ready {
        return AgentLogs::Unverified;
    }
    match binding {
        Some(Binding::Verified(_)) => {}
        Some(Binding::Unknown(reason)) if reason == "agent_unreachable" => {
            return AgentLogs::Unreachable;
        }
        Some(_) => return AgentLogs::Unverified,
        None => {
            let proof_budget = budget
                .remaining()
                .saturating_sub(Duration::from_millis(250))
                .min(Duration::from_secs(1));
            if proof_budget.is_zero() {
                return AgentLogs::Unreachable;
            }
            match api::observe_project_run_detail_until(
                &scope.ctx.cfg,
                machine,
                &scope.owner,
                &run.generation,
                &run.attempt_id,
                Instant::now() + proof_budget,
            ) {
                Ok(Some(observation))
                    if observation.state == "running"
                        && observation.attempt_id.as_deref() == Some(run.attempt_id.as_str()) => {}
                Ok(Some(observation)) if observation.state == "agent_unreachable" => {
                    return AgentLogs::Unreachable;
                }
                Ok(_) => return AgentLogs::Unverified,
                Err(error)
                    if error
                        .downcast_ref::<crate::backends::BackendQueryTimeout>()
                        .is_some() =>
                {
                    return AgentLogs::Unreachable;
                }
                Err(_) => return AgentLogs::Uncertain,
            }
        }
    }
    let remaining = budget
        .remaining()
        .saturating_sub(Duration::from_millis(250));
    if remaining.is_zero() {
        return AgentLogs::Unreachable;
    }
    api::vm_project_guest_logs(
        &scope.ctx.cfg,
        machine,
        (&scope.owner, &run.generation, &run.attempt_id),
        remaining,
    )
}

fn logs(scope: &ProjectScope, machine: &str) -> Result<i32> {
    let logs = read_project_logs(scope, machine, None, project_logs_budget())?;
    out::line("[provider]")?;
    match logs.provider {
        None => out::line("(no provider log yet)")?,
        Some(text) => out::text(text)?,
    }
    out::line("")?;
    out::line("[boot] unavailable")?;
    out::line(logs.agent.heading())?;
    if let Some(text) = logs.agent.text() {
        out::text(text)?;
    }
    Ok(0)
}

/// Whether the error chain's root is a missing file: the one legitimate
/// "empty" for a log source, distinct from a read that failed.
fn is_not_found(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_error| io_error.kind() == ErrorKind::NotFound)
    })
}

pub(super) fn run(parent: &Ctx, action: ProjectAction) -> Result<i32> {
    if let ProjectAction::Plan { file, output } = action {
        return plan_command(&project_plan(parent, Path::new(&file))?, output);
    }
    let file = match &action {
        ProjectAction::Prepare { file, .. }
        | ProjectAction::Apply { file }
        | ProjectAction::Status { file, .. }
        | ProjectAction::Exec { file, .. }
        | ProjectAction::Stats { file, .. }
        | ProjectAction::Logs { file, .. }
        | ProjectAction::Stop { file, .. }
        | ProjectAction::Destroy { file, .. } => file,
        ProjectAction::Tui { file, refresh } => {
            return crate::commands::tui::run_project(parent, Path::new(file), Some(*refresh));
        }
        ProjectAction::Plan { .. }
        | ProjectAction::Validate { .. }
        | ProjectAction::AdmissionStatus
        | ProjectAction::AdmissionInit { .. } => {
            unreachable!("handled before opening the lifecycle scope")
        }
    };
    let scope = ProjectScope::open(parent, file)?;
    match action {
        ProjectAction::Plan { .. } => unreachable!("handled before opening the lifecycle scope"),
        ProjectAction::Prepare { confirm, .. } => prepare_utm(&scope, confirm),
        ProjectAction::Apply { .. } => apply(&scope),
        ProjectAction::Stop { force, .. } => stop(&scope, force),
        ProjectAction::Destroy { confirm, .. } => destroy(&scope, confirm),
        ProjectAction::Status { output, .. } => status(&scope, output),
        ProjectAction::Exec {
            machine,
            timeout,
            output,
            command,
            ..
        } => exec_command(&scope, &machine, timeout, output, command),
        ProjectAction::Stats {
            machine, output, ..
        } => stats(&scope, &machine, output),
        ProjectAction::Logs { machine, .. } => logs(&scope, &machine),
        ProjectAction::Tui { .. }
        | ProjectAction::Validate { .. }
        | ProjectAction::AdmissionStatus
        | ProjectAction::AdmissionInit { .. } => {
            unreachable!("routed before opening the project")
        }
    }
}

/// Guest metrics through the profile's own held channel.
fn guest_stats(
    scope: &ProjectScope,
    machine: &str,
    run: &MachineRun,
) -> Result<crate::metrics::GuestStats> {
    if tart::is_tart(run) {
        tart::stats(scope, machine, run)
    } else {
        api::vm_project_guest_stats(&scope.ctx.cfg, machine, &scope.owner, &run.attempt_id)
    }
}

fn query_project_report(
    scope: &ProjectScope,
) -> Result<crate::application::project::ProjectReport> {
    use crate::application::project::{ProbeBudget, ProjectQueries, ProjectScopeKey};
    let key = ProjectScopeKey(scope.manifest.clone());
    // One deadline for the whole report: a slow provider spends the budget
    // of the rows after it, which are then reported as skipped, never hung.
    let budget = ProbeBudget {
        deadline: Instant::now() + Duration::from_secs(2),
    };
    scope
        .project_report(&key, budget)
        .map_err(|diagnostic| anyhow::anyhow!("{}: {}", diagnostic.code, diagnostic.message))
}

/// Open a canonical read-only scope and calculate the same static plan
/// for either frontend. No lifecycle confirmation token is issued.
pub(in crate::commands) fn project_plan(parent: &Ctx, manifest: &Path) -> Result<ProjectPlan> {
    static_plan(&ProjectScope::open(parent, manifest)?)
}

/// The actions a static plan names. `verify`: the registry phase or the
/// retained history cannot be read without observing the machine, so apply
/// decides (keep, recover, start, or refuse with `reconciliation_required`).
/// `finish-destroy`: an interrupted destroy is completed by `project
/// destroy`; apply refuses until then. `resume-blocked`: a parked Tart name
/// cannot identify a persistent VM object in the shared provider registry.
fn static_utm_plan(scope: &ProjectScope, snapshot: ManifestSnapshot) -> Result<ProjectPlan> {
    let document = &snapshot.document;
    if !document.routes.is_empty()
        || document.machines.len() != 1
        || !crate::backends::utm::requested(&document.machines[0])
        || !document.machines[0].depends_on.is_empty()
    {
        return exit::fail(
            Failure::Unsupported,
            "UTM plan admits exactly one UTM machine with no routes or dependencies",
        );
    }
    let spec = &document.machines[0];
    check_name(&spec.name)?;
    let root = scope.manifest.parent().context("manifest has no parent")?;
    let desired = utm::decide(root, spec)?;
    // The same bounded, no-follow registry read used by Prepare. A local
    // record never substitutes for an independent provider observation.
    let bytes = crate::state::read_vm_metadata(&scope.ctx.state.dir.join("project.json"))?
        .map(String::into_bytes)
        .ok_or_else(|| std::io::Error::from(ErrorKind::NotFound));
    let current = scope.decode_state(bytes)?;
    for (name, run) in &current.machines {
        if name != &spec.name {
            return Err(removed_machine_spec(name, run));
        }
    }
    let (action, needs_runtime) = match current.machines.get(&spec.name) {
        None => ("prepare-required", false),
        Some(run) => (
            utm::static_plan_arm(scope, &spec.name, run, &desired)?,
            true,
        ),
    };
    Ok(ProjectPlan {
        scope: ProjectScopeKey(scope.manifest.clone()),
        fingerprint: snapshot.fingerprint,
        profiles: vec![crate::backends::utm::LABEL],
        rows: vec![ProjectPlanRow {
            profile: crate::backends::utm::LABEL,
            machine: spec.name.clone(),
            action,
            runtime_evidence: needs_runtime,
        }],
        needs_runtime,
    })
}

// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
fn static_plan(scope: &ProjectScope) -> Result<ProjectPlan> {
    let snapshot = manifest_snapshot(scope)?;
    if snapshot
        .document
        .machines
        .iter()
        .any(crate::backends::utm::requested)
    {
        return static_utm_plan(scope, snapshot);
    }
    let root = scope.manifest.parent().context("manifest has no parent")?;
    let desired = desired_of(&snapshot.document, root)?;
    verify_images(&desired)?;
    let current = scope.read()?;
    for (name, run) in &current.machines {
        if !desired.contains_key(name) {
            return Err(removed_machine_spec(name, run));
        }
    }
    let profiles: BTreeMap<String, Profile> = desired
        .iter()
        .map(|(name, machine)| {
            let profile = profile::resolve(
                Some(if tart::is_tart_backend(machine) {
                    "full"
                } else {
                    "micro"
                }),
                Some(machine.backend.as_str()),
                None,
            )
            .unwrap_or(Profile::VzMicro);
            (name.clone(), profile)
        })
        .collect();
    let mut profile_labels: Vec<&'static str> =
        profiles.values().map(|profile| profile.label()).collect();
    profile_labels.sort_unstable();
    profile_labels.dedup();
    // Everything below is decided by the filesystem alone. A static plan
    // fails exactly where apply would fail before its first effect.
    preflight_purge_markers(scope, &desired)?;
    let mut rows = Vec::new();
    let mut needs_runtime = false;
    for name in order_of(&snapshot.document)? {
        // Defense in depth: the order and `desired` derive from the same
        // snapshot, so this lookup is unreachable (see `plan`).
        let machine = desired.get(&name).ok_or_else(|| {
            invalid(format!(
                "{name}: plan snapshot is inconsistent: the start order names a machine this snapshot does not define"
            ))
        })?;
        let run = current.machines.get(&name);
        if let Some(run) = run {
            let mut previous = run.desired.clone();
            previous.exec = machine.exec;
            if &previous != machine {
                return Err(changed_machine_spec(&name, run));
            }
        }
        let (action, runtime_evidence) = match run.map(|run| run.phase) {
            // Whether the VM name is free and the pinned image is cached are
            // provider observations; apply never downloads.
            None if tart::is_tart_backend(machine) => ("create", true),
            None => {
                let socket = scope
                    .ctx
                    .state
                    .dir
                    .join("micro")
                    .join(&name)
                    .join("rpc.sock");
                if socket.as_os_str().as_encoded_bytes().len() >= 104 {
                    return Err(invalid(format!(
                        "'{name}': project socket path is too long; choose a shorter VMCRATE_STATE_DIR"
                    )));
                }
                if !api::project_slot_vacant(&scope.ctx.cfg, &name)? {
                    return Err(invalid(format!(
                        "'{name}' has unowned runtime state; refusing adoption"
                    )));
                }
                match crate::backends::micro::inspect_project_create_history(&scope.ctx.cfg, &name)?
                {
                    crate::backends::micro::CreateHistory::Clear => ("create", false),
                    // Only the runtime can tell a verified retirement by
                    // this owner from history that must be preserved.
                    crate::backends::micro::CreateHistory::NeedsRuntimeEvidence => ("verify", true),
                }
            }
            Some(Phase::Stopped) if tart::is_tart_backend(machine) => ("resume-blocked", false),
            Some(Phase::Prepared | Phase::CreatePending | Phase::ResumePending)
                if tart::is_tart_backend(machine) =>
            {
                ("verify", true)
            }
            Some(
                Phase::Prepared | Phase::CreatePending | Phase::ResumePending | Phase::Stopped,
            ) => ("start", true),
            Some(Phase::Ready | Phase::ProviderStarted | Phase::Starting | Phase::Stopping) => {
                ("verify", true)
            }
            Some(Phase::Destroying) => ("finish-destroy", true),
        };
        needs_runtime |= runtime_evidence;
        rows.push(ProjectPlanRow {
            profile: profiles[&name].label(),
            machine: name,
            action,
            runtime_evidence,
        });
    }
    Ok(ProjectPlan {
        scope: ProjectScopeKey(scope.manifest.clone()),
        fingerprint: snapshot.fingerprint,
        profiles: profile_labels,
        rows,
        needs_runtime,
    })
}

fn ready_machine<'a>(
    scope: &ProjectScope,
    current: &'a ProjectState,
    name: &str,
) -> Result<&'a MachineRun> {
    let run = current
        .machines
        .get(name)
        .ok_or_else(|| invalid(format!("{name}: machine is not admitted in this project")))?;
    if run.is_utm() {
        return Err(utm::guest_refusal(name));
    }
    // A machine that is mid-flight may hide a provider/kernel disagreement:
    // the observation's error is the more useful fact, so it travels first
    // and unedited. Phases that cannot have a runtime record are refused
    // without spending a provider call.
    if matches!(run.phase, Phase::Starting | Phase::Stopping) {
        scope.observe_run(name, run)?;
        return Err(invalid(format!("{name}: admitted guest is not ready")));
    }
    if run.phase != Phase::Ready || scope.observe_run(name, run)?.as_deref() != Some("running") {
        return Err(invalid(format!("{name}: admitted guest is not ready")));
    }
    Ok(run)
}

/// A viewport limits provider work, not the registry rows available for navigation.
pub(in crate::commands) struct TuiViewport {
    pub(in crate::commands) selected: Option<crate::application::project::MachineKey>,
    pub(in crate::commands) offset: usize,
    pub(in crate::commands) rows: usize,
}

/// Diagnostic used only by the terminal view; these rows have not been probed.
pub(in crate::commands) const TUI_PROBE_QUEUED: &str = "runtime_observation_queued";

const TUI_STATE_LIMIT: u64 = 2 * 1024 * 1024;
const TUI_PROBE_LIMIT: usize = 64;

fn read_tui_registry(scope: &ProjectScope) -> Result<ProjectState> {
    let path = scope.ctx.state.dir.join("project.json");
    let bytes = (|| -> std::io::Result<Vec<u8>> {
        // Do not wait for a named pipe or follow a link when opening the registry.
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        if !fs::symlink_metadata(&path)?.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "project registry is not a regular file",
            ));
        }
        let file = options.open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "project registry is not a regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.take(TUI_STATE_LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > TUI_STATE_LIMIT {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "project registry exceeds the TUI read limit (2 MiB)",
            ));
        }
        Ok(bytes)
    })();
    scope.decode_state(bytes)
}

/// Open a scoped reader without creating state or taking a lifecycle lock.
/// Emit a registry-only preview before starting any provider commands.
// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief / long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
pub(in crate::commands) fn tui_report(
    parent: &Ctx,
    manifest: &Path,
    budget: crate::application::project::ProbeBudget,
    viewport: TuiViewport,
    preview: impl FnOnce(crate::application::project::ProjectReport),
    cancelled: impl Fn() -> bool,
) -> Result<crate::application::project::ProjectReport> {
    use crate::application::project::{
        Diagnostic, Freshness, MachineKey, ProjectReport, ProjectScopeKey,
    };
    let scope = ProjectScope::open(parent, manifest)?;
    let document = crate::project::load(&scope.manifest).map_err(|error| match error {
        crate::project::LoadError::Io(error) => anyhow::Error::from(error),
        crate::project::LoadError::Parse(_) | crate::project::LoadError::Invalid(_) => {
            anyhow::anyhow!("invalid project manifest")
        }
    })?;
    let state = read_tui_registry(&scope)?;
    let scope_key = ProjectScopeKey(scope.manifest.clone());
    let registry = state.machines.into_iter().collect::<Vec<_>>();
    let now = std::time::SystemTime::now();
    let mut report = ProjectReport {
        scope: scope_key.clone(),
        machines: registry
            .iter()
            .map(|(name, run)| {
                project_machine_report(
                    MachineKey {
                        scope: scope_key.clone(),
                        machine: name.clone(),
                    },
                    run,
                    Err(Diagnostic {
                        code: TUI_PROBE_QUEUED,
                        message: "runtime has not been probed for this viewport".into(),
                    }),
                    now,
                    "project_registry",
                )
            })
            .collect(),
        freshness: Freshness {
            observed_at: now,
            source: "project_registry",
        },
    };
    if registry.is_empty() {
        report
            .machines
            .extend(utm_manifest_rows(&document, &scope_key, now));
    }
    preview(report.clone());
    let selected = viewport
        .selected
        .filter(|key| key.scope == scope_key)
        .and_then(|key| {
            registry
                .binary_search_by(|(name, _)| name.cmp(&key.machine))
                .ok()
        });
    let offset = viewport
        .offset
        .min(registry.len().saturating_sub(viewport.rows));
    let end = offset.saturating_add(viewport.rows).min(registry.len());
    let candidates = selected
        .into_iter()
        .chain((offset..end).filter(|index| Some(*index) != selected));
    for index in candidates.take(TUI_PROBE_LIMIT) {
        if cancelled() || budget.remaining().is_zero() {
            break;
        }
        let (name, run) = &registry[index];
        let key = MachineKey {
            scope: scope_key.clone(),
            machine: name.clone(),
        };
        let observation = scope.observe_run_until(&scope_key, &key, run, budget);
        let observed_at = std::time::SystemTime::now();
        report.machines[index] = project_machine_report(
            key,
            run,
            observation,
            observed_at,
            "project_registry_and_provider",
        );
        report.freshness = Freshness {
            observed_at,
            source: "project_registry_and_provider",
        };
    }
    Ok(report)
}

/// One metrics-lane fetch for the dashboard: the same observation and
/// sample `project stats` reads, pinned to the exact recorded run the
/// report verified. The render path never calls this — the shell runs it
/// on its bounded background lane only, superseded like the rows lane.
/// `Ok` carries a guest document whose sample exists; `Err` carries the
/// typed reason or failure message the bottom line renders verbatim.
// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
pub(in crate::commands) fn tui_metrics(
    parent: &Ctx,
    manifest: &Path,
    machine: &str,
    generation: &str,
    attempt_id: &str,
    deadline: Instant,
    cancelled: impl Fn() -> bool,
) -> Result<serde_json::Value, String> {
    let refuse = |message: String| Err(message);
    let scope = match ProjectScope::open(parent, manifest) {
        Ok(scope) => scope,
        Err(error) => return refuse(format!("{error:#}")),
    };
    let state = match read_tui_registry(&scope) {
        Ok(state) => state,
        Err(error) => return refuse(format!("{error:#}")),
    };
    // The sample renders beside the verified row, so it must be the sample
    // of exactly that row's run: a registry that no longer holds this
    // generation and attempt is a different run, not a fresher truth.
    let Some(run) = state.machines.get(machine) else {
        return refuse("machine left the project registry".into());
    };
    if run.generation != generation || run.attempt_id != attempt_id {
        return refuse("exact current run is not verified".into());
    }
    if cancelled() || Instant::now() >= deadline {
        return refuse("guest metrics budget elapsed".into());
    }
    let (guest, status) = match stats_sample(&scope, machine, run) {
        Ok(sample) => sample,
        Err(error) => return refuse(format!("{error:#}")),
    };
    match status {
        "ok" => Ok(guest),
        "not_ready" => refuse("not ready".into()),
        "unreachable" => refuse("unreachable".into()),
        // A parsed document without a sample: the document's own status
        // word is the truthful reason (unreachable, unsupported, absent…).
        _ => refuse(
            guest
                .get("status")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unavailable")
                .to_owned(),
        ),
    }
}

#[cfg(test)]
mod readiness_deadline_tests {
    use super::*;
    use std::cell::Cell;

    fn pending_run() -> MachineRun {
        MachineRun {
            desired: DesiredMachine {
                image: "/synthetic-image".to_owned(),
                digest: format!("sha256:{}", "a".repeat(64)),
                cpu: 1,
                memory: 512,
                exec: false,
                network: false,
                backend: "micro".to_owned(),
            },
            generation: "a".repeat(32),
            attempt_id: "b".repeat(32),
            disk_id: None,
            operation: Some("create".into()),
            phase: Phase::Starting,
            utm_import: None,
            launch_events: crate::metrics::LaunchEvents {
                provider_started_ms: Some(99),
                ..Default::default()
            },
        }
    }

    #[test]
    fn utm_provider_status_never_becomes_guest_ready_or_actionable() {
        use crate::application::project::{
            Binding, MachineKey, ProjectScopeKey, RuntimeObservation,
        };
        let mut run = pending_run();
        run.desired.backend = "utm".into();
        run.desired.exec = true; // Even a compromised stale flag cannot grant exec.
        run.phase = Phase::Ready;
        let key = MachineKey {
            scope: ProjectScopeKey("/synthetic".into()),
            machine: "worker".into(),
        };
        for state in [
            "utm_provider_started",
            "utm_provider_stopped",
            "utm_provider_transition",
            "running",
        ] {
            let report = project_machine_report(
                key.clone(),
                &run,
                Ok(Some(RuntimeObservation {
                    state: state.into(),
                    attempt_id: Some(run.attempt_id.clone()),
                })),
                std::time::SystemTime::UNIX_EPOCH,
                "synthetic",
            );
            let facts = status_facts(&report, Some(&run));
            assert!(matches!(report.binding, Binding::Unknown(_)));
            assert!(!facts.exec);
            assert!(!facts.is_steady());
            assert_eq!(
                facts.runtime,
                if state == "running" { "unknown" } else { state }
            );
        }
    }

    #[test]
    fn successful_create_records_ready_after_disk_proof_with_distinct_ticks() {
        let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "project-create-proof");
        let disk_path = fixture.join("disk.json");
        let disk_id = "c".repeat(32);
        fs::write(
            &disk_path,
            serde_json::json!({"disk_id": disk_id}).to_string(),
        )
        .unwrap();
        let mut run = pending_run();
        let tick = Cell::new(99);
        complete_start_after_agent(
            &mut run,
            || {
                assert_eq!(tick.get(), 99, "no timestamp before local proof");
                read_created_disk_id(&disk_path, "worker").map(Some)
            },
            || {
                tick.set(tick.get() + 1);
                Some(tick.get())
            },
        )
        .unwrap();
        assert_eq!(run.phase, Phase::Ready);
        assert_eq!(run.disk_id, Some(disk_id));
        assert_eq!(run.launch_events.disk_attached_ms, Some(100));
        assert_eq!(run.launch_events.agent_negotiated_ms, Some(101));
        assert_eq!(run.launch_events.ready_ms, Some(101));
        let progress = crate::metrics::launch_progress(&run.launch_events, 110);
        assert_eq!(
            progress.last_successful_stage,
            Some(crate::metrics::LaunchStage::Ready)
        );
        assert_eq!(progress.age_ms, Some(9));
    }

    #[test]
    #[allow(clippy::panic)] // fixture helper: a sampled success timestamp is the test failure
    fn missing_or_invalid_created_disk_does_not_record_ready_or_change_starting() {
        let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "project-create-proof");
        let disk_path = fixture.join("disk.json");
        let mut run = pending_run();
        let initial = serde_json::to_vec(&run).unwrap();
        for input in [None, Some("{"), Some("{\"disk_id\":null}")] {
            if let Some(input) = input {
                fs::write(&disk_path, input).unwrap();
            }
            let result = complete_start_after_agent(
                &mut run,
                || read_created_disk_id(&disk_path, "worker").map(Some),
                || panic!("disk failure must not sample any success timestamp"),
            );
            assert!(result.is_err());
            assert_eq!(serde_json::to_vec(&run).unwrap(), initial);
        }
    }

    #[test]
    fn successful_resume_keeps_existing_disk_proof_and_timestamp() {
        let mut run = pending_run();
        let disk_id = "c".repeat(32);
        run.disk_id = Some(disk_id.clone());
        run.launch_events.disk_attached_ms = Some(98);
        run.operation = Some("resume".into());
        complete_start_after_agent(&mut run, || Ok(None), || Some(102)).unwrap();
        assert_eq!(run.disk_id, Some(disk_id));
        assert_eq!(run.launch_events.disk_attached_ms, Some(98));
        assert_eq!(run.launch_events.agent_negotiated_ms, Some(102));
        assert_eq!(run.launch_events.ready_ms, Some(102));
    }

    #[test]
    fn exact_pending_observations_do_not_extend_the_original_deadline() {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(600);
        let clock = Cell::new(start);
        let mut probes = 0;
        let mut sleeps = Vec::new();
        let outcome = wait_for_starting_guest(
            "worker",
            false,
            deadline,
            |shared_deadline| {
                assert_eq!(shared_deadline, deadline);
                assert!(clock.get() < deadline);
                probes += 1;
                Ok(api::ProjectStartObservation::PendingSpawn)
            },
            || clock.get(),
            |pause| {
                sleeps.push(pause);
                clock.set(clock.get() + pause);
            },
        );
        assert!(
            outcome
                .unwrap_err()
                .to_string()
                .contains("did not hand off")
        );
        assert_eq!(probes, 3);
        assert_eq!(sleeps, [250, 250, 100].map(Duration::from_millis));
        assert_eq!(clock.get(), deadline);
    }
}

#[cfg(test)]
mod scope_owner_tests {
    use super::*;

    /// Pin the project state-directory formula: `p` followed by the first 24 hex characters
    /// of the SHA-256 over the canonical manifest path, under
    /// `<VMCRATE_STATE_DIR>/p/`. Pin the formula against drift.
    #[test]
    fn scope_directory_is_p_plus_24_hex_of_the_canonical_manifest_path() {
        let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "project-owner-formula");
        let manifest = fixture.join("veltile.yaml");
        fs::write(&manifest, "apiVersion: veltile.dev/v1alpha1\n").unwrap();
        let cfg = crate::config::Config {
            tart_bin: "tart".to_owned(),
            micro_bin: "vmicro".to_owned(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Micro,
            locale: crate::i18n::Locale::En,
            default_cpu: "1".to_owned(),
            default_memory_mb: "512".to_owned(),
            state_dir: fixture.join("state"),
        };
        let parent = Ctx {
            state: State::new(cfg.state_dir.clone()),
            cfg,
        };
        let scope = ProjectScope::open(&parent, &manifest).unwrap();

        let canonical = manifest.canonicalize().unwrap();
        let owner = format!(
            "p{:x}",
            Sha256::digest(canonical.as_os_str().as_encoded_bytes())
        );
        assert_eq!(scope.owner, owner);
        // The scope directory name: `p` + the first 24 hex characters.
        assert_eq!(owner.len(), 65);
        let expected = fixture
            .join("state")
            .join("p")
            .join(format!("p{}", &owner[1..25]));
        assert_eq!(scope.ctx.cfg.state_dir, expected);
    }
}

#[cfg(test)]
mod manifest_snapshot_tests {
    use super::*;
    use crate::application::exit::exit_code;

    /// A parent context whose state root is a scratch directory, the same
    /// shape `scope_owner_tests` uses.
    fn parent_ctx(fixture: &crate::testutil::TempDir) -> Ctx {
        let cfg = crate::config::Config {
            tart_bin: "tart".to_owned(),
            micro_bin: "vmicro".to_owned(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Micro,
            locale: crate::i18n::Locale::En,
            default_cpu: "1".to_owned(),
            default_memory_mb: "512".to_owned(),
            state_dir: fixture.join("state"),
        };
        Ctx {
            state: State::new(cfg.state_dir.clone()),
            cfg,
        }
    }

    fn scope_for(parent: &Ctx, manifest: &Path) -> ProjectScope {
        ProjectScope::open(parent, manifest).unwrap()
    }

    fn manifest_text(machine: &str, digest: &str) -> String {
        format!(
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: {machine}\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"
        )
    }

    fn write_image_bundle(fixture: &crate::testutil::TempDir) {
        let bundle = fixture.join("image");
        fs::create_dir_all(&bundle).unwrap();
        fs::write(bundle.join("vmlinux"), b"kernel").unwrap();
        fs::write(bundle.join("rootfs.ext4"), b"disk").unwrap();
    }

    #[test]
    fn stale_stop_confirmation_refuses_before_any_machine_effect() {
        let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "stale-stop");
        let manifest = fixture.join("veltile.yaml");
        fs::write(&manifest, "original snapshot").unwrap();
        let mut parent = parent_ctx(&fixture);
        parent.cfg.micro_bin = "/no-provider-should-be-invoked".into();
        let scope = scope_for(&parent, &manifest);
        let guard = scope.lock().unwrap();
        let mut state = scope.read().unwrap();
        let machine = serde_json::from_value(serde_json::json!({
            "desired": {"image": "test", "digest": "test", "cpu": 1, "memory": 512, "exec": false},
            "generation": "a".repeat(32),
            "attempt_id": "b".repeat(32),
            "disk_id": "first-disk",
            "phase": "ready"
        }))
        .unwrap();
        state.machines.insert("dev".into(), machine);
        scope.save(&state).unwrap();
        let key = ProjectScopeKey(scope.manifest.clone());
        let make_proof = || StopProof {
            scope: key.clone(),
            state_dir: scope.ctx.state.dir.clone(),
            manifest_fingerprint: manifest_fingerprint(&scope).unwrap(),
            registry_fingerprint: registry_fingerprint(&state).unwrap(),
            targets: Vec::new(),
        };
        let registry = scope.ctx.state.dir.join("project.json");
        let saved = fs::read(&registry).unwrap();
        drop(guard);
        let check = |proof, expected_registry: &[u8]| {
            let outcome = project_stop_confirm(
                &parent,
                &ProjectStopPreview {
                    scope: key.clone(),
                    targets: vec!["dev".into()],
                    proof,
                },
            );
            let error = outcome.result.unwrap_err();
            assert_eq!(exit_code(&error), Failure::Invalid.code());
            assert!(error.to_string().contains("open a new preview"));
            assert_eq!(outcome.rows, [] as [String; 0]);
            assert_eq!(fs::read(&registry).unwrap(), expected_registry);
        };
        let preview = make_proof();
        fs::write(&manifest, "changed snapshot").unwrap();
        check(preview, &saved);

        fs::write(&manifest, "original snapshot").unwrap();
        let preview = make_proof();
        state.machines.get_mut("dev").unwrap().attempt_id = "c".repeat(32);
        scope.save(&state).unwrap();
        let current = fs::read(&registry).unwrap();
        assert_ne!(current, saved);
        check(preview, &current);
    }

    #[test]
    fn manifest_snapshot_fingerprint_is_sha256_over_the_exact_bytes() {
        let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "snapshot-fingerprint");
        write_image_bundle(&fixture);
        let manifest = fixture.join("veltile.yaml");
        fs::write(
            &manifest,
            manifest_text(
                "dev",
                "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            ),
        )
        .unwrap();
        let parent = parent_ctx(&fixture);
        let scope = scope_for(&parent, &manifest);
        let snapshot = manifest_snapshot(&scope).unwrap();
        let bytes = fs::read(&manifest).unwrap();
        assert_eq!(
            snapshot.fingerprint,
            format!("sha256:{:x}", Sha256::digest(&bytes))
        );
    }

    /// The regression the review demands: the machines, the start order and
    /// the fingerprint all come from ONE snapshot, so overwriting the file
    /// between derivations cannot change any of them.
    #[test]
    fn one_snapshot_survives_a_manifest_overwrite_between_derivations() {
        let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "snapshot-one-read");
        write_image_bundle(&fixture);
        let manifest = fixture.join("veltile.yaml");
        let original = manifest_text(
            "dev",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        fs::write(&manifest, &original).unwrap();
        let parent = parent_ctx(&fixture);
        let scope = scope_for(&parent, &manifest);

        let snapshot = manifest_snapshot(&scope).unwrap();
        let root = scope.manifest.parent().unwrap();
        let derive = || {
            let result = desired_of(&snapshot.document, root);
            if cfg!(all(
                target_arch = "aarch64",
                any(target_os = "macos", target_os = "linux")
            )) {
                return result.unwrap().into_keys().collect::<Vec<_>>();
            }
            // Unsupported hosts must still parse the same snapshot and refuse admission.
            assert!(result.err().unwrap().is::<profile::Unsupported>());
            snapshot
                .document
                .machines
                .iter()
                .map(|m| m.name.clone())
                .collect()
        };
        let before_desired = derive();
        let before_order = order_of(&snapshot.document).unwrap();

        // The editor autosave: a different, valid project replaces the file
        // on disk AFTER the snapshot was taken.
        fs::write(
            &manifest,
            manifest_text(
                "other",
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ),
        )
        .unwrap();

        // Deriving again from the SAME snapshot must not see any of it.
        let after_desired = derive();
        let after_order = order_of(&snapshot.document).unwrap();
        assert_eq!(before_desired, after_desired);
        assert_eq!(before_order, after_order);
        assert_eq!(before_desired, ["dev"]);
        assert_eq!(after_order, ["dev"]);
        let original_bytes = original.as_bytes();
        assert_eq!(
            snapshot.fingerprint,
            format!("sha256:{:x}", Sha256::digest(original_bytes))
        );
        // And the file on disk really did change: the snapshot is not a
        // re-read in disguise.
        let current = manifest_snapshot(&scope).unwrap();
        assert_ne!(current.fingerprint, snapshot.fingerprint);
        assert!(current.document.machines.iter().all(|m| m.name == "other"));
    }

    /// With one snapshot the typed lookup below is unreachable; this pins
    /// that a name outside the snapshot is a refusal (exit 1) naming the
    /// machine and the inconsistency — never a stale-map panic.
    #[test]
    fn a_name_outside_the_snapshot_is_a_typed_refusal_not_a_panic() {
        let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "snapshot-refusal");
        write_image_bundle(&fixture);
        let manifest = fixture.join("veltile.yaml");
        fs::write(
            &manifest,
            manifest_text(
                "dev",
                "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            ),
        )
        .unwrap();
        let parent = parent_ctx(&fixture);
        let scope = scope_for(&parent, &manifest);
        let mut current = scope.read().unwrap();
        let desired = BTreeMap::new();
        let error = apply_actions(
            &scope,
            &mut current,
            &desired,
            vec![("ghost".to_owned(), Action::Start)],
            None,
        )
        .unwrap_err();
        assert_eq!(exit_code(&error), Failure::Invalid.code());
        assert!(
            error.to_string().contains("ghost")
                && error.to_string().contains("plan snapshot is inconsistent"),
            "{error}"
        );
    }
}
