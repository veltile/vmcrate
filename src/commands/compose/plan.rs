//! Read-only lifecycle preview. No plan is an authorization to apply changes.

use super::{
    Compose, Ctx, EnvSource, admissible_selection, service_config, validate_links,
    validate_services,
};
use crate::{api, compose::VmSpec, config::Config, sandboxes::VmMode};
use anyhow::{Result, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

mod admission;
use admission::{Admission, Entry, Metadata, Snapshot};

#[derive(Serialize)]
struct Plan<'a> {
    schema_version: u8,
    scope: &'static str,
    blocked: bool,
    services: Vec<Service<'a>>,
    plan_id: String,
    apply_ready: bool,
    admission: Admission<'a>,
}

#[derive(Serialize)]
struct Service<'a> {
    level: usize,
    service: &'a str,
    name: String,
    depends_on: &'a [String],
    backend: &'static str,
    mode: &'static str,
    os: String,
    readiness: &'static str,
    #[serde(flatten)]
    decision: Decision,
}

#[derive(Serialize)]
struct Decision {
    observed: &'static str,
    action: &'static str,
    reason: Option<&'static str>,
    // Never render provider process information or creation timestamps.
    #[serde(skip)]
    identity: Option<ObservedIdentity>,
}

#[derive(Serialize)]
struct ObservedIdentity {
    created: Option<String>,
    runtime: Option<(u32, u64)>,
}

impl Decision {
    fn blocked(observed: &'static str, reason: &'static str) -> Self {
        Self {
            observed,
            action: "blocked",
            reason: Some(reason),
            identity: None,
        }
    }
}

/// Reject malformed requests before reading any project or probing a backend.
pub(super) fn validate_expected_id(id: &str) -> Result<()> {
    if !id.strip_prefix("v1:sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) {
        bail!(
            "--expect-plan-id requires v1:sha256: followed by exactly 64 lowercase hexadecimal digits"
        );
    }
    Ok(())
}

pub(super) fn print(
    ctx: &Ctx,
    project: &Compose,
    env: &EnvSource,
    json: bool,
    expected: Option<&str>,
) -> Result<i32> {
    // The same admissible selection as `up`: an excluded dependency is a
    // refusal, not a silently broken graph.
    let selected = admissible_selection(project, &[], &[])?;
    if selected.len() > 1024 {
        bail!("lifecycle preview exceeds 1024 services");
    }
    let levels = project.topo_levels(&selected)?;
    validate_links(project, &selected, &ctx.cfg)?;
    let mut names = BTreeSet::new();
    for spec in &selected {
        let name = project.full_name(&ctx.cfg, spec);
        crate::security::check_vm_name(&name)?;
        if !names.insert(name) {
            bail!("multiple services resolve to the same VM name");
        }
    }
    let names: Vec<_> = names.into_iter().collect();
    let before = Snapshot::capture(&ctx.state, &names);
    let mut entries = Vec::new();
    let mut services = Vec::new();
    let mut fingerprint = Fingerprint::new(&ctx.cfg)?;
    let mut available = BTreeSet::new();
    for (index, level) in levels.into_iter().enumerate() {
        for spec in level {
            let name = project.full_name(&ctx.cfg, spec);
            let cfg = service_config(ctx, project, spec);
            let os = project.effective_os(&cfg, spec)?;
            let mode = VmMode::for_backend(cfg.backend);
            let decision = if spec
                .depends_on
                .iter()
                .any(|dep| !available.contains(dep.as_str()))
            {
                Decision::blocked("unknown", "dependency_blocked_or_excluded")
            } else {
                observe(ctx, project, env, spec, &name, &cfg, &os)
            };
            if decision.action != "blocked" {
                available.insert(spec.name.as_str());
            }
            let service = Service {
                level: index + 1,
                service: &spec.name,
                name,
                depends_on: &spec.depends_on,
                backend: cfg.backend.as_conf(),
                mode: mode.as_conf(),
                os,
                readiness: match mode {
                    VmMode::Micro => "guest_agent",
                    VmMode::FullVm => "ip",
                },
                decision,
            };
            fingerprint.service(&service, project, spec, &cfg)?;
            entries.push(Entry::classify(
                &service,
                spec,
                &project.effective_image(&cfg, spec)?,
            ));
            services.push(service);
        }
    }
    let metadata = Metadata::compare(before, Snapshot::capture(&ctx.state, &names));
    let plan_id = fingerprint.finish();
    let blocked = available.len() != selected.len();
    let admission = Admission::new(entries, metadata, blocked, expected, &plan_id);
    let exit_code = admission.exit_code();
    let plan = Plan {
        schema_version: 1,
        scope: "lifecycle",
        blocked,
        services,
        plan_id,
        apply_ready: false,
        admission,
    };
    if json {
        println!("{}", serde_json::to_string(&plan)?);
    } else {
        println!("Lifecycle preview (read-only, default profiles; no drift reconciliation)");
        for vm in plan.services {
            let d = vm.decision;
            println!(
                "{}. {} ({}/{}, {}, readiness={}) {} -> {} {}",
                vm.level,
                vm.name,
                vm.backend,
                vm.mode,
                vm.os,
                vm.readiness,
                d.observed,
                d.action,
                d.reason.unwrap_or_default()
            );
        }
        plan.admission.print();
        println!("plan_id: {} (preview only; not apply-ready)", plan.plan_id);
    }
    Ok(exit_code)
}

/// A matching .conf is evidence of local vmcrate ownership, not of a
/// particular project UID. Never infer ownership from a provider name alone.
fn observe(
    ctx: &Ctx,
    project: &Compose,
    env: &EnvSource,
    spec: &VmSpec,
    name: &str,
    cfg: &Config,
    os: &str,
) -> Decision {
    let observed = match api::plan_state_checked(cfg, name) {
        Ok(api::PlanState::Vacant) => "absent",
        Ok(api::PlanState::Running) => "running",
        Ok(api::PlanState::Stopped) => "stopped",
        Ok(api::PlanState::RegisteredMicro) => "unknown",
        Ok(api::PlanState::Unknown) => return Decision::blocked("unknown", "unrecognized_status"),
        Err(_) => return Decision::blocked("unknown", "read_only_status_unavailable"),
    };
    let resources = resources(spec, cfg);
    if resources
        .iter()
        .any(|(_, v)| !matches!(v.parse::<u32>(), Ok(1..)))
        || validate_services(ctx, project, env, &[spec], false, false).is_err()
    {
        return Decision::blocked(observed, "preflight_failed");
    }
    let Ok(image) = project.effective_image(cfg, spec) else {
        return Decision::blocked(observed, "invalid_image");
    };
    if spec.build.is_none() && !public_image_ref(&image) {
        return Decision::blocked(observed, "invalid_image");
    }
    let conf_path = ctx.state.conf_file(name);
    let mounts_path = ctx.state.mounts_file(name);
    if cfg.backend == api::BackendKind::Micro {
        let path = Path::new(&image);
        if !path.join("vmlinux").is_file() || !path.join("rootfs.ext4").is_file() {
            return Decision::blocked(observed, "local_micro_image_or_host_unavailable");
        }
    }
    if observed == "absent" {
        if [conf_path, mounts_path, ctx.state.pid_file(name)].iter().any(|p| {
            !matches!(fs::symlink_metadata(p), Err(e) if e.kind() == io::ErrorKind::NotFound)
        }) {
            return Decision::blocked(observed, "orphaned_or_unreadable_metadata");
        }
        return Decision {
            observed,
            action: "create",
            reason: None,
            identity: None,
        };
    }
    let Ok(source) = read_regular(&conf_path) else {
        return Decision::blocked(observed, "ownership_unverified");
    };
    let conf = crate::state::parse_conf(&source);
    let value = |key: &str| conf.get(key).map(String::as_str);
    if conf.len() != source.lines().count()
        || ["RUN_ID", "OWNER_RUN_ID", "DELEGATION"]
            .iter()
            .any(|key| conf.contains_key(*key))
        || value("CREATED").is_none_or(|v| v.trim().is_empty())
        || value("BACKEND") != Some(cfg.backend.as_conf())
        || value("MODE") != Some(VmMode::for_backend(cfg.backend).as_conf())
    {
        return Decision::blocked(observed, "ownership_unverified");
    }
    // Existing recipes/mounts lack a verifiable content or binding identity.
    // Don't guess that reusing their names will reproduce the requested spec.
    if spec.build.is_some()
        || !spec.mounts.is_empty()
        || !read_regular(&mounts_path).is_ok_and(|s| s.trim().is_empty())
        || value("OS") != Some(os)
        || value("BASE_IMAGE") != Some(image.as_str())
        || resources.iter().any(|(k, v)| value(k) != Some(v.as_str()))
        || value("GUI").unwrap_or("no") != "no"
        || value("ROSETTA").unwrap_or("no") != if spec.rosetta { "yes" } else { "no" }
    {
        return Decision::blocked(observed, "spec_mismatch_or_unverified");
    }
    let (observed, runtime) = if cfg.backend == api::BackendKind::Micro {
        match api::plan_micro_status(cfg, name, &conf) {
            Ok(status) => (status.state, status.incarnation),
            Err(_) => return Decision::blocked("unknown", "read_only_status_unavailable"),
        }
    } else {
        (observed, None)
    };
    Decision {
        observed,
        action: match observed {
            "running" => "noop",
            "stopped" => "start",
            _ => return Decision::blocked("unknown", "unrecognized_status"),
        },
        reason: None,
        identity: Some(ObservedIdentity {
            created: value("CREATED")
                .and_then(|s| jiff::civil::DateTime::strptime("%Y-%m-%d %H:%M:%S", s).ok())
                .map(|stamp| stamp.to_string()),
            runtime,
        }),
    }
}

fn resources<'a>(spec: &'a VmSpec, cfg: &'a Config) -> [(&'static str, &'a String); 3] {
    [
        ("CPU", spec.cpu.as_ref().unwrap_or(&cfg.default_cpu)),
        (
            "MEMORY_MB",
            spec.memory_mb.as_ref().unwrap_or(&cfg.default_memory_mb),
        ),
        (
            "DISK_GB",
            spec.disk_gb.as_ref().unwrap_or(&cfg.default_disk_gb),
        ),
    ]
}

/// Public image references are names, bundle paths or OCI coordinates, not
/// URLs with credentials, signed query strings, or user:password@host.
fn public_image_ref(image: &str) -> bool {
    !image.trim().is_empty()
        && !image.contains("://")
        && !image.contains(['?', '#'])
        && image.split_once('@').is_none_or(|(_, digest)| {
            digest
                .strip_prefix("sha256:")
                .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        && crate::security::check_conf_value("BASE_IMAGE", image).is_ok()
}

/// A domain-separated stream of typed JSON records in execution order.
/// Never serialize Config, VmSpec, raw env, guest scripts, or metadata maps.
/// Even a hash of a low-entropy password would allow offline guessing.
struct Fingerprint {
    hash: Sha256,
    remaining: usize,
}

impl Write for Fingerprint {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len())
            .ok_or_else(|| io::Error::other("lifecycle fingerprint exceeds 1 MiB"))?;
        self.hash.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Fingerprint {
    fn new(cfg: &Config) -> Result<Self> {
        let mut out = Self {
            hash: Sha256::new(),
            remaining: 1024 * 1024,
        };
        out.record(&(
            "vmcrate.compose.lifecycle.v1",
            std::env::consts::OS,
            std::env::consts::ARCH,
            &cfg.state_dir,
            cfg.ip_wait_seconds,
            cfg.ssh_config_sync,
        ))?;
        Ok(out)
    }

    fn record(&mut self, value: &impl Serialize) -> Result<()> {
        serde_json::to_writer(&mut *self, value)?;
        self.write_all(b"\n")?;
        Ok(())
    }

    fn service(
        &mut self,
        row: &Service<'_>,
        project: &Compose,
        spec: &VmSpec,
        cfg: &Config,
    ) -> Result<()> {
        // Blend in the effective defaults *after* host-side interpolation.
        // Keep the non-public projection separate from the rendered row.
        let image = project.effective_image(cfg, spec)?;
        let image = (spec.build.is_none() && public_image_ref(&image)).then_some(image);
        let quantities = resources(spec, cfg).map(|(key, value)| (key, value.parse::<u32>().ok()));
        let binary = match cfg.backend {
            api::BackendKind::Tart => &cfg.tart_bin,
            api::BackendKind::Vetu => &cfg.vetu_bin,
            api::BackendKind::Micro => &cfg.micro_bin,
            api::BackendKind::HyperV => &cfg.hyperv_powershell,
            api::BackendKind::Avf | api::BackendKind::Qemu => "",
        };
        let resolved = crate::fsx::which(binary).and_then(|path| path.canonicalize().ok());
        let pin = if cfg.backend == api::BackendKind::Micro {
            std::env::var("VMCRATE_MICRO_SHA256")
                .ok()
                .and_then(|value| {
                    let hex = value.strip_prefix("sha256:").unwrap_or(&value);
                    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
                        .then(|| hex.to_ascii_lowercase())
                })
        } else {
            None
        };
        self.record(&(
            row,
            &row.decision.identity,
            binary,
            resolved,
            pin,
            image,
            quantities,
            spec.rosetta,
        ))?;
        let has_paths =
            spec.build.is_some() || !spec.mounts.is_empty() || !spec.provision.is_empty();
        self.record(&(
            has_paths.then_some(&project.base_dir),
            &spec.build,
            &spec.mounts,
            &spec.links,
            &spec.provision,
            spec.auto_provision,
            spec.secrets.len(),
        ))?;
        Ok(())
    }

    fn finish(self) -> String {
        format!("v1:sha256:{:x}", self.hash.finalize())
    }
}

fn read_regular(path: &Path) -> Result<String> {
    crate::state::read_vm_metadata(path)?.ok_or_else(|| anyhow::anyhow!("missing VM metadata"))
}
