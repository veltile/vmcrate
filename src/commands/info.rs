//! `info` — one VM's facts in a single view: os, image, state, ip, resources,
//! mounts, secrets. The read-only counterpart of `ps` (the per-VM `info`
//! verb half of the VM-tool command core).
//!
//! `--json` renders the same facts as a versioned, machine-readable report.
//! Secret and OAuth values are never included — only the names a guest may
//! reference.

use crate::ctx::Ctx;
use anyhow::Result;
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

/// Versioned per-VM report; one observation snapshot, never a live handle.
#[derive(Serialize)]
struct InfoReport {
    schema_version: u8,
    name: String,
    backend: String,
    mode: String,
    os: String,
    image: String,
    spec: Spec,
    observed: Observed,
    /// The micro runtime binds a per-boot incarnation; other backends have
    /// no recorded generation yet and report `null`.
    incarnation: Option<Incarnation>,
    docker: DockerView,
    mounts: Vec<MountView>,
    /// Secret names only; values never leave the host trust store.
    secrets: Vec<String>,
    oauth: Vec<String>,
    provisioned_steps: usize,
}

#[derive(Serialize)]
struct Spec {
    cpu: String,
    memory_mib: String,
    disk_gb: String,
    ssh_user: String,
}

#[derive(Serialize)]
struct Observed {
    state: String,
    /// How `state` was learned: `verified_runtime` (micro record matched the
    /// local registry), `runtime_query` (bounded status probe only),
    /// `provider` (full-VM driver), or `none`.
    source: &'static str,
    sampled_at_unix: u64,
    ip: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
struct Incarnation {
    created_unix: u64,
}

#[derive(Serialize)]
struct DockerView {
    enabled: bool,
    forward_active: bool,
}

#[derive(Serialize)]
struct MountView {
    alias: String,
    host: String,
    flags: String,
    guest_path: Option<String>,
}

fn sampled_at_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The report's observation: one bounded query through the shared model.
fn observed_from(observation: crate::api::VmObservation) -> (Observed, Option<Incarnation>) {
    let observed = Observed {
        state: observation.state,
        source: observation.source,
        sampled_at_unix: sampled_at_unix(),
        ip: observation.ip,
        error: observation.warning,
    };
    let incarnation = observation
        .incarnation_unix
        .map(|created_unix| Incarnation { created_unix });
    (observed, incarnation)
}

/// Print one external UTM UUID's profile without initializing managed state.
pub fn run_utm(raw_uuid: &str, json: bool) -> Result<i32> {
    let deadline = std::time::Instant::now() + crate::application::machines::UTM_INVENTORY_BUDGET;
    let report = crate::api::inspect_utm_profile(raw_uuid, deadline)?;
    if json {
        println!("{}", serde_json::to_string(&report)?);
    } else {
        for line in utm_profile_lines(&report) {
            println!("{line}");
        }
    }
    Ok(0)
}

pub(super) fn utm_profile_lines(
    report: &crate::application::machines::ExternalProfileReport,
) -> Vec<String> {
    use crate::application::machines::{
        Configured, CpuSetting, ProfileField, ProfileObservation, ProfileUnchecked,
    };
    fn label(setting: &ProfileField<Configured>) -> &str {
        match setting {
            ProfileField::Reported(Configured::None) => "none configured",
            ProfileField::Reported(Configured::Configured) => "configured",
            ProfileField::NotChecked => "not checked",
        }
    }
    let mut lines = vec![format!(
        "UTM external {} · {}",
        report.uuid.as_str(),
        report.state.as_str()
    )];
    match &report.profile {
        ProfileObservation::Observed {
            cpu,
            memory_mib,
            network_interfaces,
            directory_sharing,
        } => {
            let value = match cpu {
                ProfileField::Reported(CpuSetting::HostDefault) => "host default".into(),
                ProfileField::Reported(CpuSetting::Explicit(cores)) => format!("{cores}"),
                ProfileField::NotChecked => "not checked".into(),
            };
            lines.push(format!("CPU: {value}"));
            let ram = match memory_mib {
                ProfileField::Reported(mib) => format!("{mib} MiB"),
                ProfileField::NotChecked => "not checked".into(),
            };
            lines.push(format!("RAM: {ram}"));
            lines.push(format!("Network interfaces: {}", label(network_interfaces)));
            lines.push(format!("Directory sharing: {}", label(directory_sharing)));
        }
        ProfileObservation::NotChecked { reason } => {
            let label = match reason {
                ProfileUnchecked::NotStopped => "VM not stopped",
                ProfileUnchecked::UnsupportedVersion => "unsupported UTM version",
                ProfileUnchecked::UnsupportedBackend => "unsupported UTM backend",
            };
            lines.push(format!("Configuration not checked: {label}"));
        }
    }
    lines.push("Clipboard: not reported".into());
    lines.push("Custody: unverified".into());
    lines
}

/// Print the recorded and live facts for one VM.
pub fn run(ctx: &Ctx, raw_name: &str, json: bool) -> Result<i32> {
    let name = ctx.normalize_name(raw_name)?;
    ctx.state.require_vm(&name)?;
    let cfg = ctx.config_for_vm(&name)?;

    let os = ctx.state.conf_value(&name, "OS", &cfg.default_os)?;
    let image = ctx.state.conf_value(&name, "BASE_IMAGE", "")?;
    let cpu = ctx.state.conf_value(&name, "CPU", "-")?;
    let mem = ctx.state.conf_value(&name, "MEMORY_MB", "-")?;
    let disk = ctx.state.conf_value(&name, "DISK_GB", "-")?;
    let ssh_user = ctx.state.conf_value(&name, "SSH_USER", "-")?;
    let mode = crate::sandboxes::VmMode::parse(&ctx.state.conf_value(&name, "MODE", "full")?)
        .map(|mode| mode.as_conf().to_string())
        .unwrap_or_else(|| "?".to_string());
    // The effective per-VM config decides the backend: a micro VM under a
    // Tart-default process config still takes the micro verified path.
    let (observed, incarnation) = observed_from(crate::api::observe_vm(&cfg, &ctx.state, &name));
    let state = observed.state.clone();
    let ip = observed.ip.clone().unwrap_or_default();

    let docker_enabled = crate::commands::docker::enabled(ctx, &name);
    let docker = DockerView {
        enabled: docker_enabled,
        forward_active: docker_enabled
            && crate::commands::docker::forward_active(&ctx.state, &name),
    };

    let guest = crate::platform::validate_guest_os(&os).ok();
    let mounts: Vec<MountView> = ctx
        .state
        .read_mounts(&name)
        .into_iter()
        .map(|m| MountView {
            guest_path: guest.as_ref().map(|g| g.guest_mount_path(&m.alias)),
            alias: m.alias.clone(),
            host: m.host.clone(),
            flags: m.flags.clone(),
        })
        .collect();
    let provisioned_steps = std::fs::read_dir(ctx.state.provisioned_dir(&name))
        .map(|entries| entries.filter_map(|e| e.ok()).count())
        .unwrap_or(0);

    if json {
        // Structured output keeps only names; a broken store is reported as
        // an empty list with the error on stderr, never as fabricated data.
        let secrets = match crate::secrets::list_checked(&ctx.state, &name) {
            Ok(list) => list.into_iter().map(|(k, _)| k).collect(),
            Err(error) => {
                eprintln!("info: secrets unavailable: {error:#}");
                Vec::new()
            }
        };
        let oauth = match crate::oauth::providers_for_checked(&ctx.state, &name) {
            Ok(list) => list,
            Err(error) => {
                eprintln!("info: oauth unavailable: {error:#}");
                Vec::new()
            }
        };
        let report = InfoReport {
            schema_version: 1,
            name,
            backend: cfg.backend.as_conf().to_string(),
            mode,
            os,
            image,
            spec: Spec {
                cpu,
                memory_mib: mem,
                disk_gb: disk,
                ssh_user,
            },
            observed,
            incarnation,
            docker,
            mounts,
            secrets,
            oauth,
            provisioned_steps,
        };
        println!("{}", serde_json::to_string(&report)?);
        return Ok(0);
    }

    println!("vm:      {name}");
    println!("os:      {os}");
    println!("image:   {image}");
    if state.is_empty() || state == "missing" {
        println!("state:   missing (run: vmcrate doctor --name {name})");
    } else {
        println!("state:   {state}");
    }
    println!("ip:      {}", if ip.is_empty() { "-" } else { &ip });
    println!("cpu/mem: {cpu} / {mem}MiB");
    println!("disk:    {disk}GB");
    println!("ssh:     {ssh_user}@{name} (key: sandbox identity)");
    println!(
        "docker:  {}",
        if docker.enabled {
            if state == "running" {
                if docker.forward_active {
                    "host access enabled (SSH socket forward active)"
                } else {
                    "host access enabled (SSH socket forward inactive)"
                }
            } else {
                "host access enabled (starts with VM)"
            }
        } else {
            "disabled"
        }
    );

    if mounts.is_empty() {
        println!("mounts:  none");
    } else {
        if let Some(guest) = &guest {
            println!("guest mount root: {}", guest.mount_root());
        }
        println!("mounts:");
        for m in &mounts {
            let flags = if m.flags.is_empty() {
                String::new()
            } else {
                format!(" ({})", m.flags)
            };
            match &guest {
                Some(guest) => println!(
                    "  - {} -> {}{}  (guest: {})",
                    m.alias,
                    m.host,
                    flags,
                    guest.guest_mount_path(&m.alias)
                ),
                None => println!("  - {} -> {}{}", m.alias, m.host, flags),
            }
        }
    }

    match crate::secrets::list_checked(&ctx.state, &name) {
        Ok(secrets) => {
            println!("secrets: {}", secrets.len());
            if !secrets.is_empty() {
                let names: Vec<String> = secrets.iter().map(|(k, _)| k.clone()).collect();
                println!("  - {}", names.join(", "));
            }
        }
        Err(e) => println!("secrets: unavailable: {e:#}"),
    }
    match crate::oauth::providers_for_checked(&ctx.state, &name) {
        Ok(authorizations) => println!(
            "oauth:   {}",
            if authorizations.is_empty() {
                "none".to_string()
            } else {
                authorizations.join(", ")
            }
        ),
        Err(e) => println!("oauth:   unavailable: {e:#}"),
    }
    println!("provisioned steps: {provisioned_steps}");
    Ok(0)
}

#[cfg(test)]
mod external_utm_profile_tests {
    use super::*;
    use crate::application::machines::{
        Configured, CpuSetting, ExternalProfileSnapshot, MachineQueries, MachineReadFault,
        MachineReader, MachineService, MachineState, ProfileField, ProfileObservation,
        ProfileUnchecked, UTM_INVENTORY_BUDGET, UtmUuid,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    const UUID: &str = "5D419106-2824-4FED-BFE1-24A7F7E253D8";
    const OTHER: &str = "5D419106-2824-4FED-BFE1-24A7F7E253D9";

    struct FakeProfile {
        deadline: Instant,
        returned: &'static str,
        stopped: bool,
        calls: AtomicUsize,
    }

    impl MachineReader for FakeProfile {
        fn read_utm_profile(
            &self,
            uuid: &UtmUuid,
            deadline: Instant,
        ) -> Result<ExternalProfileSnapshot, MachineReadFault> {
            assert_eq!(uuid.as_str(), UUID);
            assert_eq!(deadline, self.deadline);
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(ExternalProfileSnapshot {
                uuid: UtmUuid::from_validated_provider_uuid(self.returned.into()),
                state: if self.stopped {
                    MachineState::Stopped
                } else {
                    MachineState::Running
                },
                profile: if self.stopped {
                    ProfileObservation::Observed {
                        cpu: ProfileField::Reported(CpuSetting::HostDefault),
                        memory_mib: ProfileField::Reported(8192),
                        network_interfaces: ProfileField::Reported(Configured::None),
                        directory_sharing: ProfileField::NotChecked,
                    }
                } else {
                    ProfileObservation::NotChecked {
                        reason: ProfileUnchecked::NotStopped,
                    }
                },
            })
        }
    }

    #[test]
    fn utm_profile_renders_only_reported_fields_from_one_exact_external_request() {
        let deadline = Instant::now() + UTM_INVENTORY_BUDGET;
        let service = MachineService(FakeProfile {
            deadline,
            returned: UUID,
            stopped: true,
            calls: AtomicUsize::new(0),
        });
        let request = UtmUuid::from_validated_provider_uuid(UUID.into());
        let report = service.inspect_external_profile(request, deadline).unwrap();
        assert_eq!(service.0.calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            serde_json::to_value(&report).unwrap(),
            serde_json::json!({
                "schema_version": 1, "driver": "utm", "scope": "external", "uuid": UUID, "state": "stopped",
                "profile": {
                    "status": "observed",
                    "cpu": {"status":"reported", "value":{"setting":"host_default"}},
                    "memory_mib": {"status":"reported", "value":8192},
                    "network_interfaces": {"status":"reported", "value":"none"},
                    "directory_sharing": {"status":"not_checked"},
                },
                "clipboard":"not_reported", "custody":"unverified",
            })
        );
        assert_eq!(
            utm_profile_lines(&report),
            [
                &format!("UTM external {UUID} · stopped"),
                "CPU: host default",
                "RAM: 8192 MiB",
                "Network interfaces: none configured",
                "Directory sharing: not checked",
                "Clipboard: not reported",
                "Custody: unverified",
            ]
        );
    }

    #[test]
    fn utm_profile_preserves_unchecked_state_refuses_wrong_uuid_and_does_not_retry() {
        let deadline = Instant::now() + UTM_INVENTORY_BUDGET;
        let original = UtmUuid::from_validated_provider_uuid(UUID.into());
        let service = MachineService(FakeProfile {
            deadline,
            returned: UUID,
            stopped: false,
            calls: AtomicUsize::new(0),
        });
        let report = service
            .inspect_external_profile(original.clone(), deadline)
            .unwrap();
        assert_eq!(report.state, MachineState::Running);
        assert_eq!(
            report.profile,
            ProfileObservation::NotChecked {
                reason: ProfileUnchecked::NotStopped
            }
        );
        assert_eq!(service.0.calls.load(Ordering::Relaxed), 1);
        let wrong = MachineService(FakeProfile {
            deadline,
            returned: OTHER,
            stopped: true,
            calls: AtomicUsize::new(0),
        });
        assert_eq!(
            wrong.inspect_external_profile(original.clone(), Instant::now()),
            Err(MachineReadFault::Deadline)
        );
        assert_eq!(wrong.0.calls.load(Ordering::Relaxed), 0);
        assert!(matches!(
            wrong.inspect_external_profile(original, deadline),
            Err(MachineReadFault::Unavailable(_))
        ));
        assert_eq!(wrong.0.calls.load(Ordering::Relaxed), 1);
    }
}
