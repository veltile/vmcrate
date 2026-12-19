//! Read-only registered inventory adapter shared by CLI and TUI via MachineQueries.

use crate::api;
use crate::application::machines::{
    MachineId, PowerReading, RegisteredId, RegisteredInventory, RegisteredMachine, RegistryPower,
    RegistryScope,
};
use crate::ctx::Ctx;
use anyhow::{Result, ensure};
use std::fs;

/// The persisted `MODE=` conf key (M1.4). Absent (pre-M1.4 confs) reads as
/// `full` — every VM this build could create before the micro driver was a
/// full VM; an unknown spelling degrades to `?` instead of guessing.
fn mode_label(mode: Option<&str>) -> &'static str {
    match mode.map(crate::sandboxes::VmMode::parse) {
        None => "full",
        Some(Some(kind)) => kind.as_conf(),
        Some(None) => "?",
    }
}

/// Collect the sorted inventory of registered VMs. A registry that cannot
/// be read is an error, never a silent "no machines"; an absent
/// (never-created) registry is an empty one by the documented rule — the
/// state directory appears on the first write. Unreadable directory entries
/// produce an explicit partial-report warning; per-row degraded reads retain
/// their original warning and observation source.
pub(crate) fn collect(ctx: &Ctx, scope: &RegistryScope) -> Result<RegisteredInventory> {
    ensure!(
        scope.0 == ctx.state.dir,
        "registered inventory scope does not match selected state directory"
    );
    let mut unreadable_entries = 0;
    let mut names: Vec<String> = Vec::new();
    let entries = match fs::read_dir(&ctx.state.dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RegisteredInventory {
                rows: Vec::new(),
                unreadable_entries,
            });
        }
        Err(error) => {
            return Err(anyhow::Error::new(error).context(format!(
                "cannot read the VM registry at {}",
                ctx.state.dir.display()
            )));
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            // One unreadable directory entry is skipped; the rest of the
            // inventory stays usable (a partial result, with each row's own
            // warning channel reserved for degraded state reads).
            Err(_) => {
                unreadable_entries += 1;
                continue;
            }
        };
        if entry.path().extension().and_then(|x| x.to_str()) != Some("conf") {
            continue;
        }
        if let Some(name) = entry.path().file_stem().and_then(|s| s.to_str()) {
            names.push(name.to_string());
        } else {
            unreadable_entries += 1;
        }
    }
    names.sort();
    let rows: Vec<RegisteredMachine> = names
        .into_iter()
        .map(|name| {
            let conf = ctx.state.read_conf(&name).ok();
            let cfg = ctx.config_for_vm(&name).ok();
            // M1.4: the machine mode from the persisted `MODE=` key; confs
            // from before M1.4 have no MODE= and read as `full` (every VM
            // created before the micro driver was a full VM). An unknown
            // spelling degrades to `?` instead of guessing.
            let mode = match (conf, cfg.as_ref()) {
                (Some(values), Some(_)) => {
                    mode_label(values.get("MODE").map(String::as_str)).to_string()
                }
                _ => "?".to_string(),
            };
            // One observation model for every surface: the effective
            // per-VM config decides the backend, the source label and the
            // degradation reason ride along.
            let (observation, reading) = match cfg.as_ref() {
                Some(cfg) => api::observe_vm_with_power(cfg, &ctx.state, &name),
                None => (
                    api::VmObservation {
                        state: "unknown".to_string(),
                        source: "none",
                        ip: None,
                        warning: Some("metadata is unreadable".to_string()),
                        incarnation_unix: None,
                    },
                    PowerReading::Unavailable,
                ),
            };
            let power = RegistryPower::from_read(
                observation.state,
                observation.source,
                observation.warning,
                reading,
            );
            let guest_ip = observation.ip;
            let os = ctx
                .state
                .conf_value(&name, "OS", &ctx.cfg.default_os)
                .unwrap_or_else(|_| "?".to_string());
            let mounts = ctx.state.mounts_count(&name);
            RegisteredMachine {
                mounts,
                id: MachineId::Registered(RegisteredId {
                    scope: scope.clone(),
                    name,
                }),
                os,
                power,
                driver: cfg
                    .as_ref()
                    .map(|cfg| cfg.backend.as_conf().to_string())
                    .unwrap_or_else(|| "?".to_string()),
                mode,
                guest_ip,
            }
        })
        .collect();
    Ok(RegisteredInventory {
        rows,
        unreadable_entries,
    })
}

#[cfg(test)]
mod tests {
    use super::mode_label;

    /// M1.4: the mode label comes from the persisted `MODE=` conf key —
    /// absent (pre-M1.4 confs) reads as `full`, the known spellings map to
    /// their canonical form, and an unknown spelling degrades to `?`.
    #[test]
    fn mode_label_reads_the_persisted_mode_with_full_fallback() {
        assert_eq!(mode_label(None), "full");
        assert_eq!(mode_label(Some("full")), "full");
        assert_eq!(mode_label(Some("micro")), "micro");
        assert_eq!(mode_label(Some("clown")), "?");
    }

    /// A registry that cannot be read is an error, never a silent empty
    /// list; an absent (never-created) registry is an empty inventory by
    /// the documented rule (review §11). Permission bits are a unix facet.
    #[test]
    #[cfg(unix)]
    fn unreadable_registry_is_an_error_and_missing_one_is_empty() {
        use super::{RegistryScope, collect};
        use crate::config::Config;
        use crate::ctx::Ctx;
        use crate::state::State;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "vmcrate-inv-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let cfg = Config {
            tart_bin: "/missing-vmcrate-test/tart".into(),
            vetu_bin: "vetu".into(),
            micro_bin: "vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: crate::backends::BackendKind::Tart,
            locale: crate::i18n::Locale::default(),
            vm_name_prefix: String::new(),
            image_macos: String::new(),
            image_linux: String::new(),
            default_os: "macos".into(),
            default_ssh_user: String::new(),
            default_ssh_password: String::new(),
            default_cpu: "4".into(),
            default_memory_mb: "4096".into(),
            default_disk_gb: "60".into(),
            allowed_mount_roots_raw: String::new(),
            allowed_mount_roots: vec![],
            ip_wait_seconds: 180,
            secret_patterns: vec![],
            secret_policy: crate::config::SecretPolicy::Deny,
            secret_scan_depth: 4,
            ssh_config_sync: false,
            state_dir: root.clone(),
            oauth_raw: std::collections::BTreeMap::new(),
        };
        let ctx = Ctx {
            cfg,
            state: State::new(&root),
        };

        // Absent registry: an empty inventory, not an error.
        let scope = RegistryScope(root.clone());
        let absent = collect(&ctx, &scope).unwrap();
        assert!(absent.rows.is_empty());
        assert!(absent.notice().is_none());
        assert!(collect(&ctx, &RegistryScope(root.join("other"))).is_err());

        // Unreadable registry: the error names the registry path.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = collect(&ctx, &scope);
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let error = unreadable.expect_err("an unreadable registry must error");
        assert!(
            error.to_string().contains("cannot read the VM registry"),
            "{error:#}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
