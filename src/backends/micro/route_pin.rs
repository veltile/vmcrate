//! Exact read-only app metadata and ordinary spawn input binding. No
//! capabilities subprocess, provider call, file creation or route admission.
use super::{
    Config, DelegationMeta, SOCKET_NAME, conf_text, cpu_count, instance_dir, instance_value,
    memory_mib, read_instance, spawn_spec_json,
};
use anyhow::{Result, bail};
use sha2::{Digest as _, Sha256};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RouteSpawnPin {
    metadata: [u8; 32],
    spawn: [u8; 32],
}
#[allow(dead_code, reason = "Private route ticket not wired")]
impl RouteSpawnPin {
    pub(crate) const fn metadata(&self) -> [u8; 32] {
        self.metadata
    }
    pub(crate) const fn spawn(&self) -> [u8; 32] {
        self.spawn
    }
}

/// Caller-supplied expectation is validated against actual canonical
/// micro-meta read under the project guard. It is not launch authority.
pub(crate) struct RouteSpawnExpectation<'a> {
    pub(crate) name: &'a str,
    pub(crate) owner_run_id: &'a str,
    pub(crate) generation: &'a str,
    pub(crate) attempt: &'a str,
    pub(crate) image: &'a str,
    pub(crate) image_digest: &'a str,
    pub(crate) cpu: u32,
    pub(crate) memory: u32,
}

#[allow(dead_code, reason = "Private route ticket not wired")]
pub(crate) fn route_spawn_pin(
    cfg: &Config,
    expected: &RouteSpawnExpectation<'_>,
) -> Result<RouteSpawnPin> {
    let record = read_instance(cfg, expected.name)?;
    // The first route-capable producer will be fresh Create only.
    for (key, value) in [
        ("PROJECT_INTENT", "create"),
        ("OWNER_RUN_ID", expected.owner_run_id),
        ("ATTEMPT_ID", expected.attempt),
        ("EXPECTED_DISK_ID", expected.attempt),
        ("IMAGE", expected.image),
        ("IMAGE_DIGEST", expected.image_digest),
    ] {
        if record.get(key).map(String::as_str) != Some(value) {
            bail!("HOLD: route staged micro-meta differs from exact planned binding");
        }
    }
    let meta: DelegationMeta = serde_json::from_str(instance_value(&record, "DELEGATION")?)?;
    if meta.owner_run_id != expected.owner_run_id
        || meta.generation != expected.generation
        || meta.cmd != ["project"]
        || record.contains_key("PID")
        || cpu_count(instance_value(&record, "CPU")?)? != expected.cpu
        || memory_mib(instance_value(&record, "MEMORY_MB")?)? != u64::from(expected.memory)
    {
        bail!("HOLD: route staged delegation/resources differ");
    }
    let dir = instance_dir(cfg, expected.name);
    let input = spawn_spec_json(
        &record,
        expected.name,
        &dir.join(SOCKET_NAME),
        &dir.join("overlay.img"),
    )?;
    Ok(RouteSpawnPin {
        metadata: Sha256::digest(conf_text(&record).as_bytes()).into(),
        spawn: Sha256::digest(input.as_bytes()).into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{backends::BackendKind, config::Config, i18n::Locale};
    use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt as _};

    #[test]
    fn route_spawn_pin_reads_real_canonical_staged_metadata_without_provider() -> Result<()> {
        let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "route-spawn-pin");
        fs::set_permissions(fixture.path(), fs::Permissions::from_mode(0o700))?;
        let cfg = Config {
            tart_bin: "/missing/tart".into(),
            micro_bin: "/missing/vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: BackendKind::Micro,
            locale: Locale::En,
            default_cpu: "1".into(),
            default_memory_mb: "512".into(),
            state_dir: fixture.path().to_path_buf(),
        };
        let owner = format!("p{}", "a".repeat(64));
        let generation = "b".repeat(32);
        let attempt = "c".repeat(32);
        let digest = format!("sha256:{}", "d".repeat(64));
        let record = BTreeMap::from([
            ("PROJECT_INTENT".into(), "create".into()),
            ("OWNER_RUN_ID".into(), owner.clone()),
            ("ATTEMPT_ID".into(), attempt.clone()),
            ("EXPECTED_DISK_ID".into(), attempt.clone()),
            ("IMAGE".into(), "/fixture/image".into()),
            ("IMAGE_DIGEST".into(), digest.clone()),
            ("CPU".into(), "1".into()),
            ("MEMORY_MB".into(), "512".into()),
            (
                "DELEGATION".into(),
                serde_json::json!({"owner_run_id":owner,"generation":generation,"cmd":["project"]})
                    .to_string(),
            ),
        ]);
        super::super::write_instance(&cfg, "alpha", &record, true)?;
        let expectation = RouteSpawnExpectation {
            name: "alpha",
            owner_run_id: &owner,
            generation: &generation,
            attempt: &attempt,
            image: "/fixture/image",
            image_digest: &digest,
            cpu: 1,
            memory: 512,
        };
        let pin = route_spawn_pin(&cfg, &expectation)?;
        assert_ne!(pin.metadata(), [0; 32]);
        assert_ne!(pin.spawn(), [0; 32]);
        let mut changed = record;
        changed.insert("EXPECTED_DISK_ID".into(), "e".repeat(32));
        super::super::write_instance(&cfg, "alpha", &changed, false)?;
        assert!(route_spawn_pin(&cfg, &expectation).is_err());
        Ok(())
    }
}
