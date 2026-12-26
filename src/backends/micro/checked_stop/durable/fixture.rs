//! Synthetic file evidence for test-only project durable Stop wiring.
use super::super::super::{app_metadata_linux, conf_text};
use super::*;
use app_metadata_linux::launch_evidence::{ack_hash, hash as held_hash, mount_id};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

fn dir(path: &Path) -> Result<()> {
    if !path.exists() {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn record(path: &Path, raw: &[u8]) -> Result<String> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(raw)?;
    file.sync_all()?;
    Ok(held_hash(raw))
}

fn storage(file: &File) -> Result<Value> {
    let stat = file.metadata()?;
    Ok(json!({"device":stat.dev(),"inode":stat.ino(),"mount":mount_id(file)?}))
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) struct SyntheticGuest {
    key: Key,
    locks: PathBuf,
    boot: String,
    commit: String,
}

impl SyntheticGuest {
    pub(crate) fn create(cfg: &Config, key: &Key) -> Result<Self> {
        let fields = BTreeMap::from([
            ("ATTEMPT_ID".to_owned(), key.attempt.clone()),
            (
                "DELEGATION".into(),
                json!({"owner_run_id":key.owner,"generation":key.generation,"cmd":["project"]})
                    .to_string(),
            ),
            ("EXPECTED_DISK_ID".into(), key.disk.clone()),
            ("IMAGE_DIGEST".into(), key.image_digest.clone()),
            ("OWNER_RUN_ID".into(), key.owner.clone()),
            ("BINARY".into(), cfg.micro_bin.clone()),
            ("IMAGE".into(), "/fixture/image".into()),
            ("CPU".into(), "1".into()),
            ("MEMORY_MB".into(), "512".into()),
            ("PROJECT_INTENT".into(), "create".into()),
        ]);
        app_metadata_linux::write(cfg, &key.name, &conf_text(&fields), true)?;
        let spec = launch_spec(cfg, key, &fields)?;
        let engine = cfg.state_dir.join("micro");
        let locks = engine.join("locks");
        let slot = engine.join(&key.name);
        for path in [&engine, &locks, &slot] {
            dir(path)?;
        }
        let workspace = engine.join(format!("workspace-{}-{}.ext4", key.name, key.generation));
        record(&workspace, b"synthetic guest workspace")?;
        record(
            &slot.join("disk.json"),
            &serde_json::to_vec(&json!({"disk_id":key.disk,"digest":key.image_digest}))?,
        )?;
        let backing = storage(&File::open(workspace)?)?;
        let jail = storage(&File::open(slot)?)?;
        let binding = json!({"name":key.name,"generation":key.generation,"attempt":key.attempt,"owner":key.owner,"disk":key.disk,"image_digest":key.image_digest,"spec_sha256":spec.sha});
        let intent = json!({"schema":"veltile.dev/firecracker-launch-intent/v1","binding":binding,"boot":spec.boot,"cid":3,"ordinal":0,"shutdown_nonce":"e".repeat(32),"previous":null});
        let mut f = Self {
            key: key.clone(),
            locks,
            boot: spec.boot,
            commit: String::new(),
        };
        let intent_sha = record(&f.leaf("intent"), &serde_json::to_vec(&intent)?)?;
        let commit = json!({"schema":"veltile.dev/firecracker-launch-commit/v1","binding":binding,"boot":f.boot,"cid":3,"provider":provider(),"intent_sha256":intent_sha,"marker_sha256":"4".repeat(64),"manifest_sha256":"5".repeat(64),"backing":backing,"jail":jail});
        f.commit = record(&f.leaf("commit"), &serde_json::to_vec(&commit)?)?;
        Ok(f)
    }

    fn leaf(&self, role: &str) -> PathBuf {
        self.locks.join(format!(
            "{}.{}.firecracker-{role}.json",
            self.key.name, self.key.attempt
        ))
    }

    pub(crate) fn publish_terminal(&self) -> Result<Vec<u8>> {
        let k = &self.key;
        let request = [1_u8; 16];
        let provider = provider();
        let mut stop = json!({"schema":"veltile.dev/firecracker-stop-intent/v2","name":k.name,"owner":k.owner,"generation":k.generation,"attempt":k.attempt,"disk":k.disk,"provider":provider,"launch_commit_sha256":self.commit,"flush":"requested","request_id":request,"guest_budget_ms":8000,"stop_intent_sha256":null,"guest_ack_sha256":null,"child_wait_sha256":null,"evidence":null});
        let stop_sha = record(&self.leaf("stop-intent"), &serde_json::to_vec(&stop)?)?;
        stop["schema"] = json!("veltile.dev/firecracker-terminal/v2");
        stop["flush"] = json!("confirmed");
        stop["stop_intent_sha256"] = json!(stop_sha);
        stop["guest_ack_sha256"] = json!(ack_hash(k, &"e".repeat(32), request)?);
        stop["evidence"] = json!("guest-quiesce-sync-ack-plus-held-pidfd-exit");
        record(&self.leaf("terminal"), &serde_json::to_vec(&stop)?)?;
        let wait = json!({"schema":"veltile.dev/firecracker-child-wait/v1","name":k.name,"owner":k.owner,"generation":k.generation,"attempt":k.attempt,"disk":k.disk,"boot":self.boot,"provider":provider,"launch_commit_sha256":self.commit,"wait":{"kind":"exited","status":0}});
        let wait_sha = record(&self.leaf("child-wait"), &serde_json::to_vec(&wait)?)?;
        stop["schema"] = json!("veltile.dev/firecracker-terminal/v3");
        stop["child_wait_sha256"] = json!(wait_sha);
        stop["evidence"] = json!("guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero");
        let mut raw = serde_json::to_vec(&stop)?;
        record(&self.leaf("qualified-terminal"), &raw)?;
        raw.push(b'\n');
        Ok(raw)
    }

    pub(crate) fn stopped_status(&self) -> Result<Reply> {
        let k = &self.key;
        let mut raw = serde_json::to_vec(
            &json!({"schema_version":2,"name":k.name,"state":"stopped","generation":k.generation,"attempt_id":k.attempt,"owner_run_id":k.owner,"disk_id":k.disk,"pid":42,"image":"fixture","agent":{"peer":"unknown","exec2":false,"flush":false}}),
        )?;
        raw.push(b'\n');
        Ok(Reply {
            code: 0,
            stdout: raw,
        })
    }
}

fn provider() -> Value {
    json!({"pid":42,"birth":17,"pidfs_device":11,"pidfs_inode":12})
}
