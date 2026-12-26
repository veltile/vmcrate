use super::*;
use crate::testutil::TempDir;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

fn private_dir(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn write_record(path: &Path, data: &[u8]) -> Result<String> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(hash(data))
}

struct Fixture {
    _tmp: TempDir,
    cfg: Config,
    expected: Expected,
    locks: PathBuf,
    marker: PathBuf,
}

impl Fixture {
    fn open() -> Result<Self> {
        let scratch = TempDir::new(&std::env::temp_dir(), "micro-durable-stop-intent");
        let cfg = Config {
            state_dir: scratch.join("state"),
            backend: crate::backends::BackendKind::Micro,
            tart_bin: String::new(),
            micro_bin: "/fixture/vmicro".into(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            locale: crate::i18n::Locale::default(),
            default_cpu: "1".into(),
            default_memory_mb: "512".into(),
        };
        let key = Key {
            name: "worker".into(),
            owner: format!("p{}", "a".repeat(64)),
            generation: "b".repeat(32),
            attempt: "c".repeat(32),
            disk: "c".repeat(32),
            image_digest: format!("sha256:{}", "d".repeat(64)),
        };
        let engine = cfg.state_dir.join("micro");
        let locks = engine.join("locks");
        let slot = engine.join(&key.name);
        let app = cfg.state_dir.join("micro-meta");
        let app_slot = app.join(&key.name);
        for path in [&cfg.state_dir, &engine, &locks, &slot, &app, &app_slot] {
            private_dir(path)?;
        }
        let marker = app_slot.join("instance.conf");
        let text = marker_text(&key);
        write_record(&marker, text.as_bytes())?;
        let fields = crate::state::parse_conf(&text);
        let spec = super::super::super::super::checked_stop::launch_spec(&cfg, &key, &fields)?;
        let expected = Expected {
            key,
            operation_id: "1".repeat(32),
            engine_pin: format!("sha256:{}", "A".repeat(64)),
            boot_id: current_boot()?,
            pid: 42,
            commit_sha256: "2".repeat(64),
            spec_sha256: spec.sha,
            previous: None,
        };
        let mut fixture = Self {
            _tmp: scratch,
            cfg,
            expected,
            locks,
            marker,
        };
        let commit = fixture.launch(&engine, &slot)?;
        fixture.expected.commit_sha256 = commit;
        Ok(fixture)
    }

    fn leaf(&self, suffix: &str) -> PathBuf {
        self.locks.join(format!(
            "{}.{}.firecracker-{suffix}.json",
            self.expected.key.name, self.expected.key.attempt
        ))
    }

    fn journal_path(&self) -> PathBuf {
        self.cfg.state_dir.join("micro-meta-operations")
    }

    fn journal_leaf(&self) -> Result<PathBuf> {
        Ok(self.journal_path().join(self.expected.leaf()?.to_str()?))
    }

    fn launch(&self, engine: &Path, slot: &Path) -> Result<String> {
        let k = &self.expected.key;
        let workspace = engine.join(format!("workspace-{}-{}.ext4", k.name, k.generation));
        write_record(&workspace, b"synthetic retained workspace")?;
        write_record(
            &slot.join("disk.json"),
            &serde_json::to_vec(&json!({
                "disk_id":k.disk,"digest":k.image_digest
            }))?,
        )?;
        let backing = storage(&File::open(workspace)?)?;
        let jail = storage(&File::open(slot)?)?;
        let binding = json!({
            "name":k.name,"generation":k.generation,"attempt":k.attempt,"owner":k.owner,
            "disk":k.disk,"image_digest":k.image_digest,"spec_sha256":self.expected.spec_sha256
        });
        let intent = json!({
            "schema":"veltile.dev/firecracker-launch-intent/v1","binding":binding,
            "boot":self.expected.boot_id,"cid":3,"ordinal":0,"shutdown_nonce":"e".repeat(32),"previous":null
        });
        let intent_sha = write_record(&self.leaf("intent"), &serde_json::to_vec(&intent)?)?;
        let commit = json!({
            "schema":"veltile.dev/firecracker-launch-commit/v1","binding":binding,
            "boot":self.expected.boot_id,"cid":3,"provider":provider(self.expected.pid),
            "intent_sha256":intent_sha,"marker_sha256":"4".repeat(64),
            "manifest_sha256":"5".repeat(64),"backing":backing,"jail":jail
        });
        write_record(&self.leaf("commit"), &serde_json::to_vec(&commit)?)
    }

    fn terminal(&self, commit_sha: &str) -> Result<String> {
        let k = &self.expected.key;
        let request_id = [1_u8; 16];
        let provider = provider(self.expected.pid);
        let mut stop = json!({
            "schema":"veltile.dev/firecracker-stop-intent/v2","name":k.name,"owner":k.owner,
            "generation":k.generation,"attempt":k.attempt,"disk":k.disk,"provider":provider,
            "launch_commit_sha256":commit_sha,"flush":"requested","request_id":request_id,
            "guest_budget_ms":8000,"stop_intent_sha256":null,"guest_ack_sha256":null,
            "child_wait_sha256":null,"evidence":null
        });
        let stop_sha = write_record(&self.leaf("stop-intent"), &serde_json::to_vec(&stop)?)?;
        stop["schema"] = json!("veltile.dev/firecracker-terminal/v2");
        stop["flush"] = json!("confirmed");
        stop["stop_intent_sha256"] = json!(stop_sha);
        stop["guest_ack_sha256"] = json!(super::super::ack_hash(k, &"e".repeat(32), request_id)?);
        stop["evidence"] = json!("guest-quiesce-sync-ack-plus-held-pidfd-exit");
        write_record(&self.leaf("terminal"), &serde_json::to_vec(&stop)?)?;
        let wait = json!({
            "schema":"veltile.dev/firecracker-child-wait/v1","name":k.name,"owner":k.owner,
            "generation":k.generation,"attempt":k.attempt,"disk":k.disk,"boot":self.expected.boot_id,
            "provider":provider,"launch_commit_sha256":commit_sha,"wait":{"kind":"exited","status":0}
        });
        let wait_sha = write_record(&self.leaf("child-wait"), &serde_json::to_vec(&wait)?)?;
        stop["schema"] = json!("veltile.dev/firecracker-terminal/v3");
        stop["child_wait_sha256"] = json!(wait_sha);
        stop["evidence"] = json!("guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero");
        write_record(
            &self.leaf("qualified-terminal"),
            &serde_json::to_vec(&stop)?,
        )
    }
}

fn marker_text(key: &Key) -> String {
    let fields = std::collections::BTreeMap::from([
        ("ATTEMPT_ID".to_owned(), key.attempt.clone()),
        (
            "DELEGATION".into(),
            json!({"owner_run_id":key.owner,"generation":key.generation,"cmd":["project"]})
                .to_string(),
        ),
        ("EXPECTED_DISK_ID".into(), key.disk.clone()),
        ("IMAGE_DIGEST".into(), key.image_digest.clone()),
        ("OWNER_RUN_ID".into(), key.owner.clone()),
        ("BINARY".into(), "/fixture/vmicro".into()),
        ("IMAGE".into(), "/fixture/image".into()),
        ("CPU".into(), "1".into()),
        ("MEMORY_MB".into(), "512".into()),
        ("PROJECT_INTENT".into(), "create".into()),
    ]);
    super::super::super::super::conf_text(&fields)
}

fn storage(file: &File) -> Result<Value> {
    let stat = file.metadata()?;
    Ok(json!({"device":stat.dev(),"inode":stat.ino(),"mount":super::super::mount_id(file)?}))
}

fn provider(pid: u32) -> Value {
    json!({"pid":pid,"birth":17,"pidfs_device":11,"pidfs_inode":12})
}

#[test]
fn durable_stop_fresh_is_exclusive_and_uncertain_replay_never_resends() -> Result<()> {
    let f = Fixture::open()?;
    let fresh = prepare(&f.cfg, &f.expected)?;
    let seal = fresh.admission_seal().clone();
    fresh.revalidate(&f.cfg, &seal)?;
    let leaf = f.journal_leaf()?;
    let original = fs::read(&leaf)?;
    assert_eq!(fresh.admission_seal().receipt_sha256(), hash(&original));
    let meta = fs::metadata(&leaf)?;
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.nlink(), 1);
    let decoded: Intent = serde_json::from_slice(&original)?;
    assert_eq!(decoded.engine_sha256, "a".repeat(64));
    assert_eq!(decoded.app_marker_sha256, hash(&fs::read(&f.marker)?));
    assert!(prepare(&f.cfg, &f.expected).is_err());
    assert!(recover_terminal(&f.cfg, &f.expected, &seal).is_err());
    assert_eq!(fs::read(&leaf)?, original);
    assert!(f.marker.exists());
    Ok(())
}

#[test]
fn durable_stop_recovers_only_exact_v3_without_new_admission() -> Result<()> {
    let f = Fixture::open()?;
    let fresh = prepare(&f.cfg, &f.expected)?;
    // Simulate independent durable project receipt roundtrip and a fresh
    // process. Do not reconstruct the seal from the journal on recovery.
    let persisted = serde_json::to_vec(fresh.admission_seal())?;
    let seal: AdmissionSeal = serde_json::from_slice(&persisted)?;
    let receipt = seal.receipt_sha256();
    let sha = f.terminal(&f.expected.commit_sha256)?;
    assert!(fresh.revalidate(&f.cfg, &seal).is_err());
    drop(fresh);
    assert_eq!(recover_terminal(&f.cfg, &f.expected, &seal)?, sha);
    assert_eq!(recover_terminal(&f.cfg, &f.expected, &seal)?, sha);
    assert!(prepare(&f.cfg, &f.expected).is_err());
    assert_eq!(hash(&fs::read(f.journal_leaf()?)?), receipt);
    fs::write(f.leaf("child-wait"), b"{}")?;
    assert!(recover_terminal(&f.cfg, &f.expected, &seal).is_err());
    assert!(f.marker.exists());
    Ok(())
}

#[test]
fn durable_stop_rejects_stale_boot_pid_commit_owner_pin_and_operation() -> Result<()> {
    let f = Fixture::open()?;
    let seal = prepare(&f.cfg, &f.expected)?.admission_seal().clone();
    let sha = f.terminal(&f.expected.commit_sha256)?;
    assert_eq!(recover_terminal(&f.cfg, &f.expected, &seal)?, sha);
    let original = fs::read(f.journal_leaf()?)?;
    for case in [
        "boot",
        "pid",
        "commit",
        "owner",
        "pin",
        "operation",
        "spec",
        "disk",
    ] {
        let mut expected = f.expected.clone();
        match case {
            "boot" => expected.boot_id = "00000000-0000-0000-0000-000000000001".into(),
            "pid" => expected.pid += 1,
            "commit" => expected.commit_sha256 = "6".repeat(64),
            "owner" => expected.key.owner = format!("p{}", "9".repeat(64)),
            "pin" => expected.engine_pin = "b".repeat(64),
            "operation" => expected.operation_id = "7".repeat(32),
            "spec" => expected.spec_sha256 = "8".repeat(64),
            "disk" => expected.key.disk = "9".repeat(32),
            _ => bail!("unexpected mutation"),
        }
        assert!(
            recover_terminal(&f.cfg, &expected, &seal).is_err(),
            "{case}"
        );
        assert_eq!(fs::read(f.journal_leaf()?)?, original);
    }
    Ok(())
}

#[test]
fn durable_stop_partial_foreign_and_linked_records_are_preserved() -> Result<()> {
    for case in [
        "empty",
        "partial",
        "foreign",
        "symlink",
        "hardlink",
        "wrong-mode",
    ] {
        let f = Fixture::open()?;
        private_dir(&f.journal_path())?;
        let leaf = f.journal_leaf()?;
        let foreign = f.cfg.state_dir.join("foreign");
        match case {
            "empty" => {
                write_record(&leaf, b"")?;
            }
            "partial" => {
                write_record(&leaf, b"{\"schema\":")?;
            }
            "foreign" => {
                write_record(&leaf, b"{\"schema\":\"foreign\"}")?;
            }
            "symlink" => {
                write_record(&foreign, b"foreign retained")?;
                symlink(&foreign, &leaf)?;
            }
            "hardlink" => {
                write_record(&foreign, b"foreign retained")?;
                fs::hard_link(&foreign, &leaf)?;
            }
            "wrong-mode" => {
                write_record(&leaf, b"foreign mode")?;
                fs::set_permissions(&leaf, fs::Permissions::from_mode(0o644))?;
            }
            _ => bail!("unexpected record case"),
        }
        let invalid_seal = AdmissionSeal {
            raw_sha256: hash(b"independent wrong receipt"),
            intent: read_identity(&File::open(&f.marker)?)?,
        };
        let before = fs::read(&leaf)?;
        let inode = fs::symlink_metadata(&leaf)?.ino();
        assert!(prepare(&f.cfg, &f.expected).is_err(), "{case}");
        assert!(
            recover_terminal(&f.cfg, &f.expected, &invalid_seal).is_err(),
            "{case}"
        );
        assert_eq!(fs::read(&leaf)?, before);
        assert_eq!(fs::symlink_metadata(&leaf)?.ino(), inode);
        assert!(f.marker.exists());
    }
    Ok(())
}

#[test]
fn durable_stop_invalid_active_admission_cannot_create_journal() -> Result<()> {
    for case in ["pid", "commit", "boot", "pin", "owner"] {
        let f = Fixture::open()?;
        let mut expected = f.expected.clone();
        match case {
            "pid" => expected.pid += 1,
            "commit" => expected.commit_sha256 = "6".repeat(64),
            "boot" => expected.boot_id = "00000000-0000-0000-0000-000000000001".into(),
            "pin" => expected.engine_pin = "0".repeat(64),
            "owner" => expected.key.owner = format!("p{}", "9".repeat(64)),
            _ => bail!("unexpected admission case"),
        }
        assert!(prepare(&f.cfg, &expected).is_err(), "{case}");
        assert!(!f.journal_path().exists(), "{case}");
    }
    Ok(())
}

#[test]
fn durable_stop_replaced_commit_and_valid_successor_v3_cannot_recover() -> Result<()> {
    let f = Fixture::open()?;
    let seal = prepare(&f.cfg, &f.expected)?.admission_seal().clone();
    let mut commit: Value = serde_json::from_slice(&fs::read(f.leaf("commit"))?)?;
    commit["marker_sha256"] = json!("9".repeat(64));
    let bytes = serde_json::to_vec(&commit)?;
    fs::write(f.leaf("commit"), &bytes)?;
    let replacement = hash(&bytes);
    assert_ne!(replacement, f.expected.commit_sha256);
    let terminal_sha = f.terminal(&replacement)?;
    assert_eq!(terminal(&f.cfg, &f.expected.key)?.0, terminal_sha);
    assert!(recover_terminal(&f.cfg, &f.expected, &seal).is_err());
    assert!(f.journal_leaf()?.exists());
    Ok(())
}

#[test]
fn durable_stop_held_app_marker_and_journal_replacement_cannot_revalidate() -> Result<()> {
    let f = Fixture::open()?;
    let fresh = prepare(&f.cfg, &f.expected)?;
    let seal = fresh.admission_seal().clone();
    let before = fs::read(&f.marker)?;
    let old = f.marker.with_file_name("old-marker");
    fs::rename(&f.marker, &old)?;
    write_record(&f.marker, &before)?;
    assert!(fresh.revalidate(&f.cfg, &seal).is_err());
    f.terminal(&f.expected.commit_sha256)?;
    assert!(recover_terminal(&f.cfg, &f.expected, &seal).is_err());
    assert_eq!(fs::read(&old)?, before);
    assert_eq!(fs::read(&f.marker)?, before);

    let f = Fixture::open()?;
    let fresh = prepare(&f.cfg, &f.expected)?;
    let seal = fresh.admission_seal().clone();
    let old = f.cfg.state_dir.join("journal-held-for-test");
    fs::rename(f.journal_path(), &old)?;
    private_dir(&f.journal_path())?;
    assert!(fresh.revalidate(&f.cfg, &seal).is_err());
    let retained = old.join(f.expected.leaf()?.to_str()?);
    write_record(&f.journal_leaf()?, &fs::read(&retained)?)?;
    f.terminal(&f.expected.commit_sha256)?;
    assert!(recover_terminal(&f.cfg, &f.expected, &seal).is_err());
    assert!(retained.exists());
    Ok(())
}

#[test]
fn durable_stop_recovery_refuses_wrong_seal_and_same_bytes_intent_replacement() -> Result<()> {
    let f = Fixture::open()?;
    let fresh = prepare(&f.cfg, &f.expected)?;
    let persisted = serde_json::to_vec(fresh.admission_seal())?;
    let seal: AdmissionSeal = serde_json::from_slice(&persisted)?;
    let mut wrong_sha = seal.clone();
    wrong_sha.raw_sha256 = "9".repeat(64);
    let mut wrong_identity = seal.clone();
    wrong_identity.intent.inode += 1;
    assert!(fresh.revalidate(&f.cfg, &wrong_sha).is_err());
    assert!(fresh.revalidate(&f.cfg, &wrong_identity).is_err());
    fresh.revalidate(&f.cfg, &seal)?;
    drop(fresh);
    let sha = f.terminal(&f.expected.commit_sha256)?;
    assert_eq!(recover_terminal(&f.cfg, &f.expected, &seal)?, sha);
    assert!(recover_terminal(&f.cfg, &f.expected, &wrong_sha).is_err());
    assert!(recover_terminal(&f.cfg, &f.expected, &wrong_identity).is_err());

    let leaf = f.journal_leaf()?;
    let retained = leaf.with_file_name("old-intent-held-for-test");
    let before = fs::read(&leaf)?;
    fs::rename(&leaf, &retained)?;
    write_record(&leaf, &before)?;
    assert_eq!(fs::read(&retained)?, fs::read(&leaf)?);
    assert_ne!(fs::metadata(&retained)?.ino(), fs::metadata(&leaf)?.ino());
    // Scope and journal directory still have the original identity, and
    // the replacement has byte-identical canonical content.
    assert!(recover_terminal(&f.cfg, &f.expected, &seal).is_err());
    assert!(prepare(&f.cfg, &f.expected).is_err());
    assert_eq!(fs::read(&leaf)?, before);
    assert!(retained.exists());
    Ok(())
}
