use super::*;
use serde_json::{Value, json};
use std::fs;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;

struct Fixture {
    _temp: crate::testutil::TempDir,
    root: PathBuf,
    key: Binding,
    context: Value,
    stamp: Value,
    control: Value,
}

fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}
fn identity_json(path: &Path) -> Value {
    let m = fs::symlink_metadata(path).unwrap();
    json!({"device":m.dev(),"inode":m.ino()})
}
fn pair(path: &Path) -> Value {
    let m = fs::symlink_metadata(path).unwrap();
    json!([m.dev(), m.ino()])
}
fn put(path: &Path, value: &Value) -> Vec<u8> {
    let bytes = serde_json::to_vec(value).unwrap();
    fs::write(path, &bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    bytes
}
fn file(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

impl Fixture {
    fn new() -> Self {
        let temp = crate::testutil::TempDir::new(&std::env::temp_dir(), "typed-vz-purge");
        let root = temp.join("micro");
        for name in [
            "",
            "smoke",
            "smoke/ctl",
            "locks",
            "receipts",
            "receipts/smoke",
            "terminals",
            "terminals/smoke",
            "vz-stop",
            "vz-stop/smoke",
        ] {
            private_dir(&root.join(name));
        }
        let lock = root.join("locks/smoke.lifecycle");
        put(&lock, &json!("lock"));
        let key = Binding::new(
            "smoke",
            &format!("p{}", "1".repeat(64)),
            &"2".repeat(32),
            &"3".repeat(32),
            &"4".repeat(32),
        )
        .unwrap();
        let context = json!({"root":identity_json(&root),"locks":identity_json(&root.join("locks")),
            "guard":identity_json(&lock),"receipts":identity_json(&root.join("receipts")),
            "machine":identity_json(&root.join("receipts/smoke"))});
        let control = json!({"instance":identity_json(&root.join("smoke")),"control":identity_json(&root.join("smoke/ctl"))});
        fs::remove_dir(root.join("smoke/ctl")).unwrap();
        let binding = json!({"name":key.name,"owner_run_id":key.owner_run_id,"generation":key.generation,"attempt_id":key.attempt_id,"disk_id":key.disk_id});
        let stamp =
            json!({"binding":binding,"state_root":context["root"],"directory":control["instance"]});
        let fixture = Self {
            _temp: temp,
            root,
            key,
            context,
            stamp,
            control,
        };
        fixture.stop_records();
        fixture
    }

    fn receipt(&self) -> PathBuf {
        self.root
            .join("receipts/smoke")
            .join(format!("{}.json", self.key.attempt_id))
    }
    fn terminal(&self) -> PathBuf {
        self.root
            .join("terminals/smoke")
            .join(format!("{}.json", self.key.attempt_id))
    }
    fn witness(&self, phase: &str) -> PathBuf {
        self.root
            .join("vz-stop/smoke")
            .join(format!("{}.{phase}.json", self.key.attempt_id))
    }
    fn journal(&self, phase: &str) -> PathBuf {
        self.root
            .join("receipts/smoke")
            .join(format!("purge.{}.{phase}.json", self.key.generation))
    }
    fn pointer(&self) -> PathBuf {
        self.root.join("receipts/smoke/resume.json")
    }

    fn stop_records(&self) {
        let key = &self.key;
        let claim = "5".repeat(32);
        put(&self.pointer(), &json!({"attempt_id":key.attempt_id}));
        let terminal = put(
            &self.terminal(),
            &json!({"schema":1,"name":key.name,"generation":key.generation,"attempt_id":key.attempt_id,
            "monotonic_ns":42,"stop_reason":"requested","spawn_claim_id":claim,"stop_control_claim_id":claim,
            "flush_outcome":"unknown","provider_state":"stopped"}),
        );
        let witness = |phase: &str| {
            json!({"schema":1,"phase":phase,"name":key.name,"generation":key.generation,"attempt_id":key.attempt_id,
            "owner_run_id":key.owner_run_id,"disk_id":key.disk_id,"spawn_claim_id":claim,"helper_pid":42,"helper_proc_start":7,
            "guest_shutdown_request_id":"6".repeat(32),"control_scope":self.control})
        };
        let intent = put(&self.witness("intent"), &witness("intent"));
        let flush = put(&self.witness("flush"), &witness("confirmed"));
        put(
            &self.receipt(),
            &json!({"schema":1,"name":key.name,"generation":key.generation,"attempt_id":key.attempt_id,
            "owner_run_id":key.owner_run_id,"disk_id":key.disk_id,"stopped_unix":8,"flush":"confirmed",
            "vz_retirement_proof":{"schema":1,"spawn_claim_id":claim,"helper_pid":42,"helper_proc_start":7,
                "terminal_sha256":wire::digest(&terminal),"stop_intent_sha256":wire::digest(&intent),"flush_witness_sha256":wire::digest(&flush)}}),
        );
        put(&self.root.join("smoke/instance.conf"), &json!("app marker"));
        put(&self.root.join("smoke/overlay.img"), &json!("overlay"));
        put(
            &self.root.join("smoke/disk.json"),
            &json!({"disk_id":key.disk_id,"image_digest":format!("sha256:{}","7".repeat(64))}),
        );
    }

    fn publish_journal(&self, phase: &str) -> Vec<u8> {
        put(
            &self.journal(phase),
            &json!({"schema":2,"phase":phase,"context":self.context,"stamp":self.stamp}),
        )
    }
    fn complete(&self) -> Vec<u8> {
        let prepared = self.publish_journal("prepared");
        let completed = self.publish_journal("completed");
        fs::remove_dir_all(self.root.join("smoke")).unwrap();
        let key = &self.key;
        serde_json::to_vec(&json!({"schema":"veltile.dev/vz-purge-completion/v1","name":key.name,"owner_run_id":key.owner_run_id,
            "generation":key.generation,"attempt_id":key.attempt_id,"disk_id":key.disk_id,
            "prepared_sha256":wire::digest(&prepared),"completed_sha256":wire::digest(&completed),
            "stop_receipt_sha256":wire::digest(&file(&self.receipt())),"terminal_sha256":wire::digest(&file(&self.terminal())),
            "stop_intent_sha256":wire::digest(&file(&self.witness("intent"))),"flush_witness_sha256":wire::digest(&file(&self.witness("flush")))})).unwrap()
    }

    fn pending(&self) {
        let record = |p: &Path| json!({"identity":pair(p),"bytes":file(p)});
        let leaves=["instance.conf","overlay.img","disk.json"].map(|name|{
            let path=self.root.join("smoke").join(name);
            let m=fs::metadata(&path).unwrap();
            json!({"name":name,"identity":identity_json(&path),"size":m.len(),"modified":[m.mtime(),m.mtime_nsec()]})
        });
        put(
            &self.root.join("locks/smoke.purge-pending"),
            &json!({"schema":2,"kind":"pending_purge","context":self.context,"stamp":self.stamp,
            "before":{"root":pair(&self.root),"receipts":pair(&self.root.join("receipts")),
            "scope":pair(&self.root.join("receipts/smoke")),"slot":pair(&self.root.join("smoke")),"reservation":null,
            "pointer":record(&self.pointer()),"stop":record(&self.receipt()),"disk":record(&self.root.join("smoke/disk.json"))},
            "leaves":leaves,"flushed":true}),
        );
        self.publish_journal("prepared");
    }
}

#[test]
fn exact_typed_completion_holds_lifecycle_until_registry_commit() {
    let f = Fixture::new();
    let prior = prepare(&f.root, &f.key).unwrap();
    let output = f.complete();
    let proof = verify(&f.root, &f.key, prior, &output).unwrap();
    proof.recheck().unwrap();
    let lock = fs::File::open(f.root.join("locks/smoke.lifecycle")).unwrap();
    // SAFETY: fixture-owned descriptor, nonblocking and no state mutation.
    assert_ne!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    drop(proof);
    // SAFETY: same fixture-owned descriptor, released by proof guard drop.
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
}

#[test]
fn generic_exit_zero_or_wrong_typed_hash_never_grants_completion() {
    let f = Fixture::new();
    assert!(verify(&f.root, &f.key, prepare(&f.root, &f.key).unwrap(), b"").is_err());
    let prior = prepare(&f.root, &f.key).unwrap();
    let output = f.complete();
    let mut forged: Value = serde_json::from_slice(&output).unwrap();
    forged["terminal_sha256"] = json!("9".repeat(64));
    assert!(
        verify(
            &f.root,
            &f.key,
            prior,
            &serde_json::to_vec(&forged).unwrap()
        )
        .is_err()
    );
    assert!(!f.root.join("smoke").exists());
    assert!(f.receipt().exists());
}

#[test]
fn old_receipt_without_control_witness_cannot_authorize_purge() {
    let f = Fixture::new();
    let mut receipt: Value = serde_json::from_slice(&file(&f.receipt())).unwrap();
    receipt["vz_retirement_proof"]
        .as_object_mut()
        .unwrap()
        .remove("flush_witness_sha256");
    put(&f.receipt(), &receipt);
    assert!(prepare(&f.root, &f.key).is_err());
    assert!(f.root.join("smoke").exists());
}

#[test]
fn partial_owned_pending_can_retry_without_app_marker_but_foreign_fence_refuses() {
    let f = Fixture::new();
    assert!(!recovery(&f.root, &f.key).unwrap());
    f.pending();
    fs::remove_file(f.root.join("smoke/instance.conf")).unwrap();
    assert!(recovery(&f.root, &f.key).unwrap());
    let pending = f.root.join("locks/smoke.purge-pending");
    let mut bad: Value = serde_json::from_slice(&file(&pending)).unwrap();
    bad["stamp"]["binding"]["disk_id"] = json!("9".repeat(32));
    put(&pending, &bad);
    assert!(recovery(&f.root, &f.key).is_err());
    assert!(f.root.join("smoke/overlay.img").exists());
}

#[test]
fn same_byte_replacement_or_symlink_refuses_held_source() {
    let f = Fixture::new();
    let prior = prepare(&f.root, &f.key).unwrap();
    let receipt = f.receipt();
    let data = file(&receipt);
    let temp = receipt.with_extension("replaced");
    fs::write(&temp, data).unwrap();
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&temp, &receipt).unwrap();
    let output = f.complete();
    assert!(verify(&f.root, &f.key, prior, &output).is_err());
    fs::remove_file(&receipt).unwrap();
    std::os::unix::fs::symlink(f.terminal(), receipt).unwrap();
    assert!(prepare(&f.root, &f.key).is_err());
}

#[test]
fn durable_completion_replay_rechecks_absence_and_exact_journal() {
    let f = Fixture::new();
    let output = f.complete();
    assert!(recovery(&f.root, &f.key).unwrap());
    let proof = verify(&f.root, &f.key, prepare(&f.root, &f.key).unwrap(), &output).unwrap();
    private_dir(&f.root.join("smoke"));
    assert!(proof.recheck().is_err());
}

/// Seed the modern, stopped D4 proof in a private dashboard fixture only.
/// The actual app marker and disk remain the test's original payload.
#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)] // test fixture mirrors the exact five-field binding plus root
pub(crate) fn seed_preview_stop(
    root: &Path,
    name: &str,
    owner: &str,
    generation: &str,
    attempt: &str,
    disk: &str,
) {
    let slot = root.join(name);
    let receipts = root.join("receipts").join(name);
    let terminals = root.join("terminals").join(name);
    let witnesses = root.join("vz-stop").join(name);
    for dir in [
        root.to_owned(),
        slot.clone(),
        root.join("locks"),
        root.join("receipts"),
        receipts.clone(),
        root.join("terminals"),
        terminals.clone(),
        root.join("vz-stop"),
        witnesses.clone(),
        slot.join("ctl"),
    ] {
        private_dir(&dir);
    }
    let ctl = slot.join("ctl");
    let control = json!({"instance":identity_json(&slot),"control":identity_json(&ctl)});
    fs::remove_dir(ctl).unwrap();
    put(
        &root.join("locks").join(format!("{name}.lifecycle")),
        &json!("lock"),
    );
    put(
        &receipts.join("resume.json"),
        &json!({"attempt_id":attempt}),
    );
    let claim = "5".repeat(32);
    let terminal = put(
        &terminals.join(format!("{attempt}.json")),
        &json!({"schema":1,"name":name,
        "generation":generation,"attempt_id":attempt,"monotonic_ns":42,"stop_reason":"requested",
        "spawn_claim_id":claim,"stop_control_claim_id":claim,"flush_outcome":"unknown","provider_state":"stopped"}),
    );
    let witness = |phase: &str| {
        json!({"schema":1,"phase":phase,"name":name,"generation":generation,"attempt_id":attempt,
        "owner_run_id":owner,"disk_id":disk,"spawn_claim_id":claim,"helper_pid":42,"helper_proc_start":7,
        "guest_shutdown_request_id":"6".repeat(32),"control_scope":control})
    };
    let intent = put(
        &witnesses.join(format!("{attempt}.intent.json")),
        &witness("intent"),
    );
    let flush = put(
        &witnesses.join(format!("{attempt}.flush.json")),
        &witness("confirmed"),
    );
    put(
        &receipts.join(format!("{attempt}.json")),
        &json!({"schema":1,"name":name,"generation":generation,
        "attempt_id":attempt,"owner_run_id":owner,"disk_id":disk,"stopped_unix":8,"flush":"confirmed",
        "vz_retirement_proof":{"schema":1,"spawn_claim_id":claim,"helper_pid":42,"helper_proc_start":7,
        "terminal_sha256":wire::digest(&terminal),"stop_intent_sha256":wire::digest(&intent),
        "flush_witness_sha256":wire::digest(&flush)}}),
    );
}
