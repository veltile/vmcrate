//! Real CLI entry with immutable synthetic engine records; never a provider.
#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::fs;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

const NAME: &str = "dev";
const GEN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ATTEMPT: &str = "cccccccccccccccccccccccccccccccc";
const DISK: &str = ATTEMPT;
const NONCE: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const SCHEMA: &str = "veltile.dev/firecracker-purge-completion/v2";

fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}
fn write(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn jsonfile(path: &Path, value: &Value) -> Vec<u8> {
    let raw = serde_json::to_vec(value).unwrap();
    write(path, &raw);
    raw
}
fn identity(path: &Path) -> Value {
    let file = fs::File::open(path).unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: live test fd and writable statx buffer.
    assert_eq!(
        unsafe {
            libc::statx(
                file.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                libc::STATX_BASIC_STATS | libc::STATX_BTIME | libc::STATX_MNT_ID,
                stat.as_mut_ptr(),
            )
        },
        0
    );
    // SAFETY: preceding statx succeeded.
    let stat = unsafe { stat.assume_init() };
    json!({"device":libc::makedev(stat.stx_dev_major,stat.stx_dev_minor),"inode":stat.stx_ino,"mount":stat.stx_mnt_id,"birth_seconds":stat.stx_btime.tv_sec,"birth_nanos":stat.stx_btime.tv_nsec})
}

fn write_shim(shim: &Path) {
    write(shim,br#"#!/bin/sh
base="$(dirname "$0")"
case "$1" in
capabilities)
printf '%s\n' "$MODE" >> "$base/capability-queries"
case "$MODE" in
caps-false)
  # Older engine: no versioned implementation bit, even if it advertises host-ready.
  printf '%s\n' '{"schema_version":1,"managed_firecracker_lifecycle_v2":true,"delegated_spawn":true,"project_flush":true,"helpers":{"process_identity":true,"disk_id":true,"intent":true}}' ;;
impl-false)
  printf '%s\n' '{"schema_version":1,"managed_firecracker_lifecycle_implementation_v2":false,"managed_firecracker_lifecycle_v2":true,"delegated_spawn":true,"project_flush":true,"helpers":{"process_identity":true,"disk_id":true,"intent":true}}' ;;
host-unavailable)
  printf '%s\n' '{"schema_version":1,"managed_firecracker_lifecycle_implementation_v2":true,"managed_firecracker_lifecycle_v2":false,"delegated_spawn":false,"project_flush":false,"helpers":{"process_identity":false,"disk_id":false,"intent":false}}' ;;
*)
  printf '%s\n' '{"schema_version":1,"managed_firecracker_lifecycle_implementation_v2":true,"managed_firecracker_lifecycle_v2":true,"delegated_spawn":true,"project_flush":true,"helpers":{"process_identity":true,"disk_id":true,"intent":true}}' ;;
esac
;;
status)
if [ -f "$base/status" ]; then cat "$base/status"; printf '\n'; else exit 9; fi
;;
stop)
printf '%s\n' "$*" >> "$base/stops"
cp "$base/stopped" "$base/status"
case "$MODE" in
  stop-empty) exit 0 ;;
  stop-wrong) printf '{}\n'; exit 0 ;;
  stop-corrupt)
    printf '{}' > "$VMICRO_STATE_DIR/locks/dev.cccccccccccccccccccccccccccccccc.firecracker-child-wait.json";;
esac
cat "$VMICRO_STATE_DIR/locks/dev.cccccccccccccccccccccccccccccccc.firecracker-qualified-terminal.json"
printf '\n'
;;
spawn)
printf '%s\n' "$*" >> "$base/spawns"
exit 9
;;
purge)
printf '%s\n' "$*" >> "$base/purges"
[ "$MODE" = empty ] && exit 0
target="$VMICRO_STATE_DIR/locks/dev.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.firecracker-purge"
if [ ! -e "$target" ]; then mv "$base/pending" "$target" || exit 9; fi
if [ "$MODE" = wrong ]; then printf '{}\n'; else cat "$base/reply"; printf '\n'; fi
;;
*) exit 9 ;;
esac
"#);
    fs::set_permissions(shim, fs::Permissions::from_mode(0o700)).unwrap();
}

fn init_dirs(root: &Path, scope: &Path) {
    for path in [
        root.join("state"),
        root.join("state/p"),
        scope.to_path_buf(),
        scope.join("micro"),
        scope.join("micro/locks"),
        scope.join("micro-meta"),
        scope.join("micro-meta/dev"),
        root.join("home"),
    ] {
        private_dir(&path);
    }
}
struct Fixture {
    root: PathBuf,
    scope: PathBuf,
    owner: String,
    manifest: PathBuf,
    marker: PathBuf,
    archive: PathBuf,
    shim: PathBuf,
    registry: Vec<u8>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "typed-purge-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        private_dir(&root);
        let manifest = root.join("veltile.yaml");
        let image = root.join("image");
        private_dir(&image);
        write(&image.join("vmlinux"), b"kernel");
        write(&image.join("rootfs.ext4"), b"image");
        let digest = format!("sha256:{}", "a".repeat(64));
        write(&manifest,format!("apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: dev\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n").as_bytes());
        let owner = format!(
            "p{}",
            hash(
                manifest
                    .canonicalize()
                    .unwrap()
                    .as_os_str()
                    .as_encoded_bytes()
            )
        );
        let scope = root.join("state/p").join(&owner[..25]);
        init_dirs(&root, &scope);
        let registry = jsonfile(
            &scope.join("project.json"),
            &json!({"owner":owner,"machines":{"dev":{
                "desired":{"image":image,"digest":digest,"cpu":1,"memory":512,"exec":true,"network":false,"backend":"micro"},
                "generation":GEN,"attempt_id":ATTEMPT,"disk_id":DISK,"phase":"stopped","operation":"create"
            }}}),
        );
        let marker = scope.join("micro-meta/dev/instance.conf");
        let delegation = json!({"owner_run_id":owner,"generation":GEN,"cmd":[]});
        // Canonical BTreeMap key order, matching conf_text.
        write(&marker,format!("ATTEMPT_ID={ATTEMPT}\nDELEGATION={delegation}\nEXPECTED_DISK_ID={DISK}\nIMAGE_DIGEST={digest}\nOWNER_RUN_ID={owner}\n").as_bytes());
        let archive = scope
            .join("micro-meta-retired")
            .join(format!("{NAME}.{GEN}.{ATTEMPT}"));
        let shim = root.join("vmicro");
        write_shim(&shim);
        let f = Self {
            root,
            scope,
            owner,
            manifest,
            marker,
            archive,
            shim,
            registry,
        };
        let (terminal, seals) = f.terminal();
        f.completion(&terminal, &seals);
        f
    }
    fn common(&self) -> Value {
        json!({"name":NAME,"owner":self.owner,"generation":GEN,"attempt":ATTEMPT,"disk":DISK})
    }
    fn lock(&self, suffix: &str) -> PathBuf {
        self.scope
            .join("micro/locks")
            .join(format!("{NAME}.{ATTEMPT}.{suffix}"))
    }
    fn record(&self, suffix: &str, value: &Value) -> Vec<u8> {
        jsonfile(&self.lock(suffix), value)
    }
    fn terminal(&self) -> (String, Vec<Value>) {
        let binding = merge(
            self.common(),
            json!({"image_digest":format!("sha256:{}","a".repeat(64)),"spec_sha256":"1".repeat(64)}),
        );
        let boot = "12345678-1234-1234-1234-123456789abc";
        let launch=self.record("firecracker-intent.json",&json!({"schema":"veltile.dev/firecracker-launch-intent/v1","binding":binding,"boot":boot,"cid":4,"ordinal":0,"shutdown_nonce":NONCE,"previous":null}));
        let provider = json!({"pid":123,"birth":456,"pidfs_device":7,"pidfs_inode":8});
        let commit=self.record("firecracker-commit.json",&json!({"schema":"veltile.dev/firecracker-launch-commit/v1","binding":binding,"boot":boot,"cid":4,"provider":provider,"intent_sha256":hash(&launch),"marker_sha256":"2".repeat(64),"manifest_sha256":"3".repeat(64),"backing":{},"jail":{}}));
        let shared = merge(
            self.common(),
            json!({"provider":provider,"launch_commit_sha256":hash(&commit)}),
        );
        let request = [9_u8; 16];
        let intent=self.record("firecracker-stop-intent.json",&merge(shared.clone(),json!({"schema":"veltile.dev/firecracker-stop-intent/v2","flush":"requested","request_id":request,"guest_budget_ms":8000})));
        let mut ack = vec![b'Q', 1];
        ack.extend([0xcc; 16]);
        ack.extend([0xee; 16]);
        ack.extend(request);
        let stopped = merge(
            shared.clone(),
            json!({"flush":"confirmed","request_id":request,"guest_budget_ms":8000,"stop_intent_sha256":hash(&intent),"guest_ack_sha256":hash(&ack)}),
        );
        self.record("firecracker-terminal.json",&merge(stopped.clone(),json!({"schema":"veltile.dev/firecracker-terminal/v2","evidence":"guest-quiesce-sync-ack-plus-held-pidfd-exit"})));
        let wait=self.record("firecracker-child-wait.json",&merge(shared,json!({"schema":"veltile.dev/firecracker-child-wait/v1","boot":boot,"wait":{"kind":"exited","status":0}})));
        let terminal=self.record("firecracker-qualified-terminal.json",&merge(stopped,json!({"schema":"veltile.dev/firecracker-terminal/v3","child_wait_sha256":hash(&wait),"evidence":"guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero"})));
        let seals=["firecracker-intent.json","firecracker-commit.json","firecracker-stop-intent.json","firecracker-terminal.json","firecracker-child-wait.json","firecracker-qualified-terminal.json"].into_iter().map(|suffix| {
            let path=self.lock(suffix);let m=fs::metadata(&path).unwrap();
            json!({"leaf":path.file_name().unwrap().to_str().unwrap(),"identity":[m.dev(),m.ino()],"sha256":hash(&fs::read(path).unwrap())})
        }).collect();
        (hash(&terminal), seals)
    }
    fn completion(&self, terminal: &str, seals: &[Value]) {
        let pending = self.root.join("pending");
        private_dir(&pending);
        let ledger = pending.join("ledger");
        private_dir(&ledger);
        let escrow = pending.join("escrow");
        private_dir(&escrow);
        let mut roots = Vec::new();
        let mut ids = Vec::new();
        for (index, origin) in ["jail", "slot", "workspace"].iter().enumerate() {
            let object =
                json!({"device":1,"inode":index+20,"mount":2,"birth_seconds":1,"birth_nanos":1});
            roots.push(json!({"origin":origin,"leaf":format!("object{index}"),"nodes":[{"relative":[],"properties":{"identity":object,"mode":448,"user":1000,"group":1000},"rdev":0,"links":"directory","sha256":null}]}));
            ids.push(object);
        }
        let raw = jsonfile(
            &pending.join("plan.json"),
            &json!({"authority_sha256":"4".repeat(64),"roots":roots}),
        );
        let plan_sha = hash(&raw);
        let mut expected = Vec::new();
        for id in &ids {
            expected.push((id, "stage_intent"));
            expected.push((id, "stage_done"));
        }
        for id in &ids {
            expected.push((id, "delete_intent"));
            expected.push((id, "delete_done"));
        }
        let mut tip = "0".repeat(64);
        for (index, (id, phase)) in expected.into_iter().enumerate() {
            let i = index + 1;
            tip = hash(&jsonfile(
                &ledger.join(format!("{i:05}.json")),
                &json!({"plan_sha256":plan_sha,"sequence":i,"previous_sha256":tip,"object":id,"phase":phase}),
            ));
        }
        let value = json!({"schema":SCHEMA,"name":NAME,"generation":GEN,"attempt_id":ATTEMPT,"owner_run_id":self.owner,"disk_id":DISK,"terminal_sha256":terminal,"plan_sha256":plan_sha,"ledger_tip_sha256":tip});
        let complete = jsonfile(&pending.join("completion.json"), &value);
        jsonfile(
            &pending.join("binding.json"),
            &json!({"name":NAME,"generation":GEN,"attempt_id":ATTEMPT,"owner_run_id":self.owner,"disk_id":DISK,"terminal_sha256":terminal,"plan_sha256":plan_sha,"proof":seals,"parents":[null,null,null],"directory":identity(&pending)}),
        );
        jsonfile(
            &pending.join("scope.json"),
            &json!({"plan_sha256":plan_sha,"sources":[identity(&pending),identity(&pending),identity(&pending)],"escrow":identity(&escrow),"ledger":identity(&ledger)}),
        );
        jsonfile(
            &self.root.join("reply"),
            &merge(value, json!({"completion_sha256":hash(&complete)})),
        );
    }
    fn run(&self, mode: &str, confirm: bool) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vmcrate"));
        command.args(["project", "destroy", "-f", self.manifest.to_str().unwrap()]);
        if confirm {
            command.arg("--confirm");
        }
        command
            .env("HOME", self.root.join("home"))
            .env("VMCRATE_STATE_DIR", self.root.join("state"))
            .env("VMCRATE_MICRO_BIN", &self.shim)
            .env("VMCRATE_MICRO_SHA256", hash(&fs::read(&self.shim).unwrap()))
            .env("MODE", mode);
        Self::adjust_pin(&mut command, mode);
        command.output().unwrap()
    }
    fn adjust_pin(command: &mut Command, mode: &str) {
        match mode {
            "missing-pin" => {
                command.env_remove("VMCRATE_MICRO_SHA256");
            }
            "wrong-pin" => {
                command.env("VMCRATE_MICRO_SHA256", "0".repeat(64));
            }
            _ => {}
        }
    }
    fn prepare_stop(&self) {
        let mut state = self.state();
        state["machines"]["dev"]["phase"] = json!("ready");
        jsonfile(&self.scope.join("project.json"), &state);
        let common = json!({
            "schema_version":2,"name":NAME,"pid":123,"image":"test",
            "generation":GEN,"attempt_id":ATTEMPT,"owner_run_id":self.owner,"disk_id":DISK,
            "agent":{"peer":"v2","exec2":true,"flush":true}
        });
        jsonfile(
            &self.root.join("status"),
            &merge(common.clone(), json!({"state":"running"})),
        );
        jsonfile(
            &self.root.join("stopped"),
            &merge(common, json!({"state":"stopped"})),
        );
    }
    fn run_stop(&self, mode: &str, force: bool) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vmcrate"));
        command.args(["project", "stop", "-f", self.manifest.to_str().unwrap()]);
        if force {
            command.arg("--force");
        }
        command
            .env("HOME", self.root.join("home"))
            .env("VMCRATE_STATE_DIR", self.root.join("state"))
            .env("VMCRATE_MICRO_BIN", &self.shim)
            .env("VMCRATE_MICRO_SHA256", hash(&fs::read(&self.shim).unwrap()))
            .env("MODE", mode);
        Self::adjust_pin(&mut command, mode);
        command.output().unwrap()
    }
    fn run_apply(&self, mode: &str) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_vmcrate"));
        command
            .args(["project", "apply", "-f", self.manifest.to_str().unwrap()])
            .env("HOME", self.root.join("home"))
            .env("VMCRATE_STATE_DIR", self.root.join("state"))
            .env("VMCRATE_MICRO_BIN", &self.shim)
            .env("VMCRATE_MICRO_SHA256", hash(&fs::read(&self.shim).unwrap()))
            .env("MODE", mode);
        Self::adjust_pin(&mut command, mode);
        command.output().unwrap()
    }
    fn state(&self) -> Value {
        serde_json::from_slice(&fs::read(self.scope.join("project.json")).unwrap()).unwrap()
    }
}
fn merge(mut x: Value, y: Value) -> Value {
    if let Value::Object(fields) = y {
        x.as_object_mut().unwrap().extend(fields);
    }
    x
}

fn ok(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn cli_exact_retirement_archives_marker_and_replays_after_registry_save_loss() {
    let f = Fixture::new();
    let marker = fs::read(&f.marker).unwrap();
    let ino = fs::metadata(&f.marker).unwrap().ino();
    ok(&f.run("success", false));
    assert!(!f.root.join("purges").exists());
    ok(&f.run("success", true));
    assert!(!f.marker.exists());
    assert_eq!(
        fs::metadata(f.archive.join("instance.conf")).unwrap().ino(),
        ino
    );
    assert_eq!(fs::read(f.archive.join("instance.conf")).unwrap(), marker);
    assert_eq!(f.state()["machines"], json!({}));
    let mut restore: Value = serde_json::from_slice(&f.registry).unwrap();
    restore["machines"]["dev"]["phase"] = json!("destroying");
    jsonfile(&f.scope.join("project.json"), &restore);
    ok(&f.run("success", true));
    assert_eq!(f.state()["machines"], json!({}));
    assert!(f.archive.join("retirement.json").exists());
}

#[test]
fn cli_exit_zero_and_mismatched_receipt_never_archive_and_exact_retry_recovers() {
    let f = Fixture::new();
    let before = fs::read(&f.marker).unwrap();
    for mode in ["empty", "wrong"] {
        let out = f.run(mode, true);
        assert!(!out.status.success(), "bare/foreign response accepted");
        assert_eq!(f.state()["machines"]["dev"]["phase"], "destroying");
        assert_eq!(fs::read(&f.marker).unwrap(), before);
        assert!(!f.archive.exists());
    }
    ok(&f.run("success", true));
    assert!(f.archive.join("instance.conf").is_file());
}

#[test]
fn cli_unqualified_engine_and_bad_wait_refuse_before_purge_or_state_change() {
    let f = Fixture::new();
    assert!(!f.run("caps-false", true).status.success());
    assert!(!f.run("impl-false", true).status.success());
    let queries = fs::read(f.root.join("capability-queries")).unwrap();
    for mode in ["missing-pin", "wrong-pin"] {
        assert!(!f.run(mode, true).status.success(), "{mode}");
    }
    assert_eq!(
        fs::read(f.root.join("capability-queries")).unwrap(),
        queries
    );
    write(&f.lock("firecracker-child-wait.json"), b"{}");
    assert!(!f.run("success", true).status.success());
    assert!(!f.root.join("purges").exists());
    assert_eq!(fs::read(f.scope.join("project.json")).unwrap(), f.registry);
    assert!(f.marker.exists());
}

#[test]
fn cli_wrong_ledger_checkpoint_preserves_active_metadata() {
    let f = Fixture::new();
    write(&f.root.join("pending/ledger/00001.json"), b"{}");
    let before = fs::read(&f.marker).unwrap();
    assert!(!f.run("success", true).status.success());
    assert_eq!(f.state()["machines"]["dev"]["phase"], "destroying");
    assert_eq!(fs::read(&f.marker).unwrap(), before);
    assert!(!f.archive.exists());
}

#[test]
fn cli_recovery_refuses_replaced_archive_even_when_marker_bytes_match() {
    let f = Fixture::new();
    ok(&f.run("success", true));
    let mut registry: Value = serde_json::from_slice(&f.registry).unwrap();
    registry["machines"]["dev"]["phase"] = json!("destroying");
    jsonfile(&f.scope.join("project.json"), &registry);
    let marker = f.archive.join("instance.conf");
    let original = fs::read(&marker).unwrap();
    let replacement = f.root.join("replacement-marker");
    write(&replacement, &original);
    fs::rename(replacement, &marker).unwrap();
    let calls = fs::read(f.root.join("purges")).unwrap();
    let refusal = f.run("success", true);
    assert!(!refusal.status.success());
    assert_eq!(fs::read(f.root.join("purges")).unwrap(), calls);
    assert_eq!(f.state()["machines"]["dev"]["phase"], "destroying");
}

#[test]
fn cli_stop_requires_exact_terminal_and_retains_attempt_for_repeat() {
    let f = Fixture::new();
    f.prepare_stop();
    let marker = fs::read(&f.marker).unwrap();
    ok(&f.run_stop("success", false));
    assert_eq!(f.state()["machines"]["dev"]["phase"], "stopped");
    assert_eq!(fs::read(&f.marker).unwrap(), marker);
    let calls = fs::read_to_string(f.root.join("stops")).unwrap();
    assert_eq!(calls.lines().count(), 1);
    assert!(calls.contains("--flush-guest"));
    ok(&f.run_stop("success", false));
    assert_eq!(fs::read_to_string(f.root.join("stops")).unwrap(), calls);
    assert_eq!(fs::read(&f.marker).unwrap(), marker);
}

#[test]
fn cli_stop_exit_zero_without_exact_receipt_never_records_stopped() {
    for mode in ["stop-empty", "stop-wrong", "stop-corrupt"] {
        let f = Fixture::new();
        f.prepare_stop();
        let marker = fs::read(&f.marker).unwrap();
        assert!(!f.run_stop(mode, false).status.success(), "{mode}");
        assert_eq!(f.state()["machines"]["dev"]["phase"], "stopping");
        assert_eq!(fs::read(&f.marker).unwrap(), marker);
        assert!(!f.archive.exists());
    }
}

#[test]
fn cli_stop_unqualified_forced_or_wrong_disk_refused_before_effect() {
    let f = Fixture::new();
    f.prepare_stop();
    let before = fs::read(f.scope.join("project.json")).unwrap();
    assert!(!f.run_stop("caps-false", false).status.success());
    assert!(!f.run_stop("impl-false", false).status.success());
    let queries = fs::read(f.root.join("capability-queries")).unwrap();
    for mode in ["missing-pin", "wrong-pin"] {
        assert!(!f.run_stop(mode, false).status.success(), "{mode}");
    }
    assert_eq!(
        fs::read(f.root.join("capability-queries")).unwrap(),
        queries
    );
    assert!(!f.run_stop("success", true).status.success());
    let mut status: Value =
        serde_json::from_slice(&fs::read(f.root.join("status")).unwrap()).unwrap();
    status["disk_id"] = json!("1".repeat(32));
    jsonfile(&f.root.join("status"), &status);
    assert!(!f.run_stop("success", false).status.success());
    assert!(!f.root.join("stops").exists());
    assert_eq!(fs::read(f.scope.join("project.json")).unwrap(), before);
}

#[test]
fn cli_stop_replays_after_app_save_loss_and_records_missing_create_disk() {
    let f = Fixture::new();
    f.prepare_stop();
    let mut state = f.state();
    state["machines"]["dev"]["phase"] = json!("starting");
    state["machines"]["dev"]["disk_id"] = Value::Null;
    jsonfile(&f.scope.join("project.json"), &state);
    ok(&f.run_stop("success", false));
    assert_eq!(f.state()["machines"]["dev"]["disk_id"], DISK);
    assert_eq!(f.state()["machines"]["dev"]["phase"], "stopped");
    state["machines"]["dev"]["phase"] = json!("stopping");
    jsonfile(&f.scope.join("project.json"), &state);
    ok(&f.run_stop("success", false));
    assert_eq!(f.state()["machines"]["dev"]["phase"], "stopped");
    assert_eq!(f.state()["machines"]["dev"]["disk_id"], DISK);
    assert_eq!(
        fs::read_to_string(f.root.join("stops"))
            .unwrap()
            .lines()
            .count(),
        2
    );
}

#[test]
fn cli_stop_missing_or_unverified_retained_terminal_never_changes_phase() {
    let f = Fixture::new();
    f.prepare_stop();
    ok(&f.run_stop("success", false));
    let calls = fs::read(f.root.join("stops")).unwrap();
    let state = fs::read(f.scope.join("project.json")).unwrap();
    let raw: Value = serde_json::from_slice(&fs::read(f.root.join("status")).unwrap()).unwrap();
    // Neither a stopped-looking status with a foreign disk nor an absent
    // terminal is sufficient for the idempotent app transition.
    jsonfile(
        &f.root.join("status"),
        &merge(raw.clone(), json!({"disk_id":"1".repeat(32)})),
    );
    assert!(!f.run_stop("success", false).status.success());
    jsonfile(&f.root.join("status"), &raw);
    fs::remove_file(f.lock("firecracker-qualified-terminal.json")).unwrap();
    assert!(!f.run_stop("success", false).status.success());
    assert_eq!(fs::read(f.root.join("stops")).unwrap(), calls);
    assert_eq!(fs::read(f.scope.join("project.json")).unwrap(), state);
}

#[test]
fn cli_host_unavailable_does_not_block_exact_stop_preview_or_purge() {
    let f = Fixture::new();
    f.prepare_stop();
    let marker = fs::read(&f.marker).unwrap();
    ok(&f.run_stop("host-unavailable", false));
    assert_eq!(f.state()["machines"]["dev"]["phase"], "stopped");
    assert_eq!(fs::read(&f.marker).unwrap(), marker);
    let stop_calls = fs::read(f.root.join("stops")).unwrap();
    ok(&f.run_stop("host-unavailable", false));
    assert_eq!(fs::read(f.root.join("stops")).unwrap(), stop_calls);
    ok(&f.run("host-unavailable", false));
    assert!(!f.root.join("purges").exists());
    ok(&f.run("host-unavailable", true));
    assert_eq!(f.state()["machines"], json!({}));
    assert_eq!(fs::read(f.archive.join("instance.conf")).unwrap(), marker);
}

fn assert_apply_growth_refusal(out: &Output) {
    let error = String::from_utf8_lossy(&out.stderr);
    // The product's x86-64 Linux profile remains unsupported and therefore
    // refuses before the growth gate. The capability-gate unit fixture
    // exercises the same actual predicate independently of architecture.
    #[cfg(target_arch = "aarch64")]
    assert!(error.contains("Linux project growth is on HOLD"), "{error}");
    #[cfg(not(target_arch = "aarch64"))]
    assert!(error.contains("x86-64"), "{error}");
}

#[test]
fn cli_host_unavailable_never_dispatches_create_or_resume() {
    let f = Fixture::new();
    let original = fs::read(f.scope.join("project.json")).unwrap();
    for mode in ["missing-pin", "wrong-pin"] {
        let out = f.run_apply(mode);
        assert!(!out.status.success(), "{mode}");
        assert!(
            !f.root.join("capability-queries").exists(),
            "unpinned candidate executed"
        );
    }
    let out = f.run_apply("host-unavailable");
    assert!(!out.status.success());
    assert_apply_growth_refusal(&out);
    assert_eq!(fs::read(f.scope.join("project.json")).unwrap(), original);
    assert!(!f.root.join("spawns").exists());
    let empty = jsonfile(
        &f.scope.join("project.json"),
        &json!({"owner":f.owner,"machines":{}}),
    );
    let out = f.run_apply("host-unavailable");
    assert!(!out.status.success());
    assert_apply_growth_refusal(&out);
    assert_eq!(fs::read(f.scope.join("project.json")).unwrap(), empty);
    assert!(!f.root.join("spawns").exists());
}
