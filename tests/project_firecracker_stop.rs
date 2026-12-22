//! Managed Linux lifecycle integration against a disposable process shim.
//! No KVM device, Firecracker process, or real VM is invoked.

#![cfg(target_os = "linux")]

mod common;

use common::{Env, assert_fail, assert_success, canonical_bundle_digest, setup};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

const GENERATION: &str = "11111111111111111111111111111111";
const ATTEMPT: &str = "22222222222222222222222222222222";
const DISK: &str = "33333333333333333333333333333333";

// Mimic the permissions of a real project store, independent of the runner's umask.
fn private_dir(path: &Path) {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
}

fn private_file(path: &Path, content: String) {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(content.as_bytes())
        .unwrap();
}

struct Fixture {
    env: Env,
    file: PathBuf,
    shim: PathBuf,
    state: PathBuf,
    owner: String,
    digest: String,
    image: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let env = setup("lgs");
        let image = env.tmp.join("image");
        fs::create_dir(&image).unwrap();
        fs::write(image.join("vmlinux"), b"kernel").unwrap();
        fs::write(image.join("rootfs.ext4"), b"disk").unwrap();
        let digest = canonical_bundle_digest(&image);
        let file = env.tmp.join("veltile.yaml");
        fs::write(&file, format!(
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: worker\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"
        )).unwrap();
        let owner = format!(
            "p{:x}",
            Sha256::digest(file.canonicalize().unwrap().as_os_str().as_encoded_bytes())
        );
        let shim = env.tmp.join("managed-micro-shim");
        let configured = fs::read_to_string(&env.micro_shim)
            .unwrap()
            .replace(r#""project_flush":%s,"#, r#""project_flush":%s,"project_guest_shutdown":true,"#)
            .replace(
                "print(json.dumps(record))'",
                "record[\"disk_id\"]=spec.get(\"disk_id\"); record[\"agent\"][\"shutdown\"]=True; print(json.dumps(record))'",
            );
        fs::write(&shim, configured).unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
        let state = env.state_dir().join("p").join(&owner[..25]);
        Self {
            env,
            file,
            shim,
            state,
            owner,
            digest,
            image,
        }
    }

    fn cli(&self, action: &str, args: &[&str], pin: &str) -> std::process::Output {
        self.env.run(
            &[
                &["project", action, "-f", self.file.to_str().unwrap()],
                args,
            ]
            .concat(),
            &[
                ("VMCRATE_MICRO_BIN", self.shim.to_str().unwrap()),
                ("VMCRATE_FIRECRACKER_GUEST_DIGESTS", pin),
                ("FAKE_MICRO_STOP_EXIT", "1"),
            ],
        )
    }

    fn write_state(&self, phase: &str) {
        private_dir(&self.state.join("micro/worker"));
        private_file(
            &self.state.join("micro/worker/instance.conf"),
            format!(
                "BACKEND=micro\nOWNER_RUN_ID={}\nIMAGE_DIGEST={}\n",
                self.owner, self.digest
            ),
        );
        private_file(
            &self.state.join("project.json"),
            json!({
                "owner":self.owner, "machines":{"worker":{
                    "desired":{"image":self.image.canonicalize().unwrap(),"digest":self.digest,
                        "cpu":1,"memory":512,"exec":false,"network":false,"backend":"micro"},
                    "generation":GENERATION,"attempt_id":ATTEMPT,"disk_id":DISK,"phase":phase
                }}
            })
            .to_string(),
        );
    }

    fn phase(&self) -> Value {
        let value: Value =
            serde_json::from_slice(&fs::read(self.state.join("project.json")).unwrap()).unwrap();
        value["machines"]["worker"]["phase"].clone()
    }

    fn receipt(&self, mode: &str) {
        let dir = self.state.join("micro/receipts/worker");
        private_dir(&dir);
        private_file(
            &dir.join(format!("{ATTEMPT}.json")),
            json!({
                "name":"worker","owner_run_id":self.owner,"generation":GENERATION,"attempt_id":ATTEMPT,
                "disk_id":DISK,"flush":"confirmed","stopped_unix":1,"schema":1,"firecracker_stop_mode":mode
            }).to_string(),
        );
        private_file(
            &dir.join("resume.json"),
            json!({"attempt_id":ATTEMPT}).to_string(),
        );
    }

    fn running(&self) {
        let fake = self.env.tmp.join("fake");
        fs::write(fake.join("state.worker"), "running").unwrap();
        fs::write(
            fake.join("binding.worker.json"),
            json!({"generation":GENERATION,"attempt_id":ATTEMPT,"owner_run_id":self.owner,"disk_id":DISK}).to_string(),
        ).unwrap();
    }

    fn effects(&self) -> Vec<String> {
        self.env
            .micro_calls_log()
            .lines()
            .filter(|line| {
                line.starts_with("stop ") || line.starts_with("purge ") || *line == "spawn"
            })
            .map(str::to_owned)
            .collect()
    }
}

#[cfg(target_arch = "aarch64")]
#[test]
fn no_effect_for_missing_mismatched_or_replaced_image_pin() {
    let f = Fixture::new();
    for pin in [
        "",
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        let out = f.cli("apply", &[], pin);
        assert_fail(&out, "unknown image compatibility before start");
        assert!(String::from_utf8_lossy(&out.stderr).contains("VMCRATE_FIRECRACKER_GUEST_DIGESTS"));
    }
    fs::write(f.image.join("rootfs.ext4"), b"changed after pinning").unwrap();
    let out = f.cli("apply", &[], &f.digest);
    assert_fail(&out, "approved digest is independently verified");
    assert!(String::from_utf8_lossy(&out.stderr).contains("image digest mismatch"));
    assert!(f.effects().is_empty());
    assert!(!f.state.join("project.json").exists());
}

#[test]
fn insecure_project_root_is_rejected_before_dispatch() {
    let f = Fixture::new();
    f.write_state("ready");
    f.running();
    fs::set_permissions(&f.state, fs::Permissions::from_mode(0o755)).unwrap();

    let out = f.cli("stop", &[], &f.digest);
    assert_fail(
        &out,
        "an insecure state directory cannot authorize shutdown",
    );
    let diagnostic = String::from_utf8_lossy(&out.stderr);
    assert!(
        diagnostic.contains("must have private mode 0700"),
        "{diagnostic}"
    );
    assert_eq!(f.phase(), "ready");
    assert!(f.effects().is_empty());
}

#[test]
fn uncertain_stop_is_dispatched_once_and_never_forced() {
    let f = Fixture::new();
    f.write_state("ready");
    f.running();
    assert_fail(
        &f.cli("stop", &["--force"], &f.digest),
        "explicit force is unavailable",
    );
    assert!(f.effects().is_empty());
    assert_eq!(f.phase(), "ready");
    let out = f.cli("stop", &[], &f.digest);
    assert_fail(&out, "first stop did not complete");
    assert_eq!(
        f.phase(),
        "stopping",
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_fail(
        &f.cli("stop", &[], &f.digest),
        "repeat with no terminal evidence",
    );
    assert_eq!(f.phase(), "stopping");
    let effects = f.effects();
    assert_eq!(effects.len(), 1, "{effects:?}");
    assert!(effects[0].starts_with("stop ") && effects[0].contains("--flush-guest"));
}

#[test]
fn process_only_history_cannot_stop_resume_or_destroy_but_exact_replay_can_stop() {
    let f = Fixture::new();
    f.write_state("stopping");
    f.receipt("requested_sigterm_and_terminal_observed");
    assert_fail(
        &f.cli("stop", &[], &f.digest),
        "process-only receipt is not a verified stop",
    );
    assert_eq!(f.phase(), "stopping");
    f.write_state("stopped");
    assert_fail(
        &f.cli("destroy", &["--confirm"], &f.digest),
        "process-only receipt is not enough to purge",
    );
    #[cfg(target_arch = "aarch64")]
    {
        let out = f.cli("apply", &[], &f.digest);
        assert_fail(&out, "process-only receipt is not enough to resume");
        let diagnostic = String::from_utf8_lossy(&out.stderr);
        assert!(
            diagnostic.contains("Firecracker guest shutdown remains unconfirmed"),
            "{diagnostic}"
        );
    }
    assert_eq!(f.phase(), "stopped");
    f.write_state("stopping");
    f.receipt("guest_shutdown_accepted_and_terminal_observed");
    assert_success(
        &f.cli("stop", &[], &f.digest),
        "exact guest receipt acknowledges the prior Stop",
    );
    assert_eq!(f.phase(), "stopped");
    assert!(f.effects().is_empty());
}
