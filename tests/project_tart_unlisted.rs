//! The reconcilable failed start of the `full/tart` profile: the recorded
//! `tart run` process is dead AND the provider no longer lists the VM —
//! a VM the operator deleted outside vmcrate. Kernel and provider agree
//! nothing is there, so the observation is the fact `unlisted`, the status
//! never reads it as running, `apply` names the way forward, `stop` records
//! `Stopped` without a provider stop, and `destroy --confirm` preserves the
//! record without a provider delete. The disagreements
//! (listed running, unrecognised provider state) still refuse with their
//! unchanged texts.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

mod common;

use common::{Env, setup};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    process::{Command, Output},
    time::{Duration, Instant},
};

const IMAGE: &str = "ghcr.io/cirruslabs/ubuntu";
const DIGEST: &str = "sha256:9e9d4076e5a9e2ff3d3d63a7bd11556ba07a2d79b8ba2e8c8a2d7a4adef3e5ba";
const USER_VM: &str = "sandbox-dev";
const APPLY_WAY_FORWARD: &str = "Tart no longer lists its VM (it was removed outside vmcrate); preserve the project record and any disk; Apply will not replace it";

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn code(out: &Output) -> Option<i32> {
    out.status.code()
}

fn out_str(out: &Output) -> String {
    format!(
        "exit={:?}\n--stdout--\n{}--stderr--\n{}",
        code(out),
        stdout(out),
        stderr(out)
    )
}

fn conf(path: &std::path::Path) -> BTreeMap<String, String> {
    let text = fs::read_to_string(path).unwrap();
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

struct Project {
    env: Env,
    file: std::path::PathBuf,
    home: std::path::PathBuf,
    vm: String,
}

impl Project {
    /// A project whose `apply` reported `web` running.
    fn applied(tag: &str) -> Self {
        let env = setup(tag);
        env.tart_cache(&[&format!("{IMAGE}@{DIGEST}")]);
        env.tart_register(&[USER_VM]);
        let file = env.tmp.join("veltile.yaml");
        fs::write(
            &file,
            format!(
                "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: web\n    mode: full\n    driver: tart\n    image: {IMAGE}\n    imageDigest: {DIGEST}\n"
            ),
        )
        .unwrap();
        let owner = format!("p{:x}", Sha256::digest(file.as_os_str().as_encoded_bytes()));
        let home = env.state_dir().join("p").join(&owner[..25]);
        let project = Self {
            env,
            file,
            home,
            vm: format!("veltile-{}-web", &owner[..17]),
        };
        let out = project.run(&["apply"]);
        assert_eq!(code(&out), Some(0), "{}", out_str(&out));
        assert_eq!(stdout(&out), "web\trunning\n");
        project
    }

    /// `vmcrate project <args…>` with `-f` placed the way the surface takes
    /// it — before any `--`, at the end otherwise.
    fn run(&self, args: &[&str]) -> Output {
        let file = self.file.to_str().unwrap();
        let mut all = vec!["project"];
        all.extend(args.iter().copied());
        let at = all.iter().position(|arg| *arg == "--").unwrap_or(all.len());
        all.splice(at..at, ["-f", file]);
        self.env.run(&all, &[])
    }

    fn phase_of(&self) -> String {
        let state: Value =
            serde_json::from_slice(&fs::read(self.home.join("project.json")).unwrap()).unwrap();
        state["machines"]["web"]["phase"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn machines(&self) -> usize {
        let state: Value =
            serde_json::from_slice(&fs::read(self.home.join("project.json")).unwrap()).unwrap();
        state["machines"].as_object().unwrap().len()
    }

    /// How many `tart delete` argv lines the fake has received so far.
    fn deletes(&self) -> usize {
        self.env
            .tart_calls()
            .iter()
            .filter(|call| call.starts_with("delete "))
            .count()
    }
}

/// Kill the recorded `tart run` process (the fake runner) and wait until the
/// kernel agrees it is gone.
#[allow(clippy::panic)] // fixture helper: a runner outliving the kill is the test refusal
fn kill_runner(p: &Project) {
    let pid: u32 = conf(&p.home.join("full").join("web").join("instance.conf"))["PID"]
        .parse()
        .unwrap();
    p.env.kill_runners();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let alive = Command::new("kill")
            .args(["-0", &pid.to_string()])
            .output()
            .map_or(true, |out| out.status.success());
        if !alive {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the fake runner outlived the kill");
}

/// Drop the project VM from the fake registry: the provider no longer lists
/// it at all.
fn unlist(p: &Project) {
    let names = p.env.tmp.join("fake/names");
    let rest: Vec<String> = fs::read_to_string(&names)
        .unwrap()
        .lines()
        .filter(|name| name != &p.vm)
        .map(str::to_owned)
        .collect();
    fs::write(&names, format!("{}\n", rest.join("\n"))).unwrap();
    assert!(!p.env.tart_registry().iter().any(|name| name == &p.vm));
}

/// Overwrite the power state the fake registry lists for the VM (the runner's
/// TERM trap wrote `stopped`; a disagreement needs something else).
fn set_listed_state(p: &Project, state: &str) {
    fs::write(p.env.tmp.join(format!("fake/state.{}", p.vm)), state).unwrap();
}

fn set_phase(p: &Project, phase: &str) {
    let path = p.home.join("project.json");
    let mut state: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    state["machines"]["web"]["phase"] = Value::String(phase.to_owned());
    fs::write(path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
}

/// For each recorded phase: the status names the fact (`unlisted`), apply
/// names the way forward, stop records `Stopped` without a provider stop,
/// and `destroy --confirm` preserves the record without a provider delete.
#[test]
#[allow(clippy::cognitive_complexity)] // Structural debt (r11-s4d inventory): one reconciliation sequence asserted per recorded phase
fn an_unlisted_vm_is_reconciled_from_every_recorded_phase() {
    for phase in ["ready", "starting", "stopping"] {
        let p = Project::applied("tu");
        kill_runner(&p);
        unlist(&p);
        set_phase(&p, phase);
        assert_eq!(p.phase_of(), phase);
        let deletes_before = p.deletes();

        let status = p.run(&["status", "-o", "json"]);
        assert_eq!(code(&status), Some(1), "{}", out_str(&status));
        let doc: Value = serde_json::from_slice(&status.stdout).unwrap();
        assert_eq!(doc["machines"][0]["phase"], phase, "{doc}");
        assert_eq!(doc["machines"][0]["runtime"], "unlisted", "{doc}");
        assert_eq!(
            doc["machines"][0]["diagnostics"][0]["code"],
            "tart_vm_unlisted"
        );

        let apply = p.run(&["apply"]);
        assert_eq!(code(&apply), Some(1), "{}", out_str(&apply));
        assert!(
            stderr(&apply).contains(APPLY_WAY_FORWARD),
            "{}",
            out_str(&apply)
        );

        let stop = p.run(&["stop"]);
        assert_eq!(code(&stop), Some(0), "{}", out_str(&stop));
        assert_eq!(stdout(&stop), "web\tstopped\n");
        assert_eq!(p.phase_of(), "stopped");

        let confirm = p.run(&["destroy", "--confirm"]);
        assert_eq!(code(&confirm), Some(3), "{}", out_str(&confirm));
        assert_eq!(stdout(&confirm), "");
        assert_eq!(p.deletes(), deletes_before, "a gone VM was never deleted");
        assert_eq!(p.machines(), 1, "ownership record must be preserved");
    }
}

/// The disagreements keep their unchanged refusals: a VM the registry still
/// lists `running` while the recorded process is gone, and an unrecognised
/// provider state, are errors — never guesses.
#[test]
fn disagreements_still_refuse_with_their_texts() {
    for (listed_state, needle) in [
        (
            "running",
            "as running but the recorded process is gone; refusing to guess",
        ),
        ("weird", "Tart reports an unrecognised state 'weird'"),
    ] {
        let p = Project::applied("tn");
        kill_runner(&p);
        set_listed_state(&p, listed_state);

        let stop = p.run(&["stop"]);
        assert_eq!(code(&stop), Some(1), "{}", out_str(&stop));
        assert!(stderr(&stop).contains(needle), "{}", out_str(&stop));

        let apply = p.run(&["apply"]);
        assert_eq!(code(&apply), Some(6), "{}", out_str(&apply));
        assert!(stderr(&apply).contains(needle), "{}", out_str(&apply));
    }
}
