//! The `macos/arm64 full/tart` profile end to end, offline: `project
//! validate → plan → apply → status → exec → stats → logs → stop → status →
//! destroy` through the real CLI, the real project registry and the real
//! detached network holder, against the fake `tart` in `tests/common`. What
//! is pinned here is the driver's contract with the provider and the kernel:
//! a machine is addressed only through its vmcrate-owned record, launched only
//! with the flags its policy allows, observed by the identity of the `tart
//! run` process, stopped through the guest agent, and deleted only once the
//! kernel and the provider agree that nothing runs. Nothing is guessed from a
//! name, and a disagreement is reported, never resolved.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

mod common;

use common::{Env, assert_success, out_str, setup};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Output},
    time::{Duration, Instant},
};

/// A repository without a tag: the digest is the pin.
const IMAGE: &str = "ghcr.io/cirruslabs/ubuntu";
const DIGEST: &str = "sha256:9e9d4076e5a9e2ff3d3d63a7bd11556ba07a2d79b8ba2e8c8a2d7a4adef3e5ba";
/// The user's own VM in the registry: no project command may ever name it.
const USER_VM: &str = "sandbox-dev";
/// The fixed, host-authored power-off request the driver sends through the agent.
const POWEROFF: &str =
    "/bin/sh -c nohup /usr/bin/sudo -n /bin/systemctl poweroff >/dev/null 2>&1 &";
/// The guest's `/proc` as the fixed metrics probe reads it: 965 ticks, 810 idle.
const PROCFS: &str = "cpu  100 0 50 800 10 5 0 0 0 0\nMemTotal:        2048000 kB\nMemAvailable:    1024000 kB\nuptime 12.34\n";
const PROFILE: &str = "macos/arm64 full/tart";
const STATUS_HEADER: &str = "MACHINE\tPHASE\tRUNTIME\tBINDING\tDIAGNOSTICS\n";

fn reference() -> String {
    format!("{IMAGE}@{DIGEST}")
}

/// One `full/tart` machine of the pinned image; `policy` is the YAML tail.
fn machine(name: &str, policy: &str) -> String {
    format!(
        "  - name: {name}\n    mode: full\n    driver: tart\n    image: {IMAGE}\n    imageDigest: {DIGEST}\n{policy}"
    )
}

struct Project {
    env: Env,
    file: PathBuf,
    /// The manifest's owner hash, as `ProjectScope::open` derives it.
    owner: String,
    /// `<state>/p/<owner>`: the registry and every machine slot.
    home: PathBuf,
}

impl Project {
    fn new(tag: &str, machines: &str) -> Self {
        let env = setup(tag);
        env.tart_cache(&[&reference()]);
        env.tart_register(&[USER_VM]);
        fs::write(env.tmp.join("fake/procfs"), PROCFS).unwrap();
        let file = env.tmp.join("veltile.yaml");
        fs::write(
            &file,
            format!("apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n{machines}"),
        )
        .unwrap();
        let owner = format!("p{:x}", Sha256::digest(file.as_os_str().as_encoded_bytes()));
        let home = env.state_dir().join("p").join(&owner[..25]);
        Self {
            env,
            file,
            owner,
            home,
        }
    }

    /// A project whose `apply` reported every machine running. `names` are
    /// the manifest's machines; the rows are expected in the driver's start
    /// order — name order for independent machines.
    fn applied(tag: &str, names: &[&str], machines: &str) -> Self {
        let project = Self::new(tag, machines);
        let out = project.run(&["apply"], &[]);
        assert_success(&out, "apply");
        let mut order: Vec<&str> = names.to_vec();
        order.sort_unstable();
        let mut expected = String::new();
        for name in order {
            expected.push_str(name);
            expected.push_str("\trunning\n");
        }
        assert_eq!(stdout(&out), expected, "{}", out_str(&out));
        project
    }

    /// `vmcrate project <action> [args]`: the manifest is passed the way the
    /// action takes it (a positional for `validate`, `-f` everywhere else —
    /// before any `--`, whose tail is the literal guest command).
    fn run(&self, args: &[&str], vars: &[(&str, &str)]) -> Output {
        let file = self.file.to_str().unwrap();
        let mut all = vec!["project"];
        all.extend(args.iter().copied());
        if args[0] == "validate" {
            all.push(file);
        } else {
            let at = all.iter().position(|arg| *arg == "--").unwrap_or(all.len());
            all.splice(at..at, ["-f", file]);
        }
        self.env.run(&all, vars)
    }

    /// `vmcrate project <args> -f <file>`, spawned without waiting: the
    /// holder-publish regression coordinates with the detached holder
    /// through files while the command runs, then collects the output.
    fn run_spawn(&self, args: &[&str]) -> Child {
        let file = self.file.to_str().unwrap();
        let mut all = vec!["project"];
        all.extend(args.iter().copied());
        let at = all.iter().position(|arg| *arg == "--").unwrap_or(all.len());
        all.splice(at..at, ["-f", file]);
        self.env.run_detached(&all)
    }

    /// The registry name the project derives for one of its machines.
    fn vm(&self, machine: &str) -> String {
        format!("veltile-{}-{machine}", &self.owner[..17])
    }

    fn slot(&self, machine: &str) -> PathBuf {
        self.home.join("full").join(machine)
    }

    /// Every fake tart argv so far, in order.
    fn calls(&self) -> Vec<String> {
        self.env.tart_calls()
    }

    fn has_calls_starting_with(&self, verb: &str) -> usize {
        self.calls()
            .iter()
            .filter(|call| call.starts_with(verb))
            .count()
    }

    /// The power state the fake registry lists for one VM.
    fn listed(&self, vm: &str) -> Option<String> {
        if !self.env.tart_registry().iter().any(|name| name == vm) {
            return None;
        }
        Some(
            fs::read_to_string(self.env.tmp.join(format!("fake/state.{vm}")))
                .map_or_else(|_| "stopped".to_owned(), |state| state.trim().to_owned()),
        )
    }

    /// The `KEY=value` record of one machine slot.
    fn record(&self, machine: &str) -> BTreeMap<String, String> {
        conf(&self.slot(machine).join("instance.conf"))
    }

    fn registry(&self) -> Value {
        json_file(&self.home.join("project.json"))
    }

    fn phase(&self, machine: &str) -> String {
        self.registry()["machines"][machine]["phase"]
            .as_str()
            .unwrap_or("")
            .to_owned()
    }

    fn holder(&self) -> String {
        format!("__net-holder --config {}", self.slot("web").display())
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn code(out: &Output) -> Option<i32> {
    out.status.code()
}

/// stdout must be exactly one JSON document.
#[allow(clippy::panic)] // fixture helper: stdout that is not one JSON document is the test failure
fn document(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not one JSON document ({error}):\n{}",
            out_str(out)
        )
    })
}

fn json_file(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn conf(path: &Path) -> BTreeMap<String, String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

fn hex32(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn running(pattern: &str) -> bool {
    Command::new("pgrep")
        .args(["-f", pattern])
        .output()
        .is_ok_and(|out| out.status.success())
}

/// Wait until no process matches `pattern`; `false` at the deadline.
fn wait_gone(pattern: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    while running(pattern) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

/// Wait until the holder's publication appears; `false` at the deadline.
fn wait_published(path: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !path.exists() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

/// Wait until the slot's record carries the attempt's PID — written only
/// after the consumer confirmed the live published child; `false` at the
/// deadline.
fn wait_recorded_pid(record: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if fs::read_to_string(record)
            .is_ok_and(|text| text.lines().any(|line| line.starts_with("PID=")))
        {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn alive(pid: u32) -> bool {
    // SAFETY: signal 0 tests for the process's existence and nothing else.
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

/// Wait until the kernel no longer has the process; `false` at the deadline.
fn wait_dead(pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(20);
    while alive(pid) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

fn assert_stopped_row(project: &Project) {
    for (args, expected) in [
        (vec!["status"], "web\tstopped\tstopped\n".to_owned()),
        (
            vec!["status", "-o", "human"],
            format!("{STATUS_HEADER}web\tstopped\tstopped\tmissing\t\n"),
        ),
    ] {
        let out = project.run(&args, &[]);
        assert_success(&out, "status of a stopped project");
        assert_eq!(stdout(&out), expected, "{args:?}");
    }
    let doc = document(&project.run(&["status", "-o", "json"], &[]));
    assert_eq!(doc["steady"], true);
    assert_eq!(doc["machines"][0]["binding"], "missing");
    assert_eq!(doc["machines"][0]["diagnostics"], json!([]));
}

/// No provider call named the user's VM, and none used a verb the project
/// driver has no use for (`stop` by name, `pull`, `ip`).
fn assert_calls_stay_within_the_project(project: &Project) {
    for call in project.calls() {
        assert!(
            !call.contains(USER_VM),
            "a project command named the user's VM: {call}"
        );
        assert!(
            [
                "--version",
                "list",
                "clone",
                "set",
                "run",
                "exec",
                "delete",
                // log-only records the shim writes inside one invocation
                "guest[",
                "delete-answer[",
            ]
            .iter()
            .any(|verb| call.starts_with(verb)),
            "unexpected provider call: {call}"
        );
    }
}

/// The whole lifecycle of one isolated machine, with every refusal and every
/// provider call along the way.
#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)] // Structural debt (r11-s4d inventory): one pinned machine-lifecycle sequence over shared records
fn apply_creates_runs_observes_and_stops_an_isolated_machine() {
    let p = Project::new(
        "pt-iso",
        &machine("web", "    policy: {exec: {mode: allow}}\n"),
    );
    let vm = p.vm("web");

    let out = p.run(&["validate"], &[]);
    assert_success(&out, "validate");
    assert_eq!(stdout(&out), "project: valid (1 machine(s))\n");

    // `plan` is static: not even `tart --version` is spent on it.
    for (args, expected) in [
        (vec!["plan"], "web\tcreate\n"),
        (
            vec!["plan", "-o", "human"],
            "MACHINE\tACTION\nweb\tcreate\n",
        ),
    ] {
        let out = p.run(&args, &[]);
        assert_success(&out, "plan");
        assert_eq!(stdout(&out), expected, "{args:?}");
        assert!(
            stderr(&out).contains("plan is static"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    let out = p.run(&["plan", "-o", "json"], &[]);
    let doc = document(&out);
    assert_eq!(doc["schema"], "veltile.dev/plan/v1");
    assert_eq!(doc["static"], true);
    assert_eq!(doc["profiles"], json!([PROFILE]));
    assert_eq!(
        doc["machines"],
        json!([{
            "machine_id": "web",
            "action": "create",
            "profile": PROFILE,
            "runtime_evidence": true,
        }])
    );
    assert!(
        p.calls().is_empty(),
        "plan contacted the provider: {:?}",
        p.calls()
    );
    assert!(!p.home.exists(), "plan wrote project state");

    // apply: clone → set → isolated run → agent probe.
    let out = p.run(&["apply"], &[]);
    assert_success(&out, "apply");
    assert_eq!(stdout(&out), "web\trunning\n");
    assert!(stderr(&out).is_empty(), "{}", out_str(&out));
    let calls = p.calls();
    assert!(
        calls.contains(&format!("clone {} {vm}", reference())),
        "{calls:#?}"
    );
    assert!(
        calls.contains(&format!("set {vm} --cpu 1 --memory 512")),
        "{calls:#?}"
    );
    let options = calls
        .iter()
        .find(|call| call.starts_with("run-options["))
        .cloned()
        .unwrap_or_default();
    assert!(
        options.starts_with(&format!(
            "run-options[{vm}] --no-graphics --no-audio --no-clipboard --net-fd="
        )),
        "{options}"
    );
    assert_eq!(options.matches("--net-fd=").count(), 1, "{options}");
    assert!(
        calls.contains(&format!("guest[{vm}] /usr/bin/true")),
        "{calls:#?}"
    );
    assert_calls_stay_within_the_project(&p);

    // The record proves ownership; the published identity is the live process.
    let record = p.record("web");
    assert_eq!(record["BACKEND"], "tart");
    assert_eq!(record["TART_NAME"], vm);
    assert_eq!(record["OWNER_RUN_ID"], p.owner);
    assert_eq!(record["IMAGE"], reference());
    assert_eq!(record["IMAGE_DIGEST"], DIGEST);
    assert_eq!(record["CPU"], "1");
    assert_eq!(record["MEMORY_MB"], "512");
    assert_eq!(record["NETWORK"], "deny");
    assert!(hex32(&record["GENERATION"]));
    assert!(hex32(&record["ATTEMPT_ID"]));
    let pid: u32 = record["PID"].parse().unwrap();
    let published = json_file(&p.slot("web").join("runtime.json"));
    assert_eq!(published["pid"], pid);
    assert_eq!(published["start_seconds"].to_string(), record["PROC_START"]);
    assert!(alive(pid), "the recorded `tart run` process must be alive");
    assert!(
        running(&p.holder()),
        "the network holder must hold the wire"
    );
    assert_eq!(mode(&p.slot("web")), 0o700);
    for file in ["instance.conf", "runtime.json", "holder.conf", "tart.log"] {
        assert_eq!(mode(&p.slot("web").join(file)), 0o600, "{file}");
    }
    assert_eq!(p.env.tart_registry(), vec![USER_VM.to_owned(), vm.clone()]);
    assert_eq!(p.listed(&vm).as_deref(), Some("running"));
    assert_eq!(p.phase("web"), "ready");

    // Ready and observed running by this very attempt.
    for (args, expected) in [
        (vec!["status"], "web\trunning\tready\n".to_owned()),
        (
            vec!["status", "-o", "human"],
            format!("{STATUS_HEADER}web\tready\trunning\tverified\t\n"),
        ),
    ] {
        let out = p.run(&args, &[]);
        assert_success(&out, "status of a ready project");
        assert_eq!(stdout(&out), expected, "{args:?}");
    }
    let out = p.run(&["status", "-o", "json"], &[]);
    let doc = document(&out);
    assert_eq!(doc["schema"], "veltile.dev/status/v1");
    assert_eq!(doc["steady"], true);
    let web = &doc["machines"][0];
    assert_eq!(web["profile"], PROFILE);
    assert_eq!(web["phase"], "ready");
    assert_eq!(web["runtime"], "running");
    assert_eq!(web["binding"], "verified");
    assert_eq!(web["exec"], true);
    assert_eq!(web["attempt_id"], record["ATTEMPT_ID"]);
    assert_eq!(web["generation"], record["GENERATION"]);
    assert_eq!(web["diagnostics"], json!([]));

    // A second apply keeps the running machine; the plan says `verify`
    // because only an observation can tell.
    assert_eq!(stdout(&p.run(&["plan"], &[])), "web\tverify\n");
    let out = p.run(&["apply"], &[]);
    assert_success(&out, "second apply");
    assert_eq!(stdout(&out), "web\tunchanged\n");
    assert_eq!(p.has_calls_starting_with("clone "), 1);
    assert_eq!(p.has_calls_starting_with("run "), 1);

    // exec: the guest's streams and its own status, verbatim.
    let command = ["/bin/sh", "-c", "echo out; echo err >&2; exit 7"];
    let out = p.run(
        &[
            "exec",
            "web",
            "--timeout",
            "20",
            "--",
            command[0],
            command[1],
            command[2],
        ],
        &[],
    );
    assert_eq!(code(&out), Some(7), "{}", out_str(&out));
    assert_eq!(stdout(&out), "out\n");
    assert_eq!(stderr(&out), "err\n");
    assert!(p.calls().contains(&format!(
        "guest[{vm}] /bin/sh -c echo out; echo err >&2; exit 7"
    )));
    let out = p.run(
        &[
            "exec", "web", "-o", "json", "--", command[0], command[1], command[2],
        ],
        &[],
    );
    assert_eq!(code(&out), Some(7), "{}", out_str(&out));
    assert_eq!(
        document(&out),
        json!({
            "schema": "veltile.dev/exec/v2",
            "machine_id": "web",
            "exit": {"code": 7, "signal": null},
            "stdout": {"encoding": "utf-8", "data": "out\n"},
            "stderr": {"encoding": "utf-8", "data": "err\n"},
        })
    );

    // stats: the fixed procfs probe, parsed; unknown is never zero.
    let out = p.run(&["stats", "web"], &[]);
    assert_success(&out, "stats");
    let doc = document(&out);
    assert_eq!(doc["schema"], "veltile.dev/stats/v1");
    assert_eq!(doc["machine_id"], "web");
    assert_eq!(doc["guest"]["status"], "ok");
    assert_eq!(doc["guest"]["observation"]["status"], "ok");
    assert_eq!(
        doc["guest"]["observation"]["sample"],
        json!({
            "cpu_total_ticks": 965,
            "cpu_busy_ticks": 155,
            "uptime_ms": 12340,
            "mem_total_bytes": 2_048_000 * 1024,
            "mem_available_bytes": 1_024_000 * 1024,
        })
    );
    assert_eq!(doc["host"]["status"], "unsupported");
    let out = p.run(&["stats", "web", "-o", "human"], &[]);
    assert_success(&out, "stats -o human");
    for line in [
        "machine\tweb",
        "guest.status\tok",
        "guest.cpu_total_ticks\t965",
        "guest.mem_available_bytes\t1048576000",
        "host.status\tunsupported",
    ] {
        assert!(
            stdout(&out).contains(&format!("{line}\n")),
            "{line}: {}",
            stdout(&out)
        );
    }

    // logs: the provider stream, and the sources the contract does not export.
    let out = p.run(&["logs", "web"], &[]);
    assert_success(&out, "logs");
    let text = stdout(&out);
    assert!(text.starts_with("[provider]\n"), "{text}");
    assert!(text.contains("[boot] unavailable\n"));
    assert!(text.contains("[agent] unavailable\n"));

    // stop: the guest is asked to power off; `tart stop` by name is never used.
    let out = p.run(&["stop"], &[]);
    assert_success(&out, "stop");
    assert_eq!(stdout(&out), "web\tstopped\n");
    assert!(stderr(&out).is_empty(), "{}", out_str(&out));
    assert_eq!(
        p.has_calls_starting_with(&format!("guest[{vm}] {POWEROFF}")),
        1
    );
    assert!(wait_dead(pid), "the `tart run` process outlived the stop");
    assert!(wait_gone(&p.holder()), "the network holder outlived its VM");
    assert_eq!(p.listed(&vm).as_deref(), Some("stopped"));
    assert_stopped_row(&p);
    assert_eq!(stdout(&p.run(&["plan"], &[])), "web\tresume-blocked\n");

    // A parked name does not prove identity. Preflight the *whole* project:
    // even an earlier fresh machine must not be cloned on this attempt.
    let manifest = fs::read_to_string(&p.file).unwrap();
    fs::write(&p.file, format!("{manifest}{}", machine("alpha", ""))).unwrap();
    let registry = fs::read(p.home.join("project.json")).unwrap();
    // The holder retained its exact publication after child exit. A refused
    // apply must not replace it or touch the record it left behind.
    let retained = fs::read(p.slot("web").join("runtime.json")).unwrap();
    let calls = p.calls().len();
    let out = p.run(&["apply"], &[]);
    assert_eq!(code(&out), Some(3), "{}", out_str(&out));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).contains("cannot verify the identity"),
        "{}",
        stderr(&out)
    );
    assert_eq!(fs::read(p.home.join("project.json")).unwrap(), registry);
    assert_eq!(
        fs::read(p.slot("web").join("runtime.json")).unwrap(),
        retained
    );
    assert_eq!(p.record("web"), record);
    assert_eq!(p.listed(&vm).as_deref(), Some("stopped"));
    assert_eq!(p.listed(&p.vm("alpha")), None);
    assert!(
        p.calls()[calls..]
            .iter()
            .all(|call| call.starts_with("list ") || call == "--version"),
        "{:?}",
        &p.calls()[calls..]
    );
    fs::write(&p.file, manifest).unwrap();

    let calls_before = p.calls().len();
    for options in [vec!["destroy"], vec!["destroy", "--confirm"]] {
        let out = p.run(&options, &[]);
        assert_eq!(code(&out), Some(3), "{}", out_str(&out));
        assert!(stderr(&out).contains("project destroy is unsupported for Tart"));
        assert_eq!(stdout(&out), "");
        assert_eq!(p.phase("web"), "stopped");
        assert!(p.slot("web").exists());
        assert!(p.env.tart_registry().contains(&vm));
        assert_eq!(p.calls().len(), calls_before);
    }
    assert_calls_stay_within_the_project(&p);
}

/// An explicit `network: allow` is the one case where the VM gets Tart's
/// shared NAT: no holder, no `--net-fd`, and no directory share either.
#[test]
fn an_explicit_network_grant_launches_on_the_shared_nat_without_a_holder() {
    let p = Project::applied(
        "pt-net",
        &["web"],
        &machine(
            "web",
            "    policy: {exec: {mode: allow}, network: {mode: allow}}\n",
        ),
    );
    let vm = p.vm("web");
    let options = p
        .calls()
        .into_iter()
        .find(|call| call.starts_with("run-options["))
        .unwrap();
    assert_eq!(
        options,
        format!("run-options[{vm}] --no-graphics --no-audio --no-clipboard --no-usb-accessories")
    );
    assert_eq!(p.record("web")["NETWORK"], "allow");
    assert!(!p.slot("web").join("holder.conf").exists());
    assert!(!running(&p.holder()));
    let pid: u32 = p.record("web")["PID"].parse().unwrap();
    let before = fs::read(p.home.join("project.json")).unwrap();
    let force = p.run(&["stop", "--force"], &[]);
    assert_eq!(code(&force), Some(3), "{}", out_str(&force));
    assert!(stderr(&force).contains("cannot safely force a process by PID"));
    assert!(alive(pid));
    assert_eq!(fs::read(p.home.join("project.json")).unwrap(), before);
    assert_eq!(
        p.has_calls_starting_with(&format!("guest[{vm}] {POWEROFF}")),
        0
    );
    assert_success(&p.run(&["stop"], &[]), "normal stop");
    assert!(wait_dead(pid));
    assert_eq!(
        p.has_calls_starting_with(&format!("guest[{vm}] {POWEROFF}")),
        1
    );
    let out = p.run(&["destroy", "--confirm"], &[]);
    assert_eq!(code(&out), Some(3), "{}", out_str(&out));
    assert_eq!(p.phase("web"), "stopped");
    assert_calls_stay_within_the_project(&p);
}

/// Refusals that happen before any effect: nothing is cloned, started or
/// deleted, and the typed code says which check refused.
#[test]
#[allow(clippy::cognitive_complexity)] // Structural debt (r11-s4d inventory): three refusal scenarios in one contract test
fn apply_refuses_before_any_effect_when_the_prerequisites_are_not_met() {
    // The pinned image is not in the local cache: apply never downloads.
    let p = Project::new("pt-cache", &machine("web", ""));
    p.env.tart_cache(&[]);
    let out = p.run(&["apply"], &[]);
    assert_eq!(code(&out), Some(1), "{}", out_str(&out));
    assert!(stdout(&out).is_empty(), "{}", out_str(&out));
    assert!(
        stderr(&out).contains(&format!("run `tart pull {}` yourself", reference())),
        "{}",
        stderr(&out)
    );
    assert_eq!(p.has_calls_starting_with("clone "), 0);
    assert_eq!(p.env.tart_registry(), vec![USER_VM.to_owned()]);
    assert!(!p.home.join("project.json").exists());

    // A VM with the derived name exists without a project record: never adopted.
    let p = Project::new("pt-taken", &machine("web", ""));
    let vm = p.vm("web");
    p.env.tart_register(&[&vm]);
    let out = p.run(&["apply"], &[]);
    assert_eq!(code(&out), Some(1), "{}", out_str(&out));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).contains("refusing adoption"),
        "{}",
        stderr(&out)
    );
    assert_eq!(p.has_calls_starting_with("clone "), 0);
    assert_eq!(p.has_calls_starting_with("delete "), 0);
    assert_eq!(p.listed(&vm).as_deref(), Some("stopped"));

    // Another Tart release: unsupported before the lock, before any listing.
    let p = Project::new("pt-release", &machine("web", ""));
    let out = p.run(&["apply"], &[("FAKE_TART_VERSION", "2.43.0")]);
    assert_eq!(code(&out), Some(3), "{}", out_str(&out));
    assert!(
        stderr(&out).contains("tart 2.43.0 is not a verified release"),
        "{}",
        stderr(&out)
    );
    assert_eq!(p.calls(), vec!["--version".to_owned()]);
}

/// Destroy admits the whole set first: a running machine stops the command
/// with nothing deleted, even after `stop`.
#[test]
fn destroy_refuses_a_running_machine_and_keeps_its_vm() {
    let p = Project::applied("pt-destroy", &["web"], &machine("web", ""));
    let vm = p.vm("web");
    let pid: u32 = p.record("web")["PID"].parse().unwrap();
    let out = p.run(&["destroy", "--confirm"], &[]);
    assert_eq!(code(&out), Some(3), "{}", out_str(&out));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).contains("project destroy is unsupported for Tart"),
        "{}",
        stderr(&out)
    );
    assert_eq!(p.has_calls_starting_with("delete "), 0);
    assert!(p.env.tart_registry().contains(&vm));
    assert!(alive(pid));
    assert_eq!(p.phase("web"), "ready");

    assert_success(&p.run(&["stop"], &[]), "stop");
    let out = p.run(&["destroy", "--confirm"], &[]);
    assert_eq!(code(&out), Some(3), "{}", out_str(&out));
    assert_eq!(p.phase("web"), "stopped");
}

/// A record that is bound to another owner or generation is refused by every
/// command: nothing is observed through it, nothing is stopped or deleted.
#[test]
#[allow(clippy::cognitive_complexity)] // Structural debt (r11-s4d inventory): one refusal sequence asserted per command surface
fn a_record_bound_to_another_owner_is_refused_and_never_guessed() {
    let p = Project::applied(
        "pt-foreign",
        &["web"],
        &machine("web", "    policy: {exec: {mode: allow}}\n"),
    );
    let vm = p.vm("web");
    let pid: u32 = p.record("web")["PID"].parse().unwrap();
    let path = p.slot("web").join("instance.conf");
    let text = fs::read_to_string(&path).unwrap().replace(
        &format!("OWNER_RUN_ID={}\n", p.owner),
        "OWNER_RUN_ID=p0000000000000000000000000000000000000000000000000000000000000000\n",
    );
    fs::write(&path, text).unwrap();
    let provider_calls = p.calls().len();

    for (args, expected) in [
        (vec!["status"], "web\tunknown\tready\n".to_owned()),
        (
            vec!["status", "-o", "human"],
            format!(
                "{STATUS_HEADER}web\tready\tunknown\tunknown:runtime_observation_failed\truntime_observation_failed\n"
            ),
        ),
    ] {
        let out = p.run(&args, &[]);
        assert_eq!(code(&out), Some(1), "{args:?}: {}", out_str(&out));
        assert_eq!(stdout(&out), expected, "{args:?}");
    }
    assert_eq!(
        p.registry()["machines"]["web"]["phase"],
        "ready",
        "a foreign record must not be rewritten"
    );

    let out = p.run(&["exec", "web", "--", "/usr/bin/true"], &[]);
    assert_eq!(code(&out), Some(200), "{}", out_str(&out));
    assert!(
        stderr(&out).contains("refusing to touch it"),
        "{}",
        stderr(&out)
    );
    let out = p.run(&["exec", "web", "-o", "json", "--", "/usr/bin/true"], &[]);
    assert_eq!(code(&out), Some(1));
    assert_eq!(document(&out)["error"]["kind"], "invalid");

    for args in [vec!["stop"], vec!["stop", "--force"]] {
        let out = p.run(&args, &[]);
        assert_eq!(code(&out), Some(1), "{args:?}: {}", out_str(&out));
        assert!(stdout(&out).is_empty(), "{args:?}");
        assert!(
            stderr(&out).contains("refusing to touch it"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    assert!(alive(pid), "a foreign record must not stop the process");
    assert!(p.env.tart_registry().contains(&vm));
    assert_eq!(
        p.calls().len(),
        provider_calls,
        "a foreign record reached the provider"
    );
    assert_eq!(p.phase("web"), "ready");
}

/// The operator deleted the VM with `tart` itself. Kernel and provider agree
/// nothing is there, so the observation is the fact `unlisted` — never
/// "stopped", never a disagreement. Status says so, apply names the way
/// forward without deleting the project record, even after provider absence.
#[test]
fn a_vm_removed_outside_vmcrate_is_reported_and_its_record_is_preserved() {
    let p = Project::applied("pt-outside", &["web"], &machine("web", ""));
    assert_success(&p.run(&["stop"], &[]), "stop");
    let names = p.env.tmp.join("fake/names");
    fs::write(&names, format!("{USER_VM}\n")).unwrap();

    let out = p.run(&["status"], &[]);
    assert_eq!(code(&out), Some(1), "{}", out_str(&out));
    assert_eq!(stdout(&out), "web\tunlisted\tstopped\n");
    let doc = document(&p.run(&["status", "-o", "json"], &[]));
    let diagnostics = doc["machines"][0]["diagnostics"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["code"], "tart_vm_unlisted");
    assert!(
        diagnostics[0]["message"]
            .as_str()
            .unwrap()
            .contains("removed outside vmcrate"),
        "{diagnostics:#?}"
    );
    assert_eq!(doc["machines"][0]["runtime"], "unlisted");
    // Apply cannot create over a recorded machine: it refuses with the way
    // forward instead of an observation error — the state is a fact both
    // sides agree on, not an uncertain outcome.
    let out = p.run(&["apply"], &[]);
    assert_eq!(code(&out), Some(1));
    assert!(
        stderr(&out).contains("Tart no longer lists its VM (it was removed outside vmcrate)"),
        "{}",
        stderr(&out)
    );

    let out = p.run(&["destroy", "--confirm"], &[]);
    assert_eq!(code(&out), Some(3), "{}", out_str(&out));
    assert!(
        p.slot("web").exists(),
        "the ownership record must be preserved"
    );
    assert_eq!(
        p.has_calls_starting_with("delete "),
        0,
        "nothing was left to delete"
    );
    assert_eq!(p.env.tart_registry(), vec![USER_VM.to_owned()]);
    assert_eq!(stdout(&p.run(&["plan"], &[])), "web\tresume-blocked\n");
}

/// An unknown machine is invalid before any provider call, in both modes.
fn assert_unknown_machine_is_invalid_before_the_provider(p: &Project) {
    let args = vec!["exec", "nobody", "--", "/usr/bin/true"];
    let out = p.run(&args, &[]);
    assert_eq!(code(&out), Some(200), "{}", out_str(&out));
    assert!(
        stderr(&out).contains("nobody: machine is not admitted in this project"),
        "{}",
        stderr(&out)
    );
    let out = p.run(
        &["exec", "nobody", "-o", "json", "--", "/usr/bin/true"],
        &[],
    );
    assert_eq!(code(&out), Some(1));
    assert_eq!(document(&out)["error"]["kind"], "invalid");
}

/// A policy-denied exec is typed `denied` in both modes and never reaches
/// the provider.
fn assert_policy_denial_is_typed_and_stays_off_the_provider(p: &Project, provider_calls: usize) {
    let out = p.run(&["exec", "quiet", "--", "/usr/bin/true"], &[]);
    assert_eq!(code(&out), Some(200), "{}", out_str(&out));
    assert!(
        stderr(&out).contains("exec denied by project policy for 'quiet'"),
        "{}",
        stderr(&out)
    );
    let out = p.run(&["exec", "quiet", "-o", "json", "--", "/usr/bin/true"], &[]);
    assert_eq!(code(&out), Some(4));
    assert_eq!(document(&out)["error"]["kind"], "denied");
    assert_eq!(
        p.calls().len(),
        provider_calls,
        "a refused exec reached the provider"
    );
}

/// `project exec` keeps management failures apart from guest statuses: 200 in
/// the default mode, the typed code with one error document in JSON mode.
#[test]
fn exec_reports_management_failures_apart_from_guest_statuses() {
    let p = Project::applied(
        "pt-exec",
        &["quiet", "web"],
        &format!(
            "{}{}",
            machine("web", "    policy: {exec: {mode: allow}}\n"),
            machine("quiet", "")
        ),
    );
    let provider_calls = p.calls().len();

    // An unknown machine is invalid, before any provider call.
    assert_unknown_machine_is_invalid_before_the_provider(&p);

    // Policy denial is typed `denied`, in both modes.
    assert_policy_denial_is_typed_and_stays_off_the_provider(&p, provider_calls);

    // The deadline is typed `uncertain`: the wait ended, the guest may still run.
    let started = Instant::now();
    let out = p.run(
        &["exec", "web", "--timeout", "1", "--", "/bin/sleep", "5"],
        &[],
    );
    assert_eq!(code(&out), Some(200), "{}", out_str(&out));
    assert!(
        stderr(&out).contains("guest command exceeded --timeout"),
        "{}",
        stderr(&out)
    );
    let out = p.run(
        &[
            "exec",
            "web",
            "--timeout",
            "1",
            "-o",
            "json",
            "--",
            "/bin/sleep",
            "5",
        ],
        &[],
    );
    assert_eq!(code(&out), Some(6), "{}", out_str(&out));
    assert_eq!(document(&out)["error"]["kind"], "uncertain");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "a bounded exec waited for the guest: {:?}",
        started.elapsed()
    );
    // The transport is not stuck behind the abandoned command.
    let out = p.run(&["exec", "web", "--", "/usr/bin/true"], &[]);
    assert_eq!(code(&out), Some(0), "{}", out_str(&out));

    // stats on an unknown machine is a refusal too, not an empty sample.
    let out = p.run(&["stats", "nobody"], &[]);
    assert_eq!(code(&out), Some(1));
    assert_eq!(document(&out)["schema"], "veltile.dev/error/v1");
}

/// The VM fails to start: the holder reports it, nothing runs, nothing is
/// published, and the registry keeps `Starting` until `project stop` records
/// what the provider and the kernel agree on.
#[test]
#[allow(clippy::cognitive_complexity)] // Structural debt (r11-s4d inventory): one failed-start sequence asserted per command surface
fn a_vm_that_fails_to_start_is_a_provider_failure_until_stop_records_it() {
    let p = Project::new("pt-nostart", &machine("web", ""));
    fs::write(p.env.tmp.join("fake/run-refuses"), "").unwrap();
    let vm = p.vm("web");

    let out = p.run(&["apply"], &[]);
    assert_eq!(code(&out), Some(7), "{}", out_str(&out));
    assert_eq!(stdout(&out), "web\tfailed\t7\n");
    assert!(stderr(&out).contains("refusing to run"), "{}", stderr(&out));
    assert_eq!(
        p.has_calls_starting_with("clone "),
        1,
        "the clone precedes the launch"
    );
    assert_eq!(p.phase("web"), "starting");
    assert!(
        !p.slot("web").join("runtime.json").exists(),
        "a VM that never ran published nothing"
    );
    assert!(!running(&p.holder()));
    assert_eq!(p.listed(&vm).as_deref(), Some("stopped"));

    // Status reports both facts instead of choosing one.
    let out = p.run(&["status"], &[]);
    assert_eq!(code(&out), Some(1), "{}", out_str(&out));
    assert_eq!(stdout(&out), "web\tstopped\tstarting\n");

    // Apply does not guess whether that is a machine to start.
    let out = p.run(&["apply"], &[]);
    assert_eq!(code(&out), Some(1), "{}", out_str(&out));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).contains("reconciliation_required"),
        "{}",
        stderr(&out)
    );

    // `project stop` records the stopped VM …
    let out = p.run(&["stop"], &[]);
    assert_success(&out, "stop records the stopped VM");
    assert_eq!(stdout(&out), "web\tstopped\n");
    assert_stopped_row(&p);

    // … but a local stopped journal is not a stable provider identity.
    fs::remove_file(p.env.tmp.join("fake/run-refuses")).unwrap();
    let registry = fs::read(p.home.join("project.json")).unwrap();
    let out = p.run(&["apply"], &[]);
    assert_eq!(code(&out), Some(3), "{}", out_str(&out));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).contains("cannot verify the identity"),
        "{}",
        stderr(&out)
    );
    assert_eq!(p.has_calls_starting_with("clone "), 1);
    assert_eq!(fs::read(p.home.join("project.json")).unwrap(), registry);
    assert_eq!(p.phase("web"), "stopped");
    assert_eq!(p.listed(&vm).as_deref(), Some("stopped"));
}

/// The holder-publish race (found under harsh load): the doomed child is
/// still ALIVE when the holder publishes its identity, and only then
/// refuses. The shim holds until the harness opens a gate file, and the
/// gate is opened in two observed stages — the publication on disk, then
/// the launch's own record of the confirmed attempt — so the child is
/// provably alive at publication AND when the consumer confirmed it,
/// whatever the host load. The typed outcome is therefore the Uncertain
/// class of a death before readiness, exactly like a crash after launch
/// (6). Its exact publication is retained as evidence even after exit;
/// that retained record must never be treated as current liveness.
#[test]
fn a_start_doomed_after_publication_retains_exact_evidence() {
    let p = Project::new("pt-holdpub", &machine("web", ""));
    let fake = p.env.tmp.join("fake");
    fs::write(fake.join("run-holds"), "").unwrap();
    let vm = p.vm("web");

    let apply = p.run_spawn(&["apply"]);
    let runtime = p.slot("web").join("runtime.json");
    assert!(
        wait_published(&runtime),
        "the holder did not publish while the doomed child was held"
    );
    assert!(
        wait_recorded_pid(&p.slot("web").join("instance.conf")),
        "the launch did not record the confirmed attempt"
    );
    let retained = fs::read(&runtime).unwrap();
    // Both stages observed: the identity was published to a live child and
    // the consumer confirmed it. Open the gate and the refusal lands exactly
    // where the race lived — after the publication.
    fs::write(fake.join(format!("run-gate.{vm}")), "").unwrap();
    let out = apply.wait_with_output().unwrap();
    assert_eq!(code(&out), Some(6), "{}", out_str(&out));
    assert_eq!(stdout(&out), "web\tfailed\t6\n");
    assert!(
        stderr(&out).contains("exited before the guest agent answered"),
        "{}",
        stderr(&out)
    );
    assert_eq!(p.phase("web"), "starting");
    assert!(p.record("web").contains_key("PID"));
    // The direct child has exited; retain exactly the bytes we observed
    // before allowing it to exit.
    assert!(wait_gone(&p.holder()));
    assert_eq!(fs::read(&runtime).unwrap(), retained);
    assert_eq!(p.listed(&vm).as_deref(), Some("stopped"));
    assert_eq!(p.has_calls_starting_with("clone "), 1);
}

/// The VM dies after its identity was published while Tart keeps listing it
/// running: the outcome is uncertain, and no command resolves the
/// disagreement on the machine's behalf.
#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)] // Structural debt (r11-s4d inventory): one crashed-launch sequence asserted per command surface
fn a_vm_that_dies_after_launch_is_uncertain_and_never_guessed() {
    let p = Project::new(
        "pt-dies",
        &machine("web", "    policy: {exec: {mode: allow}}\n"),
    );
    fs::write(p.env.tmp.join("fake/run-crashes"), "").unwrap();
    let vm = p.vm("web");

    let out = p.run(&["apply"], &[]);
    assert_eq!(code(&out), Some(6), "{}", out_str(&out));
    assert_eq!(stdout(&out), "web\tfailed\t6\n");
    assert!(
        stderr(&out).contains("exited before the guest agent answered"),
        "{}",
        stderr(&out)
    );
    assert_eq!(p.phase("web"), "starting");
    // The published identity remains evidence after the child exits; the
    // launch recorded that exact attempt before attempting readiness.
    let pid: u32 = p.record("web")["PID"].parse().unwrap();
    assert!(
        wait_dead(pid),
        "the crashed `tart run` process is still alive"
    );
    assert!(wait_gone(&p.holder()));
    assert_eq!(p.listed(&vm).as_deref(), Some("running"));

    let out = p.run(&["status"], &[]);
    assert_eq!(code(&out), Some(1), "{}", out_str(&out));
    assert_eq!(stdout(&out), "web\tunknown\tstarting\n");
    let out = p.run(&["status", "-o", "json"], &[]);
    assert_eq!(
        document(&out)["machines"][0]["binding"],
        "unknown:runtime_observation_failed"
    );

    let out = p.run(&["exec", "web", "--", "/usr/bin/true"], &[]);
    assert_eq!(code(&out), Some(200), "{}", out_str(&out));
    assert!(
        stderr(&out).contains("refusing to guess"),
        "{}",
        stderr(&out)
    );
    let out = p.run(&["exec", "web", "-o", "json", "--", "/usr/bin/true"], &[]);
    assert_eq!(code(&out), Some(1));
    assert_eq!(document(&out)["error"]["kind"], "invalid");
    // `apply` refuses the same disagreement as Uncertain (6): the machine
    // already has a record, so a failed observation leaves the outcome of
    // the earlier launch unknown and apply must not act on a guess.
    let out = p.run(&["apply"], &[]);
    assert_eq!(code(&out), Some(6), "{}", out_str(&out));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).contains("refusing to guess"),
        "{}",
        stderr(&out)
    );
    for args in [vec!["stop"], vec!["stop", "--force"]] {
        let out = p.run(&args, &[]);
        assert_eq!(code(&out), Some(1), "{args:?}: {}", out_str(&out));
        assert!(stdout(&out).is_empty(), "{args:?}");
        assert!(
            stderr(&out).contains("refusing to guess"),
            "{args:?}: {}",
            stderr(&out)
        );
    }
    assert!(p.env.tart_registry().contains(&vm));
    assert_eq!(p.has_calls_starting_with("stop "), 0);
    assert_eq!(p.has_calls_starting_with("delete "), 0);
    assert_eq!(p.phase("web"), "starting");
}

/// The provider log verdict is decided over BOTH tart sources exactly like
/// the micro source: both missing is the explicit "not logged yet" marker
/// (exit 0), any other read failure of either source is the typed
/// `uncertain` refusal naming the tart source (exit 6), and a readable
/// tail is the same concatenation as always — tart stream first, then the
/// project log. Nothing is swallowed into an empty success.
#[test]
fn logs_without_any_tart_log_source_marks_none_yet() {
    let p = Project::applied(
        "pt-log-none",
        &["web"],
        &machine("web", "    policy: {exec: {mode: allow}}\n"),
    );
    let _ = fs::remove_file(p.slot("web").join("tart.log"));
    let _ = fs::remove_file(p.home.join("logs").join("web.log"));
    let out = p.run(&["logs", "web"], &[]);
    assert_eq!(code(&out), Some(0), "{}", out_str(&out));
    assert_eq!(
        stdout(&out),
        "[provider]\n(no provider log yet)\n\n[boot] unavailable\n[agent] unavailable\n"
    );
}

#[test]
fn logs_refuses_when_the_tart_stream_cannot_be_read() {
    let p = Project::applied(
        "pt-log-tartdir",
        &["web"],
        &machine("web", "    policy: {exec: {mode: allow}}\n"),
    );
    let tart_log = p.slot("web").join("tart.log");
    let _ = fs::remove_file(&tart_log);
    fs::create_dir(&tart_log).unwrap();
    let out = p.run(&["logs", "web"], &[]);
    assert_eq!(code(&out), Some(6), "{}", out_str(&out));
    assert!(
        stderr(&out).contains("cannot read the provider log for 'web': tart "),
        "{}",
        out_str(&out)
    );
    assert!(
        stderr(&out).contains(tart_log.to_str().unwrap()),
        "{}",
        out_str(&out)
    );
    assert!(stdout(&out).is_empty(), "{}", out_str(&out));
}

#[test]
fn logs_refuses_when_the_project_log_cannot_be_read() {
    let p = Project::applied(
        "pt-log-projdir",
        &["web"],
        &machine("web", "    policy: {exec: {mode: allow}}\n"),
    );
    let project_log = p.home.join("logs").join("web.log");
    let _ = fs::remove_file(&project_log);
    fs::create_dir(&project_log).unwrap();
    let out = p.run(&["logs", "web"], &[]);
    assert_eq!(code(&out), Some(6), "{}", out_str(&out));
    assert!(
        stderr(&out).contains("cannot read the provider log for 'web': tart "),
        "{}",
        out_str(&out)
    );
    assert!(
        stderr(&out).contains(project_log.to_str().unwrap()),
        "{}",
        out_str(&out)
    );
    assert!(stdout(&out).is_empty(), "{}", out_str(&out));
}

/// A present source that has logged nothing is a successful empty read, not
/// the "not logged yet" verdict: the marker is reserved for BOTH sources
/// missing (the `log_tail` decision), so an empty `tart.log` beside a still
/// missing project log is exit 0 with an empty `[provider]` body.
#[test]
fn logs_empty_tart_stream_without_the_project_log_is_an_empty_success() {
    let p = Project::applied(
        "pt-log-empty-tart",
        &["web"],
        &machine("web", "    policy: {exec: {mode: allow}}\n"),
    );
    fs::write(p.slot("web").join("tart.log"), "").unwrap();
    let _ = fs::remove_file(p.home.join("logs").join("web.log"));
    let out = p.run(&["logs", "web"], &[]);
    assert_eq!(code(&out), Some(0), "{}", out_str(&out));
    assert_eq!(
        stdout(&out),
        "[provider]\n\n[boot] unavailable\n[agent] unavailable\n"
    );
}

/// The mirror case: the project log present but empty while the `tart run`
/// stream has not been written yet — the same successful empty read with no
/// marker, because the marker answers only BOTH sources missing.
#[test]
fn logs_empty_project_log_without_the_tart_stream_is_an_empty_success() {
    let p = Project::applied(
        "pt-log-empty-proj",
        &["web"],
        &machine("web", "    policy: {exec: {mode: allow}}\n"),
    );
    let _ = fs::remove_file(p.slot("web").join("tart.log"));
    fs::write(p.home.join("logs").join("web.log"), "").unwrap();
    let out = p.run(&["logs", "web"], &[]);
    assert_eq!(code(&out), Some(0), "{}", out_str(&out));
    assert_eq!(
        stdout(&out),
        "[provider]\n\n[boot] unavailable\n[agent] unavailable\n"
    );
}

/// The readable case keeps the exact two-source concatenation: the machine's
/// `tart run` stream first, then the project log, redacted and bounded.
#[test]
fn logs_concatenates_the_tart_stream_and_the_project_log_in_order() {
    let p = Project::applied(
        "pt-log-tail",
        &["web"],
        &machine("web", "    policy: {exec: {mode: allow}}\n"),
    );
    fs::write(
        p.slot("web").join("tart.log"),
        "tart run boot line\nsecond line\n",
    )
    .unwrap();
    fs::write(p.home.join("logs").join("web.log"), "holder line\n").unwrap();
    let out = p.run(&["logs", "web"], &[]);
    assert_eq!(code(&out), Some(0), "{}", out_str(&out));
    assert_eq!(
        stdout(&out),
        "[provider]\ntart run boot line\nsecond line\nholder line\n\n[boot] unavailable\n[agent] unavailable\n"
    );
}

// The actual CLI must not use a live record with a stale or malformed
// publication, even when the registry contains an otherwise valid machine.
#[test]
fn stale_tart_attempt_publication_is_never_a_guest_or_stop_target() {
    let p = Project::applied(
        "pt-stalepub",
        &["web"],
        &machine("web", "    policy: {exec: {mode: allow}}\n"),
    );
    let path = p.slot("web").join("runtime.json");
    let record = p.slot("web").join("instance.conf");
    let pid: u32 = p.record("web")["PID"].parse().unwrap();
    let original = fs::read(&path).unwrap();
    let original_record = fs::read_to_string(&record).unwrap();
    let mut foreign = json_file(&path);
    foreign["start_seconds"] = json!(p.record("web")["PROC_START"].parse::<u64>().unwrap() + 1);
    for replacement in [
        Some(serde_json::to_vec(&foreign).unwrap()),
        Some(b"not json".to_vec()),
        None,
    ] {
        if let Some(bytes) = replacement {
            fs::write(&path, bytes).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        assert_no_tart_effects(&p, pid);
        fs::write(&path, &original).unwrap();
    }
    fs::write(
        &record,
        format!("{original_record}ATTEMPT_ID={}\n", "a".repeat(32)),
    )
    .unwrap();
    assert_no_tart_effects(&p, pid);
    fs::write(&record, original_record).unwrap();
    assert_success(
        &p.run(&["stop"], &[]),
        "normal stop with original exact record",
    );
}

fn assert_no_tart_effects(p: &Project, pid: u32) {
    let before = tart_state_snapshot(p);
    for args in [
        vec!["status"],
        vec!["apply"],
        vec!["exec", "web", "--", "/usr/bin/true"],
        vec!["stats", "web"],
        vec!["logs", "web"],
        vec!["stop"],
        vec!["stop", "--force"],
    ] {
        assert!(alive(pid));
        let calls = p.calls();
        let result = p.run(&args, &[]);
        assert!(
            code(&result).is_some_and(|code| code != 0),
            "{args:?}: {}",
            out_str(&result)
        );
        let after = p.calls();
        assert!(after.starts_with(&calls), "Tart call history changed");
        // Apply's verify_runtimes probes the configured Tart version before
        // observing the record. That single read-only preflight is permitted;
        // no registry query, guest operation or mutation may follow it.
        let expected: &[&str] = if args[0] == "apply" {
            &["--version"]
        } else {
            &[]
        };
        assert_eq!(
            &after[calls.len()..],
            expected,
            "{args:?}: invalid record reached Tart beyond version preflight"
        );
        assert_eq!(tart_state_snapshot(p), before, "{args:?}: state changed");
        assert!(alive(pid), "{args:?}: owned process was stopped");
    }
}

#[derive(Debug, Eq, PartialEq)]
struct TartRecordSnapshot {
    device: u64,
    inode: u64,
    mode: u32,
    bytes: Vec<u8>,
}

fn tart_state_snapshot(p: &Project) -> [Option<TartRecordSnapshot>; 3] {
    use std::os::unix::fs::MetadataExt as _;
    [
        p.home.join("project.json"),
        p.slot("web").join("instance.conf"),
        p.slot("web").join("runtime.json"),
    ]
    .map(|path| match fs::symlink_metadata(&path) {
        Ok(meta) => {
            assert!(meta.is_file(), "unexpected record type: {}", path.display());
            Some(TartRecordSnapshot {
                device: meta.dev(),
                inode: meta.ino(),
                mode: meta.mode(),
                bytes: fs::read(path).unwrap(),
            })
        }
        Err(error) => {
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
            None
        }
    })
}

#[test]
fn nonzero_guest_poweroff_request_cannot_report_stopped() {
    let p = Project::applied("pt-stop-refuse", &["web"], &machine("web", ""));
    let pid: u32 = p.record("web")["PID"].parse().unwrap();
    let refusal = p.env.tmp.join("fake/poweroff-refuses");
    fs::write(&refusal, "").unwrap();
    let out = p.run(&["stop"], &[]);
    assert_eq!(code(&out), Some(7), "{}", out_str(&out));
    assert!(stderr(&out).contains("did not accept the power-off request"));
    assert_eq!(p.phase("web"), "stopping");
    assert!(alive(pid));
    fs::remove_file(refusal).unwrap();
    assert_success(
        &p.run(&["stop"], &[]),
        "confirmed normal Stop after refusal fixture restored",
    );
}
