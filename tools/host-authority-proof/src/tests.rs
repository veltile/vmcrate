use crate::ledger::{Event, PurgeProof, RetiredAttempt, TerminalProof};
use crate::storage::{Journal, Recorded, sync};
use crate::{Binding, Budget, LeaseKey, Policy, Provider, Refusal, Safety, Scope, Target};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "veltile-host-proof-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
    fn journal(&self) -> PathBuf {
        self.0.join("journal")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
fn budget(cpu: u32, mem: u64, disk: u64) -> Budget {
    Budget {
        vcpu: cpu,
        memory_mib: mem,
        disk_bytes: disk,
    }
}
fn policy() -> Policy {
    Policy {
        schema: "veltile.dev/host-generation-lease/v1".to_owned(),
        installation: [7; 16],
        authorized_uids: vec![1001, 1002],
        certified_fresh: true,
        enabled: true,
        coordinator_sha256: [8; 32],
        broker_sha256: None,
        engine_sha256: [9; 32],
        provider: Provider::LinuxFirecracker,
        limit: budget(2, 768, 4096),
    }
}
fn id(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}
fn target(p: &Policy, n: u8, uid: u32, compute: Budget) -> Target {
    Target {
        binding: Binding {
            key: LeaseKey {
                uid,
                owner: format!("p{}", format!("{n:02x}").repeat(32)),
                machine: "dev".to_owned(),
                generation: id(n + 16),
            },
            scope: Scope {
                uid,
                installation: p.installation,
                coordinator_sha256: p.coordinator_sha256,
                engine_sha256: p.engine_sha256,
                provider: p.provider,
                canonical_state_path_sha256: [n; 32],
                state_device: 1,
                state_mount_id: 2,
                state_inode: u64::from(n),
                state_birth_identity: [n + 80; 32],
            },
            disk_id: id(n + 64),
            manifest_sha256: [n + 100; 32],
            image_sha256: [n + 120; 32],
            compute,
        },
        attempt: id(n + 32),
        spec_sha256: None,
    }
}
fn initialize(path: &Path, p: &Policy) {
    let mut file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    serde_json::to_writer(&mut file, p).unwrap();
    file.write_all(b"\n").unwrap();
    sync(&file).unwrap();
    let mut anchor = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path.with_file_name("ledger-tip"))
        .unwrap();
    Journal::initialize_anchor(&mut file, &mut anchor, p).unwrap();
}
fn open(path: &Path, p: &Policy) -> crate::Decision<Journal> {
    Journal::open(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap(),
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.with_file_name("ledger-tip"))?,
        p,
    )
}
fn reserve(j: &mut Journal, t: Vec<Target>) -> crate::Decision<Recorded> {
    j.record(Event::Reserve(t), Some(Safety::fixture()))
}
fn dispatch(j: &mut Journal, t: Target) -> crate::Decision<Recorded> {
    j.record(Event::Dispatch(t), Some(Safety::fixture()))
}
fn terminal(n: u8) -> TerminalProof {
    TerminalProof::LinuxFirecracker {
        terminal: [n; 32],
        child_wait: [n + 1; 32],
        stop_intent: [n + 2; 32],
        guest_ack: [n + 3; 32],
        launch_commit: [n + 4; 32],
    }
}
fn purge(proof: TerminalProof) -> PurgeProof {
    PurgeProof::LinuxFirecracker {
        plan: [220; 32],
        ledger_tip: [221; 32],
        completion: [222; 32],
        terminal_chain: proof,
    }
}

#[test]
fn all_uid_batches_share_exact_cpu_memory_disk_and_fail_atomically() {
    let p = policy();
    let t = Temp::new();
    initialize(&t.journal(), &p);
    let a = target(&p, 1, 1001, budget(1, 256, 2048));
    let mut j = open(&t.journal(), &p).unwrap();
    let before = std::fs::read(t.journal()).unwrap();
    for cost in [
        budget(2, 128, 512),
        budget(1, 600, 512),
        budget(1, 128, 3000),
    ] {
        assert_eq!(
            reserve(&mut j, vec![a.clone(), target(&p, 2, 1002, cost)]),
            Err(Refusal::Capacity)
        );
        assert_eq!(j.summary().unwrap().charged, Budget::default());
        assert_eq!(std::fs::read(t.journal()).unwrap(), before);
    }
    assert_eq!(
        reserve(&mut j, vec![a, target(&p, 2, 1002, budget(1, 256, 2048))]),
        Ok(Recorded::Changed)
    );
    assert_eq!(j.summary().unwrap().charged, budget(2, 512, 4096));
}

#[test]
fn wrong_uid_scope_alias_generation_disk_and_unknown_pressure_refuse() {
    let p = policy();
    let t = Temp::new();
    initialize(&t.journal(), &p);
    let a = target(&p, 1, 1001, budget(1, 256, 1024));
    let mut j = open(&t.journal(), &p).unwrap();
    let mut mismatched_uid = a.clone();
    mismatched_uid.binding.key.uid = 1002;
    assert!(!mismatched_uid.valid(&p));
    assert!(a.valid(&p));
    assert_eq!(
        j.record(Event::Reserve(vec![a.clone()]), None),
        Err(Refusal::UnknownHeadroom)
    );
    let unsafe_sample = Safety {
        captured: std::time::Instant::now(),
        normal: false,
    };
    assert_eq!(
        j.record(Event::Reserve(vec![a.clone()]), Some(unsafe_sample)),
        Err(Refusal::Pressure)
    );
    reserve(&mut j, vec![a.clone()]).unwrap();
    let mut alias = target(&p, 2, 1002, budget(1, 128, 512));
    alias.binding.scope.canonical_state_path_sha256 = a.binding.scope.canonical_state_path_sha256;
    assert_eq!(reserve(&mut j, vec![alias]), Err(Refusal::Identity));
    let mut alias = target(&p, 2, 1002, budget(1, 128, 512));
    alias.binding.scope.state_inode = a.binding.scope.state_inode;
    assert_eq!(reserve(&mut j, vec![alias]), Err(Refusal::Identity));
    let mut alias = target(&p, 2, 1002, budget(1, 128, 512));
    alias.binding.disk_id = a.binding.disk_id;
    assert_eq!(reserve(&mut j, vec![alias]), Err(Refusal::Identity));
    let mut alias = target(&p, 2, 1002, budget(1, 128, 512));
    alias.binding.key.generation = a.binding.key.generation;
    assert_eq!(reserve(&mut j, vec![alias]), Err(Refusal::Identity));
    let mut foreign = target(&p, 2, 1002, budget(1, 128, 512));
    foreign.binding.key.uid = 1003;
    assert_eq!(reserve(&mut j, vec![foreign]), Err(Refusal::Identity));
}

#[test]
fn stop_retains_full_budget_resume_same_lease_whole_generation_purge_once() {
    let p = policy();
    let t = Temp::new();
    initialize(&t.journal(), &p);
    let a = target(&p, 1, 1001, p.limit);
    let mut j = open(&t.journal(), &p).unwrap();
    reserve(&mut j, vec![a.clone()]).unwrap();
    dispatch(&mut j, a.clone()).unwrap();
    assert_eq!(dispatch(&mut j, a.clone()), Err(Refusal::Uncertain));
    assert!(
        j.record(
            Event::Cancel {
                target: a.clone(),
                never_dispatched_sha256: [111; 32]
            },
            None
        )
        .is_err()
    );
    let one = terminal(11);
    j.record(
        Event::Stop {
            target: a.clone(),
            proof: one,
        },
        None,
    )
    .unwrap();
    assert_eq!(j.summary().unwrap().charged, p.limit);
    assert!(reserve(&mut j, vec![target(&p, 2, 1002, budget(1, 128, 512))]).is_err());
    j.record(
        Event::Resume {
            previous: a.clone(),
            previous_terminal_sha256: one.digest().unwrap(),
            next_attempt: id(91),
        },
        Some(Safety::fixture()),
    )
    .unwrap();
    let mut b = a.clone();
    b.attempt = id(91);
    dispatch(&mut j, b.clone()).unwrap();
    let two = terminal(40);
    j.record(
        Event::Stop {
            target: b.clone(),
            proof: two,
        },
        None,
    )
    .unwrap();
    let retired = vec![
        RetiredAttempt {
            attempt: a.attempt.clone(),
            terminal_chain_sha256: one.digest().unwrap(),
        },
        RetiredAttempt {
            attempt: b.attempt.clone(),
            terminal_chain_sha256: two.digest().unwrap(),
        },
    ];
    assert!(
        j.record(
            Event::Purge {
                target: b.clone(),
                retired: retired[1..].to_vec(),
                proof: purge(two)
            },
            None
        )
        .is_err()
    );
    assert!(
        j.record(
            Event::Purge {
                target: b.clone(),
                retired: retired.clone(),
                proof: purge(one)
            },
            None
        )
        .is_err()
    );
    let event = Event::Purge {
        target: b.clone(),
        retired,
        proof: purge(two),
    };
    assert_eq!(j.record(event.clone(), None), Ok(Recorded::Changed));
    assert_eq!(j.record(event, None), Ok(Recorded::AlreadyRecorded));
    assert_eq!(j.summary().unwrap().charged, Budget::default());
    drop(j);
    let mut j = open(&t.journal(), &p).unwrap();
    assert_eq!(j.summary().unwrap().remaining_quota, p.limit);
}

#[test]
fn distinct_schema_foreign_policy_and_torn_tail_never_truncate() {
    let p = policy();
    let t = Temp::new();
    initialize(&t.journal(), &p);
    let mut other = p.clone();
    other.schema = "veltile.dev/account-generation-lease/v2".to_owned();
    assert!(open(&t.journal(), &other).is_err());
    let mut j = open(&t.journal(), &p).unwrap();
    reserve(&mut j, vec![target(&p, 1, 1001, budget(1, 256, 1024))]).unwrap();
    drop(j);
    OpenOptions::new()
        .append(true)
        .open(t.journal())
        .unwrap()
        .write_all(b"{torn")
        .unwrap();
    let raw = std::fs::read(t.journal()).unwrap();
    assert!(matches!(open(&t.journal(), &p), Err(Refusal::Corrupt)));
    assert!(matches!(open(&t.journal(), &p), Err(Refusal::Corrupt)));
    assert_eq!(std::fs::read(t.journal()).unwrap(), raw);
}

const CHILD_MODE: &str = "VELTILE_HOST_PROOF_TEST_CHILD";
const CHILD_PATH: &str = "VELTILE_HOST_PROOF_TEST_PATH";
#[test]
fn host_ledger_subprocess_fixture() {
    let Some(mode) = std::env::var_os(CHILD_MODE) else {
        return;
    };
    let path = PathBuf::from(std::env::var_os(CHILD_PATH).unwrap());
    let p = policy();
    match mode.to_str().unwrap() {
        "holder" => {
            let mut j = open(&path, &p).unwrap();
            reserve(&mut j, vec![target(&p, 1, 1001, p.limit)]).unwrap();
            std::io::stdout().write_all(b"host-lease-held\n").unwrap();
            std::io::stdout().flush().unwrap();
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            assert_eq!(line, "done\n");
        }
        "contender-busy" => assert!(matches!(open(&path, &p), Err(Refusal::Busy))),
        "contender-charged" => {
            let mut j = open(&path, &p).unwrap();
            assert_eq!(
                reserve(&mut j, vec![target(&p, 2, 1002, budget(1, 128, 512))]),
                Err(Refusal::Capacity)
            );
        }
        "crash" => {
            let mut j = open(&path, &p).unwrap();
            let a = target(&p, 1, 1001, p.limit);
            reserve(&mut j, vec![a.clone()]).unwrap();
            dispatch(&mut j, a).unwrap();
            std::process::exit(73);
        }
        _ => panic!("unknown test fixture"),
    }
}
fn child(path: &Path, mode: &str) -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "tests::host_ledger_subprocess_fixture",
        "--nocapture",
    ])
    .env(CHILD_MODE, mode)
    .env(CHILD_PATH, path);
    cmd
}
#[test]
fn two_real_processes_contend_on_one_inode_with_distinct_fixture_uids() {
    let p = policy();
    let t = Temp::new();
    initialize(&t.journal(), &p);
    let mut holder = child(&t.journal(), "holder")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut read = BufReader::new(holder.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        assert!(read.read_line(&mut line).unwrap() > 0);
        if line.trim() == "host-lease-held" {
            break;
        }
    }
    let contender = child(&t.journal(), "contender-busy").output().unwrap();
    holder.stdin.take().unwrap().write_all(b"done\n").unwrap();
    assert!(holder.wait().unwrap().success());
    assert!(contender.status.success());
    assert!(
        child(&t.journal(), "contender-charged")
            .output()
            .unwrap()
            .status
            .success()
    );
    let mut j = open(&t.journal(), &p).unwrap();
    assert_eq!(j.summary().unwrap().charged, p.limit);
}
#[test]
fn abrupt_child_exit_after_dispatch_persists_charge_and_denies_second_effect() {
    let p = policy();
    let t = Temp::new();
    initialize(&t.journal(), &p);
    assert_eq!(
        child(&t.journal(), "crash").output().unwrap().status.code(),
        Some(73)
    );
    let mut j = open(&t.journal(), &p).unwrap();
    let a = target(&p, 1, 1001, p.limit);
    assert_eq!(j.summary().unwrap().charged, p.limit);
    assert_eq!(dispatch(&mut j, a.clone()), Err(Refusal::Uncertain));
    assert!(
        j.record(
            Event::Cancel {
                target: a,
                never_dispatched_sha256: [112; 32]
            },
            None
        )
        .is_err()
    );
    assert!(reserve(&mut j, vec![target(&p, 2, 1002, budget(1, 128, 512))]).is_err());
}
#[test]
fn separate_tip_refuses_clean_prefix_rollback_and_unanchored_suffix() {
    let p = policy();
    let t = Temp::new();
    initialize(&t.journal(), &p);
    let genesis = std::fs::read(t.journal()).unwrap();
    let anchor = t.0.join("ledger-tip");
    let initial_tip = std::fs::read(&anchor).unwrap();
    let mut j = open(&t.journal(), &p).unwrap();
    reserve(&mut j, vec![target(&p, 1, 1001, budget(1, 256, 512))]).unwrap();
    drop(j);
    let current = std::fs::read(t.journal()).unwrap();
    let current_tip = std::fs::read(&anchor).unwrap();
    std::fs::write(t.journal(), &genesis).unwrap();
    assert!(matches!(open(&t.journal(), &p), Err(Refusal::Uncertain)));
    assert_eq!(std::fs::read(&anchor).unwrap(), current_tip);
    assert_eq!(std::fs::read(t.journal()).unwrap(), genesis);
    std::fs::write(t.journal(), &current).unwrap();
    std::fs::write(&anchor, &initial_tip).unwrap();
    assert!(matches!(open(&t.journal(), &p), Err(Refusal::Uncertain)));
    assert_eq!(std::fs::read(t.journal()).unwrap(), current);
    assert_eq!(std::fs::read(&anchor).unwrap(), initial_tip);
}

#[test]
fn v2_atomic_reserve_dispatch_is_separate_and_unknown_safety_never_mutates() {
    let mut p = policy();
    p.schema = crate::ledger::SCHEMA_V2.to_owned();
    p.broker_sha256 = Some([10; 32]);
    let mut role_alias = p.clone();
    role_alias.broker_sha256 = Some(p.engine_sha256);
    assert!(!role_alias.valid());
    role_alias.broker_sha256 = p.broker_sha256;
    role_alias.engine_sha256 = p.coordinator_sha256;
    assert!(!role_alias.valid());
    let t = Temp::new();
    let path = t.journal();
    let tip = path.with_file_name("ledger-tip");
    initialize(&path, &p);
    let mut bound = target(&p, 1, 1001, budget(1, 256, 1024));
    bound.binding.disk_id = bound.attempt.clone();
    bound.spec_sha256 = Some([11; 32]);
    let before = (std::fs::read(&path).unwrap(), std::fs::read(&tip).unwrap());
    let mut j = open(&path, &p).unwrap();
    j.require_fresh().unwrap();
    assert_eq!(
        j.record(Event::ReserveAndDispatch(bound.clone()), None),
        Err(Refusal::UnknownHeadroom)
    );
    // Real Linux safety is never a positive physical witness in this slice.
    #[cfg(target_os = "linux")]
    assert_eq!(
        j.record(
            Event::ReserveAndDispatch(bound.clone()),
            Some(Safety::unavailable())
        ),
        Err(Refusal::Pressure)
    );
    assert_eq!(j.summary().unwrap().charged, Budget::default());
    assert_eq!(
        (std::fs::read(&path).unwrap(), std::fs::read(&tip).unwrap()),
        before
    );
    assert_eq!(
        j.record(Event::Reserve(vec![bound.clone()]), Some(Safety::fixture())),
        Err(Refusal::Identity)
    );
    let mut zero_owner = bound.clone();
    zero_owner.binding.key.owner = format!("p{}", "0".repeat(64));
    assert!(!zero_owner.valid(&p));
    assert_eq!(
        j.record(
            Event::ReserveAndDispatch(zero_owner),
            Some(Safety::fixture())
        ),
        Err(Refusal::Identity)
    );
    let mut incomplete = bound.clone();
    incomplete.spec_sha256 = None;
    assert_eq!(
        j.record(
            Event::ReserveAndDispatch(incomplete),
            Some(Safety::fixture())
        ),
        Err(Refusal::Identity)
    );
    // Pure model proof only: test-only Safety is never constructed by the
    // Linux root service or serialized as a permit.
    assert_eq!(
        j.record(
            Event::ReserveAndDispatch(bound.clone()),
            Some(Safety::fixture())
        ),
        Ok(Recorded::Changed)
    );
    assert_eq!(j.summary().unwrap().charged, bound.binding.compute);
    assert!(j.require_fresh().is_err());
    let committed = (std::fs::read(&path).unwrap(), std::fs::read(&tip).unwrap());
    assert_eq!(committed.0.iter().filter(|b| **b == b'\n').count(), 2);
    // Header + one immutable frame; no intermediate prepared record.
    assert_eq!(
        j.record(
            Event::ReserveAndDispatch(bound.clone()),
            Some(Safety::fixture())
        ),
        Err(Refusal::Identity)
    );
    assert_eq!(
        j.record(Event::Dispatch(bound.clone()), Some(Safety::fixture())),
        Err(Refusal::Identity)
    );
    assert_eq!(
        j.record(
            Event::Stop {
                target: bound,
                proof: terminal(20)
            },
            None
        ),
        Err(Refusal::Identity)
    );
    assert_eq!(
        (std::fs::read(&path).unwrap(), std::fs::read(&tip).unwrap()),
        committed
    );
    drop(j);
    assert_eq!(
        open(&path, &p).unwrap().summary().unwrap().charged,
        budget(1, 256, 1024)
    );
}

#[test]
fn v1_journal_refuses_v2_effect_and_preserves_original_wire_bytes() {
    let p = policy();
    let t = Temp::new();
    initialize(&t.journal(), &p);
    let mut bound = target(&p, 1, 1001, budget(1, 256, 1024));
    assert!(
        serde_json::to_value(&p)
            .unwrap()
            .get("broker_sha256")
            .is_none()
    );
    assert!(
        serde_json::to_value(&bound)
            .unwrap()
            .get("spec_sha256")
            .is_none()
    );
    let mut null_policy = serde_json::to_value(&p).unwrap();
    null_policy["broker_sha256"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<Policy>(null_policy).is_err());
    let mut null_target = serde_json::to_value(&bound).unwrap();
    null_target["spec_sha256"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<Target>(null_target).is_err());
    bound.spec_sha256 = Some([11; 32]);
    let path = t.journal();
    let tip = path.with_file_name("ledger-tip");
    let prior = (std::fs::read(&path).unwrap(), std::fs::read(&tip).unwrap());
    let mut journal = open(&path, &p).unwrap();
    assert_eq!(
        reserve(&mut journal, vec![bound.clone()]),
        Err(Refusal::Identity)
    );
    assert_eq!(
        journal.record(Event::ReserveAndDispatch(bound), Some(Safety::fixture())),
        Err(Refusal::Identity)
    );
    assert_eq!(
        (std::fs::read(path).unwrap(), std::fs::read(tip).unwrap()),
        prior
    );
}
