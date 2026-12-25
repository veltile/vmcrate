use super::Attempt;
use super::Compute;
use super::ConfirmedStart;
use super::ConfirmedStop;
use super::Pressure;
use super::Refusal;
use super::Request;
use super::Sample;
use super::storage::Genesis;
use super::storage::Journal;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;
#[cfg(unix)]
use std::process::Command;
#[cfg(unix)]
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;

fn genesis() -> Genesis {
    Genesis {
        version: 1,
        install: [13; 16],
        limit: Compute::new(2, 768),
    }
}

fn request(project: char, attempt: char, compute: Compute) -> Request {
    let key = Attempt {
        owner: format!("p{}", project.to_string().repeat(64)),
        machine: "dev".to_owned(),
        generation: "a".repeat(32),
        nonce: attempt.to_string().repeat(32),
    };
    Request {
        target: key,
        compute,
    }
}

fn sample(now: Instant) -> Sample {
    Sample {
        captured: now,
        pressure: Pressure::Normal,
        memory_mib: Some(768),
    }
}

fn initialize(path: &Path, installation: &Genesis) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    serde_json::to_writer(&mut file, installation).unwrap();
    file.write_all(b"\n").unwrap();
    file.sync_all().unwrap();
}

fn open(path: &Path, installation: &Genesis) -> super::Decision<Journal> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    Journal::open_fixture(file, installation)
}

#[test]
fn pending_is_charged_after_process_reopen_and_duplicate_attempts_cannot_reuse_it() {
    let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "admission-pending");
    let file = dir.join("journal");
    initialize(&file, &genesis());
    let requests = [request('1', '1', Compute::new(2, 512))];
    {
        let now = Instant::now();
        let mut journal = open(&file, &genesis()).unwrap();
        let permit = journal.reserve(sample(now), &requests, now).unwrap();
        assert!(permit.contains(&requests[0].target));
        journal.finish_fixture().unwrap();
    }
    let mut journal = open(&file, &genesis()).unwrap();
    assert_eq!(journal.committed().unwrap(), Compute::new(2, 512));
    let now = Instant::now();
    for invalid in [
        request('1', '1', Compute::new(1, 256)),
        request('1', '2', Compute::new(1, 256)),
    ] {
        assert_eq!(
            journal.reserve(sample(now), &[invalid], now).unwrap_err(),
            Refusal::Identity,
        );
    }
    assert_eq!(
        journal
            .reserve(sample(now), &[request('2', '1', Compute::new(1, 256))], now)
            .unwrap_err(),
        Refusal::Capacity,
    );
    assert_eq!(journal.committed().unwrap(), Compute::new(2, 512));
}

#[test]
fn only_matching_terminal_proof_releases_and_release_is_never_counted_twice() {
    let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "admission-release");
    let file = dir.join("journal");
    initialize(&file, &genesis());
    let first = request('1', '1', Compute::new(2, 512));
    let wrong = request('1', '2', Compute::new(2, 512));
    let now = Instant::now();
    let mut journal = open(&file, &genesis()).unwrap();
    journal
        .reserve(sample(now), std::slice::from_ref(&first), now)
        .unwrap();
    journal
        .commit(ConfirmedStart(first.target.clone()))
        .unwrap();
    let stop = |target| ConfirmedStop {
        target,
        receipt: "3".repeat(64),
    };
    assert_eq!(journal.release(stop(wrong.target)), Err(Refusal::Identity));
    assert_eq!(journal.committed().unwrap(), first.compute);
    journal.release(stop(first.target.clone())).unwrap();
    assert_eq!(journal.release(stop(first.target)), Err(Refusal::Identity));
    journal.finish_fixture().unwrap();
    let held = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file)
        .unwrap();
    assert_eq!(
        Journal::open(held, &genesis()).unwrap_err(),
        Refusal::Corrupt
    );
    assert_eq!(
        open(&file, &genesis()).unwrap().committed().unwrap(),
        Compute::default()
    );
}

#[test]
fn stale_unknown_pressure_or_a_batch_that_does_not_fit_changes_no_bytes() {
    let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "admission-sample");
    let file = dir.join("journal");
    initialize(&file, &genesis());
    let snapshot = std::fs::read(&file).unwrap();
    let mut journal = open(&file, &genesis()).unwrap();
    let requested = [request('1', '1', Compute::new(1, 256))];
    let now = Instant::now();
    for (observation, expected) in [
        (
            Sample {
                pressure: Pressure::Warn,
                ..sample(now)
            },
            Refusal::Pressure,
        ),
        (
            Sample {
                pressure: Pressure::Unknown,
                ..sample(now)
            },
            Refusal::UnknownHeadroom,
        ),
        (
            Sample {
                memory_mib: None,
                ..sample(now)
            },
            Refusal::UnknownHeadroom,
        ),
        (
            sample(now.checked_sub(Duration::from_secs(3)).unwrap()),
            Refusal::Stale,
        ),
        (sample(now + Duration::from_secs(3)), Refusal::Stale),
    ] {
        assert_eq!(
            journal.reserve(observation, &requested, now).unwrap_err(),
            expected
        );
    }
    assert_eq!(
        journal
            .reserve(
                sample(now),
                &[
                    requested[0].clone(),
                    request('2', '1', Compute::new(2, 512))
                ],
                now
            )
            .unwrap_err(),
        Refusal::Capacity,
    );
    assert_eq!(std::fs::read(file).unwrap(), snapshot);
}

#[test]
fn enrolled_replay_and_static_veto_never_invent_or_double_spend_capacity() {
    let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "account-static");
    let file = dir.join("journal");
    initialize(&file, &genesis());
    let open_native = || {
        let fd = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&file)
            .unwrap();
        Journal::open(fd, &genesis()).unwrap()
    };
    let mut first = open_native();
    let one = request('1', '1', Compute::new(1, 256));
    let other = request('2', '1', Compute::new(2, 512));
    let snapshot = std::fs::read(&file).unwrap();
    let observe = |pressure| super::StaticPressure {
        pressure,
        captured: Instant::now(),
    };
    assert_eq!(
        first.reserve_static(observe(Pressure::Unknown), std::slice::from_ref(&one)),
        Err(Refusal::UnknownHeadroom),
    );
    assert_eq!(
        first.reserve_static(observe(Pressure::Normal), &[one.clone(), other.clone()]),
        Err(Refusal::Capacity),
    );
    assert_eq!(std::fs::read(&file).unwrap(), snapshot);
    first
        .reserve_static(observe(Pressure::Normal), std::slice::from_ref(&one))
        .unwrap();
    assert_eq!(first.require_reserved(&one), Ok(()));
    let wrong_resources = Request {
        compute: Compute::new(2, 256),
        ..one
    };
    assert_eq!(
        first.require_reserved(&wrong_resources),
        Err(Refusal::Identity)
    );
    first.finish_fixture().unwrap();
    let mut later = open_native();
    assert_eq!(later.committed().unwrap(), Compute::new(1, 256));
    assert_eq!(
        later.reserve_static(observe(Pressure::Normal), &[other]),
        Err(Refusal::Capacity),
    );
}

#[test]
fn a_torn_tail_and_foreign_installation_fail_closed_without_truncation() {
    let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "admission-torn");
    let file = dir.join("journal");
    initialize(&file, &genesis());
    let foreign = Genesis {
        install: [17; 16],
        ..genesis()
    };
    assert_eq!(open(&file, &foreign).unwrap_err(), Refusal::Identity);
    let mut held = OpenOptions::new().append(true).open(&file).unwrap();
    held.write_all(b"{\"index\":").unwrap();
    drop(held);
    let snapshot = std::fs::read(&file).unwrap();
    assert_eq!(open(&file, &genesis()).unwrap_err(), Refusal::Corrupt);
    assert_eq!(std::fs::read(file).unwrap(), snapshot);
}

#[cfg(unix)]
const CHILD: &str = "application::admission::journal::tests::account_race_child";
#[cfg(unix)]
const PATH_ENV: &str = "VMCRATE_TEST_ACCOUNT_JOURNAL";
#[cfg(unix)]
const PROJECT_ENV: &str = "VMCRATE_TEST_ACCOUNT_PROJECT";

#[test]
#[cfg(unix)]
fn two_separate_processes_cannot_double_book_a_single_account_budget() {
    let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "admission-race");
    let file = dir.join("journal");
    initialize(&file, &genesis());
    let run = |project: &str| {
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", CHILD, "--nocapture"])
            .env(PATH_ENV, &file)
            .env(PROJECT_ENV, project)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let a = run("1");
    let b = run("2");
    let children = [a.wait_with_output().unwrap(), b.wait_with_output().unwrap()];
    for child in &children {
        assert!(child.status.success());
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
    }
    let mut journal = open(&file, &genesis()).unwrap();
    let now = Instant::now();
    assert_eq!(journal.committed().unwrap(), Compute::new(2, 768));
    let winners = (['1', '2'])
        .into_iter()
        .filter(|project| {
            let attempt = request(*project, '1', Compute::new(2, 768)).target;
            journal.commit(ConfirmedStart(attempt)).is_ok()
        })
        .count();
    assert_eq!(winners, 1);
    assert_eq!(
        journal
            .reserve(sample(now), &[request('3', '1', Compute::new(1, 256))], now)
            .unwrap_err(),
        Refusal::Capacity,
    );
}

#[test]
#[cfg(unix)]
fn account_race_child() {
    let Some(path) = std::env::var_os(PATH_ENV) else {
        return;
    };
    let project = std::env::var(PROJECT_ENV).unwrap().chars().next().unwrap();
    let limit = Instant::now() + Duration::from_secs(5);
    let mut journal = loop {
        let result = open(Path::new(&path), &genesis());
        if matches!(result, Err(Refusal::Busy)) && Instant::now() < limit {
            std::thread::yield_now();
        } else {
            break result.unwrap();
        }
    };
    let now = Instant::now();
    let requests = [request(project, '1', Compute::new(2, 768))];
    let result = journal.reserve(sample(now), &requests, now);
    assert!(result.is_ok() || matches!(result, Err(Refusal::Capacity)));
}

#[test]
fn unresolved_reserves_are_charged_to_live_headroom_even_when_quota_remains() {
    let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "admission-headroom");
    let file = dir.join("journal");
    initialize(&file, &genesis());
    let mut journal = open(&file, &genesis()).unwrap();
    let now = Instant::now();
    let observation = Sample {
        memory_mib: Some(384),
        ..sample(now)
    };
    journal
        .reserve(observation, &[request('1', '1', Compute::new(1, 256))], now)
        .unwrap();
    assert_eq!(
        journal
            .reserve(observation, &[request('2', '1', Compute::new(1, 256))], now)
            .unwrap_err(),
        Refusal::Capacity,
    );
    assert_eq!(journal.committed().unwrap(), Compute::new(1, 256));
}

/// Keep a genuine duplicate of the open-file description in a subprocess
/// after the parent's File has dropped. Stderr is redirected to the held
/// journal FD solely to keep it inherited; the child never writes stderr.
#[cfg(unix)]
fn retain_file_description(file: &std::fs::File) -> std::process::Child {
    use std::io::BufRead as _;
    let mut child = Command::new("/bin/sh")
        .args([
            "-c",
            "printf '%s\\n' retained; IFS= read -r token; test \"$token\" = done",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(file.try_clone().unwrap()))
        .spawn()
        .unwrap();
    let mut ready = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready, "retained\n");
    child
}

#[cfg(unix)]
fn release_retaining_child(mut child: std::process::Child) {
    assert!(child.try_wait().unwrap().is_none());
    child.stdin.take().unwrap().write_all(b"done\n").unwrap();
    assert!(child.wait().unwrap().success());
}

#[cfg(unix)]
#[test]
fn owned_lock_releases_on_drop_but_busy_observer_cannot_unlock_it() {
    let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "admission-inherited-lock");
    let path = dir.join("journal");
    initialize(&path, &genesis());
    let before = std::fs::read(&path).unwrap();
    let fd = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut child = retain_file_description(&fd);
    let journal = Journal::open(fd, &genesis()).unwrap();
    // Failed acquisition must not unlock the legitimately held lock.
    assert_eq!(open(&path, &genesis()).unwrap_err(), Refusal::Busy);
    assert_eq!(open(&path, &genesis()).unwrap_err(), Refusal::Busy);
    drop(journal);
    assert!(child.try_wait().unwrap().is_none());
    // The child still retains the original OFD; no retries or waits.
    let next = open(&path, &genesis());
    // Reap the fixture even when the baseline returned Busy; the result
    // was captured while the child still retained the descriptor.
    release_retaining_child(child);
    let next = next.unwrap();
    assert_eq!(next.committed().unwrap(), Compute::default());
    next.finish_fixture().unwrap();
    assert_eq!(std::fs::read(path).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn failed_replay_releases_owned_lock_while_subprocess_retains_descriptor() {
    let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "admission-inherited-error");
    let path = dir.join("journal");
    initialize(&path, &genesis());
    // Write an otherwise valid fixture release. Production cannot authorize
    // this historical event and must reject it without changing the bytes.
    let mut fixture = open(&path, &genesis()).unwrap();
    let requested = request('1', '1', Compute::new(1, 256));
    let now = Instant::now();
    fixture
        .reserve(sample(now), std::slice::from_ref(&requested), now)
        .unwrap();
    fixture
        .commit(ConfirmedStart(requested.target.clone()))
        .unwrap();
    fixture
        .release(ConfirmedStop {
            target: requested.target,
            receipt: "3".repeat(64),
        })
        .unwrap();
    fixture.finish_fixture().unwrap();
    let before = std::fs::read(&path).unwrap();
    let fd = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let mut child = retain_file_description(&fd);
    assert_eq!(Journal::open(fd, &genesis()).unwrap_err(), Refusal::Corrupt);
    assert!(child.try_wait().unwrap().is_none());
    // Fixture reader accepts the existing event, but must not receive Busy
    // from the failed production reader's inherited open-file description.
    let next = open(&path, &genesis());
    // Reap the fixture even when the baseline returned Busy; the result
    // was captured while the child still retained the descriptor.
    release_retaining_child(child);
    let next = next.unwrap();
    assert_eq!(next.committed().unwrap(), Compute::default());
    next.finish_fixture().unwrap();
    assert_eq!(std::fs::read(path).unwrap(), before);
}
