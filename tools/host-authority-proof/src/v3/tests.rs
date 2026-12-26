//! Synthetic model evidence only. No guest, provider, broker, or host sample.

use super::ledger::{Ledger, Outcome};
use super::schema::{
    CidRelease, CommitProof, Event, Policy, PurgeProof, RetiredAttempt, SCHEMA, StorageIdentity,
    Target, TerminalProof,
};
use super::storage::Journal;
use crate::ledger::{Binding, Budget, LeaseKey, Provider, Scope};
use crate::storage::Recorded;
use crate::{Decision, Refusal, Safety};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const BOOT: &str = "11111111-1111-1111-1111-111111111111";

fn budget(vcpu: u32, memory_mib: u64, disk_bytes: u64) -> Budget {
    Budget {
        vcpu,
        memory_mib,
        disk_bytes: disk_bytes * (3 << 20),
    }
}

fn policy() -> Policy {
    Policy {
        schema: SCHEMA.into(),
        host_arch: "aarch64".into(),
        installation: [7; 16],
        authorized_uids: vec![1001, 1002],
        certified_fresh: true,
        enabled: true,
        coordinator_sha256: [8; 32],
        engine_sha256: [9; 32],
        broker_sha256: [10; 32],
        catalog_sha256: [11; 32],
        provider: Provider::LinuxFirecracker,
        limit: budget(2, 768, 4096),
    }
}

fn id(n: u8) -> String {
    format!("{n:02x}").repeat(16)
}

fn target(policy: &Policy, n: u8, uid: u32, compute: Budget) -> Target {
    let attempt = id(n + 32);
    Target {
        binding: Binding {
            key: LeaseKey {
                uid,
                owner: format!("p{}", format!("{n:02x}").repeat(32)),
                machine: "dev".into(),
                generation: id(n + 16),
            },
            scope: Scope {
                uid,
                installation: policy.installation,
                coordinator_sha256: policy.coordinator_sha256,
                engine_sha256: policy.engine_sha256,
                provider: policy.provider,
                canonical_state_path_sha256: [n; 32],
                state_device: 1,
                state_inode: u64::from(n),
                state_mount_id: 2,
                state_birth_identity: [n + 80; 32],
            },
            disk_id: attempt.clone(),
            manifest_sha256: [n + 100; 32],
            image_sha256: [n + 120; 32],
            compute,
        },
        attempt,
        spec_sha256: [n + 150; 32],
        boot_id: BOOT.into(),
        workspace_bytes: super::schema::WORKSPACE_BYTES,
        kernel_bytes: 64 << 20,
        rootfs_bytes: (compute.disk_bytes
            - super::schema::WORKSPACE_BYTES
            - (64 << 20)
            - (3 << 20))
            / 3
            - (64 << 20),
        firecracker_bytes: 3 << 20,
        guest_memory_mib: compute.memory_mib,
        provider_memory_max_bytes: compute.memory_mib * (1 << 20),
    }
}

fn storage(n: u64) -> StorageIdentity {
    StorageIdentity {
        device: 1,
        inode: n,
        mount: 2,
    }
}

fn commit(target: &Target, n: u8, backing: StorageIdentity) -> CommitProof {
    CommitProof {
        launch_intent_sha256: [n; 32],
        launch_commit_sha256: [n + 1; 32],
        spec_sha256: target.spec_sha256,
        boot_id: target.boot_id.clone(),
        backing,
        jail: storage(200 + u64::from(n)),
        pid: 1000 + u32::from(n),
        process_birth: u64::from(n) + 11,
        pidfs_device: 3,
        pidfs_inode: 300 + u64::from(n),
        cid: 3 + u32::from(n),
    }
}

fn terminal(commit: &CommitProof, n: u8) -> TerminalProof {
    TerminalProof {
        commit: commit.clone(),
        terminal_v3_sha256: [n; 32],
        terminal_v2_sha256: [n + 1; 32],
        stop_intent_sha256: [n + 2; 32],
        guest_ack_sha256: [n + 3; 32],
        child_wait_sha256: [n + 4; 32],
        guest_flush_confirmed: true,
        child_wait_exited: true,
        child_exit_status: 0,
    }
}

fn successor(prior: &Target) -> Target {
    let mut next = prior.clone();
    next.attempt = id(90);
    next.spec_sha256 = [99; 32];
    next
}

fn purge(attempts: &[(&Target, &TerminalProof)]) -> PurgeProof {
    PurgeProof {
        retired: attempts
            .iter()
            .map(|(target, receipt)| RetiredAttempt {
                attempt: target.attempt.clone(),
                terminal_v3_sha256: receipt.terminal_v3_sha256,
                launch_commit_sha256: receipt.commit.launch_commit_sha256,
                spec_sha256: target.spec_sha256,
                backing: receipt.commit.backing,
                cid: receipt.commit.cid,
            })
            .collect(),
        released_cids: attempts
            .iter()
            .map(|(target, receipt)| CidRelease {
                attempt: target.attempt.clone(),
                cid: receipt.commit.cid,
                launch_intent_sha256: receipt.commit.launch_intent_sha256,
            })
            .collect(),
        last_terminal_v3_sha256: attempts
            .last()
            .map_or([0; 32], |(_, r)| r.terminal_v3_sha256),
        plan_sha256: [70; 32],
        ledger_tip_sha256: [71; 32],
        completion_sha256: [72; 32],
        cid_release_sha256: [73; 32],
        cache_retirement_sha256: [74; 32],
    }
}

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Store(PathBuf);
impl Store {
    fn new() -> Decision<Self> {
        let path = std::env::temp_dir().join(format!(
            "veltile-v3-ledger-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
    fn journal(&self) -> PathBuf {
        self.0.join("journal-v3")
    }
    fn tip(&self) -> PathBuf {
        self.0.join("ledger-tip-v3")
    }
    fn initialize(&self, policy: &Policy) -> Decision<()> {
        let mut journal = create(&self.journal())?;
        let mut anchor = create(&self.tip())?;
        Journal::initialize(&mut journal, &mut anchor, policy)
    }
    fn open(&self, policy: &Policy) -> Decision<Journal> {
        Journal::open(existing(&self.journal())?, existing(&self.tip())?, policy)
    }
    fn bytes(&self) -> Decision<(Vec<u8>, Vec<u8>)> {
        Ok((fs::read(self.journal())?, fs::read(self.tip())?))
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create(path: &Path) -> Decision<File> {
    Ok(OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)?)
}
fn existing(path: &Path) -> Decision<File> {
    Ok(OpenOptions::new().read(true).write(true).open(path)?)
}
fn growth(j: &mut Journal, event: Event) -> Decision<Recorded> {
    j.record(event, Some(Safety::fixture()))
}

struct Chain {
    first: Target,
    first_terminal: TerminalProof,
    next: Target,
    next_terminal: TerminalProof,
}

fn first_stop(j: &mut Journal, p: &Policy) -> Decision<(Target, TerminalProof)> {
    let first = target(p, 1, 1001, p.limit);
    let proof = commit(&first, 20, storage(101));
    let stopped = terminal(&proof, 30);
    assert_eq!(
        growth(j, Event::ReserveAndDispatch(first.clone()))?,
        Recorded::Changed
    );
    assert_eq!(j.summary()?.charged, p.limit);
    assert_eq!(
        j.record(
            Event::Stop {
                target: first.clone(),
                proof: stopped.clone()
            },
            None
        ),
        Err(Refusal::Uncertain)
    );
    assert_eq!(
        j.record(
            Event::Commit {
                target: first.clone(),
                proof: proof.clone()
            },
            None
        )?,
        Recorded::Changed
    );
    assert_eq!(
        j.record(
            Event::Commit {
                target: first.clone(),
                proof
            },
            None
        )?,
        Recorded::AlreadyRecorded
    );
    assert_eq!(
        j.record(
            Event::Stop {
                target: first.clone(),
                proof: stopped.clone()
            },
            None
        )?,
        Recorded::Changed
    );
    assert_eq!(j.summary()?.charged, p.limit);
    Ok((first, stopped))
}

// Exact pre-boxed externally tagged variant and field order. References have
// the same Serialize representation as the original owned Target fields.
fn original_resume_wire(
    previous: &Target,
    prior: &TerminalProof,
    next: &Target,
) -> Decision<Vec<u8>> {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "snake_case")]
    enum Original<'a> {
        ResumeAndDispatch {
            previous: &'a Target,
            prior: &'a TerminalProof,
            next: &'a Target,
        },
    }
    serde_json::to_vec(&Original::ResumeAndDispatch {
        previous,
        prior,
        next,
    })
    .map_err(|_| Refusal::Corrupt)
}

fn stopped_chain(j: &mut Journal, p: &Policy) -> Decision<Chain> {
    let (first, first_terminal) = first_stop(j, p)?;
    let next = successor(&first);
    let resume = Event::ResumeAndDispatch {
        previous: first.clone(),
        prior: first_terminal.clone(),
        next: Box::new(next.clone()),
    };
    let old_wire = original_resume_wire(&first, &first_terminal, &next)?;
    assert_eq!(
        serde_json::to_vec(&resume).map_err(|_| Refusal::Corrupt)?,
        old_wire
    );
    assert_eq!(
        serde_json::from_slice::<Event>(&old_wire).map_err(|_| Refusal::Corrupt)?,
        resume
    );
    assert_eq!(growth(j, resume.clone())?, Recorded::Changed);
    assert!(growth(j, resume).is_err());
    assert_eq!(j.summary()?.charged, p.limit);
    let committed = commit(&next, 45, first_terminal.commit.backing);
    let next_terminal = terminal(&committed, 50);
    assert_eq!(
        j.record(
            Event::Commit {
                target: next.clone(),
                proof: committed
            },
            None
        )?,
        Recorded::Changed
    );
    assert_eq!(
        j.record(
            Event::Stop {
                target: next.clone(),
                proof: next_terminal.clone()
            },
            None
        )?,
        Recorded::Changed
    );
    assert_eq!(j.summary()?.charged, p.limit);
    Ok(Chain {
        first,
        first_terminal,
        next,
        next_terminal,
    })
}

#[test]
fn v3_ordered_create_commit_stop_resume_commit_stop_purge_releases_once() -> Decision<()> {
    let p = policy();
    let store = Store::new()?;
    store.initialize(&p)?;
    let mut j = store.open(&p)?;
    let chain = stopped_chain(&mut j, &p)?;
    assert_eq!(chain.next.binding, chain.first.binding);
    assert_ne!(chain.next.attempt, chain.first.attempt);
    assert_eq!(
        chain.next_terminal.commit.backing,
        chain.first_terminal.commit.backing
    );
    let proof = purge(&[
        (&chain.first, &chain.first_terminal),
        (&chain.next, &chain.next_terminal),
    ]);
    let event = Event::Purge {
        target: chain.next,
        proof,
    };
    assert_eq!(j.record(event.clone(), None)?, Recorded::Changed);
    assert_eq!(j.summary()?.charged, Budget::default());
    let bytes = store.bytes()?;
    assert_eq!(j.record(event, None)?, Recorded::AlreadyRecorded);
    assert_eq!(store.bytes()?, bytes);
    drop(j);
    let mut reopened = store.open(&p)?;
    assert_eq!(reopened.summary()?.remaining_quota, p.limit);
    assert_eq!(reopened.summary()?.active_leases, 0);
    Ok(())
}

#[test]
fn v3_create_resume_rejects_wrong_tuple_scope_prior_commit_spec_backing_and_boot() -> Decision<()> {
    let p = policy();
    let store = Store::new()?;
    store.initialize(&p)?;
    let mut j = store.open(&p)?;
    let mut bad_create = target(&p, 1, 1001, p.limit);
    bad_create.binding.disk_id = id(1);
    let initial = store.bytes()?;
    assert_eq!(
        growth(&mut j, Event::ReserveAndDispatch(bad_create)),
        Err(Refusal::Identity)
    );
    assert_eq!(store.bytes()?, initial);
    let (first, prior) = first_stop(&mut j, &p)?;
    let next = successor(&first);
    let before = store.bytes()?;
    for case in [
        "terminal",
        "commit",
        "prior-spec",
        "backing",
        "uid",
        "owner",
        "scope",
        "image",
        "compute",
        "disk",
        "attempt",
        "spec",
        "boot",
    ] {
        let mut wrong_prior = prior.clone();
        let mut wrong_next = next.clone();
        match case {
            "terminal" => wrong_prior.terminal_v3_sha256 = [200; 32],
            "commit" => wrong_prior.commit.launch_commit_sha256 = [200; 32],
            "prior-spec" => wrong_prior.commit.spec_sha256 = [200; 32],
            "backing" => wrong_prior.commit.backing = storage(901),
            "uid" => {
                wrong_next.binding.key.uid = 1002;
                wrong_next.binding.scope.uid = 1002;
            }
            "owner" => wrong_next.binding.key.owner = format!("p{}", "f".repeat(64)),
            "scope" => wrong_next.binding.scope.state_inode += 1,
            "image" => wrong_next.binding.image_sha256 = [200; 32],
            "compute" => wrong_next.binding.compute.memory_mib -= 1,
            "disk" => wrong_next.binding.disk_id = id(200),
            "attempt" => wrong_next.attempt = first.attempt.clone(),
            "spec" => wrong_next.spec_sha256 = first.spec_sha256,
            "boot" => wrong_next.boot_id = "22222222-2222-2222-2222-222222222222".into(),
            _ => {}
        }
        assert!(
            growth(
                &mut j,
                Event::ResumeAndDispatch {
                    previous: first.clone(),
                    prior: wrong_prior,
                    next: Box::new(wrong_next)
                }
            )
            .is_err(),
            "{case}"
        );
        assert_eq!(store.bytes()?, before);
        assert_eq!(j.summary()?.charged, p.limit);
    }
    assert_eq!(
        growth(
            &mut j,
            Event::ResumeAndDispatch {
                previous: first,
                prior: prior.clone(),
                next: Box::new(next.clone())
            }
        )?,
        Recorded::Changed
    );
    let wrong = commit(&next, 45, storage(902));
    let before = store.bytes()?;
    assert!(
        j.record(
            Event::Commit {
                target: next.clone(),
                proof: wrong
            },
            None
        )
        .is_err()
    );
    assert_eq!(store.bytes()?, before);
    let committed = commit(&next, 45, prior.commit.backing);
    assert_eq!(
        j.record(
            Event::Commit {
                target: next,
                proof: committed
            },
            None
        )?,
        Recorded::Changed
    );
    assert_eq!(j.summary()?.charged, p.limit);
    Ok(())
}

#[test]
fn v3_stop_requires_exact_commit_and_normal_child_wait_and_flush() -> Decision<()> {
    let p = policy();
    let store = Store::new()?;
    store.initialize(&p)?;
    let mut j = store.open(&p)?;
    let t = target(&p, 1, 1001, p.limit);
    let committed = commit(&t, 20, storage(101));
    growth(&mut j, Event::ReserveAndDispatch(t.clone()))?;
    j.record(
        Event::Commit {
            target: t.clone(),
            proof: committed.clone(),
        },
        None,
    )?;
    let exact = terminal(&committed, 30);
    let before = store.bytes()?;
    for case in [
        "commit",
        "spec",
        "pid",
        "boot",
        "backing",
        "child",
        "flush",
        "exit",
        "duplicate",
        "zero",
    ] {
        let mut bad = exact.clone();
        match case {
            "commit" => bad.commit.launch_commit_sha256 = [200; 32],
            "spec" => bad.commit.spec_sha256 = [200; 32],
            "pid" => bad.commit.pid += 1,
            "boot" => bad.commit.boot_id = "22222222-2222-2222-2222-222222222222".into(),
            "backing" => bad.commit.backing = storage(999),
            "child" => bad.child_wait_exited = false,
            "flush" => bad.guest_flush_confirmed = false,
            "exit" => bad.child_exit_status = 1,
            "duplicate" => bad.terminal_v3_sha256 = bad.terminal_v2_sha256,
            "zero" => bad.guest_ack_sha256 = [0; 32],
            _ => {}
        }
        assert!(
            j.record(
                Event::Stop {
                    target: t.clone(),
                    proof: bad
                },
                None
            )
            .is_err(),
            "{case}"
        );
        assert_eq!(store.bytes()?, before);
        assert_eq!(j.summary()?.charged, p.limit);
    }
    assert_eq!(
        j.record(
            Event::Stop {
                target: t.clone(),
                proof: exact.clone()
            },
            None
        )?,
        Recorded::Changed
    );
    assert_eq!(
        j.record(
            Event::Stop {
                target: t,
                proof: exact
            },
            None
        )?,
        Recorded::AlreadyRecorded
    );
    assert_eq!(j.summary()?.charged, p.limit);
    Ok(())
}

#[test]
fn v3_purge_refuses_incomplete_reordered_foreign_cid_or_terminal_and_never_credits_twice()
-> Decision<()> {
    let p = policy();
    let store = Store::new()?;
    store.initialize(&p)?;
    let mut j = store.open(&p)?;
    let chain = stopped_chain(&mut j, &p)?;
    let exact = purge(&[
        (&chain.first, &chain.first_terminal),
        (&chain.next, &chain.next_terminal),
    ]);
    let before = store.bytes()?;
    for case in [
        "missing",
        "order",
        "terminal",
        "backing",
        "cid-missing",
        "cid-order",
        "cid",
        "cid-intent",
        "last",
        "completion",
        "release",
        "cache",
    ] {
        let mut bad = exact.clone();
        match case {
            "missing" => {
                bad.retired.remove(0);
            }
            "order" => bad.retired.reverse(),
            "terminal" => bad.retired[0].terminal_v3_sha256 = [200; 32],
            "backing" => bad.retired[0].backing = storage(999),
            "cid-missing" => {
                bad.released_cids.remove(0);
            }
            "cid-order" => bad.released_cids.reverse(),
            "cid" => bad.released_cids[0].cid += 1,
            "cid-intent" => bad.released_cids[0].launch_intent_sha256 = [200; 32],
            "last" => bad.last_terminal_v3_sha256 = [200; 32],
            "completion" => bad.completion_sha256 = [0; 32],
            "release" => bad.cid_release_sha256 = bad.completion_sha256,
            "cache" => bad.cache_retirement_sha256 = [0; 32],
            _ => {}
        }
        assert!(
            j.record(
                Event::Purge {
                    target: chain.next.clone(),
                    proof: bad
                },
                None
            )
            .is_err(),
            "{case}"
        );
        assert_eq!(store.bytes()?, before);
        assert_eq!(j.summary()?.charged, p.limit);
    }
    let event = Event::Purge {
        target: chain.next.clone(),
        proof: exact.clone(),
    };
    assert_eq!(j.record(event.clone(), None)?, Recorded::Changed);
    let after = store.bytes()?;
    assert_eq!(j.record(event, None)?, Recorded::AlreadyRecorded);
    let mut altered = exact;
    altered.completion_sha256 = [200; 32];
    assert!(
        j.record(
            Event::Purge {
                target: chain.next,
                proof: altered
            },
            None
        )
        .is_err()
    );
    assert_eq!(store.bytes()?, after);
    assert_eq!(j.summary()?.charged, Budget::default());
    Ok(())
}

#[test]
fn v3_global_uid_quota_and_aliases_fail_without_partial_charge() -> Decision<()> {
    let p = policy();
    let mut l = Ledger::new(p.clone())?;
    let a = target(&p, 1, 1001, budget(1, 256, 2048));
    assert_eq!(
        l.apply(&Event::ReserveAndDispatch(a.clone()))?,
        Outcome::Changed
    );
    let before = l.summary()?;
    for case in [
        "capacity",
        "uid",
        "disk",
        "generation",
        "inode",
        "path",
        "owner",
        "nonce",
        "spec",
    ] {
        let mut b = target(&p, 2, 1002, budget(1, 256, 1024));
        match case {
            "capacity" => b = target(&p, 2, 1002, budget(2, 512, 2048)),
            "uid" => b.binding.key.uid = 1003,
            "disk" => {
                b.binding.disk_id = a.binding.disk_id.clone();
                b.attempt = b.binding.disk_id.clone();
            }
            "generation" => b.binding.key.generation = a.binding.key.generation.clone(),
            "inode" => b.binding.scope.state_inode = a.binding.scope.state_inode,
            "path" => {
                b.binding.scope.canonical_state_path_sha256 =
                    a.binding.scope.canonical_state_path_sha256
            }
            "owner" => b.binding.key.owner = a.binding.key.owner.clone(),
            "nonce" => {
                b.attempt = a.attempt.clone();
                b.binding.disk_id = b.attempt.clone();
            }
            "spec" => b.spec_sha256 = a.spec_sha256,
            _ => {}
        }
        assert!(l.apply(&Event::ReserveAndDispatch(b)).is_err(), "{case}");
        assert_eq!(l.summary()?, before);
    }
    Ok(())
}

#[test]
fn v3_duplicate_commit_backing_jail_process_lifetime_and_cid_refused() -> Decision<()> {
    let p = policy();
    let mut l = Ledger::new(p.clone())?;
    let first = target(&p, 1, 1001, budget(1, 256, 1024));
    let mut second = target(&p, 2, 1001, budget(1, 256, 1024));
    second.binding.scope = first.binding.scope;
    second.binding.key.owner = first.binding.key.owner.clone();
    second.binding.key.machine = "other".into();
    l.apply(&Event::ReserveAndDispatch(first.clone()))?;
    l.apply(&Event::ReserveAndDispatch(second.clone()))?;
    let a = commit(&first, 20, storage(101));
    l.apply(&Event::Commit {
        target: first,
        proof: a.clone(),
    })?;
    let good = commit(&second, 45, storage(102));
    for case in ["hash", "backing", "jail", "process", "pidfs", "cid"] {
        let mut wrong = good.clone();
        match case {
            "hash" => wrong.launch_commit_sha256 = a.launch_commit_sha256,
            "backing" => wrong.backing = a.backing,
            "jail" => wrong.jail = a.jail,
            "process" => {
                wrong.pid = a.pid;
                wrong.process_birth = a.process_birth;
            }
            "pidfs" => {
                wrong.pidfs_device = a.pidfs_device;
                wrong.pidfs_inode = a.pidfs_inode;
            }
            "cid" => wrong.cid = a.cid,
            _ => {}
        }
        assert!(
            l.apply(&Event::Commit {
                target: second.clone(),
                proof: wrong
            })
            .is_err(),
            "{case}"
        );
    }
    assert_eq!(
        l.apply(&Event::Commit {
            target: second,
            proof: good
        })?,
        Outcome::Changed
    );
    assert_eq!(l.summary()?.charged, budget(2, 512, 2048));
    Ok(())
}

#[test]
fn v3_stale_after_durable_append_retains_exact_charge_and_no_redispatch() -> Decision<()> {
    let p = policy();
    let store = Store::new()?;
    store.initialize(&p)?;
    let t = target(&p, 1, 1001, p.limit);
    let event = Event::ReserveAndDispatch(t);
    let mut j = store.open(&p)?;
    let before = store.bytes()?;
    assert_eq!(j.record(event.clone(), None), Err(Refusal::UnknownHeadroom));
    assert_eq!(
        j.record(event.clone(), Some(Safety::unavailable())),
        Err(Refusal::Pressure)
    );
    assert_eq!(store.bytes()?, before);
    let mut checks = 0;
    assert_eq!(
        j.record_checked(event.clone(), || {
            checks += 1;
            if checks == 1 {
                Ok(())
            } else {
                Err(Refusal::Pressure)
            }
        }),
        Err(Refusal::Stale)
    );
    assert_eq!(checks, 2);
    assert_eq!(j.summary()?.charged, p.limit);
    let charged = store.bytes()?;
    assert_ne!(charged, before);
    assert!(growth(&mut j, event.clone()).is_err());
    assert_eq!(store.bytes()?, charged);
    drop(j);
    let mut reopened = store.open(&p)?;
    assert_eq!(reopened.summary()?.charged, p.limit);
    assert!(growth(&mut reopened, event).is_err());
    assert_eq!(store.bytes()?, charged);
    Ok(())
}

#[test]
fn v3_torn_journal_partial_anchor_or_unanchored_suffix_hold_without_repair() -> Decision<()> {
    let p = policy();
    let store = Store::new()?;
    store.initialize(&p)?;
    let initial = store.bytes()?;
    let mut j = store.open(&p)?;
    growth(
        &mut j,
        Event::ReserveAndDispatch(target(&p, 1, 1001, p.limit)),
    )?;
    assert_eq!(j.summary()?.charged, p.limit);
    drop(j);
    let charged = store.bytes()?;
    // Simulate crash after journal append before durable anchor update.
    fs::write(store.tip(), &initial.1)?;
    let unanchored = store.bytes()?;
    assert!(matches!(store.open(&p), Err(Refusal::Uncertain)));
    assert_eq!(store.bytes()?, unanchored);
    // An interrupted anchor row is never completed automatically.
    fs::write(store.tip(), &charged.1[..charged.1.len() - 1])?;
    let partial = store.bytes()?;
    assert!(store.open(&p).is_err());
    assert_eq!(store.bytes()?, partial);
    // The only recovery in this fixture is explicitly restoring exact test bytes.
    fs::write(store.tip(), &charged.1)?;
    OpenOptions::new()
        .append(true)
        .open(store.journal())?
        .write_all(b"{partial")?;
    let torn = store.bytes()?;
    assert!(store.open(&p).is_err());
    assert_eq!(store.bytes()?, torn);
    fs::write(store.journal(), &initial.0)?;
    let rollback = store.bytes()?;
    assert!(store.open(&p).is_err());
    assert_eq!(store.bytes()?, rollback);
    fs::write(store.journal(), &charged.0)?;
    assert_eq!(store.open(&p)?.summary()?.charged, p.limit);
    Ok(())
}

#[test]
fn v3_explicit_fresh_store_rejects_v2_operations_and_cross_schema_or_partial_init() -> Decision<()>
{
    let p = policy();
    let store = Store::new()?;
    store.initialize(&p)?;
    let t = target(&p, 1, 1001, p.limit);
    let mut old = crate::ledger::Policy {
        schema: crate::ledger::SCHEMA_V2.into(),
        installation: p.installation,
        authorized_uids: p.authorized_uids.clone(),
        certified_fresh: p.certified_fresh,
        enabled: p.enabled,
        coordinator_sha256: p.coordinator_sha256,
        engine_sha256: p.engine_sha256,
        broker_sha256: Some(p.broker_sha256),
        provider: p.provider,
        limit: p.limit,
    };
    let legacy = crate::ledger::Target {
        binding: t.binding.clone(),
        attempt: t.attempt.clone(),
        spec_sha256: Some(t.spec_sha256),
    };
    let mut v2 = crate::ledger::Ledger::new(old.clone())?;
    v2.apply(&crate::ledger::Event::ReserveAndDispatch(legacy.clone()))?;
    assert_eq!(
        v2.apply(&crate::ledger::Event::Commit {
            target: legacy,
            start_sha256: [20; 32]
        }),
        Err(Refusal::Identity)
    );
    assert_eq!(v2.summary()?.charged, p.limit);
    let new = Event::ReserveAndDispatch(t);
    assert!(
        serde_json::from_value::<crate::ledger::Event>(
            serde_json::to_value(new).map_err(|_| Refusal::Invalid)?
        )
        .is_err()
    );
    assert!(serde_json::from_str::<crate::ledger::Event>(r#"{"resume_and_dispatch":{}}"#).is_err());
    let legacy_store = Store::new()?;
    let mut legacy_file = create(&legacy_store.journal())?;
    let mut legacy_tip = create(&legacy_store.tip())?;
    serde_json::to_writer(&mut legacy_file, &old).map_err(|_| Refusal::Invalid)?;
    legacy_file.write_all(b"\n")?;
    crate::storage::sync(&legacy_file)?;
    crate::storage::Journal::initialize_anchor(&mut legacy_file, &mut legacy_tip, &old)?;
    drop(legacy_file);
    drop(legacy_tip);
    let legacy_bytes = legacy_store.bytes()?;
    let legacy_journal = crate::storage::Journal::open(
        existing(&legacy_store.journal())?,
        existing(&legacy_store.tip())?,
        &old,
    )?;
    use std::os::unix::fs::MetadataExt as _;
    assert_ne!(
        legacy_journal.held().metadata()?.ino(),
        legacy_journal.held_anchor().metadata()?.ino()
    );
    drop(legacy_journal);
    assert!(legacy_store.open(&p).is_err());
    assert_eq!(legacy_store.bytes()?, legacy_bytes);
    assert_eq!(
        Journal::initialize(
            &mut existing(&legacy_store.journal())?,
            &mut existing(&legacy_store.tip())?,
            &p
        ),
        Err(Refusal::Identity)
    );
    assert_eq!(legacy_store.bytes()?, legacy_bytes);
    let exact = store.bytes()?;
    assert!(
        crate::storage::Journal::open(existing(&store.journal())?, existing(&store.tip())?, &old)
            .is_err()
    );
    assert_eq!(store.bytes()?, exact);
    old.schema = crate::ledger::SCHEMA.into();
    old.broker_sha256 = None;
    assert!(
        crate::storage::Journal::open(existing(&store.journal())?, existing(&store.tip())?, &old)
            .is_err()
    );
    assert_eq!(store.bytes()?, exact);
    let partial = Store::new()?;
    let mut file = create(&partial.journal())?;
    let mut anchor = create(&partial.tip())?;
    file.write_all(b"partial")?;
    assert_eq!(
        Journal::initialize(&mut file, &mut anchor, &p),
        Err(Refusal::Identity)
    );
    assert_eq!(partial.bytes()?, (b"partial".to_vec(), Vec::new()));
    let partial_anchor = Store::new()?;
    let mut file = create(&partial_anchor.journal())?;
    let mut tip = create(&partial_anchor.tip())?;
    tip.write_all(b"partial")?;
    assert_eq!(
        Journal::initialize(&mut file, &mut tip, &p),
        Err(Refusal::Identity)
    );
    assert_eq!(partial_anchor.bytes()?, (Vec::new(), b"partial".to_vec()));
    Ok(())
}

#[test]
fn v3_stale_resume_after_durable_append_retains_generation_and_denies_resend() -> Decision<()> {
    let p = policy();
    let store = Store::new()?;
    store.initialize(&p)?;
    let mut j = store.open(&p)?;
    let (prior, receipt) = first_stop(&mut j, &p)?;
    let next = successor(&prior);
    let event = Event::ResumeAndDispatch {
        previous: prior,
        prior: receipt.clone(),
        next: Box::new(next.clone()),
    };
    let before = store.bytes()?;
    let mut checks = 0;
    assert_eq!(
        j.record_checked(event.clone(), || {
            checks += 1;
            if checks == 1 {
                Ok(())
            } else {
                Err(Refusal::Pressure)
            }
        }),
        Err(Refusal::Stale)
    );
    assert_eq!(checks, 2);
    assert_eq!(j.summary()?.charged, p.limit);
    let after = store.bytes()?;
    assert_ne!(before, after);
    drop(j);
    let mut reopened = store.open(&p)?;
    assert_eq!(reopened.summary()?.charged, p.limit);
    assert!(growth(&mut reopened, event).is_err());
    assert_eq!(store.bytes()?, after);
    assert_eq!(
        reopened.record(
            Event::Commit {
                target: next.clone(),
                proof: commit(&next, 45, receipt.commit.backing)
            },
            None
        )?,
        Recorded::Changed
    );
    assert_eq!(reopened.summary()?.charged, p.limit);
    Ok(())
}

#[test]
fn v3_unanchored_purge_cannot_release_or_repair_a_retained_generation() -> Decision<()> {
    let p = policy();
    let store = Store::new()?;
    store.initialize(&p)?;
    let mut j = store.open(&p)?;
    let chain = stopped_chain(&mut j, &p)?;
    let charged = store.bytes()?;
    assert_eq!(j.summary()?.charged, p.limit);
    let proof = purge(&[
        (&chain.first, &chain.first_terminal),
        (&chain.next, &chain.next_terminal),
    ]);
    let event = Event::Purge {
        target: chain.next,
        proof,
    };
    assert_eq!(j.record(event, None)?, Recorded::Changed);
    drop(j);
    // Simulate a crash after writing the Purge frame but before its tip
    // row became durable: forbid *all* ledger decisions; no release credit.
    fs::write(store.tip(), &charged.1)?;
    let unanchored = store.bytes()?;
    assert!(matches!(store.open(&p), Err(Refusal::Uncertain)));
    assert_eq!(store.bytes()?, unanchored);
    Ok(())
}

#[test]
fn v3_rehashed_intermediate_anchor_rows_refuse_even_with_exact_final_tip() -> Decision<()> {
    use sha2::{Digest as _, Sha256};

    const HEADER: usize = 24;
    const ROW: usize = 108;
    const LINK: usize = 76;
    let p = policy();
    let store = Store::new()?;
    store.initialize(&p)?;
    let mut j = store.open(&p)?;
    first_stop(&mut j, &p)?;
    drop(j);
    let (journal, original) = store.bytes()?;
    let count = (original.len() - HEADER) / ROW;
    assert_eq!(count, 4);
    let end = HEADER + (count - 1) * ROW;
    // Mutate intermediate len, tip and prefix separately, retaining the
    // exact original genesis and final logical tip. Rehash every later link.
    for offset in [11, 12, 44] {
        let mut altered = original.clone();
        altered[HEADER + ROW + offset] ^= 1;
        for index in 2..count {
            let start = HEADER + index * ROW;
            let previous: [u8; 32] = Sha256::digest(&altered[start - ROW..start]).into();
            altered[start + LINK..start + ROW].copy_from_slice(&previous);
        }
        assert_eq!(&altered[..HEADER + ROW], &original[..HEADER + ROW]);
        assert_eq!(&altered[end..end + LINK], &original[end..end + LINK]);
        assert_ne!(&altered[end + LINK..], &original[end + LINK..]);
        fs::write(store.tip(), &altered)?;
        assert!(matches!(store.open(&p), Err(Refusal::Corrupt)));
        assert_eq!(store.bytes()?, (journal.clone(), altered));
    }
    fs::write(store.tip(), &original)?;
    assert_eq!(store.open(&p)?.summary()?.charged, p.limit);
    assert_eq!(store.bytes()?, (journal, original));
    Ok(())
}
