use super::records::Endpoint;
use super::*;
use crate::application::{
    project::{MachineKey, ProjectScopeKey, RunKey},
    routes::projection::project_launch,
};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, symlink},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
const MANIFEST: &str = include_str!("../fixtures/projection.yaml");
static NEXT: AtomicU64 = AtomicU64::new(1);
struct Fixture {
    root: PathBuf,
    scope: File,
    authority: Authority,
    policy: RoutePolicy,
    source: RunKey,
    destination: RunKey,
    source_pin: Endpoint,
    destination_pin: Endpoint,
}
impl Fixture {
    fn new() -> anyhow::Result<Self> {
        let path = std::env::current_dir()?.join("target").join(format!(
            "route-joint-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&path)?;
        let namespace = path.join("route-custody-v1");
        DirBuilder::new().mode(0o700).create(&namespace)?;
        let lock = create(&namespace.join("lock"))?;
        let scope = directory(&path)?;
        let ns = directory(&namespace)?;
        let policy = RoutePolicy::compile(
            ProjectScopeKey(PathBuf::from("/fixture/route-project.yaml")),
            MANIFEST,
        )
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let genesis = Genesis {
            schema: 1,
            owner: format!(
                "p{:x}",
                Sha256::digest(policy.scope.0.as_os_str().as_encoded_bytes())
            ),
            installation: [1; 16],
            incarnation: [2; 16],
            epoch: policy.epoch,
        };
        let encoded = serde_json::to_vec(&genesis)?;
        let mut file = create(&namespace.join("genesis.json"))?;
        std::io::Write::write_all(&mut file, &encoded)?;
        file.sync_all()?;
        lock.sync_all()?;
        ns.sync_all()?;
        scope.sync_all()?;
        let sha = digest(&encoded);
        let authority = Authority {
            scope: Inode::of(&scope).unwrap(),
            namespace: Inode::of(&ns).unwrap(),
            lock: Inode::of(&lock).unwrap(),
            genesis_sha256: sha,
            anchored: Checkpoint {
                sequence: 0,
                sha256: sha,
            },
            genesis,
        };
        let source = run(&policy, "api", "11", "33");
        let destination = run(&policy, "db", "44", "55");
        let source_pin = pin(&authority.genesis, &policy, &source, [3; 16]);
        let destination_pin = pin(&authority.genesis, &policy, &destination, [4; 16]);
        Ok(Self {
            root: path,
            scope,
            authority,
            policy,
            source,
            destination,
            source_pin,
            destination_pin,
        })
    }
    fn store(&self) -> Decision<Store<'_>> {
        Store::open(
            &self.scope,
            self.authority.clone(),
            self.authority.genesis.broker(),
        )
    }
    fn source(&self) -> CurrentRun<'_> {
        CurrentRun {
            run: &self.source,
            endpoint: &self.source_pin,
        }
    }
    fn destination(&self) -> CurrentRun<'_> {
        CurrentRun {
            run: &self.destination,
            endpoint: &self.destination_pin,
        }
    }
    fn pair(&self) -> CurrentPair<'_> {
        CurrentPair {
            source: self.source(),
            destination: self.destination(),
        }
    }
    fn reserve(&mut self, id: Id) -> Decision<()> {
        self.authority.anchored = self
            .store()?
            .reserve(&self.policy, self.pair(), "http", id)?;
        Ok(())
    }
    fn joint(&self, id: Id) -> Reservation {
        Reservation::joint(
            &self.authority.genesis,
            &self.policy,
            self.pair(),
            "http",
            id,
        )
        .unwrap()
    }
    fn effect(&mut self, id: Id) -> Decision<()> {
        self.authority.anchored =
            self.store()?
                .mark_may_dispatch(&self.policy, self.pair(), "http", id)?;
        Ok(())
    }
    fn fence(&mut self) -> Decision<()> {
        self.authority.anchored = self.store()?.fence_run(&self.policy, self.source())?;
        Ok(())
    }
    fn revoke(&mut self, id: Id) -> Decision<Checkpoint> {
        self.authority.anchored = self.store()?.request_revoke(id)?;
        Ok(self.authority.anchored)
    }
    fn path(&self, sequence: u32) -> PathBuf {
        self.root
            .join("route-custody-v1")
            .join(format!("{sequence:08}.json"))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn create(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}
fn directory(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}
fn run(policy: &RoutePolicy, name: &str, generation: &str, attempt: &str) -> RunKey {
    RunKey {
        machine: MachineKey {
            scope: policy.scope.clone(),
            machine: name.into(),
        },
        generation: generation.repeat(16),
        attempt: attempt.repeat(16),
    }
}
fn pin(genesis: &Genesis, policy: &RoutePolicy, run: &RunKey, nonce: Id) -> Endpoint {
    Endpoint {
        owner: genesis.owner.clone(),
        name: run.machine.machine.clone(),
        generation: run.generation.clone(),
        attempt: run.attempt.clone(),
        boot_nonce: nonce,
        projection_sha256: project_launch(policy, run, genesis.broker())
            .unwrap()
            .sha256,
    }
}
#[test]
fn joint_custody_reopens_and_requires_exact_bilateral_drain() -> anyhow::Result<()> {
    let mut f = Fixture::new()?;
    let id = [9; 16];
    assert_eq!(
        f.store().unwrap().route_barrier(&f.policy, f.source()),
        Err(Refusal::Hold)
    );
    f.reserve(id).unwrap();
    f.effect(id).unwrap();
    assert!(
        f.store()
            .unwrap()
            .mark_may_dispatch(&f.policy, f.pair(), "http", id)
            .is_err()
    );
    assert!(f.store().unwrap().request_revoke(id).is_err());
    f.fence().unwrap();
    assert_eq!(
        f.store().unwrap().route_barrier(&f.policy, f.source()),
        Err(Refusal::Hold)
    );
    assert_eq!(f.reserve([8; 16]), Err(Refusal::Hold));
    let revoke = f.revoke(id).unwrap();
    let reservation = f.joint(id);
    reject_incomplete_drain(&f, &reservation, revoke);
    f.authority.anchored = f
        .store()
        .unwrap()
        .record_exact_drain(VerifiedDrain::fixture(
            &reservation,
            revoke,
            [1; 32],
            [2; 32],
        ))
        .unwrap();
    assert!(
        f.store()
            .unwrap()
            .route_barrier(&f.policy, f.source())
            .is_ok()
    );
    assert_eq!(
        f.store().unwrap().route_barrier(&f.policy, f.destination()),
        Err(Refusal::Hold)
    );
    assert!(
        f.store()
            .unwrap()
            .record_exact_drain(VerifiedDrain::fixture(
                &reservation,
                revoke,
                [1; 32],
                [2; 32]
            ))
            .is_err()
    );
    Ok(())
}
fn reject_incomplete_drain(f: &Fixture, reservation: &Reservation, revoke: Checkpoint) {
    assert!(
        f.store()
            .unwrap()
            .record_exact_drain(VerifiedDrain::fixture(
                reservation,
                revoke,
                [1; 32],
                [0; 32]
            ))
            .is_err()
    );
    assert!(
        f.store()
            .unwrap()
            .record_exact_drain(VerifiedDrain::fixture(
                reservation,
                Checkpoint {
                    sequence: revoke.sequence - 1,
                    ..revoke
                },
                [1; 32],
                [2; 32]
            ))
            .is_err()
    );
}

#[test]
fn reverse_foreign_stale_or_recreated_attempt_refuse() -> anyhow::Result<()> {
    let f = Fixture::new()?;
    let id = [9; 16];
    assert_eq!(
        f.store().unwrap().reserve(
            &f.policy,
            CurrentPair {
                source: f.destination(),
                destination: f.source()
            },
            "http",
            id
        ),
        Err(Refusal::Denied)
    );
    let mut stale = f.destination_pin.clone();
    stale.attempt = "66".repeat(16);
    assert_eq!(
        f.store().unwrap().reserve(
            &f.policy,
            CurrentPair {
                source: f.source(),
                destination: CurrentRun {
                    run: &f.destination,
                    endpoint: &stale
                }
            },
            "http",
            id
        ),
        Err(Refusal::Identity)
    );
    stale = f.destination_pin.clone();
    stale.owner = format!("p{}", "77".repeat(32));
    assert_eq!(
        f.store().unwrap().reserve(
            &f.policy,
            CurrentPair {
                source: f.source(),
                destination: CurrentRun {
                    run: &f.destination,
                    endpoint: &stale
                }
            },
            "http",
            id
        ),
        Err(Refusal::Identity)
    );
    Ok(())
}

#[test]
fn recreated_attempt_cannot_replace_active_joint_reservation() -> anyhow::Result<()> {
    let mut f = Fixture::new()?;
    let id = [9; 16];
    f.reserve(id).unwrap();
    let changed = run(&f.policy, "db", "44", "66");
    let changed_pin = pin(&f.authority.genesis, &f.policy, &changed, [5; 16]);
    assert_eq!(
        f.store().unwrap().mark_may_dispatch(
            &f.policy,
            CurrentPair {
                source: f.source(),
                destination: CurrentRun {
                    run: &changed,
                    endpoint: &changed_pin
                }
            },
            "http",
            id
        ),
        Err(Refusal::Identity)
    );
    assert_eq!(
        f.store().unwrap().reserve(
            &f.policy,
            CurrentPair {
                source: f.source(),
                destination: CurrentRun {
                    run: &changed,
                    endpoint: &changed_pin
                }
            },
            "http",
            [8; 16]
        ),
        Err(Refusal::Hold)
    );
    Ok(())
}
#[test]
fn unanchored_suffix_missing_torn_or_new_incarnation_hold() -> anyhow::Result<()> {
    let mut f = Fixture::new()?;
    let proposal = f
        .store()
        .unwrap()
        .reserve(&f.policy, f.pair(), "http", [9; 16])
        .unwrap();
    assert!(f.store().is_err()); // record fsync before anchor commit/removal
    f.authority.anchored = proposal;
    f.store().unwrap().close().unwrap();
    let mut stale = f.authority.clone();
    stale.genesis.incarnation = [8; 16];
    assert!(Store::open(&f.scope, stale, f.authority.genesis.broker()).is_err());
    let replacement = BrokerIdentity {
        incarnation: [9; 16],
        ..f.authority.genesis.broker()
    };
    assert!(Store::open(&f.scope, f.authority.clone(), replacement).is_err());
    let record = f.path(1);
    let saved = fs::read(&record)?;
    fs::remove_file(&record)?;
    assert!(f.store().is_err());
    std::io::Write::write_all(&mut create(&record)?, &saved[..saved.len() / 2])?;
    assert!(f.store().is_err());
    Ok(())
}
#[test]
fn unknown_symlink_hardlink_or_replaced_lock_hold() -> anyhow::Result<()> {
    let mut f = Fixture::new()?;
    f.reserve([9; 16]).unwrap();
    let unexpected = f.path(2);
    create(&unexpected)?;
    assert!(f.store().is_err());
    fs::remove_file(&unexpected)?;
    let record = f.path(1);
    let renamed = f.root.join("record-copy");
    fs::rename(&record, &renamed)?;
    symlink(&renamed, &record)?;
    assert!(f.store().is_err());
    fs::remove_file(&record)?;
    fs::hard_link(&renamed, &record)?;
    assert!(f.store().is_err());
    fs::remove_file(&renamed)?;
    f.store().unwrap().close().unwrap();
    let lock = f.root.join("route-custody-v1/lock");
    fs::rename(&lock, f.root.join("previous-lock"))?;
    create(&lock)?;
    assert!(f.store().is_err());
    Ok(())
}
#[test]
fn two_process_exact_scope_lock_contention() -> anyhow::Result<()> {
    let mut f = Fixture::new()?;
    let held = f.store().unwrap();
    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "application::routes::custody::tests::lock_child",
            "--nocapture",
        ])
        .env("VELTILE_TEST_ROUTE_LOCK_SCOPE", &f.root)
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    held.close().unwrap();
    f.reserve([9; 16]).unwrap();
    assert!(f.reserve([9; 16]).is_err());
    Ok(())
}
#[test]
fn lock_child() -> anyhow::Result<()> {
    let Some(path) = std::env::var_os("VELTILE_TEST_ROUTE_LOCK_SCOPE") else {
        return Ok(());
    };
    let (scope, authority) = child_authority(&PathBuf::from(path))?;
    assert!(matches!(
        Store::open(&scope, authority.clone(), authority.genesis.broker()),
        Err(Refusal::Busy)
    ));
    Ok(())
}

fn child_authority(path: &Path) -> anyhow::Result<(File, Authority)> {
    let scope = directory(path)?;
    let ns = directory(&path.join("route-custody-v1"))?;
    let lock = OpenOptions::new()
        .read(true)
        .open(path.join("route-custody-v1/lock"))?;
    let bytes = fs::read(path.join("route-custody-v1/genesis.json"))?;
    let sha = digest(&bytes);
    // Fixture-only child obtains pins from the parent-created test namespace.
    // Production must not construct independent pins from the journal.
    let authority = Authority {
        scope: Inode::of(&scope).unwrap(),
        namespace: Inode::of(&ns).unwrap(),
        lock: Inode::of(&lock).unwrap(),
        genesis: serde_json::from_slice(&bytes)?,
        genesis_sha256: sha,
        anchored: Checkpoint {
            sequence: 0,
            sha256: sha,
        },
    };
    Ok((scope, authority))
}

#[test]
fn abrupt_child_exit_after_durable_record_before_anchor_holds() -> anyhow::Result<()> {
    let f = Fixture::new()?;
    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "application::routes::custody::tests::crash_child",
        ])
        .env("VELTILE_TEST_ROUTE_CRASH_SCOPE", &f.root)
        .output()?;
    assert_eq!(output.status.code(), Some(73));
    assert!(f.path(1).is_file());
    assert!(
        f.store().is_err(),
        "old independent pin must not adopt child suffix"
    );
    Ok(())
}

#[test]
fn crash_child() -> anyhow::Result<()> {
    let Some(path) = std::env::var_os("VELTILE_TEST_ROUTE_CRASH_SCOPE") else {
        return Ok(());
    };
    let (scope, authority) = child_authority(&PathBuf::from(path))?;
    let policy = RoutePolicy::compile(
        ProjectScopeKey(PathBuf::from("/fixture/route-project.yaml")),
        MANIFEST,
    )
    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let source = run(&policy, "api", "11", "33");
    let dest = run(&policy, "db", "44", "55");
    let source_pin = pin(&authority.genesis, &policy, &source, [3; 16]);
    let dest_pin = pin(&authority.genesis, &policy, &dest, [4; 16]);
    let broker = authority.genesis.broker();
    let checkpoint = Store::open(&scope, authority, broker)
        .unwrap()
        .reserve(
            &policy,
            CurrentPair {
                source: CurrentRun {
                    run: &source,
                    endpoint: &source_pin,
                },
                destination: CurrentRun {
                    run: &dest,
                    endpoint: &dest_pin,
                },
            },
            "http",
            [9; 16],
        )
        .unwrap();
    assert_eq!(checkpoint.sequence, 1);
    // Deliberate abrupt test-process exit after successful file/dir fsync and
    // before the parent may persist any independent checkpoint.
    std::process::exit(73);
}

#[test]
fn all_touching_sessions_block_stop_and_route_quota_is_bounded() -> anyhow::Result<()> {
    let mut f = Fixture::new()?;
    for n in 1..=8 {
        f.reserve([n; 16]).unwrap();
    }
    assert_eq!(f.reserve([9; 16]), Err(Refusal::Hold));
    f.fence().unwrap();
    for n in 1..=8 {
        let id = [n; 16];
        let revoke = f.revoke(id).unwrap();
        let reservation = f.joint(id);
        f.authority.anchored = f
            .store()
            .unwrap()
            .record_exact_drain(VerifiedDrain::fixture(
                &reservation,
                revoke,
                [1; 32],
                [2; 32],
            ))
            .unwrap();
        assert_eq!(
            f.store().unwrap().route_barrier(&f.policy, f.source()),
            if n == 8 { Ok(()) } else { Err(Refusal::Hold) }
        );
    }
    let mut changed = f.source_pin.clone();
    changed.boot_nonce = [5; 16];
    assert!(
        f.store()
            .unwrap()
            .reserve(
                &f.policy,
                CurrentPair {
                    source: CurrentRun {
                        run: &f.source,
                        endpoint: &changed
                    },
                    destination: f.destination()
                },
                "http",
                [9; 16]
            )
            .is_err()
    );
    Ok(())
}

/// Separate directory, immutable checkpoint 0, independently retained pin.
/// This provisioning is fixture only; production authority must supply the
/// held parent chain, independent expected sequence/digest, and enrollment.
struct AnchorFixture {
    path: PathBuf,
    directory: File,
    pin: anchor::AnchorPin,
}
impl AnchorFixture {
    fn new(f: &Fixture) -> anyhow::Result<Self> {
        let path = f.root.join("route-anchor-v1");
        DirBuilder::new().mode(0o700).create(&path)?;
        let lock = create(&path.join("lock"))?;
        lock.sync_all()?;
        let directory = directory(&path)?;
        let checkpoint = f.authority.anchored;
        let bytes = serde_json::to_vec(&anchor::AnchorRecord {
            route_genesis: f.authority.genesis_sha256,
            previous_anchor: [0; 32],
            checkpoint,
        })?;
        storage::write_record(
            &directory,
            &storage::record_name(0).unwrap(),
            storage::uid().unwrap(),
            Inode::of(&directory).unwrap(),
            &bytes,
        )
        .unwrap();
        let pin = anchor::AnchorPin {
            parent: Inode::of(&f.scope).unwrap(),
            directory: Inode::of(&directory).unwrap(),
            lock: Inode::of(&lock).unwrap(),
            route_genesis: f.authority.genesis_sha256,
            expected: anchor::AnchorTip {
                checkpoint,
                anchor_digest: digest(&bytes),
            },
        };
        Ok(Self {
            path,
            directory,
            pin,
        })
    }
    fn open<'a>(&'a self, f: &'a Fixture) -> Decision<anchor::AnchoredStore<'a>> {
        anchor::AnchoredStore::open(
            &f.scope,
            f.authority.clone(),
            f.authority.genesis.broker(),
            anchor::AnchorLocation {
                parent: &f.scope,
                directory: &self.directory,
                pin: self.pin.clone(),
            },
        )
    }
    fn accept_fixture(&mut self, f: &mut Fixture, tip: anchor::AnchorTip) {
        // Synthetic independent owner acceptance only; no production adapter.
        self.pin.expected = tip;
        f.authority.anchored = tip.checkpoint;
    }
}

#[test]
fn external_anchor_retains_locks_and_rejects_old_valid_prefix() -> anyhow::Result<()> {
    let mut f = Fixture::new()?;
    let mut a = AnchorFixture::new(&f)?;
    let initial = a.pin.clone();
    let pending = a
        .open(&f)
        .unwrap()
        .reserve(
            &f.policy,
            f.pair(),
            "http",
            records::SessionRequest {
                id: [77; 16],
                correlations: records::Correlations::fixture([77; 16]),
            },
        )
        .unwrap();
    let tip = pending.proposed;
    assert!(matches!(a.open(&f), Err(Refusal::Busy)));
    assert!(matches!(f.store(), Err(Refusal::Busy)));
    drop(pending);
    assert!(a.open(&f).is_err()); // Old externally anchored tip; no suffix adoption.
    a.accept_fixture(&mut f, tip);
    let pending = a
        .open(&f)
        .unwrap()
        .mark_may_dispatch(
            &f.policy,
            f.pair(),
            "http",
            records::SessionRequest {
                id: [77; 16],
                correlations: records::Correlations::fixture([77; 16]),
            },
        )
        .unwrap();
    let tip2 = pending.proposed;
    drop(pending);
    a.accept_fixture(&mut f, tip2);
    assert!(a.open(&f).is_ok());
    // Restoring an otherwise canonical old prefix is still rejected by
    // the independently expected tip.
    fs::remove_file(a.path.join("00000002.json"))?;
    assert!(a.open(&f).is_err());
    let mut older = initial;
    older.expected = tip;
    assert!(
        anchor::AnchoredStore::open(
            &f.scope,
            f.authority.clone(),
            f.authority.genesis.broker(),
            anchor::AnchorLocation {
                parent: &f.scope,
                directory: &a.directory,
                pin: older
            }
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn external_anchor_refuses_unanchored_route_suffix_and_truncation() -> anyhow::Result<()> {
    let f = Fixture::new()?;
    let a = AnchorFixture::new(&f)?;
    // Simulates process loss between route fsync and anchor commit.
    f.store()
        .unwrap()
        .reserve(&f.policy, f.pair(), "http", [78; 16])
        .unwrap();
    assert!(a.open(&f).is_err());
    let f = Fixture::new()?;
    let a = AnchorFixture::new(&f)?;
    OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(a.path.join("00000000.json"))?;
    assert!(a.open(&f).is_err());
    Ok(())
}

#[test]
fn external_anchor_rejects_actual_abrupt_child_suffix() -> anyhow::Result<()> {
    let f = Fixture::new()?;
    let a = AnchorFixture::new(&f)?;
    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "application::routes::custody::tests::crash_child",
        ])
        .env("VELTILE_TEST_ROUTE_CRASH_SCOPE", &f.root)
        .output()?;
    assert_eq!(output.status.code(), Some(73));
    assert!(f.path(1).is_file());
    assert!(a.open(&f).is_err());
    assert!(a.path.join("00000000.json").is_file());
    assert!(!a.path.join("00000001.json").exists());
    Ok(())
}

#[test]
fn external_anchor_real_two_process_lock_contention() -> anyhow::Result<()> {
    let f = Fixture::new()?;
    let a = AnchorFixture::new(&f)?;
    let held = a.open(&f).unwrap();
    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "application::routes::custody::tests::anchor_lock_child",
            "--nocapture",
        ])
        .env("VELTILE_TEST_ROUTE_ANCHOR_SCOPE", &f.root)
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    drop(held);
    assert!(a.open(&f).is_ok());
    Ok(())
}

#[test]
fn anchor_lock_child() -> anyhow::Result<()> {
    let Some(path) = std::env::var_os("VELTILE_TEST_ROUTE_ANCHOR_SCOPE") else {
        return Ok(());
    };
    let path = PathBuf::from(path);
    let (scope, authority) = child_authority(&path)?;
    let anchor_path = path.join("route-anchor-v1");
    let directory = directory(&anchor_path)?;
    let lock = File::open(anchor_path.join("lock"))?;
    // Fixture only: child knows the just-provisioned genesis from parent
    // test input; production callers must independently retain pin.
    let raw = fs::read(anchor_path.join("00000000.json"))?;
    let pin = anchor::AnchorPin {
        parent: Inode::of(&scope).unwrap(),
        directory: Inode::of(&directory).unwrap(),
        lock: Inode::of(&lock).unwrap(),
        route_genesis: authority.genesis_sha256,
        expected: anchor::AnchorTip {
            checkpoint: authority.anchored,
            anchor_digest: digest(&raw),
        },
    };
    assert!(matches!(
        anchor::AnchoredStore::open(
            &scope,
            authority.clone(),
            authority.genesis.broker(),
            anchor::AnchorLocation {
                parent: &scope,
                directory: &directory,
                pin
            }
        ),
        Err(Refusal::Busy)
    ));
    Ok(())
}

fn session_request(id: Id) -> records::SessionRequest {
    records::SessionRequest {
        id,
        correlations: records::Correlations::fixture(id),
    }
}

fn mark_fixture_effect(
    f: &mut Fixture,
    a: &mut AnchorFixture,
    request: records::SessionRequest,
) -> anyhow::Result<Reservation> {
    let pending = a
        .open(f)
        .unwrap()
        .reserve(&f.policy, f.pair(), "http", request.clone())
        .unwrap();
    let tip = pending.proposed;
    drop(pending);
    a.accept_fixture(f, tip);
    let mut altered = request.clone();
    altered.correlations.requests.1 = [82; 16];
    assert!(
        a.open(f)
            .unwrap()
            .mark_may_dispatch(&f.policy, f.pair(), "http", altered)
            .is_err()
    );
    assert!(!f.path(2).exists());
    let pending = a
        .open(f)
        .unwrap()
        .mark_may_dispatch(&f.policy, f.pair(), "http", request.clone())
        .unwrap();
    let tip = pending.proposed;
    let marker: Frame = serde_json::from_slice(&fs::read(f.path(2))?)?;
    let reservation =
        Reservation::joint_bound(&f.authority.genesis, &f.policy, f.pair(), "http", request)
            .unwrap();
    assert_eq!(marker.event, Event::EffectMayDispatch(reservation.clone()));
    assert!(matches!(a.open(f), Err(Refusal::Busy)));
    drop(pending);
    a.accept_fixture(f, tip);
    Ok(reservation)
}

#[test]
fn anchored_full_pair_marker_and_joint_quarantine_hold() -> anyhow::Result<()> {
    let mut f = Fixture::new()?;
    let mut a = AnchorFixture::new(&f)?;
    let request = session_request([81; 16]);
    let reservation = mark_fixture_effect(&mut f, &mut a, request.clone())?;
    let pending = a
        .open(&f)
        .unwrap()
        .quarantine_joint(&f.policy, f.pair(), "http", request)
        .unwrap();
    let tip = pending.proposed;
    let marker: Frame = serde_json::from_slice(&fs::read(f.path(3))?)?;
    assert_eq!(marker.event, Event::QuarantineJoint(reservation));
    drop(pending);
    a.accept_fixture(&mut f, tip);
    assert!(
        a.open(&f)
            .unwrap()
            .route_barrier(&f.policy, f.source())
            .is_err()
    );
    assert!(
        a.open(&f)
            .unwrap()
            .route_barrier(&f.policy, f.destination())
            .is_err()
    );
    assert!(
        a.open(&f)
            .unwrap()
            .reserve(&f.policy, f.pair(), "http", session_request([83; 16]))
            .is_err()
    );
    Ok(())
}

#[test]
fn anchor_named_child_replaced_while_original_held_refuses() -> anyhow::Result<()> {
    let f = Fixture::new()?;
    let a = AnchorFixture::new(&f)?;
    let held = a.open(&f).unwrap();
    fs::rename(&a.path, f.root.join("retired-anchor-fixture"))?;
    DirBuilder::new().mode(0o700).create(&a.path)?;
    assert!(
        held.reserve(
            &f.policy,
            f.pair(),
            "http",
            records::SessionRequest {
                id: [84; 16],
                correlations: records::Correlations::fixture([84; 16])
            }
        )
        .is_err()
    );
    assert!(!f.path(1).exists());
    assert!(a.open(&f).is_err());
    Ok(())
}
