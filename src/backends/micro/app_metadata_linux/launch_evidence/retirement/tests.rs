use super::*;
use crate::testutil::TempDir;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

fn private_dir_at(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn record_at(path: &Path, bytes: &[u8]) -> Result<String> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    Ok(hash(bytes))
}

struct Fixture {
    _tmp: TempDir,
    cfg: Config,
    key: Key,
    engine: PathBuf,
    locks: PathBuf,
    store: PathBuf,
}

impl Fixture {
    fn open() -> Result<Self> {
        Self::named("worker")
    }

    fn named(name: &str) -> Result<Self> {
        let tmp = TempDir::new(&std::env::temp_dir(), "micro-retirement-evidence");
        let cfg = Config {
            state_dir: tmp.join("state"),
            backend: crate::backends::BackendKind::Micro,
            tart_bin: String::new(),
            micro_bin: String::new(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            locale: crate::i18n::Locale::default(),
            default_cpu: "1".into(),
            default_memory_mb: "512".into(),
        };
        let key = Key {
            name: name.into(),
            generation: "a".repeat(32),
            disk: "b".repeat(32),
            attempt: "b".repeat(32),
            owner: format!("p{}", "c".repeat(64)),
            image_digest: format!("sha256:{}", "d".repeat(64)),
        };
        let engine = cfg.state_dir.join("micro");
        let locks = engine.join("locks");
        let app = cfg.state_dir.join("micro-meta");
        let store = app.join(&key.name);
        for dir in [
            &cfg.state_dir,
            &engine,
            &locks,
            &engine.join("firecracker"),
            &app,
            &store,
        ] {
            private_dir_at(dir)?;
        }
        let fixture = Self {
            _tmp: tmp,
            cfg,
            key,
            engine,
            locks,
            store,
        };
        record_at(
            &fixture.store.join("instance.conf"),
            fixture.marker_text().as_bytes(),
        )?;
        Ok(fixture)
    }

    fn marker_text(&self) -> String {
        let key = &self.key;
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
        ]);
        super::super::super::super::conf_text(&fields)
    }

    fn launch_leaf(&self, suffix: &str) -> PathBuf {
        self.attempt_leaf(&self.key.attempt, suffix)
    }

    fn attempt_leaf(&self, attempt: &str, suffix: &str) -> PathBuf {
        self.locks.join(format!(
            "{}.{attempt}.firecracker-{suffix}.json",
            self.key.name
        ))
    }

    fn generation_leaf(&self, suffix: &str) -> PathBuf {
        self.locks.join(format!(
            "{}.{}.firecracker-{suffix}",
            self.key.name, self.key.generation
        ))
    }

    fn launch(&self, backing: Identity, jail: Identity) -> Result<()> {
        self.launch_attempt(backing, jail, 0, &Value::Null)
    }

    fn launch_attempt(
        &self,
        backing: Identity,
        jail: Identity,
        ordinal: u32,
        previous: &Value,
    ) -> Result<()> {
        let k = &self.key;
        let binding = json!({"name":k.name,"generation":k.generation,"attempt":k.attempt,"owner":k.owner,
            "disk":k.disk,"image_digest":k.image_digest,"spec_sha256":"f".repeat(64)});
        let boot = boot_id()?;
        let nonce = "e".repeat(32);
        let raw = serde_json::to_vec(&json!({
            "schema":"veltile.dev/firecracker-launch-intent/v1","binding":binding,
            "boot":boot,"cid":3 + ordinal,"ordinal":ordinal,"shutdown_nonce":nonce,"previous":previous
        }))?;
        let intent = record_at(&self.launch_leaf("intent"), &raw)?;
        let provider = json!({"pid":42 + ordinal,"birth":17 + ordinal,"pidfs_device":11,"pidfs_inode":12 + ordinal});
        let commit = json!({
            "schema":"veltile.dev/firecracker-launch-commit/v1","binding":binding,"boot":boot,"cid":3 + ordinal,
            "provider":provider,"intent_sha256":intent,"marker_sha256":"f".repeat(64),
            "manifest_sha256":"1".repeat(64),"backing":storage(backing),"jail":storage(jail)
        });
        let commit_sha = record_at(&self.launch_leaf("commit"), &serde_json::to_vec(&commit)?)?;
        self.stop(&boot, &nonce, &provider, &commit_sha)
    }

    fn stop(&self, boot: &str, nonce: &str, provider: &Value, commit: &str) -> Result<()> {
        let k = &self.key;
        let request_id = [1_u8; 16];
        let mut stop = json!({
            "schema":"veltile.dev/firecracker-stop-intent/v2","name":k.name,"owner":k.owner,
            "generation":k.generation,"attempt":k.attempt,"disk":k.disk,"provider":provider,
            "launch_commit_sha256":commit,"flush":"requested","request_id":request_id,
            "guest_budget_ms":8000,"stop_intent_sha256":null,"guest_ack_sha256":null,
            "child_wait_sha256":null,"evidence":null
        });
        let stop_sha = record_at(
            &self.launch_leaf("stop-intent"),
            &serde_json::to_vec(&stop)?,
        )?;
        stop["schema"] = json!("veltile.dev/firecracker-terminal/v2");
        stop["flush"] = json!("confirmed");
        stop["stop_intent_sha256"] = json!(stop_sha);
        stop["guest_ack_sha256"] = json!(super::super::ack_hash(k, nonce, request_id)?);
        stop["evidence"] = json!("guest-quiesce-sync-ack-plus-held-pidfd-exit");
        record_at(&self.launch_leaf("terminal"), &serde_json::to_vec(&stop)?)?;
        let wait = json!({
            "schema":"veltile.dev/firecracker-child-wait/v1","name":k.name,"owner":k.owner,
            "generation":k.generation,"attempt":k.attempt,"disk":k.disk,"boot":boot,
            "provider":provider,"launch_commit_sha256":commit,"wait":{"kind":"exited","status":0}
        });
        let wait_sha = record_at(&self.launch_leaf("child-wait"), &serde_json::to_vec(&wait)?)?;
        stop["schema"] = json!("veltile.dev/firecracker-terminal/v3");
        stop["child_wait_sha256"] = json!(wait_sha);
        stop["evidence"] = json!("guest-quiesce-sync-ack-plus-child-wait-cld-exited-zero");
        record_at(
            &self.launch_leaf("qualified-terminal"),
            &serde_json::to_vec(&stop)?,
        )?;
        Ok(())
    }

    fn initial_generation(&self) -> Result<()> {
        let k = &self.key;
        let raw = format!(
            r#"{{"schema":"veltile.dev/firecracker-generation/v1","name":"{}","generation":"{}","owner":"{}","disk":"{}","ordinal":0,"previous":null}}"#,
            k.name, k.generation, k.owner, k.disk
        );
        record_at(&self.generation_leaf("generation.json"), raw.as_bytes())?;
        Ok(())
    }
}

fn storage(id: Identity) -> Value {
    json!({"device":id.device,"inode":id.inode,"mount":id.mount})
}

fn framed_value(value: &Value) -> Result<Vec<u8>> {
    let mut raw = serde_json::to_vec(value)?;
    raw.push(b'\n');
    Ok(raw)
}

#[test]
fn checked_stop_requires_exact_held_v3_status_and_child_exit() -> Result<()> {
    let f = Fixture::open()?;
    let k = &f.key;
    let slot = f.engine.join(&k.name);
    private_dir_at(&slot)?;
    fs::set_permissions(&slot, fs::Permissions::from_mode(0o755))?;
    let disk = f.engine.join(workspace(k));
    record_at(&disk, b"synthetic workspace")?;
    record_at(
        &slot.join("disk.json"),
        &serde_json::to_vec(&json!({"disk_id":k.disk,"digest":k.image_digest}))?,
    )?;
    let backing = properties(&File::open(disk)?)?.identity;
    f.launch(backing, backing)?;
    let mut raw = fs::read(f.launch_leaf("qualified-terminal"))?;
    raw.push(b'\n');
    let status = framed_value(&json!({
        "schema_version":2,"name":k.name,"state":"stopped","generation":k.generation,"attempt_id":k.attempt,
        "owner_run_id":k.owner,"disk_id":k.disk,"pid":42,"image":"fixture",
        "agent":{"peer":"unknown","exec2":false,"flush":false}
    }))?;
    let proof = || {
        checked_stop(
            &f.cfg,
            k,
            Reply {
                code: 0,
                stdout: &raw,
            },
            Reply {
                code: 0,
                stdout: &status,
            },
        )
    };
    assert_eq!(
        proof()?,
        hash(raw.strip_suffix(b"\n").context("fixture newline")?)
    );
    assert!(
        checked_stop(
            &f.cfg,
            k,
            Reply {
                code: 0,
                stdout: &raw
            },
            Reply {
                code: 129,
                stdout: &status
            }
        )
        .is_err()
    );
    let mut wait: Value = serde_json::from_slice(&fs::read(f.launch_leaf("child-wait"))?)?;
    wait["wait"]["status"] = json!(1);
    fs::write(f.launch_leaf("child-wait"), serde_json::to_vec(&wait)?)?;
    assert!(proof().is_err());
    assert!(slot.exists());
    Ok(())
}

// Reserve a bounded synthetic inode interval above the real fixture
// identities, with no dependence on filesystem allocation order. Real
// backing, engine, directory and scope identities remain unchanged.
fn fixture_plan_identity_base(
    f: &Fixture,
    engine: Identity,
    backing: Identity,
    additional: &[&Path],
) -> Result<Identity> {
    const RESERVED: u64 = 1024;
    let base = Identity {
        inode: u64::MAX
            .checked_sub(RESERVED)
            .context("fixture inode interval")?,
        ..engine
    };
    require_fixture_lower_inode(base, engine)?;
    require_fixture_lower_inode(base, backing)?;
    let jail_parent = f.engine.join("firecracker");
    let metadata = f.store.join("instance.conf");
    for path in [
        f.cfg.state_dir.as_path(),
        f.engine.as_path(),
        f.locks.as_path(),
        jail_parent.as_path(),
        f.store.as_path(),
        metadata.as_path(),
    ]
    .into_iter()
    .chain(additional.iter().copied())
    {
        require_fixture_lower_inode(base, properties(&File::open(path)?)?.identity)?;
    }
    Ok(base)
}

fn require_fixture_lower_inode(base: Identity, actual: Identity) -> Result<()> {
    if actual.inode >= base.inode {
        bail!("fixture identity intersects reserved synthetic inode interval");
    }
    Ok(())
}

const fn shifted(mut identity: Identity, offset: u64) -> Identity {
    identity.inode = identity
        .inode
        .checked_add(offset)
        .expect("bounded fixture inode offset");
    identity
}

fn node(
    id: Identity,
    rel: &[&str],
    mode: u32,
    links: plan::Links,
    sha256: Option<String>,
) -> plan::Node {
    plan::Node {
        relative: rel.iter().map(|s| (*s).into()).collect(),
        properties: filesystem::Properties {
            identity: id,
            mode,
            user: 1000,
            group: 1000,
        },
        rdev: 0,
        links,
        sha256,
    }
}

fn fixture_attempt_nodes(
    engine: Identity,
    evidence: &history::Attempt,
    offset: u64,
) -> [plan::Node; 3] {
    use plan::Links;
    let attempt = evidence.commit.binding.attempt.as_str();
    let regular = libc::S_IFREG | 0o600;
    let directory = libc::S_IFDIR | 0o700;
    [
        node(
            shifted(engine, 104 + offset * 10),
            &["attempts", attempt, "instance.json"],
            regular,
            Links::Single,
            Some(evidence.commit.marker_sha256.clone()),
        ),
        node(
            shifted(engine, 105 + offset * 10),
            &["attempts", attempt, "provider.json"],
            regular,
            Links::Single,
            Some(evidence.commit.manifest_sha256.clone()),
        ),
        node(
            shifted(engine, 106 + offset * 10),
            &["attempts", attempt],
            directory,
            Links::Directory,
            None,
        ),
    ]
}

fn fixture_jail(engine: Identity, backing: Identity, attempt: &str, offset: u64) -> Root {
    use plan::{Links, Origin};
    Root {
        origin: Origin::Jail,
        leaf: hash(attempt.as_bytes())[..16].into(),
        nodes: vec![
            node(
                backing,
                &["workspace.ext4"],
                libc::S_IFREG | 0o600,
                Links::Workspace,
                None,
            ),
            node(
                shifted(engine, 101 + offset * 10),
                &[],
                libc::S_IFDIR | 0o700,
                Links::Directory,
                None,
            ),
        ],
    }
}

fn fixture_slot_tail(engine: Identity) -> [plan::Node; 3] {
    use plan::Links;
    let directory = libc::S_IFDIR | 0o700;
    [
        node(
            shifted(engine, 107),
            &["disk.json"],
            libc::S_IFREG | 0o600,
            Links::Single,
            Some("2".repeat(64)),
        ),
        node(
            shifted(engine, 108),
            &["attempts"],
            directory,
            Links::Directory,
            None,
        ),
        node(shifted(engine, 109), &[], directory, Links::Directory, None),
    ]
}

fn fixture_plan(
    f: &Fixture,
    backing: Identity,
    synthetic: Identity,
    history: &History,
) -> GenerationPlan {
    use plan::{Links, Origin};
    let mut slot = Vec::new();
    let mut roots = Vec::new();
    for (ordinal, evidence) in history.attempts.iter().enumerate() {
        let offset = u64::try_from(ordinal).expect("fixture attempt index");
        let attempt = evidence.commit.binding.attempt.as_str();
        slot.extend(fixture_attempt_nodes(synthetic, evidence, offset));
        roots.push(fixture_jail(synthetic, backing, attempt, offset));
    }
    slot.extend(fixture_slot_tail(synthetic));
    roots.extend([
        Root {
            origin: Origin::Slot,
            leaf: f.key.name.clone(),
            nodes: slot,
        },
        Root {
            origin: Origin::Workspace,
            leaf: workspace(&f.key),
            nodes: vec![node(
                backing,
                &[],
                libc::S_IFREG | 0o600,
                Links::Workspace,
                None,
            )],
        },
    ]);
    GenerationPlan {
        authority_sha256: history.authority.clone(),
        roots,
    }
}

fn fixture_ledger(dir: &Path, plan: &GenerationPlan, sha: &str) -> Result<String> {
    let mut tip = "0".repeat(64);
    for (i, expected) in plan.expectations()?.iter().enumerate() {
        let r = ledger::Record {
            plan_sha256: sha.into(),
            sequence: u32::try_from(i + 1)?,
            previous_sha256: tip,
            object: expected.object,
            phase: expected.phase,
        };
        tip = record_at(
            &dir.join(format!("{:05}.json", i + 1)),
            &serde_json::to_vec(&r)?,
        )?;
    }
    Ok(tip)
}

fn fixture_release(f: &Fixture, completed: &Completed) -> Result<Release> {
    let mut ids = vec![&f.key.disk];
    if f.key.attempt != f.key.disk {
        ids.push(&f.key.attempt);
    }
    let attempts = ids
        .into_iter()
        .enumerate()
        .map(|(ordinal, attempt)| -> Result<history::ReleaseAttempt> {
            Ok(history::ReleaseAttempt {
                attempt: attempt.clone(),
                cid: 3 + u32::try_from(ordinal)?,
                intent_sha256: hash(&fs::read(f.attempt_leaf(attempt, "intent"))?),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let raw = format!(
        r#"{{"schema":"veltile.dev/firecracker-cid-release/v1","completion":{},"attempts":{}}}"#,
        serde_json::to_string(completed)?,
        serde_json::to_string(&attempts)?,
    );
    decode(raw.as_bytes())
}

fn fixture_completed(f: &Fixture) -> Result<(PathBuf, Completion, String)> {
    let engine = properties(&File::open(&f.engine)?)?.identity;
    let backing = shifted(engine, 103);
    let jail = shifted(fixture_plan_identity_base(f, engine, backing, &[])?, 101);
    f.launch(backing, jail)?;
    f.initial_generation()?;
    seal_completion(f, backing, engine)
}

fn seal_completion(
    f: &Fixture,
    backing: Identity,
    engine: Identity,
) -> Result<(PathBuf, Completion, String)> {
    let k = &f.key;
    let root = File::open(&f.cfg.state_dir)?;
    let locks = File::open(&f.locks)?;
    let blank = Completed {
        name: k.name.clone(),
        generation: k.generation.clone(),
        attempt_id: k.attempt.clone(),
        owner_run_id: k.owner.clone(),
        disk_id: k.disk.clone(),
        completion_sha256: "3".repeat(64),
    };
    let release = fixture_release(f, &blank)?;
    let history = History::open(&root, &locks, k, &release)?;
    let pending = f.generation_leaf("purge");
    for path in [&pending, &pending.join("escrow"), &pending.join("ledger")] {
        private_dir_at(path)?;
    }
    let synthetic = fixture_plan_identity_base(
        f,
        engine,
        backing,
        &[&pending, &pending.join("escrow"), &pending.join("ledger")],
    )?;
    let plan = fixture_plan(f, backing, synthetic, &history);
    let plan_sha = record_at(&pending.join("plan.json"), &serde_json::to_vec(&plan)?)?;
    let terminal_sha = hash(&fs::read(f.launch_leaf("qualified-terminal"))?);
    let completion = Completion {
        schema: SCHEMA.into(),
        name: k.name.clone(),
        generation: k.generation.clone(),
        attempt_id: k.attempt.clone(),
        owner_run_id: k.owner.clone(),
        disk_id: k.disk.clone(),
        terminal_sha256: terminal_sha,
        plan_sha256: plan_sha.clone(),
        ledger_tip_sha256: fixture_ledger(&pending.join("ledger"), &plan, &plan_sha)?,
    };
    let sha = record_at(
        &pending.join("completion.json"),
        &serde_json::to_vec(&completion)?,
    )?;
    fixture_scope(f, &pending, engine, history, &completion)?;
    record_at(
        &f.generation_leaf("cid-release.json"),
        &serde_json::to_vec(&fixture_release(f, &completion.completed(sha.clone()))?)?,
    )?;
    Ok((pending, completion, sha))
}

fn fixture_scope(
    f: &Fixture,
    pending: &Path,
    engine: Identity,
    history: History,
    completion: &Completion,
) -> Result<()> {
    let k = &f.key;
    let count = history.attempts.len();
    let mut parents = vec![Some("firecracker".into()); count];
    parents.extend([None, None]);
    let binding = Binding {
        name: k.name.clone(),
        generation: k.generation.clone(),
        attempt_id: k.attempt.clone(),
        owner_run_id: k.owner.clone(),
        disk_id: k.disk.clone(),
        terminal_sha256: completion.terminal_sha256.clone(),
        plan_sha256: completion.plan_sha256.clone(),
        proof: history.seals,
        parents,
        directory: properties(&File::open(pending)?)?.identity,
    };
    record_at(
        &pending.join("binding.json"),
        &serde_json::to_vec(&binding)?,
    )?;
    let mut sources = vec![properties(&File::open(f.engine.join("firecracker"))?)?.identity; count];
    sources.extend([engine, engine]);
    let scope = ScopeSeal {
        plan_sha256: completion.plan_sha256.clone(),
        sources,
        escrow: properties(&File::open(pending.join("escrow"))?)?.identity,
        ledger: properties(&File::open(pending.join("ledger"))?)?.identity,
    };
    record_at(&pending.join("scope.json"), &serde_json::to_vec(&scope)?)?;
    Ok(())
}

fn retired_status(c: &Completion, sha: &str) -> Result<Vec<u8>> {
    framed_value(&json!({
        "schema_version":2,"name":c.name,"state":"absent","pid":null,"image":null,
        "agent":{"peer":"unknown","exec2":false,"flush":false},
        "retired":{"schema_version":1,"name":c.name,"generation":c.generation,"attempt_id":c.attempt_id,
            "owner_run_id":c.owner_run_id,"disk_id":c.disk_id},
        "retirement_completion":c.response(sha)?
    }))
}

#[test]
fn completed_retirement_plans_only_and_reobserves_exact_proof() -> Result<()> {
    let f = Fixture::open()?;
    let (_, c, sha) = fixture_completed(&f)?;
    let status = retired_status(&c, &sha)?;
    let stdout = framed_value(&c.response(&sha)?)?;
    let plan = plan_app_retirement(
        &f.cfg,
        &f.key,
        Some(Reply {
            code: 0,
            stdout: &stdout,
        }),
        Reply {
            code: 129,
            stdout: &status,
        },
    )?;
    assert_eq!(plan.completion_sha256(), sha);
    let leaf = format!("{}.{}.{}", f.key.name, f.key.generation, sha);
    assert_eq!(plan.destination().to_str()?, leaf);
    plan.revalidate()?;
    let replay = plan_app_retirement(
        &f.cfg,
        &f.key,
        None,
        Reply {
            code: 129,
            stdout: &status,
        },
    )?;
    assert_eq!(plan.destination(), replay.destination());
    assert!(f.store.join("instance.conf").exists());
    assert!(!f.cfg.state_dir.join("micro-meta-retired").exists());
    Ok(())
}

fn mutate_fixture(f: &Fixture, pending: &Path, c: &Completion, case: &str) -> Result<()> {
    match case {
        "ledger" => fs::write(pending.join("ledger/00001.json"), b"{}")?,
        "missing" => fs::rename(
            pending.join("ledger/00001.json"),
            pending.join("held-for-test"),
        )?,
        "partial" => fs::rename(
            pending.join("completion.json"),
            pending.join("held-for-test"),
        )?,
        "escrow" => {
            record_at(&pending.join("escrow/foreign"), b"retained")?;
        }
        "slot" => private_dir_at(&f.engine.join(&f.key.name))?,
        "workspace" => {
            record_at(&f.engine.join(workspace(&f.key)), b"foreign disk")?;
        }
        "foreign" => fs::write(f.store.join("instance.conf"), b"OWNER_RUN_ID=foreign\n")?,
        "cid" => fs::write(f.generation_leaf("cid-release.json"), b"{}")?,
        "wait" => fs::write(f.launch_leaf("child-wait"), b"{}")?,
        "stale" => new_generation(f, c)?,
        _ => bail!("unexpected fixture case"),
    }
    Ok(())
}

fn new_generation(f: &Fixture, c: &Completion) -> Result<()> {
    let next = "8".repeat(32);
    let disk = "9".repeat(32);
    let previous = c.completed(hash(&serde_json::to_vec(c)?));
    let raw = format!(
        r#"{{"schema":"veltile.dev/firecracker-generation/v1","name":"{}","generation":"{}","owner":"{}","disk":"{}","ordinal":1,"previous":{}}}"#,
        f.key.name,
        next,
        f.key.owner,
        disk,
        serde_json::to_string(&previous)?
    );
    let leaf = f
        .locks
        .join(format!("{}.{next}.firecracker-generation.json", f.key.name));
    record_at(&leaf, raw.as_bytes())?;
    Ok(())
}

#[test]
fn completed_retirement_refuses_tampered_partial_foreign_or_stale_history() -> Result<()> {
    for case in [
        "ledger",
        "missing",
        "partial",
        "escrow",
        "slot",
        "workspace",
        "foreign",
        "cid",
        "wait",
        "stale",
    ] {
        let f = Fixture::open()?;
        let (pending, c, sha) = fixture_completed(&f)?;
        let status = retired_status(&c, &sha)?;
        mutate_fixture(&f, &pending, &c, case)?;
        assert!(
            plan_app_retirement(
                &f.cfg,
                &f.key,
                None,
                Reply {
                    code: 129,
                    stdout: &status
                }
            )
            .is_err(),
            "{case}"
        );
        assert!(f.store.join("instance.conf").exists());
        assert!(!f.cfg.state_dir.join("micro-meta-retired").exists());
    }
    Ok(())
}

#[test]
fn completed_retirement_refuses_wrong_reply_and_preexisting_destination() -> Result<()> {
    let f = Fixture::open()?;
    let (_, c, sha) = fixture_completed(&f)?;
    let status = retired_status(&c, &sha)?;
    let wrong = framed_value(&c.response(&"f".repeat(64))?)?;
    assert!(
        plan_app_retirement(
            &f.cfg,
            &f.key,
            Some(Reply {
                code: 0,
                stdout: &wrong
            }),
            Reply {
                code: 129,
                stdout: &status
            }
        )
        .is_err()
    );
    let plan = plan_app_retirement(
        &f.cfg,
        &f.key,
        None,
        Reply {
            code: 129,
            stdout: &status,
        },
    )?;
    let archive = f.cfg.state_dir.join("micro-meta-retired");
    private_dir_at(&archive)?;
    let target = archive.join(plan.destination().to_str()?);
    private_dir_at(&target)?;
    assert!(plan.revalidate().is_err());
    assert!(f.store.join("instance.conf").exists() && target.exists());
    Ok(())
}

#[test]
fn long_managed_name_and_long_sibling_lock_are_not_cleanup_components() -> Result<()> {
    let name = "w".repeat(40);
    let f = Fixture::named(&name)?;
    // A real lock filename is 109 bytes for a maximum-length managed name.
    let long = f.launch_leaf("qualified-terminal");
    assert_eq!(long.file_name().context("fixture filename")?.len(), 109);
    let sibling = format!(
        "{}.{}.firecracker-qualified-terminal.json",
        "s".repeat(40),
        "e".repeat(32),
    );
    let mut sibling_fixture = Fixture::named(&"s".repeat(40))?;
    sibling_fixture.key.attempt = "e".repeat(32);
    sibling_fixture
        .key
        .disk
        .clone_from(&sibling_fixture.key.attempt);
    let identity = properties(&File::open(&sibling_fixture.engine)?)?.identity;
    sibling_fixture.launch(identity, identity)?;
    record_at(
        &f.locks.join(&sibling),
        &fs::read(sibling_fixture.launch_leaf("qualified-terminal"))?,
    )?;
    let (_, c, sha) = fixture_completed(&f)?;
    let status = retired_status(&c, &sha)?;
    plan_app_retirement(
        &f.cfg,
        &f.key,
        None,
        Reply {
            code: 129,
            stdout: &status,
        },
    )?
    .revalidate()?;
    let long_component = CString::new(sibling)?;
    assert!(filesystem::leaf(&long_component).is_err());
    assert!(names(&File::open(&f.locks)?, 20_000).is_err());
    Ok(())
}

fn resumed_fixture(f: &mut Fixture, predecessor: &str) -> Result<(Identity, Identity)> {
    let engine = properties(&File::open(&f.engine)?)?.identity;
    let backing = shifted(engine, 103);
    let mut jail = shifted(fixture_plan_identity_base(f, engine, backing, &[])?, 101);
    f.initial_generation()?;
    f.launch(backing, jail)?;
    let prior_sha = match predecessor {
        "v3" => hash(&fs::read(f.launch_leaf("qualified-terminal"))?),
        "v2" => hash(&fs::read(f.launch_leaf("terminal"))?),
        _ => bail!("unknown predecessor fixture"),
    };
    let previous = json!({
        "attempt":f.key.attempt,
        "commit_sha256":hash(&fs::read(f.launch_leaf("commit"))?),
        "terminal_sha256":prior_sha,
        "backing":storage(backing)
    });
    f.key.attempt = "4".repeat(32);
    fs::write(f.store.join("instance.conf"), f.marker_text())?;
    jail = shifted(jail, 10);
    f.launch_attempt(backing, jail, 1, &previous)?;
    Ok((backing, engine))
}

#[test]
fn retirement_requires_complete_two_attempt_v3_create_resume_chain() -> Result<()> {
    let mut f = Fixture::open()?;
    let (backing, engine) = resumed_fixture(&mut f, "v3")?;
    let (pending, c, sha) = seal_completion(&f, backing, engine)?;
    let status = retired_status(&c, &sha)?;
    let raw = framed_value(&c.response(&sha)?)?;
    let proof = plan_app_retirement(
        &f.cfg,
        &f.key,
        Some(Reply {
            code: 0,
            stdout: &raw,
        }),
        Reply {
            code: 129,
            stdout: &status,
        },
    )?;
    proof.revalidate()?;
    let binding: Binding = decode(&fs::read(pending.join("binding.json"))?)?;
    assert_eq!(binding.proof.len(), 12);
    assert_eq!(binding.parents.len(), 4);
    assert_eq!(c.attempt_id, f.key.attempt);
    assert_ne!(c.attempt_id, c.disk_id);

    // The first attempt is still part of the held history after Resume.
    fs::write(f.attempt_leaf(&f.key.disk, "child-wait"), b"{}")?;
    // Held app custody remains valid; that check cannot substitute for a
    // fresh complete engine observation under the project operation lock.
    proof.revalidate()?;
    assert!(
        plan_app_retirement(
            &f.cfg,
            &f.key,
            None,
            Reply {
                code: 129,
                stdout: &status,
            },
        )
        .is_err()
    );
    assert!(f.store.join("instance.conf").exists());
    Ok(())
}

#[test]
fn resume_from_v2_is_refused_even_with_valid_local_v3_receipts() -> Result<()> {
    let mut f = Fixture::open()?;
    let (backing, engine) = resumed_fixture(&mut f, "v2")?;
    // Both attempts are independently valid; only the historical predecessor is wrong.
    let root = File::open(&f.cfg.state_dir)?;
    let mut first = f.key.clone();
    first.attempt.clone_from(&first.disk);
    Terminal::open(&root, &first)?;
    Terminal::open(&root, &f.key)?;
    let error = seal_completion(&f, backing, engine).expect_err("v2 predecessor accepted");
    assert!(error.to_string().contains("Resume predecessor"));

    Ok(())
}

#[test]
fn retirement_two_attempt_cid_order_and_historical_proof_mutation_refused() -> Result<()> {
    for case in ["ordered-cid", "proof"] {
        let mut f = Fixture::open()?;
        let (backing, engine) = resumed_fixture(&mut f, "v3")?;
        let (pending, c, sha) = seal_completion(&f, backing, engine)?;
        let status = retired_status(&c, &sha)?;
        if case == "ordered-cid" {
            let path = f.generation_leaf("cid-release.json");
            let mut release: Release = decode(&fs::read(&path)?)?;
            // Retain exact final attempt but swap the CIDs of the two attempts.
            assert_eq!((release.attempts[0].cid, release.attempts[1].cid), (3, 4));
            release.attempts[0].cid = 4;
            release.attempts[1].cid = 3;
            fs::write(path, serde_json::to_vec(&release)?)?;
        } else {
            let path = pending.join("binding.json");
            let mut binding: Binding = decode(&fs::read(&path)?)?;
            binding.proof.swap(0, 6);
            fs::write(path, serde_json::to_vec(&binding)?)?;
        }
        assert!(
            plan_app_retirement(
                &f.cfg,
                &f.key,
                None,
                Reply {
                    code: 129,
                    stdout: &status
                }
            )
            .is_err(),
            "{case}"
        );
        assert!(f.store.join("instance.conf").exists());
    }
    Ok(())
}

mod durable_purge;
