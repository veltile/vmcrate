use super::super::durable_purge as purge;
use super::*;

struct Case {
    f: Fixture,
    expected: purge::Expected,
    stopped: Vec<u8>,
    backing: Identity,
    engine: Identity,
}

impl Case {
    fn open() -> Result<Self> {
        let f = Fixture::open()?;
        let k = &f.key;
        let slot = f.engine.join(&k.name);
        private_dir_at(&slot)?;
        let workspace = f.engine.join(workspace(k));
        record_at(&workspace, b"synthetic stopped workspace")?;
        record_at(
            &slot.join("disk.json"),
            &serde_json::to_vec(&json!({"disk_id":k.disk,"digest":k.image_digest}))?,
        )?;
        let engine = properties(&File::open(&f.engine)?)?.identity;
        let backing = properties(&File::open(&workspace)?)?.identity;
        let synthetic =
            fixture_plan_identity_base(&f, engine, backing, &[&slot, &slot.join("disk.json")])?;
        let jail = shifted(synthetic, 101);
        f.launch(backing, jail)?;
        f.initial_generation()?;
        let terminal_sha256 = hash(&fs::read(f.launch_leaf("qualified-terminal"))?);
        let journal = f.cfg.state_dir.join("micro-meta-operations");
        private_dir_at(&journal)?;
        // Synthetic independently supplied Stop reference; the integration
        // must come from its actual persisted durable Stop AdmissionSeal and
        // call the shared exact durable Stop recovery verifier.
        let stop_leaf = journal.join(format!(
            "{}.{}.{}.stop-intent.json",
            k.name, k.generation, k.attempt
        ));
        let raw_sha256 = record_at(&stop_leaf, b"synthetic durable Stop admission fixture")?;
        let identity = properties(&File::open(&stop_leaf)?)?.identity;
        let stop: purge::Seal =
            serde_json::from_value(json!({"raw_sha256":raw_sha256,"intent":identity}))?;
        let expected = purge::Expected {
            key: k.clone(),
            operation_id: "7".repeat(32),
            engine_pin: format!("sha256:{}", "D".repeat(64)),
            boot: boot_id()?,
            terminal_sha256,
            stop,
            plan_sha256: None,
        };
        let stopped = framed_value(&json!({
            "schema_version":2,"name":k.name,"state":"stopped","generation":k.generation,
            "attempt_id":k.attempt,"owner_run_id":k.owner,"disk_id":k.disk,"pid":42,"image":"fixture",
            "agent":{"peer":"unknown","exec2":false,"flush":false}
        }))?;
        Ok(Self {
            f,
            expected,
            stopped,
            backing,
            engine,
        })
    }

    const fn stopped_reply(&self) -> Reply<'_> {
        Reply {
            code: 0,
            stdout: self.stopped.as_slice(),
        }
    }

    fn journal_leaf(&self, role: &str) -> PathBuf {
        let k = &self.expected.key;
        self.f
            .cfg
            .state_dir
            .join("micro-meta-operations")
            .join(format!(
                "{}.{}.{}.{role}.json",
                k.name, k.generation, k.attempt
            ))
    }

    fn prepare(&self) -> Result<purge::Seal> {
        purge::prepare_destroy(&self.f.cfg, &self.expected, self.stopped_reply())
    }

    fn completed(&self) -> Result<Complete> {
        let retained = self
            .f
            .cfg
            .state_dir
            .join("fixture-engine-retained-outside-provider");
        private_dir_at(&retained)?;
        // Fixture-only simulate exact engine absence; preserve both paths,
        // do not invoke a provider or remove any object.
        fs::rename(self.f.engine.join(&self.f.key.name), retained.join("slot"))?;
        fs::rename(
            self.f.engine.join(workspace(&self.f.key)),
            retained.join("workspace"),
        )?;
        let (pending, completion, sha) = seal_completion(&self.f, self.backing, self.engine)?;
        let status = retired_status(&completion, &sha)?;
        let stdout = framed_value(&completion.response(&sha)?)?;
        let dest = self
            .f
            .cfg
            .state_dir
            .join("micro-meta-retired")
            .join(format!(
                "{}.{}.{}",
                self.f.key.name, self.f.key.generation, sha
            ));
        Ok(Complete {
            pending,
            status,
            stdout,
            dest,
        })
    }
}

struct Complete {
    pending: PathBuf,
    status: Vec<u8>,
    stdout: Vec<u8>,
    dest: PathBuf,
}

impl Complete {
    const fn status(&self) -> Reply<'_> {
        Reply {
            code: 129,
            stdout: self.status.as_slice(),
        }
    }

    fn ready(&self, c: &Case, destroy: &purge::Seal) -> Result<purge::Seal> {
        purge::seal_ready(
            &c.f.cfg,
            &c.expected,
            destroy,
            Some(Reply {
                code: 0,
                stdout: &self.stdout,
            }),
            self.status(),
        )
    }
}

const fn persisted<'a>(destroy: &'a purge::Seal, ready: &'a purge::Seal) -> purge::Persisted<'a> {
    purge::Persisted {
        destroy,
        ready,
        applied: None,
    }
}

fn replace_bytes(path: &Path) -> Result<()> {
    let raw = fs::read(path)?;
    let retained = path.with_extension("original-held-for-test");
    fs::rename(path, &retained)?;
    record_at(path, &raw)?;
    assert_eq!(fs::read(path)?, fs::read(retained)?);
    Ok(())
}

#[test]
fn durable_purge_destroy_is_exclusive_and_incomplete_provider_outcome_holds() -> Result<()> {
    let c = Case::open()?;
    let destroy = c.prepare()?;
    let raw = fs::read(c.journal_leaf("destroy-intent"))?;
    assert_eq!(hash(&raw), destroy.raw_sha256);
    purge::revalidate_destroy(&c.f.cfg, &c.expected, &destroy, c.stopped_reply())?;
    assert!(c.prepare().is_err());
    let fake_absence = framed_value(&json!({"state":"absent"}))?;
    assert!(
        purge::seal_ready(
            &c.f.cfg,
            &c.expected,
            &destroy,
            None,
            Reply {
                code: 129,
                stdout: &fake_absence
            }
        )
        .is_err()
    );
    assert_eq!(fs::read(c.journal_leaf("destroy-intent"))?, raw);
    assert!(!c.journal_leaf("retirement-ready").exists());
    assert!(c.f.store.exists());
    Ok(())
}

#[test]
fn durable_purge_exact_ready_tombstone_and_applied_observation_only() -> Result<()> {
    let c = Case::open()?;
    let destroy = c.prepare()?;
    let complete = c.completed()?;
    let ready = complete.ready(&c, &destroy)?;
    // Persist/restore seals independently across the simulated controller restart.
    let destroy: purge::Seal = serde_json::from_slice(&serde_json::to_vec(&destroy)?)?;
    let ready: purge::Seal = serde_json::from_slice(&serde_json::to_vec(&ready)?)?;
    let seals = persisted(&destroy, &ready);
    assert_eq!(
        purge::classify(&c.f.cfg, &c.expected, seals, complete.status())?,
        purge::Location::SourceOnly
    );
    assert!(
        purge::seal_applied(&c.f.cfg, &c.expected, &destroy, &ready, complete.status()).is_err()
    );
    assert!(complete.ready(&c, &destroy).is_err());
    assert!(c.f.store.exists() && !complete.dest.exists());
    // Synthetic fixture-only app move. Production code contains no rename.
    fs::rename(&c.f.store, &complete.dest)?;
    assert_eq!(
        purge::classify(&c.f.cfg, &c.expected, seals, complete.status())?,
        purge::Location::TombstoneOnly
    );
    let applied = purge::seal_applied(&c.f.cfg, &c.expected, &destroy, &ready, complete.status())?;
    assert!(purge::classify(&c.f.cfg, &c.expected, seals, complete.status()).is_err());
    let with_applied = purge::Persisted {
        applied: Some(&applied),
        ..seals
    };
    assert_eq!(
        purge::classify(&c.f.cfg, &c.expected, with_applied, complete.status())?,
        purge::Location::Applied
    );
    assert!(
        purge::seal_applied(&c.f.cfg, &c.expected, &destroy, &ready, complete.status()).is_err()
    );
    assert!(complete.dest.join("instance.conf").exists());
    assert!(!c.f.store.exists());
    Ok(())
}

#[test]
fn durable_purge_both_neither_or_foreign_tombstone_hold_without_writes() -> Result<()> {
    for case in ["both", "neither", "foreign"] {
        let c = Case::open()?;
        let destroy = c.prepare()?;
        let complete = c.completed()?;
        let ready = complete.ready(&c, &destroy)?;
        let metadata = fs::read(c.f.store.join("instance.conf"))?;
        let retained = c.f.cfg.state_dir.join("app-source-retained-for-test");
        if case != "both" {
            fs::rename(&c.f.store, &retained)?;
        }
        if case != "neither" {
            private_dir_at(&complete.dest)?;
            record_at(&complete.dest.join("instance.conf"), &metadata)?;
        }
        assert!(
            purge::classify(
                &c.f.cfg,
                &c.expected,
                persisted(&destroy, &ready),
                complete.status()
            )
            .is_err(),
            "{case}"
        );
        assert!(
            purge::seal_applied(&c.f.cfg, &c.expected, &destroy, &ready, complete.status())
                .is_err(),
            "{case}"
        );
        assert!(!c.journal_leaf("retirement-applied").exists());
        assert!(c.f.store.exists() || retained.exists());
    }
    Ok(())
}

#[test]
fn durable_purge_replaced_byte_identical_destroy_ready_or_applied_receipts_hold() -> Result<()> {
    for role in ["destroy-intent", "retirement-ready", "retirement-applied"] {
        let c = Case::open()?;
        let destroy = c.prepare()?;
        let complete = c.completed()?;
        let ready = complete.ready(&c, &destroy)?;
        fs::rename(&c.f.store, &complete.dest)?;
        let applied =
            purge::seal_applied(&c.f.cfg, &c.expected, &destroy, &ready, complete.status())?;
        let seals = purge::Persisted {
            destroy: &destroy,
            ready: &ready,
            applied: Some(&applied),
        };
        assert_eq!(
            purge::classify(&c.f.cfg, &c.expected, seals, complete.status())?,
            purge::Location::Applied
        );
        replace_bytes(&c.journal_leaf(role))?;
        assert!(
            purge::classify(&c.f.cfg, &c.expected, seals, complete.status()).is_err(),
            "{role}"
        );
        assert!(complete.dest.join("instance.conf").exists());
    }
    Ok(())
}

#[test]
fn durable_purge_ready_rechecks_engine_ledger_cid_and_typed_absence() -> Result<()> {
    for case in ["ledger", "cid", "absent", "remaining-workspace"] {
        let c = Case::open()?;
        // Reproduce the old synthetic jail/workspace inode collision without
        // depending on the filesystem's concurrent allocation order.
        let old_alias = shifted(c.engine, 101);
        let base = fixture_plan_identity_base(&c.f, c.engine, old_alias, &[])?;
        assert!(base.inode > c.engine.inode && base.inode > c.backing.inode);
        assert_ne!(shifted(base, 101), old_alias);
        let destroy = c.prepare()?;
        let complete = c.completed()?;
        let ready = complete.ready(&c, &destroy)?;
        let wrong = framed_value(&json!({"state":"absent"}))?;
        let mut status = complete.status();
        match case {
            "ledger" => fs::write(complete.pending.join("ledger/00001.json"), b"{}")?,
            "cid" => fs::write(c.f.generation_leaf("cid-release.json"), b"{}")?,
            "absent" => {
                status = Reply {
                    code: 129,
                    stdout: &wrong,
                }
            }
            "remaining-workspace" => {
                record_at(
                    &c.f.engine.join(workspace(&c.f.key)),
                    b"unexpected residual workspace",
                )?;
            }
            _ => bail!("unexpected case"),
        }
        assert!(
            purge::classify(&c.f.cfg, &c.expected, persisted(&destroy, &ready), status).is_err(),
            "{case}"
        );
        assert!(c.f.store.exists());
        assert!(!complete.dest.exists());
    }
    Ok(())
}

#[test]
fn durable_purge_wrong_plan_stop_seal_or_operation_refused() -> Result<()> {
    let mut c = Case::open()?;
    let stop = c.expected.stop.clone();
    c.expected.stop.raw_sha256 = "8".repeat(64);
    assert!(c.prepare().is_err());
    assert!(!c.journal_leaf("destroy-intent").exists());
    c.expected.stop = stop;
    c.expected.plan_sha256 = Some("9".repeat(64));
    let destroy = c.prepare()?;
    let complete = c.completed()?;
    assert!(complete.ready(&c, &destroy).is_err());
    assert!(!c.journal_leaf("retirement-ready").exists());
    c.expected.plan_sha256 = None;
    assert!(complete.ready(&c, &destroy).is_err());
    c.expected.operation_id = "8".repeat(32);
    assert!(complete.ready(&c, &destroy).is_err());
    assert!(c.f.store.exists());
    Ok(())
}
