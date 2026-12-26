//! Test-only wiring of immutable Stop admission to an injected transport.
//! The pathname-resolved real adapter is deliberately not an implementation
//! here; broker-qualified descriptor execution must be supplied separately.

use super::super::app_metadata_linux::launch_evidence::{
    active as verify_active_launch,
    durable_admission::{self, AdmissionSeal, Expected, Fresh, Prior},
    hex,
    project_stop_row::{Fault, Receipt, Row, Stage},
};
use super::{
    Key, check_admitted_terminal, check_stopped_status, commit_digest, launch_spec, metadata,
    terminal_snapshot, verify_stdout,
};
use crate::config::Config;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read as _;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct StoredStop {
    expected: Expected,
    admission: AdmissionSeal,
    terminal_sha256: Option<String>,
}

impl StoredStop {
    pub(crate) const fn key(&self) -> &Key {
        &self.expected.key
    }

    pub(crate) fn operation(&self) -> &str {
        &self.expected.operation_id
    }

    pub(crate) fn terminal(&self) -> Option<&str> {
        self.terminal_sha256.as_deref()
    }

    pub(crate) fn confirm(&mut self, terminal: String) -> Result<()> {
        if !hex(&terminal, 64)
            || self
                .terminal_sha256
                .as_ref()
                .is_some_and(|old| old != &terminal)
        {
            bail!("Stopped disposition cannot replace its exact terminal");
        }
        self.terminal_sha256 = Some(terminal);
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct Active {
    pub(crate) pid: u32,
    pub(crate) pin: String,
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) struct Reply {
    pub(crate) code: i32,
    pub(crate) stdout: Vec<u8>,
}

/// A future broker implementation must validate its own exact executable
/// and active observation. The synthetic fixture adapter cannot establish
/// production authority and never runs external commands.
#[allow(clippy::redundant_pub_crate)]
pub(crate) trait InjectedStop {
    fn active(&mut self, cfg: &Config, key: &Key) -> Result<Active>;
    fn stop(&mut self, cfg: &Config, key: &Key, pin: &str) -> Result<Reply>;
    fn stopped(&mut self, cfg: &Config, key: &Key, pin: &str) -> Result<Reply>;
}

fn operation_id() -> Result<String> {
    let mut raw = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut raw)?;
    let id = u128::from_be_bytes(raw);
    if id == 0 {
        bail!("zero random Stop operation ID");
    }
    Ok(format!("{id:032x}"))
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct AdmittedActive {
    active: Active,
    commit_sha256: String,
    spec_sha256: String,
    boot_id: String,
}

pub(crate) fn preflight(
    cfg: &Config,
    key: &Key,
    adapter: &mut impl InjectedStop,
) -> Result<AdmittedActive> {
    let record = metadata(cfg, key)?;
    let spec = launch_spec(cfg, key, &record)?;
    let active = adapter.active(cfg, key)?;
    let digest = active
        .pin
        .strip_prefix("sha256:")
        .unwrap_or(&active.pin)
        .to_ascii_lowercase();
    if !hex(&digest, 64) {
        bail!("durable Stop active observation has invalid external engine pin");
    }
    verify_active_launch(cfg, key, active.pid, &spec.sha, spec.predecessor)?;
    let commit_sha256 = commit_digest(cfg, key, active.pid, &spec.boot)?;
    if metadata(cfg, key)? != record
        || adapter.active(cfg, key)? != active
        || commit_digest(cfg, key, active.pid, &spec.boot)? != commit_sha256
    {
        bail!("durable Stop active observation changed");
    }
    verify_active_launch(cfg, key, active.pid, &spec.sha, spec.predecessor)?;
    Ok(AdmittedActive {
        active,
        commit_sha256,
        spec_sha256: spec.sha,
        boot_id: spec.boot,
    })
}

pub(crate) fn fresh_preflight(
    cfg: &Config,
    key: &Key,
    adapter: &mut impl InjectedStop,
) -> Result<AdmittedActive> {
    durable_admission::require_vacant(cfg, key)?;
    let proof = preflight(cfg, key, adapter)?;
    durable_admission::require_vacant(cfg, key)?;
    Ok(proof)
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) struct Prepared<'a> {
    fresh: Fresh<'a>,
    stored: StoredStop,
}

impl Prepared<'_> {
    pub(crate) const fn stored(&self) -> &StoredStop {
        &self.stored
    }
}

/// Durable intent creation precedes the Stopping row update.
/// Returns a non-clone fresh object consumed by the sole dispatch.
pub(crate) fn prepare<'a>(
    cfg: &'a Config,
    key: &Key,
    active: &AdmittedActive,
    adapter: &mut impl InjectedStop,
) -> Result<Prepared<'a>> {
    if fresh_preflight(cfg, key, adapter)? != *active {
        bail!("Stop active proof changed before durable intent");
    }
    let record = metadata(cfg, key)?;
    let spec = launch_spec(cfg, key, &record)?;
    if spec.sha != active.spec_sha256 || spec.boot != active.boot_id {
        bail!("checked Stop held spec changed since admission");
    }
    let expected = Expected {
        key: key.clone(),
        operation_id: operation_id()?,
        engine_pin: active.active.pin.clone(),
        boot_id: active.boot_id.clone(),
        pid: active.active.pid,
        commit_sha256: active.commit_sha256.clone(),
        spec_sha256: active.spec_sha256.clone(),
        previous: spec.predecessor.map(|(attempt, sha)| Prior {
            attempt: attempt.into(),
            terminal_sha256: sha.into(),
        }),
    };
    let fresh = durable_admission::prepare(cfg, &expected)?;
    let stored = StoredStop {
        admission: fresh.admission_seal().clone(),
        expected,
        terminal_sha256: None,
    };
    Ok(Prepared { fresh, stored })
}

fn checked_terminal(
    cfg: &Config,
    stored: &StoredStop,
    output: Option<&Reply>,
    adapter: &mut impl InjectedStop,
) -> Result<String> {
    let e = &stored.expected;
    let before = durable_admission::recover_terminal(cfg, e, &stored.admission)?;
    let spec = metadata(cfg, &e.key)?;
    let spec = launch_spec(cfg, &e.key, &spec)?;
    let terminal = terminal_snapshot(cfg, &e.key, &spec.sha, spec.predecessor, &spec.boot)?;
    check_admitted_terminal(&terminal, e.pid, &e.commit_sha256)?;
    if terminal.sha != before {
        bail!("durable Stop terminal differs from held snapshot");
    }
    if let Some(output) = output {
        if output.code != 0 {
            bail!("checked Stop provider failed or uncertain");
        }
        verify_stdout(&output.stdout, &terminal)?;
    }
    let status = adapter.stopped(cfg, &e.key, &e.engine_pin)?;
    if status.code != 0 {
        bail!("durable Stop raw status returned failure");
    }
    check_stopped_status(&status.stdout, &e.key, e.pid)?;
    let after = durable_admission::recover_terminal(cfg, e, &stored.admission)?;
    if after != before || stored.terminal().is_some_and(|old| old != after) {
        bail!("durable Stop terminal changed around pinned status");
    }
    Ok(after)
}

/// Crash recovery only reads an independently persisted `StoredStop`.
/// There is no active-path fallback and no resend.
pub(crate) fn recover(
    cfg: &Config,
    stored: &StoredStop,
    adapter: &mut impl InjectedStop,
) -> Result<String> {
    checked_terminal(cfg, stored, None, adapter)
}

impl Prepared<'_> {
    /// Consume the exclusive Fresh object once, after the caller persisted
    /// the exact Stopping row. Revalidate that held row just before the
    /// injected dispatch; no real provider implementation is connected.
    pub(crate) fn dispatch_once(
        self,
        cfg: &Config,
        persisted: &StoredStop,
        adapter: &mut impl InjectedStop,
        revalidate_row: impl FnOnce() -> Result<()>,
    ) -> Result<String> {
        if persisted != &self.stored || persisted.terminal().is_some() {
            bail!("persisted Stopping row does not match fresh admission");
        }
        let e = &persisted.expected;
        let active = preflight(cfg, &e.key, adapter)?;
        if active.active.pid != e.pid
            || active.active.pin != e.engine_pin
            || active.commit_sha256 != e.commit_sha256
            || active.spec_sha256 != e.spec_sha256
            || active.boot_id != e.boot_id
        {
            bail!("active PID or pin changed before dispatch");
        }
        self.fresh.revalidate(cfg, &persisted.admission)?;
        revalidate_row()?;
        let reply = adapter.stop(cfg, &e.key, &e.engine_pin)?;
        checked_terminal(cfg, persisted, Some(&reply), adapter)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum RowFault {
    None,
    AfterCreate,
    AfterFileSync,
    AfterSealSync,
    AfterExchange,
}

#[derive(Clone, Copy)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum RowPhase {
    Stopping,
    Stopped,
}

/// Opaque serializable cursor supplied by independent durable custody.
/// It must never be minted from the current project pathname on restart.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct CursorReceipt(Receipt);

/// Test-only injected authority boundary. The native app/broker route is
/// not authenticated by this trait; fixtures persist to separate files.
/// Future production caller needs qualified durable independent custody.
#[allow(clippy::redundant_pub_crate)]
pub(crate) trait CursorStore {
    fn load(&self) -> Result<Option<CursorReceipt>>;
    fn persist(&mut self, previous: Option<&CursorReceipt>, next: &CursorReceipt) -> Result<()>;
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) struct RowWrite<'a> {
    pub(crate) operation: &'a str,
    pub(crate) phase: RowPhase,
    pub(crate) raw: &'a [u8],
    pub(crate) fault: RowFault,
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) struct ProjectRow<'a> {
    row: Row<'a>,
    cursor: Option<CursorReceipt>,
}

impl<'a> ProjectRow<'a> {
    pub(crate) fn open(cfg: &'a Config, external: &dyn CursorStore) -> Result<Self> {
        let cursor = external.load()?;
        let row = Row::open(cfg, cursor.as_ref().map(|receipt| &receipt.0))?;
        let held = Self { row, cursor };
        held.revalidate(external)?;
        Ok(held)
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.row.bytes()
    }

    pub(crate) const fn has_cursor(&self) -> bool {
        self.cursor.is_some()
    }

    pub(crate) fn revalidate(&self, external: &dyn CursorStore) -> Result<()> {
        if external.load()? != self.cursor {
            bail!("independent project checkpoint cursor changed");
        }
        self.row.revalidate()?;
        if external.load()? != self.cursor {
            bail!("independent project checkpoint cursor changed during verification");
        }
        Ok(())
    }

    pub(crate) fn commit(
        &mut self,
        write: &RowWrite<'_>,
        external: &mut dyn CursorStore,
    ) -> Result<()> {
        self.revalidate(external)?;
        let stage = match write.phase {
            RowPhase::Stopping => Stage::Stopping,
            RowPhase::Stopped => Stage::Stopped,
        };
        let fault = match write.fault {
            RowFault::None => Fault::None,
            RowFault::AfterCreate => Fault::AfterCreate,
            RowFault::AfterFileSync => Fault::AfterFileSync,
            RowFault::AfterSealSync => Fault::AfterSealSync,
            RowFault::AfterExchange => Fault::AfterExchange,
        };
        let cursor = CursorReceipt(
            self.row
                .exchange(write.operation, stage, write.raw, fault)?,
        );
        external.persist(self.cursor.as_ref(), &cursor)?;
        if external.load()?.as_ref() != Some(&cursor) {
            bail!("independent cursor persistence could not be qualified");
        }
        self.cursor = Some(cursor);
        self.revalidate(external)
    }
}

#[cfg(test)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) mod fixture;
