//! Host-side delegation leases and immutable idempotency journal.
use crate::delegation_policy::{DelegationPolicy, DelegationRequest, EffectiveSpec, unix_now};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lease {
    pub micro_id: String,
    pub owner_run_id: String,
    pub guest_socket_path: String,
    /// Immutable provider generation for this attempt. Legacy leases are unbound.
    #[serde(default)]
    pub generation: Option<String>,
    pub expiry_unix: u64,
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub revoked: bool,
    /// Legacy records omit this field; they are normalized to `Released` if
    /// revoked and `Unknown` otherwise when the journal is read.
    #[serde(default)]
    pub phase: LeasePhase,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum LeasePhase {
    Reserved,
    Starting,
    Active,
    StopPending,
    #[default]
    Unknown,
    FailedBeforeStart,
    Released,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalRecord {
    idempotency_key: String,
    request_hash: String,
    run_id: String,
    timestamp_unix: u64,
    lease: Lease,
}

/// Whether `issue` admitted a new lease or matched an existing record. Only
/// a `Fresh` lease may lead to a spawn; a `Replay` result is usable only
/// when the instance it names already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueOutcome {
    Fresh,
    Replay,
}

/// A record is active while its lease is neither revoked nor past expiry.
fn self_is_active(record: &JournalRecord, now: u64) -> bool {
    holds_capacity(&record.lease) && record.lease.expiry_unix > now
}
/// Capacity semantics: a lease holds concurrency capacity until its stop is
/// CONFIRMED — revocation is the only confirmed-stop mark the journal has.
/// An expired lease whose stop failed still runs and still counts; the
/// production reaper settles expired leases before the quota check on
/// every admission, so what remains here is exactly the capacity a live
/// but unstoppable workload occupies. Retained history (revoked records)
/// never blocks a new admission.
fn holds_capacity(lease: &Lease) -> bool {
    !lease.revoked
        && !matches!(
            lease.phase,
            LeasePhase::FailedBeforeStart | LeasePhase::Released
        )
}
#[derive(Clone)]
pub struct DelegationJournal {
    path: Option<PathBuf>,
    /// In-process storage for `memory()` (tests only). The file-backed
    /// journal never caches in memory: two parent processes share only the
    /// file, so every operation re-reads it inside the cross-process lock.
    memory: Arc<Mutex<BTreeMap<String, JournalRecord>>>,
}

/// The bounded cross-process lock over the journal file, released on drop.
struct JournalLock(PathBuf);
impl Drop for JournalLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(unix)]
fn create_exclusive(path: &std::path::Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn create_exclusive(path: &std::path::Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

fn lock_journal(path: &std::path::Path, what: &'static str) -> Result<JournalLock> {
    let lock = path.with_extension("lock");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        match create_exclusive(&lock) {
            Ok(_) => return Ok(JournalLock(lock)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if std::time::Instant::now() >= deadline {
                    bail!(
                        "delegation journal lock {} is held by another process; if no \
                         delegation is running, remove the stale lock file",
                        lock.display()
                    );
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("cannot lock the delegation journal ({what})"));
            }
        }
    }
}

fn read_journal(path: &std::path::Path) -> Result<BTreeMap<String, JournalRecord>> {
    let source = match fs::read_to_string(path) {
        Ok(source) => source,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e).context("cannot read the delegation journal"),
    };
    let mut records: BTreeMap<String, JournalRecord> =
        serde_json::from_str(&source).context("invalid delegation journal")?;
    for record in records.values_mut() {
        if record.lease.revoked && record.lease.phase == LeasePhase::Unknown {
            record.lease.phase = LeasePhase::Released;
        }
    }
    Ok(records)
}

impl DelegationJournal {
    #[cfg(test)]
    pub fn memory() -> Self {
        Self {
            path: None,
            memory: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
    pub fn open(path: PathBuf) -> Result<Self> {
        // The file is read lazily inside the lock: opening must not race
        // with another process's write.
        Ok(Self {
            path: Some(path),
            memory: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    /// Runs a read-only `f` against the journal records, consistently across
    /// processes (the file lock serializes reads against a concurrent
    /// writer's atomic replace). A read never creates or rewrites the
    /// journal file.
    fn read_records<T>(
        &self,
        what: &'static str,
        f: impl FnOnce(&BTreeMap<String, JournalRecord>) -> Result<T>,
    ) -> Result<T> {
        match &self.path {
            None => {
                let records = self
                    .memory
                    .lock()
                    .map_err(|_| anyhow!("delegation journal lock poisoned"))?;
                f(&records)
            }
            Some(path) => {
                let _guard = lock_journal(path, what)?;
                let records = read_journal(path)?;
                f(&records)
            }
        }
    }

    /// Runs a mutating `f` against the journal records atomically. For the
    /// file-backed journal that means atomically across processes: the
    /// read-check-write sequence (key lookup, quota count, insert, persist)
    /// runs inside a bounded create-exclusive file lock with the file
    /// re-read under it — `Arc<Mutex<…>>` alone guards one address space,
    /// and two different parent names share exactly one journal file.
    fn mutate_records<T>(
        &self,
        what: &'static str,
        f: impl FnOnce(&mut BTreeMap<String, JournalRecord>) -> Result<T>,
    ) -> Result<T> {
        match &self.path {
            None => {
                let mut records = self
                    .memory
                    .lock()
                    .map_err(|_| anyhow!("delegation journal lock poisoned"))?;
                f(&mut records)
            }
            Some(path) => {
                let _guard = lock_journal(path, what)?;
                let mut records = read_journal(path)?;
                let outcome = f(&mut records)?;
                let bytes = serde_json::to_vec(&records)?;
                crate::fsx::write_bytes_atomic(path, &bytes, 0o600)
                    .with_context(|| format!("cannot persist the delegation journal ({what})"))?;
                Ok(outcome)
            }
        }
    }
    /// Read-only replay lookup: `Ok(None)` when the key is unknown (the
    /// caller may admit a fresh lease), `Ok(Some(lease))` when the key
    /// exists and the request core matches, and an error when the key is
    /// reused with a different request. Nothing is written, and liveness is
    /// the caller's decision: revoked and expired records come back too.
    pub fn lookup_verified(
        &self,
        policy: &DelegationPolicy,
        req: &DelegationRequest,
    ) -> Result<Option<Lease>> {
        let spec = policy.validate_request(req)?;
        let canonical =
            serde_json::to_vec(&(&spec.image_digest, &spec.cmd, spec.cpu, spec.memory_mb))?;
        let hash = format!("sha256:{:x}", Sha256::digest(canonical));
        self.read_records("lookup", |records| {
            match records.get(&req.idempotency_key) {
                None => Ok(None),
                Some(record) if record.request_hash != hash => {
                    bail!("idempotency key reused with a different request")
                }
                Some(record) => Ok(Some(record.lease.clone())),
            }
        })
    }

    pub fn issue(
        &self,
        policy: &DelegationPolicy,
        req: &DelegationRequest,
    ) -> Result<(EffectiveSpec, Lease, IssueOutcome)> {
        // Replays match on the request core (image, command, CPU, and memory).
        // The owner is deliberately excluded: the first recorded lease and its
        // owner remain authoritative for this idempotency key.
        let spec = policy.validate_request(req)?;
        let canonical =
            serde_json::to_vec(&(&spec.image_digest, &spec.cmd, spec.cpu, spec.memory_mb))?;
        let hash = format!("sha256:{:x}", Sha256::digest(canonical));
        self.mutate_records("issue", |records| {
            if let Some(record) = records.get(&req.idempotency_key) {
                if record.request_hash != hash {
                    bail!("idempotency key reused with a different request");
                }
                return Ok((spec, record.lease.clone(), IssueOutcome::Replay));
            }
            // Capacity follows confirmed stops, not the clock (see
            // `holds_capacity`): the reaper has already settled expired
            // leases on this admission, so an unrevoked expired record here
            // is a stop that failed — its workload may still run.
            let now = unix_now()?;
            let held = records
                .values()
                .filter(|record| holds_capacity(&record.lease))
                .count();
            if held >= policy.max_concurrent_micro as usize {
                bail!("delegation concurrency limit reached");
            }
            let expiry = now
                .checked_add(policy.wall_clock_budget_secs)
                .ok_or_else(|| anyhow!("delegation expiry overflow"))?;
            let lease = Lease {
                micro_id: format!("micro-{}", req.idempotency_key),
                owner_run_id: req.owner_run_id.clone(),
                guest_socket_path: format!(
                    "delegation/{}/{}.sock",
                    req.owner_run_id, req.idempotency_key
                ),
                generation: Some(format!(
                    "{:x}",
                    Sha256::digest(crate::oauth::random_token()?.as_bytes())
                )),
                expiry_unix: expiry,
                capabilities: Vec::new(),
                revoked: false,
                phase: LeasePhase::Reserved,
            };
            let record = JournalRecord {
                idempotency_key: req.idempotency_key.clone(),
                request_hash: hash,
                run_id: req.owner_run_id.clone(),
                timestamp_unix: now,
                lease: lease.clone(),
            };
            records.insert(req.idempotency_key.clone(), record);
            Ok((spec, lease, IssueOutcome::Fresh))
        })
    }
    #[cfg(test)]
    pub fn active_leases(&self, now: u64) -> Result<Vec<(String, Lease)>> {
        self.read_records("active-leases", |records| {
            Ok(records
                .values()
                .filter(|record| self_is_active(record, now))
                .map(|record| (record.idempotency_key.clone(), record.lease.clone()))
                .collect())
        })
    }
    /// Expired leases still marked active: the reaper's work list. A failed
    /// stop keeps the record here (it is not revoked), so the next pass
    /// retries instead of silently dropping an expired workload.
    pub fn expired_leases(&self, now: u64) -> Result<Vec<(String, Lease)>> {
        self.read_records("expired-leases", |records| {
            Ok(records
                .values()
                .filter(|record| !self_is_active(record, now))
                .filter(|record| holds_capacity(&record.lease))
                .map(|record| (record.idempotency_key.clone(), record.lease.clone()))
                .collect())
        })
    }
    pub fn revoke(&self, key: &str) -> Result<Option<Lease>> {
        self.mutate_records("revoke", |records| {
            let Some(record) = records.get(key) else {
                return Ok(None);
            };
            if record.lease.revoked {
                return Ok(Some(record.lease.clone()));
            }
            records
                .get_mut(key)
                .expect("record was checked")
                .lease
                .revoked = true;
            records
                .get_mut(key)
                .expect("record was checked")
                .lease
                .phase = LeasePhase::Released;
            Ok(records.get(key).map(|r| r.lease.clone()))
        })
    }

    pub fn set_phase(&self, key: &str, phase: LeasePhase) -> Result<Option<Lease>> {
        self.mutate_records("phase", |records| {
            let Some(record) = records.get_mut(key) else {
                return Ok(None);
            };
            let current = record.lease.phase;
            if current != phase
                && !matches!(
                    (current, phase),
                    (
                        LeasePhase::Reserved,
                        LeasePhase::Starting | LeasePhase::StopPending
                    ) | (
                        LeasePhase::Starting,
                        LeasePhase::Active
                            | LeasePhase::Unknown
                            | LeasePhase::FailedBeforeStart
                            | LeasePhase::StopPending
                    ) | (
                        LeasePhase::Active | LeasePhase::Unknown,
                        LeasePhase::StopPending
                    )
                )
            {
                bail!("invalid delegation lease transition: {current:?} -> {phase:?}");
            }
            record.lease.phase = phase;
            Ok(Some(record.lease.clone()))
        })
    }

    pub fn leases_for_owner(&self, owner: &str) -> Result<Vec<(String, Lease)>> {
        self.read_records("leases-for-owner", |records| {
            Ok(records
                .iter()
                .filter(|(_, record)| {
                    record.lease.owner_run_id == owner && holds_capacity(&record.lease)
                })
                .map(|(key, record)| (key.clone(), record.lease.clone()))
                .collect())
        })
    }
}
pub struct DelegationReaper {
    pub poll_interval: Duration,
}

/// Injected lifecycle seam used by command wiring and shim tests. Production
/// callers adapt this to the existing micro backend stop operation.
pub trait DelegatedMicroStopper {
    fn stop_micro(&self, lease: &Lease) -> Result<()>;
}

impl<F> DelegatedMicroStopper for F
where
    F: Fn(&Lease) -> Result<()>,
{
    fn stop_micro(&self, lease: &Lease) -> Result<()> {
        self(lease)
    }
}

impl DelegationReaper {
    pub fn reap_with_provider<P: DelegatedMicroStopper>(
        &self,
        leases: &mut [Lease],
        now: u64,
        provider: &P,
    ) -> Result<Vec<String>> {
        self.reap(leases, now, |lease| provider.stop_micro(lease))
    }
}

impl DelegationReaper {
    pub fn reap<F>(&self, leases: &mut [Lease], now: u64, mut stop: F) -> Result<Vec<String>>
    where
        F: FnMut(&Lease) -> Result<()>,
    {
        let _bounded_interval = self.poll_interval.min(Duration::from_secs(60));
        let mut stopped = Vec::new();
        for lease in leases
            .iter_mut()
            .filter(|l| holds_capacity(l) && l.expiry_unix <= now)
        {
            lease.phase = LeasePhase::StopPending;
            stop(lease)?;
            lease.revoked = true;
            lease.phase = LeasePhase::Released;
            stopped.push(lease.micro_id.clone());
        }
        Ok(stopped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation_policy::DelegationPolicy;

    fn policy() -> DelegationPolicy {
        DelegationPolicy::from_toml(
            r#"
max_concurrent_micro = 2
max_cpu = 4
max_memory_mb = 2048
wall_clock_budget_secs = 60
image_allowlist = ["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
"#,
        )
        .unwrap()
    }
    fn req(key: &str) -> DelegationRequest {
        DelegationRequest {
            idempotency_key: key.into(),
            image_digest: format!("sha256:{}", "a".repeat(64)),
            cmd: vec!["echo".into(), "ok".into()],
            cpu: 2,
            memory_mb: 512,
            owner_run_id: "run-1".into(),
        }
    }
    #[test]
    fn policy_validation_matrix() {
        let p = policy();
        assert!(p.validate_request(&req("key-1")).is_ok());
        let mut r = req("key-1");
        r.image_digest = "latest".into();
        assert!(p.validate_request(&r).is_err());
        r = req("key-1");
        r.cpu = 5;
        assert!(p.validate_request(&r).is_err());
        r = req("key-1");
        r.memory_mb = 2049;
        assert!(p.validate_request(&r).is_err());
        r = req("key-1");
        r.cmd.clear();
        assert!(p.validate_request(&r).is_err());
    }
    #[test]
    fn journal_is_immutable_and_idempotent() {
        let journal = DelegationJournal::memory();
        let p = policy();
        let (_, first, outcome) = journal.issue(&p, &req("key-1")).unwrap();
        assert_eq!(outcome, IssueOutcome::Fresh);
        let mut replay = req("key-1");
        replay.owner_run_id = "run-2".into();
        let (_, same, outcome) = journal.issue(&p, &replay).unwrap();
        assert_eq!(outcome, IssueOutcome::Replay);
        assert_eq!(first, same);
        assert_eq!(same.owner_run_id, "run-1");
        let (_, other, _) = journal.issue(&p, &req("key-2")).unwrap();
        assert_ne!(first.micro_id, other.micro_id);
        let mut altered = req("key-1");
        altered.cpu = 3;
        assert!(
            journal
                .issue(&p, &altered)
                .unwrap_err()
                .to_string()
                .contains("idempotency key reused with a different request")
        );
        assert!(journal.revoke("key-1").unwrap().unwrap().revoked);
    }

    /// The replay lookup reads without writing: an unknown key is a `None`
    /// (the caller may admit fresh), a known key returns the recorded lease,
    /// and a reused key with a different request core is an error.
    #[test]
    fn replay_lookup_reads_without_writing_and_checks_the_request_core() {
        let journal = DelegationJournal::memory();
        let p = policy();
        assert!(
            journal
                .lookup_verified(&p, &req("lookup-key"))
                .unwrap()
                .is_none()
        );
        journal.issue(&p, &req("lookup-key")).unwrap();
        let recorded = journal.lookup_verified(&p, &req("lookup-key")).unwrap();
        assert_eq!(recorded.unwrap().micro_id, "micro-lookup-key");
        let mut altered = req("lookup-key");
        altered.memory_mb = 600;
        assert!(
            journal
                .lookup_verified(&p, &altered)
                .unwrap_err()
                .to_string()
                .contains("idempotency key reused with a different request")
        );
    }
    #[test]
    fn reaper_stops_expired_leases() {
        let mut leases = vec![Lease {
            micro_id: "micro-1".into(),
            owner_run_id: "run-1".into(),
            guest_socket_path: "unused".into(),
            expiry_unix: 10,
            capabilities: vec![],
            revoked: false,
            phase: LeasePhase::Active,
            generation: None,
        }];
        let mut stopped = Vec::new();
        let result = DelegationReaper {
            poll_interval: Duration::from_secs(1),
        }
        .reap(&mut leases, 10, |lease| {
            stopped.push(lease.micro_id.clone());
            Ok(())
        })
        .unwrap();
        assert_eq!(result, vec!["micro-1"]);
        assert_eq!(stopped, result);
        assert!(leases[0].revoked);
    }

    /// Capacity follows confirmed stops, not the clock: an expired lease
    /// whose stop has never been confirmed still counts against the quota
    /// (the workload may still be running), and only revocation frees it.
    /// The production flow runs the reaper on every admission, so what
    /// reaches the quota check expired-but-unrevoked is exactly a stop
    /// that failed.
    #[test]
    fn quota_holds_capacity_until_the_stop_is_confirmed() {
        let journal = DelegationJournal::memory();
        let p = DelegationPolicy::from_toml(
            r#"
max_concurrent_micro = 1
max_cpu = 4
max_memory_mb = 2048
wall_clock_budget_secs = 60
image_allowlist = ["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
"#,
        )
        .unwrap();
        journal.issue(&p, &req("key-1")).unwrap();
        let now = unix_now().unwrap();
        assert_eq!(journal.active_leases(now).unwrap().len(), 1);
        assert_eq!(journal.expired_leases(now).unwrap().len(), 0);
        // Live capacity rejects a second admission...
        assert!(
            journal
                .issue(&p, &req("key-2"))
                .unwrap_err()
                .to_string()
                .contains("delegation concurrency limit reached")
        );
        // ...and at a later wall clock the record reads as expired history
        // on the reaper's work list, yet it STILL holds capacity.
        assert_eq!(journal.active_leases(now + 120).unwrap().len(), 0);
        let expired = journal.expired_leases(now + 120).unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, "key-1");
        assert_eq!(expired[0].1.micro_id, "micro-key-1");
        assert!(
            journal
                .issue(&p, &req("key-2"))
                .unwrap_err()
                .to_string()
                .contains("delegation concurrency limit reached")
        );
        // Only the confirmed stop (revocation) frees the capacity; the
        // record stays as pure history.
        journal.revoke("key-1").unwrap();
        assert_eq!(journal.expired_leases(now + 120).unwrap().len(), 0);
        assert!(journal.issue(&p, &req("key-2")).is_ok());
    }
}
