//! Cross-process advisory locks for operations that mutate a VM.
//!
//! Lock files are persistent names under `<state-dir>/locks`; the OS lock on
//! the open file, rather than the existence or contents of the file, denotes
//! ownership. Never unlink a lock file while another process could be using
//! it: unlinking would let later processes lock a different inode.

use crate::state::State;
use anyhow::{Context, Result, anyhow, bail};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const LOCK_DIR_MODE: u32 = 0o700;
const LOCK_FILE_MODE: u32 = 0o600;

/// Admission access for an operation that may also hold per-VM locks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionMode {
    /// Concurrent single-VM operations are admitted together.
    Shared,
    /// Bulk operations exclude every cooperating vmcrate mutation.
    Exclusive,
}

/// Another cooperating vmcrate process held a required lock for the whole
/// acquisition budget.
///
/// The operation had no effect; it is safe to retry once that process
/// finishes. Typed so the exit-code contract can name it instead of matching
/// the message.
#[derive(Debug)]
pub struct Busy {
    pub description: String,
    pub waited_ms: u128,
}

impl std::fmt::Display for Busy {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "{} is busy (operation lock timed out after {} ms)",
            self.description, self.waited_ms
        )
    }
}

impl std::error::Error for Busy {}

/// RAII guard for the global admission lock and zero or more VM operation locks.
///
/// Names are validated, sorted, and deduplicated before any lock is acquired.
/// Locks are acquired in lexical order, so callers holding multiple VM locks
/// cannot deadlock if they use this API. Drop releases the kernel locks by
/// closing the files; persistent lock files are deliberately left in place.
#[derive(Debug)]
pub struct OperationLocks {
    // Retaining the descriptors retains the kernel locks.
    _files: Vec<File>,
    names: Vec<String>,
}

impl OperationLocks {
    /// Acquire global admission first, then all named VM locks, using one
    /// shared timeout budget for the complete acquisition.
    ///
    /// A zero timeout still makes one nonblocking acquisition attempt for
    /// each lock and returns a busy error if any is already held.
    pub fn acquire(
        state: &State,
        admission: AdmissionMode,
        vm_names: &[String],
        timeout: Duration,
    ) -> Result<Self> {
        let mut names = BTreeSet::new();
        for name in vm_names {
            crate::security::check_vm_name(name)?;
            names.insert(name.clone());
        }
        let names: Vec<_> = names.into_iter().collect();
        let dir = prepare_lock_dir(&state.operation_lock_dir())?;
        let mut files = Vec::with_capacity(names.len() + 1);
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| anyhow!("operation lock timeout is out of range"))?;
        let admission_path = dir.join("admission.lock");
        let admission_file = open_lock_file(&admission_path)?;
        acquire_file(
            &admission_file,
            admission == AdmissionMode::Shared,
            "global operation admission",
            timeout,
            deadline,
        )?;
        files.push(admission_file);

        for name in &names {
            let path = dir.join(format!("vm-{name}.lock"));
            let file = open_lock_file(&path)?;
            acquire_file(
                &file,
                false,
                &format!("operation lock for VM '{name}'"),
                timeout,
                deadline,
            )?;
            files.push(file);
        }
        Ok(Self {
            _files: files,
            names,
        })
    }

    /// Acquire locks using `VMCRATE_LOCK_TIMEOUT_SECONDS` or the 30 second
    /// default. A value of `0` requests a nonblocking attempt.
    pub fn acquire_from_env(
        state: &State,
        admission: AdmissionMode,
        names: &[String],
    ) -> Result<Self> {
        Self::acquire(state, admission, names, timeout_from_env()?)
    }

    /// Exclude cooperating VM mutations, then verify the selected metadata
    /// revision while the same admission guard is held. Keep the returned guard
    /// alive through all dependent mutations. Call already-unlocked internal
    /// handlers: reacquiring admission would deadlock. Runtime verification
    /// is separate; external edits and direct hypervisor calls do not lock here.
    pub fn acquire_for_metadata_revision(
        state: &State,
        expected: &crate::state::VmMetadataRevision,
        timeout: Duration,
    ) -> Result<Self> {
        if state.dir.canonicalize()? != expected.root {
            bail!("VM metadata revision belongs to a different state root");
        }
        let guard = Self::acquire(state, AdmissionMode::Exclusive, &expected.names, timeout)?;
        let current = state.vm_metadata_revision(&expected.names)?;
        if current.root != expected.root || current.fingerprint != expected.fingerprint {
            bail!("VM metadata revision changed; recompute the plan before mutating state");
        }
        Ok(guard)
    }

    /// VM names held by this guard, in the acquisition order.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.names
    }
}

fn acquire_file(
    file: &File,
    shared: bool,
    description: &str,
    timeout: Duration,
    deadline: Instant,
) -> Result<()> {
    loop {
        let result = if shared {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        match result {
            Ok(()) => return Ok(()),
            Err(TryLockError::Error(error)) => {
                return Err(error).with_context(|| format!("cannot acquire {description}"));
            }
            Err(TryLockError::WouldBlock) if Instant::now() >= deadline => {
                return Err(Busy {
                    description: description.to_owned(),
                    waited_ms: timeout.as_millis(),
                }
                .into());
            }
            Err(TryLockError::WouldBlock) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(POLL_INTERVAL.min(remaining));
            }
        }
    }
}

fn timeout_from_env() -> Result<Duration> {
    let Some(value) = std::env::var_os("VMCRATE_LOCK_TIMEOUT_SECONDS") else {
        return Ok(DEFAULT_TIMEOUT);
    };
    let value = value
        .to_str()
        .ok_or_else(|| anyhow!("VMCRATE_LOCK_TIMEOUT_SECONDS must be valid UTF-8"))?;
    let seconds = value.parse::<u64>().map_err(|_| {
        anyhow!("VMCRATE_LOCK_TIMEOUT_SECONDS must be a non-negative integer (seconds)")
    })?;
    Ok(Duration::from_secs(seconds))
}

fn prepare_lock_dir(path: &Path) -> Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!(
                    "operation lock directory is not a real directory: {}",
                    path.display()
                );
            }
            check_private_mode(&metadata, path, LOCK_DIR_MODE)?;
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            create_private_dir(path)?;
            let metadata = fs::symlink_metadata(path).with_context(|| {
                format!("cannot inspect operation lock directory {}", path.display())
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!(
                    "operation lock directory is not a real directory: {}",
                    path.display()
                );
            }
            check_private_mode(&metadata, path, LOCK_DIR_MODE)?;
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!("cannot inspect operation lock directory {}", path.display())
            });
        }
    }
    Ok(path.to_path_buf())
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(LOCK_DIR_MODE);
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error)
            .with_context(|| format!("cannot create operation lock directory {}", path.display())),
    }
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error)
            .with_context(|| format!("cannot create operation lock directory {}", path.display())),
    }
}

#[cfg(unix)]
fn check_private_mode(metadata: &fs::Metadata, path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let actual = metadata.mode() & 0o777;
    if actual & 0o077 != 0 || actual & 0o700 != mode {
        bail!(
            "operation lock path must be private (expected mode {:o}, found {:o}): {}",
            mode,
            actual,
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private_mode(_metadata: &fs::Metadata, _path: &Path, _mode: u32) -> Result<()> {
    // vmcrate currently admits macOS/Linux hosts only. Keep this module
    // compilable elsewhere; the host gate remains responsible for admission.
    Ok(())
}

fn open_lock_file(path: &Path) -> Result<File> {
    // create_new is the symlink-safe first creation path. For a persistent
    // existing file, compare metadata before/after open on Unix to detect a
    // symlink or replacement race. The containing 0700 directory prevents
    // other users from racing this check.
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode_if_unix(LOCK_FILE_MODE)
        .open(path)
    {
        Ok(file) => {
            check_lock_file(&file, path, None)?;
            Ok(file)
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let before = fs::symlink_metadata(path)
                .with_context(|| format!("cannot inspect lock file {}", path.display()))?;
            if before.file_type().is_symlink() || !before.is_file() {
                bail!(
                    "operation lock path is not a regular file: {}",
                    path.display()
                );
            }
            check_private_mode(&before, path, LOCK_FILE_MODE)?;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .with_context(|| format!("cannot open operation lock file {}", path.display()))?;
            check_lock_file(&file, path, Some(&before))?;
            Ok(file)
        }
        Err(error) => Err(error)
            .with_context(|| format!("cannot create operation lock file {}", path.display())),
    }
}

trait OpenOptionsModeExt {
    fn mode_if_unix(&mut self, mode: u32) -> &mut Self;
}

#[cfg(unix)]
impl OpenOptionsModeExt for OpenOptions {
    fn mode_if_unix(&mut self, mode: u32) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt;
        self.mode(mode)
    }
}

#[cfg(not(unix))]
impl OpenOptionsModeExt for OpenOptions {
    fn mode_if_unix(&mut self, _mode: u32) -> &mut Self {
        self
    }
}

#[cfg(unix)]
fn check_lock_file(file: &File, path: &Path, expected: Option<&fs::Metadata>) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file
        .metadata()
        .with_context(|| format!("cannot inspect opened lock file {}", path.display()))?;
    if !metadata.is_file() {
        bail!(
            "operation lock path is not a regular file: {}",
            path.display()
        );
    }
    check_private_mode(&metadata, path, LOCK_FILE_MODE)?;
    if let Some(expected) = expected
        && (metadata.dev() != expected.dev() || metadata.ino() != expected.ino())
    {
        bail!(
            "operation lock file changed while opening: {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_lock_file(file: &File, path: &Path, _expected: Option<&fs::Metadata>) -> Result<()> {
    let metadata = file
        .metadata()
        .with_context(|| format!("cannot inspect opened lock file {}", path.display()))?;
    if !metadata.is_file() {
        bail!(
            "operation lock path is not a regular file: {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn revision_test_writer_child() {
        let Some(root) = std::env::var_os("VMCRATE_METADATA_REVISION_TEST_ROOT") else {
            return;
        };
        let expected_busy = std::env::var_os("VMCRATE_METADATA_REVISION_EXPECT_BUSY").is_some();
        let state = State::new(root);
        let names = vec!["worker".to_owned()];
        let result = OperationLocks::acquire(&state, AdmissionMode::Shared, &names, Duration::ZERO);
        if expected_busy {
            assert!(result.err().unwrap().to_string().contains("is busy"));
        } else {
            let _guard = result.unwrap();
            state.set_conf_key("worker", "CPU", "2").unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn metadata_revision_serializes_with_existing_cross_process_admission() {
        let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "metadata-revision-lock");
        let state = State::new(dir.path());
        state
            .write_conf("worker", &[("CPU".to_owned(), "1".to_owned())].into())
            .unwrap();
        let names = vec!["worker".to_owned()];
        let expected = state.vm_metadata_revision(&names).unwrap();
        assert!(
            !state.operation_lock_dir().exists(),
            "snapshot must not write state"
        );
        let run_writer = |busy| {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "operation_lock::unit_tests::revision_test_writer_child",
                ])
                .env("VMCRATE_METADATA_REVISION_TEST_ROOT", dir.path())
                .env_remove("VMCRATE_METADATA_REVISION_EXPECT_BUSY");
            if busy {
                child.env("VMCRATE_METADATA_REVISION_EXPECT_BUSY", "1");
            }
            let output = child.output().unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        };
        let guard =
            OperationLocks::acquire_for_metadata_revision(&state, &expected, Duration::ZERO)
                .unwrap();
        run_writer(true);
        assert_eq!(state.conf_value("worker", "CPU", "").unwrap(), "1");
        drop(guard);
        run_writer(false);
        assert_eq!(state.conf_value("worker", "CPU", "").unwrap(), "2");
        let rejected =
            OperationLocks::acquire_for_metadata_revision(&state, &expected, Duration::ZERO);
        assert!(
            rejected
                .err()
                .unwrap()
                .to_string()
                .contains("revision changed")
        );
        let current = state.vm_metadata_revision(&names).unwrap();
        // The child writer just released the lock by exiting; release
        // propagation across processes is not instantaneous, so this wait
        // gets a REALISTIC bounded deadline — a zero try-lock here races
        // the child's teardown under load (review: every bounded waiter
        // needs a realistic deadline).
        let _fresh_guard =
            OperationLocks::acquire_for_metadata_revision(&state, &current, Duration::from_secs(2))
                .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn metadata_revision_rejects_wrong_scope_and_non_regular_records() {
        let original =
            crate::testutil::TempDir::new(&std::env::temp_dir(), "metadata-revision-original");
        let other = crate::testutil::TempDir::new(&std::env::temp_dir(), "metadata-revision-other");
        let state = State::new(original.path());
        let foreign = State::new(other.path());
        let names = vec!["worker".to_owned()];
        let absent = state.vm_metadata_revision(&names).unwrap();
        assert!(
            OperationLocks::acquire_for_metadata_revision(&foreign, &absent, Duration::ZERO,)
                .is_err()
        );
        assert!(!foreign.operation_lock_dir().exists());
        fs::write(state.mounts_file("worker"), "").unwrap();
        assert_ne!(state.vm_metadata_revision(&names).unwrap(), absent);
        std::os::unix::fs::symlink(state.mounts_file("worker"), state.conf_file("worker")).unwrap();
        assert!(state.vm_metadata_revision(&names).is_err());
        fs::remove_file(state.conf_file("worker")).unwrap();
        fs::hard_link(state.mounts_file("worker"), state.conf_file("worker")).unwrap();
        assert!(state.vm_metadata_revision(&names).is_err());
    }

    #[test]
    fn names_are_validated_sorted_and_deduplicated() {
        let state_dir =
            std::env::temp_dir().join(format!("vmcrate-lock-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state_dir);
        fs::create_dir_all(&state_dir).unwrap();
        let state = State::new(&state_dir);
        let guard = OperationLocks::acquire(
            &state,
            AdmissionMode::Shared,
            &["zeta".into(), "alpha".into(), "alpha".into()],
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(guard.names(), &["alpha", "zeta"]);
        drop(guard);
        let _ = fs::remove_dir_all(state_dir);
    }

    #[test]
    fn invalid_names_are_rejected_before_lock_directory_creation() {
        let state_dir =
            std::env::temp_dir().join(format!("vmcrate-lock-invalid-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state_dir);
        fs::create_dir_all(&state_dir).unwrap();
        let state = State::new(&state_dir);
        assert!(
            OperationLocks::acquire(
                &state,
                AdmissionMode::Shared,
                &["../escape".into()],
                Duration::ZERO
            )
            .is_err()
        );
        assert!(!state.operation_lock_dir().exists());
        let _ = fs::remove_dir_all(state_dir);
    }
}
