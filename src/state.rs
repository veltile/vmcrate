//! State files under `~/.vmcrate`:
//!   `\<name\>.conf`    KEY=value (project-owned machine metadata)
//!   `logs/\<name\>.log`  provider run output
//!
//! The release keeps the metadata, log, SSH-key and operation-lock
//! accessors the declarative `project` surface needs; the legacy per-VM
//! mount/pid/sync/provision/secret/oauth helpers disappeared with their
//! commands.

use anyhow::{Result, anyhow};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

/// Opaque, local receipt for records of selected VM names under one state root.
///
/// Do not serialize or log it: it incorporates private local metadata. This
/// records the state files only; it is not project ownership or an observation
/// of the hypervisor. Use the operation admission guard to cover checks and
/// mutations that must exclude cooperating processes.
#[derive(Debug, PartialEq, Eq)]
pub struct VmMetadataRevision {
    pub(crate) root: PathBuf,
    pub(crate) names: Vec<String>,
    pub(crate) fingerprint: [u8; 32],
}

#[cfg(unix)]
fn revision_file(path: &std::path::Path, digest: &mut sha2::Sha256) -> Result<()> {
    use sha2::Digest as _;
    let Some(record) = open_vm_metadata(path)? else {
        digest.update([0]);
        return Ok(());
    };
    digest.update([1]);
    for component in record.signature {
        digest.update(component.to_be_bytes());
    }
    digest.update(record.bytes);
    Ok(())
}

#[cfg(unix)]
struct MetadataRecord {
    signature: [u64; 7],
    bytes: Vec<u8>,
}

/// Read an existing local VM metadata record without following symlinks.
pub(crate) fn read_vm_metadata(path: &std::path::Path) -> Result<Option<String>> {
    #[cfg(unix)]
    {
        open_vm_metadata(path)?
            .map(|record| String::from_utf8(record.bytes).map_err(anyhow::Error::from))
            .transpose()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        anyhow::bail!("safe local metadata reads require Unix file identity checks");
    }
}

#[cfg(unix)]
fn open_vm_metadata(path: &std::path::Path) -> Result<Option<MetadataRecord>> {
    use anyhow::Context as _;
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    const MAX_RECORD_BYTES: u64 = 1024 * 1024;

    let mut file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("cannot open metadata record {}", path.display()));
        }
    };
    let before = file.metadata()?;
    anyhow::ensure!(
        before.is_file() && before.nlink() == 1 && before.len() <= MAX_RECORD_BYTES,
        "metadata record must be a bounded regular file with one link: {}",
        path.display()
    );
    // The tuple is a change fingerprint compared for equality only; the
    // sign-losing i64 -> u64 casts stay injective, which is all it needs.
    #[allow(clippy::cast_sign_loss)]
    let signature = |metadata: &fs::Metadata| {
        [
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime() as u64,
            metadata.mtime_nsec() as u64,
            metadata.ctime() as u64,
            metadata.ctime_nsec() as u64,
        ]
    };
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)?;
    let after = fs::symlink_metadata(path)?;
    anyhow::ensure!(
        after.is_file()
            && after.nlink() == 1
            && signature(&before) == signature(&after)
            && bytes.len() as u64 == before.len(),
        "metadata record changed while reading: {}",
        path.display()
    );
    Ok(Some(MetadataRecord {
        signature: signature(&after),
        bytes,
    }))
}

/// One mount record from the .mounts file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// Guest-side path the mount is exposed at (the `.mounts` alias column).
    pub host: String,
    /// Host-side source directory (the `.mounts` host column).
    pub alias: String,
    /// Comma-separated mount flags: `ro`, `force`, `sanitize`.
    pub flags: String,
}

impl Mount {
    /// Whether `flag` is among this mount's comma-separated flags.
    #[must_use]
    pub fn has_flag(&self, flag: &str) -> bool {
        self.flags.split(',').any(|f| f == flag)
    }
}

/// Parse a `.conf` body: `KEY=value` lines, trimmed, order-preserving.
#[must_use]
pub fn parse_conf(src: &str) -> BTreeMap<String, String> {
    src.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.to_string()))
        .collect()
}

/// The per-VM state root: confs, markers, pid/pid-adjacent files, logs,
/// oauth roots and operation locks all live under [`State::dir`].
#[derive(Clone, Debug)]
pub struct State {
    /// The state directory every accessor joins onto (0700 on unix).
    pub dir: PathBuf,
}

impl State {
    /// A state handle over the given root directory.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Create the state dir and the logs dir (mkdir -p).
    ///
    /// The 0700 guarantee is the foundation for every private file vmcrate
    /// stores below this directory, so non-Unix hosts fail closed instead of
    /// silently creating a world-readable state tree (`fsx::windows` pattern).
    ///
    /// # Errors
    ///
    /// Returns an error when the directories cannot be created, or when the
    /// existing state root is not a current-user-owned real directory with
    /// mode 0700.
    #[cfg(unix)]
    pub fn ensure(&self) -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        match fs::symlink_metadata(&self.dir) {
            Ok(_) => validate_private_root(&self.dir)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&self.dir)?;
                validate_private_root(&self.dir)?;
            }
            Err(error) => return Err(error.into()),
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(self.log_dir())?;
        Ok(())
    }

    #[cfg(windows)]
    /// Require the qualified NTFS state and logs, which must have been
    /// provisioned under the current account. Never create them by pathname.
    ///
    /// # Errors
    ///
    /// Returns an error when Windows state is unqualified or the held tree
    /// is missing or cannot be independently validated.
    pub fn ensure(&self) -> Result<()> {
        let state = crate::fsx::ProtectedDirectory::open_qualified(&self.dir)?;
        state.open_child(std::ffi::OsStr::new("logs"))?;
        Ok(())
    }

    #[cfg(windows)]
    /// Publish an immutable, attempt-named receipt through the held NTFS
    /// authority. Existing mutable config paths do not use this operation.
    #[allow(dead_code)]
    pub(crate) fn publish_windows_receipt(&self, attempt: &str, payload: &[u8]) -> Result<()> {
        use std::ffi::OsStr;
        if attempt.len() != 32
            || !attempt
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || attempt.bytes().all(|b| b == b'0')
        {
            anyhow::bail!("invalid Windows receipt attempt");
        }
        let state = crate::fsx::ProtectedDirectory::open_qualified(&self.dir)?;
        let receipts = state.open_child(OsStr::new("receipts"))?;
        let temporary = format!("attempt-{attempt}.staging");
        let target = format!("attempt-{attempt}.json");
        receipts.publish_new(OsStr::new(&temporary), OsStr::new(&target), payload)?;
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    /// Other non-Unix hosts have no private state port.
    pub fn ensure(&self) -> Result<()> {
        Err(anyhow!(
            "no private state directory implementation on this platform"
        ))
    }

    /// `\<name\>.conf`: the VM's persisted settings (0600; holds the SSH password).
    #[must_use]
    pub fn conf_file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.conf"))
    }

    /// `\<name\>.mounts`: legacy mount-record path (kept for the operation
    /// admission guard's metadata-revision fingerprint).
    #[must_use]
    pub fn mounts_file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.mounts"))
    }

    /// `logs/`: per-VM run logs and the audit trail.
    #[must_use]
    pub fn log_dir(&self) -> PathBuf {
        self.dir.join("logs")
    }

    /// Directory for persistent advisory operation-lock files.
    #[must_use]
    pub fn operation_lock_dir(&self) -> PathBuf {
        self.dir.join("locks")
    }

    /// `logs/\<name\>.log`: the VM's latest detached-run log.
    #[must_use]
    pub fn log_file(&self, name: &str) -> PathBuf {
        self.log_dir().join(format!("{name}.log"))
    }

    /// The sandbox SSH private key (`id_ed25519_sandbox`, 0600).
    #[must_use]
    pub fn ssh_key(&self) -> PathBuf {
        self.dir.join("id_ed25519_sandbox")
    }

    /// The sandbox SSH public key matching [`State::ssh_key`].
    #[must_use]
    pub fn ssh_pub_key(&self) -> PathBuf {
        self.dir.join("id_ed25519_sandbox.pub")
    }

    /// Host keys learned for vmcrate guests. `HostKeyAlias` scopes each entry
    /// by VM name so DHCP address reuse cannot transfer trust between VMs.
    #[must_use]
    pub fn ssh_known_hosts(&self) -> PathBuf {
        self.dir.join("ssh_known_hosts")
    }

    /// Read and parse `\<name\>.conf`; fails with the canonical not-found error.
    ///
    /// # Errors
    ///
    /// Returns the canonical not-found error when the VM has no conf file,
    /// and an I/O error when the file cannot be read.
    pub fn read_conf(&self, name: &str) -> Result<BTreeMap<String, String>> {
        let f = self.conf_file(name);
        if !f.is_file() {
            return Err(self.not_found_error(name));
        }
        Ok(parse_conf(&fs::read_to_string(&f)?))
    }

    /// Fingerprint local configuration, mount and PID records without writing
    /// state. Missing files are distinct from empty files. The state root
    /// must already exist. For an atomic check-and-mutate against cooperating
    /// CLI processes, validate it under an exclusive operation admission guard.
    ///
    /// # Errors
    ///
    /// Returns an error when the name list is empty or carries an invalid VM
    /// name, or when the state root cannot be inspected (missing, symlinked,
    /// or not a directory).
    #[cfg(unix)]
    pub fn vm_metadata_revision(&self, names: &[String]) -> Result<VmMetadataRevision> {
        use sha2::{Digest, Sha256};
        use std::collections::BTreeSet;
        use std::os::unix::fs::MetadataExt as _;

        anyhow::ensure!(
            !names.is_empty(),
            "metadata revision requires at least one VM name"
        );
        let mut unique = BTreeSet::new();
        for name in names {
            crate::security::check_vm_name(name)?;
            unique.insert(name.clone());
        }
        let names: Vec<_> = unique.into_iter().collect();
        let root = self.dir.canonicalize()?;
        let root_meta = fs::metadata(&root)?;
        anyhow::ensure!(root_meta.is_dir(), "state root is not a directory");
        let mut digest = Sha256::new();
        digest.update(b"vmcrate-local-metadata-revision-v1");
        digest.update(root_meta.dev().to_be_bytes());
        digest.update(root_meta.ino().to_be_bytes());
        for name in &names {
            digest.update((name.len() as u64).to_be_bytes());
            digest.update(name);
            for extension in ["conf", "mounts", "pid"] {
                revision_file(&root.join(format!("{name}.{extension}")), &mut digest)?;
            }
        }
        Ok(VmMetadataRevision {
            root,
            names,
            fingerprint: digest.finalize().into(),
        })
    }

    /// Read a local VM metadata revision. Unsupported hosts fail closed.
    #[cfg(not(unix))]
    pub fn vm_metadata_revision(&self, _names: &[String]) -> Result<VmMetadataRevision> {
        anyhow::bail!("local VM metadata revisions require Unix file identity checks")
    }

    /// The canonical "VM not found" error. The declarative surface owns VM
    /// state, so the hint points at the project manifest instead of a removed
    /// imperative command.
    #[must_use]
    pub fn not_found_error(&self, name: &str) -> anyhow::Error {
        let f = self.conf_file(name);
        let path = f.display();
        anyhow!(
            "VM '{name}' not found (missing {path}). Apply the owning project manifest first: \
             vmcrate project apply"
        )
    }

    /// `conf_value()` analogue: an empty value in the file means "use the default".
    ///
    /// # Errors
    ///
    /// Returns the [`State::read_conf`] errors, or an error when an `SSH_USER`
    /// value fails the ssh-user policy.
    pub fn conf_value(&self, name: &str, key: &str, default: &str) -> Result<String> {
        let conf = self.read_conf(name)?;
        let v = conf.get(key).map_or("", String::as_str);
        let value = if v.is_empty() {
            default.to_string()
        } else {
            v.to_string()
        };
        // Stale or hand-edited metadata must never reach an ssh/scp target.
        if key == "SSH_USER" {
            crate::security::check_ssh_user(&value)?;
        }
        Ok(value)
    }

    /// Rewrite `\<name\>.conf` atomically (0600) from the given key/value map.
    ///
    /// # Errors
    ///
    /// Returns an error when the atomic 0600 write fails.
    pub fn write_conf(&self, name: &str, kv: &BTreeMap<String, String>) -> Result<()> {
        let mut s = String::new();
        for (k, v) in kv {
            s.push_str(k);
            s.push('=');
            s.push_str(v);
            s.push('\n');
        }
        // .conf holds the SSH password — keep it private (0o600)
        crate::fsx::write_atomic(&self.conf_file(name), &s, 0o600)
    }

    /// Read-modify-write of a single key in `\<name\>.conf`.
    ///
    /// # Errors
    ///
    /// Returns the [`State::read_conf`] and [`State::write_conf`] errors.
    pub fn set_conf_key(&self, name: &str, key: &str, value: &str) -> Result<()> {
        let mut conf = self.read_conf(name)?;
        conf.insert(key.to_string(), value.to_string());
        self.write_conf(name, &conf)
    }
}

#[cfg(unix)]
fn validate_private_root(path: &std::path::Path) -> Result<()> {
    use anyhow::Context as _;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("cannot inspect state root {}", path.display()))?;
    anyhow::ensure!(
        meta.file_type().is_dir(),
        "state root {} must be a real directory (symlinks and files are refused)",
        path.display()
    );
    // SAFETY: geteuid takes no arguments, reads the kernel's effective
    // credentials and cannot change them. No installed utility is required.
    let uid = unsafe { libc::geteuid() };
    anyhow::ensure!(
        uid == meta.uid(),
        "state root {} must be owned by the current user",
        path.display()
    );
    anyhow::ensure!(
        meta.permissions().mode() & 0o777 == 0o700,
        "state root {} must have private mode 0700",
        path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> crate::testutil::TempDir {
        crate::testutil::TempDir::new(std::path::Path::new(&std::env::temp_dir()), tag)
    }

    #[test]
    fn conf_parse_and_get() {
        let m = parse_conf("OS=linux\nSSH_USER=admin\nEMPTY=\n");
        assert_eq!(m["OS"], "linux");
        assert_eq!(m["SSH_USER"], "admin");
        assert_eq!(m["EMPTY"], "");
    }

    #[test]
    fn missing_conf_message_points_at_the_project_surface() {
        let dir = tmpdir("missing");
        let st = State::new(dir.path());
        let err = st.read_conf("nope").unwrap_err().to_string();
        assert!(err.contains("VM 'nope' not found"), "{err}");
        assert!(err.contains("vmcrate project apply"), "{err}");
    }

    #[test]
    fn missing_conf_message_points_at_the_project_manifest() {
        let dir = tmpdir("missing-conf");
        let st = State::new(dir.path());
        let err = st.read_conf("sandbox-agent").unwrap_err().to_string();
        assert!(err.contains("VM 'sandbox-agent' not found"), "{err}");
        assert!(err.contains("vmcrate project apply"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn ensure_refuses_existing_root_with_non_private_mode_without_touching_entries() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("state-mode");
        fs::write(dir.path().join("sentinel"), b"untouched").unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
        let err = State::new(dir.path()).ensure().unwrap_err().to_string();
        assert!(err.contains("private mode 0700"), "{err}");
        assert_eq!(fs::read(dir.path().join("sentinel")).unwrap(), b"untouched");
        assert!(!dir.path().join("logs").exists());
    }

    #[cfg(unix)]
    #[test]
    fn ensure_refuses_symlinked_state_root() {
        let target = tmpdir("state-link-target");
        let parent = tmpdir("state-link-parent");
        let link = parent.path().join("state");
        std::os::unix::fs::symlink(target.path(), &link).unwrap();
        let err = State::new(&link).ensure().unwrap_err().to_string();
        assert!(err.contains("real directory"), "{err}");
        assert!(!target.path().join("logs").exists());
    }

    #[cfg(unix)]
    #[test]
    fn ensure_refuses_file_as_state_root() {
        let parent = tmpdir("state-file");
        let file = parent.path().join("state");
        fs::write(&file, b"leave").unwrap();
        let err = State::new(&file).ensure().unwrap_err().to_string();
        assert!(err.contains("real directory"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), b"leave");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ensure_works_when_external_exec_is_unavailable() -> Result<()> {
        // Apply a stricter test-only syscall filter to one disposable thread.
        // No process environment, provider or filesystem utility is changed.
        let result = std::thread::spawn(|| -> Result<()> {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = tmpdir("state-no-exec");
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
            let existing = dir.join("existing");
            let new = dir.join("new");
            fs::create_dir(&existing)?;
            fs::set_permissions(&existing, fs::Permissions::from_mode(0o700))?;
            deny_exec_for_test_thread()?;
            // This is the very utility formerly required by the admission check.
            assert!(
                std::process::Command::new("/usr/bin/id")
                    .arg("-u")
                    .output()
                    .is_err()
            );
            State::new(&existing).ensure()?;
            State::new(&new).ensure()?;
            assert!(existing.join("logs").is_dir());
            assert!(new.join("logs").is_dir());
            Ok(())
        });
        result
            .join()
            .map_err(|_| anyhow::anyhow!("state fixture thread panicked"))?
    }

    #[cfg(target_os = "linux")]
    fn deny_exec_for_test_thread() -> Result<()> {
        const ZERO: libc::c_ulong = 0;
        // The first seccomp_data field is the native syscall number (nr).
        let ld = u16::try_from(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS)?;
        let jeq = u16::try_from(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K)?;
        let ret = u16::try_from(libc::BPF_RET | libc::BPF_K)?;
        let mut instructions = [
            filter_instruction(ld, 0, 0, 0),
            filter_instruction(jeq, 2, 0, u32::try_from(libc::SYS_execve)?),
            filter_instruction(jeq, 1, 0, u32::try_from(libc::SYS_execveat)?),
            filter_instruction(ret, 0, 0, libc::SECCOMP_RET_ALLOW),
            filter_instruction(
                ret,
                0,
                0,
                libc::SECCOMP_RET_ERRNO | u32::try_from(libc::EPERM)?,
            ),
        ];
        let program = libc::sock_fprog {
            len: u16::try_from(instructions.len())?,
            filter: instructions.as_mut_ptr(),
        };
        // SAFETY: this sets no_new_privs on the current test thread only;
        // the remaining prctl arguments have the required word-sized zero values.
        if unsafe {
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                libc::c_ulong::from(1_u8),
                ZERO,
                ZERO,
                ZERO,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: the program and instruction array are live through prctl;
        // the kernel copies the filter, which restricts only this test thread.
        if unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::c_ulong::from(libc::SECCOMP_MODE_FILTER),
                &raw const program,
                ZERO,
                ZERO,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    const fn filter_instruction(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }

    #[cfg(unix)]
    #[test]
    fn ensure_accepts_existing_private_root_and_creates_logs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("state-valid");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        State::new(dir.path()).ensure().unwrap();
        assert!(dir.path().join("logs").is_dir());
        assert_eq!(
            fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}

#[cfg(all(windows, test))]
#[test]
fn unqualified_windows_state_does_not_create_a_root_or_receipt() {
    let scratch = crate::testutil::TempDir::new(&std::env::temp_dir(), "ntfs-state-admission");
    let missing = scratch.join("absent");
    let state = State::new(&missing);
    assert!(state.ensure().is_err());
    assert!(
        state
            .publish_windows_receipt("234121abfd659b000132ddc71477abba", b"receipt")
            .is_err()
    );
    assert!(!missing.try_exists().unwrap());
}
