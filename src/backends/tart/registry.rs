//! Exact registry directory observed and retained for one managed Tart command.
//!
//! Tart 2.42 takes a pathname, not an open descriptor. This detects mismatches
//! before dispatch and when accepting results; it is not an atomic fence
//! against a concurrent operation by the same host user.

#[cfg(unix)]
use anyhow::Context as _;
use anyhow::{Result, ensure};
use std::path::PathBuf;
use std::process::Command;
#[cfg(unix)]
use std::{fs, fs::File, path::Path, sync::Arc};

const HOST_PATH: &str = "/usr/bin:/bin:/opt/homebrew/bin";

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TartRegistryBinding {
    path: PathBuf,
    dev: u64,
    ino: u64,
    uid: u32,
}

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TartCommandConfig {
    executable: PathBuf,
    home: PathBuf,
    registry: TartRegistryBinding,
}

#[derive(Clone, Debug)]
pub(crate) struct ManagedTart {
    config: TartCommandConfig,
    #[cfg(unix)]
    directory: Arc<File>,
}

impl ManagedTart {
    #[cfg(unix)]
    pub(crate) fn resolve(executable: PathBuf) -> Result<Self> {
        let home = account_home()?;
        let root = std::env::var_os("TART_HOME").map_or_else(|| home.join(".tart"), PathBuf::from);
        #[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
        let root = FIXTURE_REGISTRY.with(|fixture| fixture.borrow().clone().unwrap_or(root));
        let directory = open_registry(&root)?;
        let registry = file_binding(root, &directory)?;
        let provider = Self {
            config: TartCommandConfig {
                executable,
                home,
                registry,
            },
            directory: Arc::new(directory),
        };
        provider.recheck()?;
        Ok(provider)
    }

    #[cfg(not(unix))]
    pub(crate) fn resolve(_executable: PathBuf) -> Result<Self> {
        anyhow::bail!("managed Tart registry identity requires Unix")
    }

    #[cfg(unix)]
    pub(crate) fn from_record(config: TartCommandConfig) -> Result<Self> {
        ensure!(
            config.executable.is_absolute() && config.home == account_home()?,
            "Tart holder command profile does not match the host account"
        );
        let directory = Arc::new(open_registry(&config.registry.path)?);
        let provider = Self { config, directory };
        provider.recheck()?;
        Ok(provider)
    }

    pub(crate) fn binding(&self) -> &TartRegistryBinding {
        &self.config.registry
    }

    #[cfg(unix)]
    pub(crate) fn holder_config(&self) -> TartCommandConfig {
        self.config.clone()
    }

    pub(crate) fn require_binding(&self, expected: &TartRegistryBinding) -> Result<()> {
        ensure!(
            expected == self.binding(),
            "Tart registry does not match the recorded project binding; no alternate registry will be used"
        );
        self.recheck()
    }

    #[cfg(unix)]
    pub(crate) fn recheck(&self) -> Result<()> {
        let expected = self.binding();
        let visible = open_registry(&expected.path)?;
        ensure!(
            file_binding(expected.path.clone(), &visible)? == *expected
                && file_binding(expected.path.clone(), &self.directory)? == *expected,
            "Tart registry identity changed; no alternate registry will be used"
        );
        Ok(())
    }

    #[cfg(not(unix))]
    pub(crate) fn recheck(&self) -> Result<()> {
        anyhow::bail!("managed Tart registry identity requires Unix")
    }

    pub(crate) fn command(&self) -> Result<Command> {
        self.recheck()?;
        let mut command = Command::new(&self.config.executable);
        command
            .env_clear()
            .env("PATH", HOST_PATH)
            .env("HOME", &self.config.home)
            .env("TART_HOME", &self.config.registry.path)
            .env("TART_NO_AUTO_PRUNE", "1")
            .env("TART_CLONE_PRUNE_LIMIT", "0");
        Ok(command)
    }
}

impl crate::guest_transport::TartHostCommand for ManagedTart {
    fn command(&self) -> Result<Command> {
        self.command()
    }

    fn recheck(&self) -> Result<()> {
        self.recheck()
    }
}

#[cfg(unix)]
fn account_home() -> Result<PathBuf> {
    use std::ffi::{CStr, OsStr};
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt as _;
    // SAFETY: get[e]uid takes no pointers and reports the caller's account.
    let (real, effective) = unsafe { (libc::getuid(), libc::geteuid()) };
    ensure!(
        real == effective,
        "managed Tart does not support a changed effective UID"
    );
    let mut entry = MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    let mut buffer = vec![0u8; 64 * 1024];
    // SAFETY: entry/result are writable, buffer lives through the passwd call
    // and every string below is copied before the buffer is dropped.
    let rc = unsafe {
        libc::getpwuid_r(
            effective,
            entry.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        )
    };
    ensure!(
        rc == 0 && result == entry.as_mut_ptr(),
        "cannot resolve the host account home"
    );
    // SAFETY: return code zero and result == entry mean passwd was initialized.
    let home = unsafe { entry.assume_init().pw_dir };
    ensure!(!home.is_null(), "host account has no home directory");
    // SAFETY: a successful passwd result provides a NUL-terminated pw_dir in the live buffer.
    let home = PathBuf::from(OsStr::from_bytes(
        unsafe { CStr::from_ptr(home) }.to_bytes(),
    ));
    ensure!(home.is_absolute(), "host account home is not absolute");
    home.canonicalize()
        .context("cannot resolve the host account home")
}

#[cfg(unix)]
fn open_registry(path: &Path) -> Result<File> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    ensure!(
        path.is_absolute()
            && path
                .to_str()
                .is_some_and(|s| !s.chars().any(char::is_control)),
        "TART_HOME must be an absolute UTF-8 directory without control characters"
    );
    let canonical = path
        .canonicalize()
        .context("TART_HOME must be an existing prepared registry")?;
    ensure!(
        canonical.as_os_str() == path.as_os_str(),
        "TART_HOME must be canonical and must not contain symbolic links"
    );
    // SAFETY: geteuid reads the current process's effective user ID.
    let uid = unsafe { libc::geteuid() };
    for ancestor in path.ancestors().skip(1) {
        let metadata =
            fs::symlink_metadata(ancestor).context("cannot inspect Tart registry ancestor")?;
        let protected =
            metadata.mode() & 0o022 == 0 || (metadata.uid() == 0 && metadata.mode() & 0o1000 != 0);
        ensure!(
            metadata.is_dir() && (metadata.uid() == 0 || metadata.uid() == uid),
            "Tart registry ancestor is not a real directory controlled by this user or root"
        );
        ensure!(
            protected,
            "Tart registry ancestor allows untrusted replacement"
        );
        #[cfg(target_os = "macos")]
        crate::fsx::macos_acl::require_no_acl_mutation_grants(ancestor)
            .context("untrusted Tart registry ancestor ACL")?;
    }
    for child in ["vms", "cache", "tmp"] {
        let child_path = path.join(child);
        match fs::symlink_metadata(&child_path) {
            Ok(meta) => {
                ensure!(
                    meta.is_dir() && meta.uid() == uid && meta.mode() & 0o022 == 0,
                    "Tart registry contains an untrusted {child} directory"
                );
                #[cfg(target_os = "macos")]
                crate::fsx::macos_acl::require_no_acl_mutation_grants(&child_path)
                    .with_context(|| format!("untrusted Tart registry {child} directory ACL"))?;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("cannot inspect Tart registry {child} directory"));
            }
        }
    }
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
        .context("cannot hold the Tart registry directory")?;
    #[cfg(target_os = "macos")]
    crate::fsx::macos_acl::require_no_acl_mutation_grants(path)
        .context("untrusted Tart registry directory ACL")?;
    ensure!(
        file_binding(path.to_owned(), &directory)? == path_binding(path)?,
        "Tart registry changed during path validation"
    );
    Ok(directory)
}

#[cfg(unix)]
fn path_binding(path: &Path) -> Result<TartRegistryBinding> {
    binding(path.to_owned(), &fs::symlink_metadata(path)?)
}

#[cfg(unix)]
fn file_binding(path: PathBuf, directory: &File) -> Result<TartRegistryBinding> {
    binding(path, &directory.metadata()?)
}

#[cfg(unix)]
fn binding(path: PathBuf, metadata: &fs::Metadata) -> Result<TartRegistryBinding> {
    use std::os::unix::fs::MetadataExt as _;
    // SAFETY: geteuid reads the current process's effective user ID.
    let uid = unsafe { libc::geteuid() };
    ensure!(
        metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o022 == 0,
        "Tart registry must be a real directory owned by the host account with no group or other write access"
    );
    Ok(TartRegistryBinding {
        path,
        dev: metadata.dev(),
        ino: metadata.ino(),
        uid,
    })
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
thread_local! {
    static FIXTURE_REGISTRY: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Keep in-process unit fixtures independent without rewriting a global env.
#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
pub(crate) struct FixtureRegistry(Option<PathBuf>, std::marker::PhantomData<std::rc::Rc<()>>);

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
impl FixtureRegistry {
    pub(crate) fn use_path(path: PathBuf) -> Self {
        Self(
            FIXTURE_REGISTRY.with(|fixture| fixture.replace(Some(path))),
            std::marker::PhantomData,
        )
    }
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
impl Drop for FixtureRegistry {
    fn drop(&mut self) {
        FIXTURE_REGISTRY.with(|fixture| fixture.replace(self.0.take()));
    }
}
