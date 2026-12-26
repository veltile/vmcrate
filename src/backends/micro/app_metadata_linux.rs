//! Linux vmcrate-owned config under micro-meta. Firecracker's micro tree is
//! never written here. All config effects address held private descriptors.

use super::INSTANCE_FILE;
use crate::config::Config;
use anyhow::Context as _;
use anyhow::Result;
use anyhow::bail;
use std::ffi::CStr;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::io::Read as _;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::os::fd::FromRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

const APP: &CStr = c"micro-meta";
const ENGINE: &CStr = c"micro";
const MARKER: &CStr = c"instance.conf";
const PENDING: &CStr = c"instance.conf.pending";
const MAX_BYTES: u64 = 32 * 1024;

fn open_named_directory(path: &Path) -> io::Result<File> {
    let name = CString::new(path.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
    open_at2(
        libc::AT_FDCWD,
        &name,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        0,
        libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    )
}

fn open_root(path: &Path) -> Result<Option<File>> {
    let Some(file) = optional(open_named_directory(path))? else {
        return Ok(None);
    };
    qualified_root(&file)?;
    Ok(Some(file))
}

#[cfg(test)]
pub(super) fn checked_stop_root(path: &Path) -> Result<Option<File>> {
    open_root(path)
}

fn qualified_root(file: &File) -> Result<()> {
    private(file, true)?;
    require_local_ext(file)
}

fn require_local_ext(file: &File) -> Result<()> {
    let mut fs_info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the root descriptor is held and fs_info is writable.
    if unsafe { libc::fstatfs(file.as_raw_fd(), fs_info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fstatfs initialized the output on its successful return.
    let fs_info = unsafe { fs_info.assume_init() };
    if i128::from(fs_info.f_type) != 0xef53 {
        bail!("Linux app metadata requires a qualified local ext-family filesystem");
    }
    Ok(())
}

fn make_root(path: &Path) -> Result<File> {
    // The project controller creates the enclosing state namespace under
    // its operation lock. For a fresh local slot only the final root may
    // be missing; never recursively follow an unverified ancestor.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent =
        open_named_directory(parent).context("Linux app state parent is absent or aliased")?;
    require_local_ext(&parent)?;
    let name = CString::new(
        path.file_name()
            .context("Linux app state root has no final component")?
            .as_encoded_bytes(),
    )?;
    let root = make_directory(&parent, &name, false)?;
    qualified_root(&root)?;
    same_inode(
        &root,
        &open_root(path)?.context("new app state root disappeared")?,
    )?;
    Ok(root)
}

fn optional<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn open_at(parent: &File, name: &CStr, flags: i32, mode: u64) -> io::Result<File> {
    open_at2(
        parent.as_raw_fd(),
        name,
        flags,
        mode,
        libc::RESOLVE_BENEATH
            | libc::RESOLVE_NO_XDEV
            | libc::RESOLVE_NO_SYMLINKS
            | libc::RESOLVE_NO_MAGICLINKS,
    )
}

fn open_at2(dirfd: i32, name: &CStr, flags: i32, mode: u64, resolve: u64) -> io::Result<File> {
    // SAFETY: the open_how ABI defines zero as the initialized empty
    // configuration, including forward-compatible reserved fields.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = u64::try_from(flags | libc::O_CLOEXEC).map_err(io::Error::other)?;
    how.mode = mode;
    how.resolve = resolve;
    // SAFETY: the caller holds dirfd (or uses AT_FDCWD); name and how point
    // to living, correctly sized, immutable arguments. A nonnegative
    // result is a uniquely owned fd.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            name.as_ptr(),
            &raw const how,
            size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = i32::try_from(fd).map_err(io::Error::other)?;
    // SAFETY: openat2 transferred ownership of this new descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn private(file: &File, directory: bool) -> Result<()> {
    let info = file.metadata()?;
    // SAFETY: geteuid takes no argument and does not mutate credentials.
    let uid = unsafe { libc::geteuid() };
    let expected = if directory { 0o700 } else { 0o600 };
    if info.uid() != uid
        || info.mode() & 0o7777 != expected
        || (directory && !info.is_dir())
        || (!directory && (!info.is_file() || info.nlink() != 1))
    {
        bail!("Linux app metadata custody is unverified");
    }
    no_acl(file, c"system.posix_acl_access")?;
    if directory {
        no_acl(file, c"system.posix_acl_default")?;
    }
    Ok(())
}

fn no_acl(file: &File, name: &CStr) -> Result<()> {
    // SAFETY: file and name remain valid; a null output and zero length
    // request only the attribute's byte count.
    let length =
        unsafe { libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) };
    if length >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA) {
        bail!("Linux app metadata ACL or filesystem is unverified");
    }
    Ok(())
}

fn directory(parent: &File, name: &CStr) -> Result<Option<File>> {
    let file = optional(open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY, 0))?;
    if let Some(file) = file.as_ref() {
        private(file, true)?;
    }
    Ok(file)
}

fn make_directory(parent: &File, name: &CStr, exclusive: bool) -> Result<File> {
    // SAFETY: parent remains held and name is a single valid C string.
    let status = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) };
    if status == 0 {
        parent.sync_all()?;
    } else {
        let error = io::Error::last_os_error();
        if exclusive || error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error.into());
        }
    }
    directory(parent, name)?.context("new Linux app metadata directory is missing")
}

fn entry_exists(parent: &File, name: &CStr) -> Result<bool> {
    // An existing non-regular/linked entry is evidence of occupation, never
    // absence. openat2 failure other than ENOENT also refuses the caller.
    Ok(optional(open_at(parent, name, libc::O_PATH | libc::O_NOFOLLOW, 0))?.is_some())
}

fn runtime_slot_vacant(root: &File, name: &CStr) -> Result<bool> {
    // Engine-owned roots need not be private to the app. Hold the path
    // without crossing mounts or following links; never change those files.
    let flags = libc::O_RDONLY | libc::O_DIRECTORY;
    let Some(engine) = optional(open_at(root, ENGINE, flags, 0))? else {
        return Ok(true);
    };
    let Some(slot) = optional(open_at(&engine, name, flags, 0))? else {
        return Ok(true);
    };
    if entry_exists(&slot, MARKER)? {
        bail!("legacy mixed Linux micro state is on HOLD; no migration, adoption or deletion");
    }
    // Even an empty engine-owned slot is occupied; only its provider can
    // establish retirement or prepare reuse.
    Ok(false)
}

fn legacy_absent(root: &File, name: &CStr) -> Result<()> {
    runtime_slot_vacant(root, name)?;
    Ok(())
}

pub(super) fn require_no_legacy(cfg: &Config, name: &str) -> Result<()> {
    super::validate_instance_name(name)?;
    if let Some(root) = open_root(&cfg.state_dir)? {
        legacy_absent(&root, &CString::new(name)?)?;
    }
    Ok(())
}

pub(super) fn names(cfg: &Config) -> Result<Vec<String>> {
    let Some(root) = open_root(&cfg.state_dir)? else {
        return Ok(Vec::new());
    };
    let Some(app) = directory(&root, APP)? else {
        return Ok(Vec::new());
    };
    let here = format!("/proc/self/fd/{}", app.as_raw_fd());
    // /proc/self/fd is this process's kernel descriptor alias, not a
    // user-defined path. Verify the reopened inode before enumerating.
    same_inode(&app, &File::open(&here)?)?;
    let mut names = Vec::new();
    for entry in std::fs::read_dir(here)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .context("Linux app metadata name is not UTF-8")?;
        if exists(cfg, name)? {
            names.push(name.to_owned());
        }
    }
    same_inode(
        &root,
        &open_root(&cfg.state_dir)?.context("app state root disappeared")?,
    )?;
    same_inode(
        &app,
        &directory(&root, APP)?.context("app metadata root disappeared")?,
    )?;
    names.sort();
    Ok(names)
}

fn app_slot_present(root: &File, name: &CStr) -> Result<bool> {
    let Some(app) = directory(root, APP)? else {
        return Ok(false);
    };
    Ok(directory(&app, name)?.is_some())
}

pub(super) fn vacant(cfg: &Config, name: &str) -> Result<bool> {
    super::validate_instance_name(name)?;
    let Some(root) = open_root(&cfg.state_dir)? else {
        return Ok(true);
    };
    let name = CString::new(name)?;
    if !runtime_slot_vacant(&root, &name)? || app_slot_present(&root, &name)? {
        return Ok(false);
    }
    same_inode(
        &root,
        &open_root(&cfg.state_dir)?.context("app state root disappeared")?,
    )?;
    Ok(runtime_slot_vacant(&root, &name)? && !app_slot_present(&root, &name)?)
}

#[derive(Debug)]
struct Slot<'a> {
    path: &'a Path,
    name: CString,
    root: File,
    app: File,
    dir: File,
    create: bool,
}

impl<'a> Slot<'a> {
    fn open(cfg: &'a Config, name: &str, create: bool) -> Result<Option<Self>> {
        super::validate_instance_name(name)?;
        let name = CString::new(name)?;
        let root = match open_root(&cfg.state_dir)? {
            Some(root) => root,
            None if create => make_root(&cfg.state_dir)?,
            None => return Ok(None),
        };
        if create && !runtime_slot_vacant(&root, &name)? {
            bail!("Linux engine slot is occupied; refusing adoption");
        }
        legacy_absent(&root, &name)?;
        let app = if create {
            make_directory(&root, APP, false)?
        } else if let Some(app) = directory(&root, APP)? {
            app
        } else {
            return Ok(None);
        };
        let dir = if create {
            make_directory(&app, &name, true)?
        } else if let Some(dir) = directory(&app, &name)? {
            dir
        } else {
            return Ok(None);
        };
        let slot = Self {
            path: &cfg.state_dir,
            name,
            root,
            app,
            dir,
            create,
        };
        slot.revalidate()?;
        if entry_exists(&slot.dir, PENDING)? {
            bail!(
                "Linux app metadata transaction is unresolved; preserving current and pending records"
            );
        }
        Ok(Some(slot))
    }

    fn revalidate(&self) -> Result<()> {
        let root = open_root(self.path)?.context("app state root disappeared")?;
        let app = directory(&self.root, APP)?.context("app metadata root disappeared")?;
        let dir = directory(&self.app, &self.name)?.context("app metadata slot disappeared")?;
        same_inode(&self.root, &root)?;
        same_inode(&self.app, &app)?;
        same_inode(&self.dir, &dir)?;
        if self.create && !runtime_slot_vacant(&self.root, &self.name)? {
            bail!("Linux engine slot became occupied; preserving app evidence");
        }
        legacy_absent(&self.root, &self.name)
    }
}

fn same_inode(expected: &File, observed: &File) -> Result<()> {
    let before = expected.metadata()?;
    let after = observed.metadata()?;
    if before.dev() != after.dev() || before.ino() != after.ino() {
        bail!("Linux app metadata inode changed; preserving evidence");
    }
    Ok(())
}

fn marker(dir: &File, name: &CStr) -> Result<File> {
    let file = open_at(dir, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    private(&file, false)?;
    Ok(file)
}

pub(super) fn read(cfg: &Config, name: &str) -> Result<String> {
    let slot = Slot::open(cfg, name, false)?.context("Linux app metadata slot is missing")?;
    let file = marker(&slot.dir, MARKER)?;
    let before = file.metadata()?;
    let mut text = String::new();
    (&file).take(MAX_BYTES + 1).read_to_string(&mut text)?;
    let after = file.metadata()?;
    if text.len() as u64 > MAX_BYTES
        || text.len() as u64 != after.len()
        || before.len() != after.len()
        || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
    {
        bail!("Linux app metadata is oversized or changed");
    }
    slot.revalidate()?;
    same_inode(&file, &marker(&slot.dir, MARKER)?)?;
    if entry_exists(&slot.dir, PENDING)? {
        bail!("Linux app metadata transaction is unresolved");
    }
    Ok(text)
}

pub(super) fn exists(cfg: &Config, name: &str) -> Result<bool> {
    let Some(slot) = Slot::open(cfg, name, false)? else {
        return Ok(false);
    };
    let file = marker(&slot.dir, MARKER)
        .with_context(|| format!("Linux app {INSTANCE_FILE} is missing or unverified"))?;
    slot.revalidate()?;
    same_inode(&file, &marker(&slot.dir, MARKER)?)?;
    if entry_exists(&slot.dir, PENDING)? {
        bail!("Linux app metadata transaction is unresolved");
    }
    Ok(true)
}

pub(super) fn write(cfg: &Config, name: &str, content: &str, create: bool) -> Result<()> {
    if content.is_empty() || content.len() as u64 > MAX_BYTES {
        bail!("Linux app metadata payload size is invalid");
    }
    let slot = Slot::open(cfg, name, create)?.context("Linux app metadata slot is missing")?;
    publish(&slot, content, create)
}

fn publish(slot: &Slot<'_>, content: &str, create: bool) -> Result<()> {
    slot.revalidate()?;
    let previous = (!create).then(|| marker(&slot.dir, MARKER)).transpose()?;
    let mut file = open_at(
        &slot.dir,
        PENDING,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    private(&file, false)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    slot.revalidate()?;
    if let Some(before) = previous.as_ref() {
        same_inode(before, &marker(&slot.dir, MARKER)?)?;
    }
    rename(
        &slot.dir,
        if create {
            libc::RENAME_NOREPLACE
        } else {
            libc::RENAME_EXCHANGE
        },
    )?;
    slot.dir.sync_all()?;
    slot.revalidate()?;
    same_inode(&file, &marker(&slot.dir, MARKER)?)?;
    if let Some(before) = previous.as_ref() {
        same_inode(before, &marker(&slot.dir, PENDING)?)?;
        // SAFETY: this removes only the old app marker at its held name.
        // Both the current and displaced inodes were checked under the
        // project operation lock; engine paths are never passed here.
        if unsafe { libc::unlinkat(slot.dir.as_raw_fd(), PENDING.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        slot.dir.sync_all()?;
    }
    Ok(())
}

fn rename(directory: &File, flags: u32) -> Result<()> {
    let fd = directory.as_raw_fd();
    // SAFETY: both entries belong to the held app slot; the names are
    // static NUL-terminated components. A failure keeps pending evidence.
    let status = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::c_long::from(fd),
            PENDING.as_ptr(),
            libc::c_long::from(fd),
            MARKER.as_ptr(),
            libc::c_ulong::from(flags),
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Slot, exists, publish, read, vacant, write};
    use crate::config::Config;
    use crate::testutil::TempDir;
    use std::fs::{self, OpenOptions};
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _, symlink};
    use std::path::Path;

    fn fixture() -> (TempDir, Config) {
        let scratch = TempDir::new(&std::env::temp_dir(), "micro-app-metadata");
        let cfg = Config {
            tart_bin: String::new(),
            micro_bin: String::new(),
            hyperv_powershell: String::new(),
            hyperv_vmconnect: String::new(),
            backend: crate::backends::BackendKind::Micro,
            locale: crate::i18n::Locale::default(),
            default_cpu: "1".into(),
            default_memory_mb: "512".into(),
            state_dir: scratch.join("state"),
        };
        (scratch, cfg)
    }

    fn private_file(path: &Path, contents: &[u8]) {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(contents).unwrap();
        file.sync_all().unwrap();
    }

    #[test]
    fn split_create_and_update_never_create_engine_namespace() {
        let (_scratch, cfg) = fixture();
        assert!(vacant(&cfg, "dev").unwrap());
        write(&cfg, "dev", "IMAGE=initial\n", true).unwrap();
        let slot = cfg.state_dir.join("micro-meta/dev");
        assert!(exists(&cfg, "dev").unwrap());
        assert!(!vacant(&cfg, "dev").unwrap());
        assert_eq!(read(&cfg, "dev").unwrap(), "IMAGE=initial\n");
        write(&cfg, "dev", "IMAGE=next\n", false).unwrap();
        assert_eq!(read(&cfg, "dev").unwrap(), "IMAGE=next\n");
        assert!(!slot.join("instance.conf.pending").exists());
        assert!(!cfg.state_dir.join("micro").exists());
        assert!(write(&cfg, "dev", "IMAGE=duplicate\n", true).is_err());
        assert_eq!(read(&cfg, "dev").unwrap(), "IMAGE=next\n");
    }

    #[test]
    fn occupied_engine_or_partial_app_slot_cannot_be_adopted() {
        let (_scratch, cfg) = fixture();
        super::super::private_dir(&cfg.state_dir).unwrap();
        let engine_slot = cfg.state_dir.join("micro/occupied");
        fs::create_dir_all(&engine_slot).unwrap();
        assert!(!vacant(&cfg, "occupied").unwrap());
        assert!(write(&cfg, "occupied", "IMAGE=foreign\n", true).is_err());
        assert!(!cfg.state_dir.join("micro-meta").exists());

        let partial = cfg.state_dir.join("micro-meta/partial");
        super::super::private_dir(&partial).unwrap();
        assert!(!vacant(&cfg, "partial").unwrap());
        assert!(exists(&cfg, "partial").is_err());
        assert!(read(&cfg, "partial").is_err());
        assert!(write(&cfg, "partial", "IMAGE=adopt\n", true).is_err());
        assert!(!partial.join("instance.conf").exists());
        assert!(!partial.join("instance.conf.pending").exists());
    }

    #[test]
    fn unresolved_pending_record_is_preserved_before_reads_or_updates() {
        let (_scratch, cfg) = fixture();
        write(&cfg, "dev", "IMAGE=current\n", true).unwrap();
        let slot = cfg.state_dir.join("micro-meta/dev");
        let pending = slot.join("instance.conf.pending");
        private_file(&pending, b"IMAGE=interrupted\n");
        assert!(!vacant(&cfg, "dev").unwrap());
        assert!(exists(&cfg, "dev").is_err());
        assert!(read(&cfg, "dev").is_err());
        assert!(write(&cfg, "dev", "IMAGE=overwrite\n", false).is_err());
        assert_eq!(
            fs::read(slot.join("instance.conf")).unwrap(),
            b"IMAGE=current\n"
        );
        assert_eq!(fs::read(pending).unwrap(), b"IMAGE=interrupted\n");
    }

    #[test]
    fn replaced_held_app_directory_refuses_without_writing_either_inode() {
        let (_scratch, cfg) = fixture();
        write(&cfg, "dev", "IMAGE=original\n", true).unwrap();
        let held = Slot::open(&cfg, "dev", false).unwrap().unwrap();
        let path = cfg.state_dir.join("micro-meta/dev");
        let detached = cfg.state_dir.join("micro-meta/displaced");
        fs::rename(&path, &detached).unwrap();
        super::super::private_dir(&path).unwrap();
        private_file(&path.join("instance.conf"), b"IMAGE=foreign\n");
        assert!(publish(&held, "IMAGE=overwrite\n", false).is_err());
        assert_eq!(
            fs::read(detached.join("instance.conf")).unwrap(),
            b"IMAGE=original\n"
        );
        assert_eq!(
            fs::read(path.join("instance.conf")).unwrap(),
            b"IMAGE=foreign\n"
        );
        assert!(!path.join("instance.conf.pending").exists());
        assert!(!detached.join("instance.conf.pending").exists());
    }

    #[test]
    fn symlinks_and_nonprivate_roots_are_refused_without_creation() {
        let (scratch, cfg) = fixture();
        fs::create_dir(&cfg.state_dir).unwrap();
        fs::set_permissions(&cfg.state_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(write(&cfg, "dev", "IMAGE=refused\n", true).is_err());
        assert!(!cfg.state_dir.join("micro-meta").exists());
        fs::set_permissions(&cfg.state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let target = scratch.join("outside");
        super::super::private_dir(&target).unwrap();
        fs::create_dir(cfg.state_dir.join("micro")).unwrap();
        symlink(&target, cfg.state_dir.join("micro/dev")).unwrap();
        assert!(vacant(&cfg, "dev").is_err());
        assert!(write(&cfg, "dev", "IMAGE=refused\n", true).is_err());
        assert!(!cfg.state_dir.join("micro-meta").exists());
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        let alias = scratch.join("alias");
        symlink(&target, &alias).unwrap();
        let mut aliased = cfg;
        aliased.state_dir = alias.join("absent-root");
        assert!(write(&aliased, "dev", "IMAGE=refused\n", true).is_err());
        assert!(!target.join("absent-root").exists());
    }
}

#[allow(clippy::redundant_pub_crate)]
pub(super) mod launch_evidence;
