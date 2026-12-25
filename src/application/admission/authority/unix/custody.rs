//! Private account and root-admin inode checks for held descriptor chains.

use super::native;
use anyhow::Context as _;
use anyhow::Result;
use anyhow::bail;
use std::ffi::CStr;
use std::ffi::CString;
use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::fd::FromRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::OpenOptionsExt as _;

#[derive(Clone, Copy, Debug)]
pub(super) enum Shape {
    Directory { uid: u32, exact_private: bool },
    Record { uid: u32, exact_private: bool },
}

impl Shape {
    pub(super) const fn admin_dir() -> Self {
        Self::Directory {
            uid: 0,
            exact_private: false,
        }
    }

    pub(super) const fn admin_file() -> Self {
        Self::Record {
            uid: 0,
            exact_private: false,
        }
    }

    pub(super) const fn home(uid: u32) -> Self {
        Self::Directory {
            uid,
            exact_private: false,
        }
    }

    pub(super) const fn private_dir(uid: u32) -> Self {
        Self::Directory {
            uid,
            exact_private: true,
        }
    }

    pub(super) const fn private_file(uid: u32) -> Self {
        Self::Record {
            uid,
            exact_private: true,
        }
    }

    fn verify(self, file: &File) -> Result<()> {
        let info = file.metadata()?;
        let mode = info.mode() & 0o7777;
        let keep = match self {
            Self::Directory { uid, exact_private } => {
                info.is_dir() && info.uid() == uid && mode_checked(mode, exact_private, 0o700)
            }
            Self::Record { uid, exact_private } => {
                info.is_file()
                    && info.uid() == uid
                    && info.nlink() == 1
                    && mode_checked(mode, exact_private, 0o600)
            }
        };
        if !keep {
            bail!("account authority inode owner/type/mode is unverified");
        }
        native::acl(file, info.is_dir())
    }
}

const fn mode_checked(mode: u32, exact: bool, required: u32) -> bool {
    if exact {
        mode == required
    } else {
        mode & 0o7022 == 0 && mode & required == required
    }
}

#[derive(Debug)]
pub(super) struct Chain {
    root: File,
    chain: Vec<(CString, Shape, File)>,
}

impl Chain {
    pub(super) fn root() -> Result<Self> {
        let root = root()?;
        Ok(Self {
            root,
            chain: Vec::new(),
        })
    }

    pub(super) fn last(&self) -> &File {
        self.chain.last().map_or(&self.root, |entry| &entry.2)
    }

    pub(super) fn parent(&self) -> Option<&File> {
        self.chain
            .len()
            .checked_sub(2)
            .and_then(|idx| self.chain.get(idx))
            .map(|entry| &entry.2)
    }

    pub(super) fn step(&mut self, name: &CStr, shape: Shape) -> Result<bool> {
        let Some(file) = open(self.last(), name, shape, false)? else {
            return Ok(false);
        };
        self.chain.push((name.to_owned(), shape, file));
        Ok(true)
    }

    pub(super) fn revalidate(&self) -> Result<()> {
        same_inode(&self.root, &root()?)?;
        let mut parent = &self.root;
        for (name, shape, expected) in &self.chain {
            let current =
                open(parent, name, *shape, false)?.context("authority directory disappeared")?;
            same_inode(expected, &current)?;
            parent = expected;
        }
        Ok(())
    }
}

fn open_root() -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")
}

fn root() -> Result<File> {
    let root = open_root()?;
    // Root inode/mode are authoritative; ACL is checked for policy/home
    // paths below and an unqualified filesystem never produces a store.
    let meta = root.metadata()?;
    if meta.uid() != 0 || !meta.is_dir() || meta.mode() & 0o022 != 0 {
        bail!("OS root ownership is unverified");
    }
    Ok(root)
}

/// Absence of the fixed administrator policy is the only preview result.
pub(super) fn policy_candidate(directories: &[&CStr], name: &CStr) -> Result<bool> {
    // A rootless process with no enrollment still has the existing preview.
    // Strict root, owner and ACL checks happen before any non-absent policy
    // can grant an authority; lookup errors are not absence.
    let mut parent = open_root()?;
    for directory in directories {
        match open_raw(&parent, directory, libc::O_RDONLY | libc::O_DIRECTORY, 0) {
            Ok(child) => parent = child,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        }
    }
    match open_raw(&parent, name, libc::O_RDONLY | libc::O_NONBLOCK, 0) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn valid_component(name: &CStr) -> bool {
    let bytes = name.to_bytes();
    !bytes.is_empty()
        && bytes.len() <= 255
        && bytes != b"."
        && bytes != b".."
        && !bytes.contains(&b'/')
}

pub(super) fn open(
    parent: &File,
    name: &CStr,
    shape: Shape,
    writable: bool,
) -> Result<Option<File>> {
    let flags = match shape {
        Shape::Directory { .. } => libc::O_RDONLY | libc::O_DIRECTORY,
        Shape::Record { .. } if writable => libc::O_RDWR | libc::O_NONBLOCK,
        Shape::Record { .. } => libc::O_RDONLY | libc::O_NONBLOCK,
    };
    match open_raw(parent, name, flags, 0) {
        Ok(file) => {
            shape.verify(&file)?;
            Ok(Some(file))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn make_dir(parent: &File, name: &CStr) -> Result<()> {
    if !valid_component(name) {
        bail!("invalid account directory component");
    }
    // SAFETY: parent is held and the relative C string is valid.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    parent.sync_all()?;
    Ok(())
}

pub(super) fn create_file(parent: &File, name: &CStr, uid: u32) -> Result<File> {
    let file = open_raw(
        parent,
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    Shape::private_file(uid).verify(&file)?;
    native::verify_fs(&file)?;
    Ok(file)
}

fn open_raw(parent: &File, name: &CStr, flags: i32, mode: libc::c_uint) -> io::Result<File> {
    if !valid_component(name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid authority path component",
        ));
    }
    // SAFETY: parent and name are held; O_NOFOLLOW prevents aliasing the
    // single path component. The returned descriptor is owned by us.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the preceding openat succeeded and returned a new descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn same_inode(expected: &File, actual: &File) -> Result<()> {
    let expected = expected.metadata()?;
    let actual = actual.metadata()?;
    if expected.dev() != actual.dev()
        || expected.ino() != actual.ino()
        || expected.uid() != actual.uid()
        || expected.mode() != actual.mode()
    {
        bail!("account authority inode changed; preserving records");
    }
    Ok(())
}
