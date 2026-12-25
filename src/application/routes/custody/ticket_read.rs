//! Bounded held-file reads before parsing actual project route ticket.
//! Never read a symlink, FIFO or device, or a rebound named record.
use super::storage::{self, Inode};
use anyhow::{Result, anyhow, bail};
use std::{
    fs::{File, Metadata, OpenOptions},
    os::{
        fd::AsRawFd as _,
        unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _},
    },
    path::Path,
};
const LIMIT: u64 = 1024 * 1024;

fn checked<T>(value: super::Decision<T>) -> Result<T> {
    value.map_err(|reason| anyhow!("HOLD: route ticket file custody {reason:?}"))
}

/// Inspect an `O_PATH` descriptor before any content open. The /proc alias
/// reopens precisely that held regular object, not its mutable original name.
fn open_regular(observed: &File) -> Result<File> {
    let meta = observed.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() == 0 || meta.len() > LIMIT {
        bail!("HOLD: route ticket record is not bounded regular single-link");
    }
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(format!("/proc/self/fd/{}", observed.as_raw_fd()))?;
    if checked(Inode::of(observed))? != checked(Inode::of(&opened))? {
        bail!("HOLD: route ticket descriptor changed");
    }
    Ok(opened)
}
fn same_snapshot(a: &Metadata, b: &Metadata) -> bool {
    a.is_file()
        && b.is_file()
        && (
            a.dev(),
            a.ino(),
            a.len(),
            a.ctime(),
            a.ctime_nsec(),
            a.mtime(),
            a.mtime_nsec(),
            a.mode(),
            a.uid(),
            a.nlink(),
        ) == (
            b.dev(),
            b.ino(),
            b.len(),
            b.ctime(),
            b.ctime_nsec(),
            b.mtime(),
            b.mtime_nsec(),
            b.mode(),
            b.uid(),
            b.nlink(),
        )
}

fn read_exact_bounded(observed: &File, opened: &File) -> Result<(Vec<u8>, Metadata)> {
    let before = observed.metadata()?;
    if !before.is_file()
        || before.nlink() != 1
        || before.len() == 0
        || before.len() > LIMIT
        || checked(Inode::of(observed))? != checked(Inode::of(opened))?
        || !same_snapshot(&before, &opened.metadata()?)
    {
        bail!("HOLD: route ticket record identity or length changed");
    }
    let mut bytes = vec![0; usize::try_from(before.len())?];
    opened.read_exact_at(&mut bytes, 0)?;
    if !same_snapshot(&before, &opened.metadata()?)
        || !same_snapshot(&before, &observed.metadata()?)
    {
        bail!("HOLD: route ticket bytes changed during read");
    }
    Ok((bytes, before))
}

pub(crate) fn read_route_manifest(path: &Path) -> Result<Vec<u8>> {
    if path.canonicalize()? != path {
        bail!("HOLD: route manifest path not canonical");
    }
    let observe = || -> Result<File> {
        Ok(OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?)
    };
    let original = observe()?;
    let opened = open_regular(&original)?;
    let (bytes, before) = read_exact_bounded(&original, &opened)?;
    let named = observe()?;
    if path.canonicalize()? != path
        || checked(Inode::of(&named))? != checked(Inode::of(&opened))?
        || !same_snapshot(&before, &named.metadata()?)
    {
        bail!("HOLD: route manifest named file rebound");
    }
    Ok(bytes)
}

pub(crate) fn read_route_registry(root: &File) -> Result<Vec<u8>> {
    let uid = checked(storage::uid())?;
    let scope = checked(Inode::of(root))?;
    checked(storage::verify(root, uid, true, scope))?;
    let observe = || checked(storage::open_at(root, c"project.json", libc::O_PATH));
    let original = observe()?;
    let meta = original.metadata()?;
    if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o7777 != 0o600 || meta.nlink() != 1 {
        bail!("HOLD: route registry named file unqualified");
    }
    let opened = open_regular(&original)?;
    // These actual held ACL/owner/mode/mount checks precede reading bytes.
    checked(storage::verify(&opened, uid, false, scope))?;
    let (bytes, before) = read_exact_bounded(&original, &opened)?;
    checked(storage::verify(&opened, uid, false, scope))?;
    checked(storage::verify(root, uid, true, scope))?;
    let named = observe()?;
    if checked(Inode::of(&named))? != checked(Inode::of(&opened))?
        || !same_snapshot(&before, &named.metadata()?)
    {
        bail!("HOLD: route registry named file rebound");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        ffi::CString,
        fs,
        os::unix::fs::{DirBuilderExt as _, PermissionsExt as _},
    };

    #[test]
    fn route_ticket_rejects_fifo_and_symlink_before_content_read() -> Result<()> {
        let fixture =
            crate::testutil::TempDir::new(&std::env::temp_dir(), "route-ticket-unsafe-read");
        fs::set_permissions(fixture.path(), fs::Permissions::from_mode(0o700))?;
        let root = fixture.join("root");
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let held = File::open(&root)?;
        let path = root.join("project.json");
        let raw = CString::new(path.as_os_str().as_encoded_bytes())?;
        // SAFETY: isolated new fixture path; intentionally no FIFO writer.
        if unsafe { libc::mkfifo(raw.as_ptr(), 0o600) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        assert!(read_route_registry(&held).is_err());
        assert!(read_route_manifest(&path).is_err());
        fs::remove_file(&path)?;
        let other = fixture.join("foreign");
        fs::write(&other, b"fixture sentinel")?;
        std::os::unix::fs::symlink(&other, &path)?;
        assert!(read_route_registry(&held).is_err());
        assert!(read_route_manifest(&path).is_err());
        fs::remove_file(&path)?;
        fs::write(&path, b"exact registry bytes")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert_eq!(read_route_registry(&held)?, b"exact registry bytes");
        assert_eq!(read_route_manifest(&path)?, b"exact registry bytes");
        Ok(())
    }
}
