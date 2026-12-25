//! Held Linux ext4 storage only. Caller supplies independent root authority.
use super::{Decision, Refusal};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::{File, TryLockError},
    io::{self, Read as _, Write as _},
    os::{
        fd::{AsRawFd as _, FromRawFd as _, IntoRawFd as _},
        unix::fs::MetadataExt as _,
    },
};
pub(super) const NAMESPACE: &CStr = c"route-custody-v1";
pub(super) const GENESIS: &CStr = c"genesis.json";
pub(super) const LOCK: &CStr = c"lock";
const MAX_RECORD_BYTES: usize = 8192;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Inode {
    device: u64,
    number: u64,
    mount: u64,
    birth_seconds: i64,
    birth_nanos: u32,
}
impl Inode {
    pub(super) const fn same_mount(self, other: Self) -> bool {
        self.device == other.device && self.mount == other.mount
    }
    pub(super) fn of(file: &File) -> Decision<Self> {
        const FLAGS: u32 = libc::STATX_BASIC_STATS | libc::STATX_BTIME | libc::STATX_MNT_ID;
        let mut value = std::mem::MaybeUninit::<libc::statx>::uninit();
        // SAFETY: exact held descriptor and valid sized output.
        if unsafe {
            libc::statx(
                file.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                FLAGS,
                value.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: successful statx initialized the output.
        let value = unsafe { value.assume_init() };
        if value.stx_mask & FLAGS != FLAGS
            || value.stx_ino == 0
            || value.stx_mnt_id == 0
            || value.stx_btime.tv_nsec >= 1_000_000_000
            || (value.stx_btime.tv_sec == 0 && value.stx_btime.tv_nsec == 0)
        {
            return Err(Refusal::Identity);
        }
        Ok(Self {
            device: libc::makedev(value.stx_dev_major, value.stx_dev_minor),
            number: value.stx_ino,
            mount: value.stx_mnt_id,
            birth_seconds: value.stx_btime.tv_sec,
            birth_nanos: value.stx_btime.tv_nsec,
        })
    }
}
pub(super) fn uid() -> Decision<u32> {
    // SAFETY: credential getters have no inputs or side effects.
    let (real, effective) = unsafe { (libc::getuid(), libc::geteuid()) };
    if real != effective {
        return Err(Refusal::Identity);
    }
    Ok(effective)
}
pub(super) fn verify(file: &File, owner: u32, directory: bool, scope: Inode) -> Decision<()> {
    let m = file.metadata()?;
    let shape = if directory {
        m.is_dir() && m.mode() & 0o7777 == 0o700
    } else {
        m.is_file() && m.nlink() == 1 && m.mode() & 0o7777 == 0o600
    };
    let identity = Inode::of(file)?;
    if m.uid() != owner
        || identity.device != scope.device
        || identity.mount != scope.mount
        || !shape
    {
        return Err(Refusal::Identity);
    }
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: arguments are held fd and properly sized writable output.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fstatfs succeeded and initialized output.
    if i128::from(unsafe { stat.assume_init() }.f_type) != 0xef53 {
        return Err(Refusal::Identity);
    }
    for attr in [c"system.posix_acl_access", c"system.posix_acl_default"]
        .into_iter()
        .take(if directory { 2 } else { 1 })
    {
        // SAFETY: only attribute size of held file is requested.
        let size =
            unsafe { libc::fgetxattr(file.as_raw_fd(), attr.as_ptr(), std::ptr::null_mut(), 0) };
        if size >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA) {
            return Err(Refusal::Identity);
        }
    }
    Ok(())
}
pub(super) fn open_at(parent: &File, name: &CStr, flags: i32) -> Decision<File> {
    if name.to_bytes().is_empty() || name.to_bytes().contains(&b'/') {
        return Err(Refusal::Identity);
    }
    // SAFETY: held parent, valid relative name and flags, fixed creation mode.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600u32,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: openat returned a newly owned fd.
    Ok(unsafe { File::from_raw_fd(fd) })
}
pub(super) fn open_record(parent: &File, name: &CStr, owner: u32, scope: Inode) -> Decision<File> {
    let file = open_at(parent, name, libc::O_RDONLY | libc::O_NONBLOCK)?;
    verify(&file, owner, false, scope)?;
    Ok(file)
}
pub(super) fn read(file: &File) -> Decision<Vec<u8>> {
    let len = file.metadata()?.len();
    if len == 0 || len > MAX_RECORD_BYTES as u64 {
        return Err(Refusal::Corrupt);
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len || file.metadata()?.len() != len {
        return Err(Refusal::Hold);
    }
    Ok(bytes)
}
pub(super) fn write_record(
    parent: &File,
    name: &CStr,
    owner: u32,
    scope: Inode,
    bytes: &[u8],
) -> Decision<()> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
        return Err(Refusal::Capacity);
    }
    let mut file = open_at(parent, name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
    verify(&file, owner, false, scope)?;
    let inode = Inode::of(&file)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    parent.sync_all()?;
    let actual = open_record(parent, name, owner, scope)?;
    if Inode::of(&actual)? != inode || read(&actual)? != bytes {
        return Err(Refusal::Hold);
    }
    Ok(())
}
pub(super) fn record_name(sequence: u32) -> Decision<CString> {
    CString::new(format!("{sequence:08}.json")).map_err(|_| Refusal::Corrupt)
}
pub(super) fn entries(parent: &File, maximum: usize) -> Decision<BTreeSet<Vec<u8>>> {
    let fd = open_at(parent, c".", libc::O_RDONLY | libc::O_DIRECTORY)?.into_raw_fd();
    // SAFETY: successful fdopendir transfers the owned directory fd.
    let dir = unsafe { libc::fdopendir(fd) };
    if dir.is_null() {
        // SAFETY: failure leaves the fd with its original owner.
        drop(unsafe { File::from_raw_fd(fd) });
        return Err(Refusal::Hold);
    }
    let directory = Directory(dir);
    let mut result = BTreeSet::new();
    loop {
        // SAFETY: exclusively held stream; errno is thread-local.
        let entry = unsafe {
            *libc::__errno_location() = 0;
            libc::readdir(directory.0)
        };
        if entry.is_null() {
            // SAFETY: current thread's errno slot is initialized.
            return if unsafe { *libc::__errno_location() } == 0 {
                Ok(result)
            } else {
                Err(Refusal::Hold)
            };
        }
        // SAFETY: successful readdir yields a NUL-terminated name until the next call.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name != b"."
            && name != b".."
            && (result.len() >= maximum || !result.insert(name.to_vec()))
        {
            return Err(Refusal::Hold);
        }
    }
}
struct Directory(*mut libc::DIR);
impl Drop for Directory {
    fn drop(&mut self) {
        // SAFETY: sole owner of live DIR pointer.
        unsafe { libc::closedir(self.0) };
    }
}

/// Owned successful acquisition only. Busy/failed acquisitions never unlock
/// somebody else's file description. Explicit unlock handles forked holders.
#[derive(Debug)]
pub(super) struct HeldLock {
    file: File,
    held: bool,
}
impl HeldLock {
    pub(super) fn acquire(file: File) -> Decision<Self> {
        match file.try_lock() {
            Ok(()) => Ok(Self { file, held: true }),
            Err(TryLockError::WouldBlock) => Err(Refusal::Busy),
            Err(TryLockError::Error(error)) => Err(error.into()),
        }
    }
    #[cfg(test)]
    pub(super) fn finish(mut self) -> Decision<()> {
        self.file.unlock()?;
        self.held = false;
        Ok(())
    }
}
impl std::ops::Deref for HeldLock {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}
impl Drop for HeldLock {
    fn drop(&mut self) {
        if self.held {
            let _ = self.file.unlock();
        }
    }
}
