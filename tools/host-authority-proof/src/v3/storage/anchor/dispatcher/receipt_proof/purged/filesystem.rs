//! Descriptor identities and bounded read-only directory enumeration.
use super::super::super::custody::open_child;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd as _;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) mount: u64,
    pub(super) birth_seconds: i64,
    pub(super) birth_nanos: u32,
}

impl Identity {
    pub(super) const fn same_mount(self, other: Self) -> bool {
        self.device == other.device && self.mount == other.mount
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Properties {
    pub(super) identity: Identity,
    pub(super) mode: u32,
    pub(super) user: u32,
    pub(super) group: u32,
}

pub(super) fn invalid(reason: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

pub(super) fn leaf(name: &CStr) -> io::Result<()> {
    bounded_leaf(name, 96)
}

// Engine lock artifacts include the managed name, 32-hex ID and a long
// suffix. They are not cleanup plan path components.
fn bounded_leaf(name: &CStr, max: usize) -> io::Result<()> {
    let bytes = name.to_bytes();
    if bytes.is_empty()
        || bytes.len() > max
        || matches!(bytes, b"." | b"..")
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(byte))
    {
        return Err(invalid("invalid bounded cleanup leaf"));
    }
    Ok(())
}

pub(super) fn properties(file: &File) -> io::Result<Properties> {
    const FLAGS: u32 = libc::STATX_BASIC_STATS | libc::STATX_BTIME | libc::STATX_MNT_ID;
    let mut value = MaybeUninit::<libc::statx>::uninit();
    // SAFETY: live fd, empty static path with AT_EMPTY_PATH, and writable output.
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
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statx reported success and initialized the output.
    let value = unsafe { value.assume_init() };
    if value.stx_mask & FLAGS != FLAGS
        || value.stx_ino == 0
        || value.stx_mnt_id == 0
        || value.stx_btime.tv_nsec >= 1_000_000_000
        || (value.stx_btime.tv_sec == 0 && value.stx_btime.tv_nsec == 0)
    {
        return Err(invalid(
            "cleanup identity lacks statx inode, mount or birth evidence",
        ));
    }
    Ok(Properties {
        identity: Identity {
            device: libc::makedev(value.stx_dev_major, value.stx_dev_minor),
            inode: value.stx_ino,
            mount: value.stx_mnt_id,
            birth_seconds: value.stx_btime.tv_sec,
            birth_nanos: value.stx_btime.tv_nsec,
        },
        mode: u32::from(value.stx_mode),
        user: value.stx_uid,
        group: value.stx_gid,
    })
}

fn native_u16(bytes: &[u8]) -> io::Result<u16> {
    let word = bytes.try_into().map_err(invalid)?;
    Ok(u16::from_ne_bytes(word))
}

fn collect_dirents(
    data: &[u8],
    out: &mut BTreeSet<Vec<u8>>,
    limit: usize,
    max_leaf: usize,
) -> io::Result<()> {
    // linux_dirent64 uses 8-byte inode, 8-byte offset, 2-byte record length,
    // 1-byte type then the NUL-terminated name and padding.
    let mut cursor = 0;
    while cursor < data.len() {
        let remaining = &data[cursor..];
        let record_size = remaining
            .get(16..18)
            .map(native_u16)
            .transpose()?
            .map(usize::from)
            .ok_or_else(|| invalid("short directory record"))?;
        let name = remaining
            .get(19..record_size)
            .and_then(|part| part.split_inclusive(|&byte| byte == 0).next())
            .and_then(|part| CStr::from_bytes_with_nul(part).ok())
            .ok_or_else(|| invalid("invalid directory record length or name"))?;
        if !matches!(name.to_bytes(), b"." | b"..") {
            bounded_leaf(name, max_leaf)?;
            if out.len() >= limit || !out.insert(name.to_bytes().to_vec()) {
                return Err(invalid(
                    "cleanup inventory is ambiguous or exceeds its bound",
                ));
            }
        }
        cursor += record_size;
    }
    Ok(())
}

pub(super) fn names(parent: &File, limit: usize) -> io::Result<BTreeSet<Vec<u8>>> {
    bounded_names(parent, limit, 96)
}

pub(super) fn lock_names(parent: &File, limit: usize) -> io::Result<BTreeSet<Vec<u8>>> {
    bounded_names(parent, limit, 255)
}

fn bounded_names(parent: &File, limit: usize, max_leaf: usize) -> io::Result<BTreeSet<Vec<u8>>> {
    // Use a fresh directory open file description, not dup's shared cursor.
    let scan = open_child(parent, c".", libc::O_RDONLY | libc::O_DIRECTORY, 0).map_err(invalid)?;
    if properties(&scan)? != properties(parent)? {
        return Err(invalid(
            "cleanup directory changed while opening its inventory",
        ));
    }
    let mut result = BTreeSet::new();
    let mut buffer = [0u8; 4096];
    loop {
        // SAFETY: fresh live directory fd and bounded writable buffer.
        let read = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                scan.as_raw_fd(),
                buffer.as_mut_ptr(),
                buffer.len(),
            )
        };
        if read < 0 {
            return Err(io::Error::last_os_error());
        }
        if read == 0 {
            return Ok(result);
        }
        let length = usize::try_from(read).map_err(invalid)?;
        let data = buffer
            .get(..length)
            .ok_or_else(|| invalid("directory read exceeded buffer"))?;
        collect_dirents(data, &mut result, limit, max_leaf)?;
    }
}
