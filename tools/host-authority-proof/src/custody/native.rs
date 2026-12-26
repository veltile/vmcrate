//! OS account lookup and explicit platform storage qualification.

use anyhow::Result;
use anyhow::bail;
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd as _;

pub(super) fn uid() -> Result<u32> {
    // SAFETY: credential getters accept no arguments and perform no writes.
    let (real, effective) = unsafe { (libc::getuid(), libc::geteuid()) };
    if real != effective {
        bail!("account authority requires matching real and effective credentials");
    }
    Ok(effective)
}

pub(super) fn acl(file: &File, directory: bool) -> Result<()> {
    for name in [c"system.posix_acl_access", c"system.posix_acl_default"]
        .into_iter()
        .take(if directory { 2 } else { 1 })
    {
        // SAFETY: only the size of an attribute of the held fd is requested.
        let size =
            unsafe { libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0) };
        if size >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA) {
            bail!("account authority ACL is present or unverified");
        }
    }
    Ok(())
}

pub(super) fn verify_fs(file: &File) -> Result<()> {
    let mut value = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: file stays held and statfs writes to a valid sized value.
    if unsafe { libc::fstatfs(file.as_raw_fd(), value.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fstatfs succeeded and initialized the result.
    let info = unsafe { value.assume_init() };
    let qualified = i128::from(info.f_type) == 0xef53;
    if !qualified {
        bail!("account journal filesystem is not qualified");
    }
    Ok(())
}

/// Mount identity must match on reopening, not just device number.
pub(super) fn mount_id(file: &File) -> Result<u64> {
    let mut value = MaybeUninit::<libc::statx>::uninit();
    // SAFETY: retained fd, bounded output, empty relative path.
    let status = unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            value.as_mut_ptr(),
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful call initialized statx.
    let info = unsafe { value.assume_init() };
    if info.stx_mask & libc::STATX_MNT_ID == 0 || info.stx_mnt_id == 0 {
        bail!("unqualified mount ID");
    }
    Ok(info.stx_mnt_id)
}
pub(super) fn same_mount(a: &File, b: &File) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if a.metadata()?.dev() != b.metadata()?.dev() || mount_id(a)? != mount_id(b)? {
        bail!("host authority mount changed or crossed");
    }
    Ok(())
}
