//! OS account lookup and explicit platform storage qualification.

use anyhow::Result;
use anyhow::bail;
use std::ffi::CStr;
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "macos")]
pub(super) fn acl(file: &File, _directory: bool) -> Result<()> {
    use super::darwin_acl::explicit_no_acl;
    explicit_no_acl(file)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn acl(_file: &File, _directory: bool) -> Result<()> {
    bail!("native account ACL verification is unavailable")
}

pub(super) fn verify_fs(file: &File) -> Result<()> {
    let mut value = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: file stays held and statfs writes to a valid sized value.
    if unsafe { libc::fstatfs(file.as_raw_fd(), value.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fstatfs succeeded and initialized the result.
    let info = unsafe { value.assume_init() };
    #[cfg(target_os = "linux")]
    let qualified = i128::from(info.f_type) == 0xef53;
    #[cfg(target_os = "macos")]
    let qualified = info.f_fstypename[..5] == [97, 112, 102, 115, 0]
        && info.f_flags & libc::MNT_LOCAL as u32 != 0;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let qualified = {
        let _ = info;
        false
    };
    if !qualified {
        bail!("account journal filesystem is not qualified");
    }
    Ok(())
}

pub(super) fn publish_directory(parent_fd: i32, pending: &CStr, final_name: &CStr) -> Result<()> {
    #[cfg(target_os = "linux")]
    // SAFETY: both live C strings are relative to the same held parent.
    // The Linux syscall takes word-sized descriptors and flags; using it
    // directly avoids requiring a libc renameat2 wrapper symbol on musl.
    let status = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::c_long::from(parent_fd),
            pending.as_ptr(),
            libc::c_long::from(parent_fd),
            final_name.as_ptr(),
            libc::c_ulong::from(libc::RENAME_NOREPLACE),
        )
    };
    #[cfg(target_os = "macos")]
    // SAFETY: both static names are relative to the same held parent.
    let status = unsafe {
        libc::renameatx_np(
            parent_fd,
            pending.as_ptr(),
            parent_fd,
            final_name.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let status = {
        let _ = (parent_fd, pending, final_name);
        -1
    };
    if status != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

/// Mount identity must match on reopening, not just device number.
#[cfg(target_os = "linux")]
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
#[cfg(not(target_os = "linux"))]
pub(super) fn mount_id(file: &File) -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(file.metadata()?.dev())
}
pub(super) fn same_mount(a: &File, b: &File) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if a.metadata()?.dev() != b.metadata()?.dev() || mount_id(a)? != mount_id(b)? {
        bail!("host authority mount changed or crossed");
    }
    Ok(())
}

/// Static host installation guard. These totals are not free/allocatable
/// headroom. Require a conservative OS reserve and a normal pressure veto
/// separately; unknown native observation prevents growth.
pub(super) fn host_ceiling(limit: crate::Budget) -> Result<()> {
    #[cfg(target_os = "macos")]
    let (cpu, memory) = {
        let mut cpu = 0_u32;
        let mut cpu_size = size_of::<u32>();
        let mut memory = 0_u64;
        let mut mem_size = size_of::<u64>();
        // SAFETY: bounded writable buffers and fixed read-only sysctl names.
        let cpu_rc = unsafe {
            libc::sysctlbyname(
                c"hw.logicalcpu".as_ptr(),
                (&raw mut cpu).cast(),
                &raw mut cpu_size,
                std::ptr::null_mut(),
                0,
            )
        };
        // SAFETY: as above, distinct bounded output.
        let mem_rc = unsafe {
            libc::sysctlbyname(
                c"hw.memsize".as_ptr(),
                (&raw mut memory).cast(),
                &raw mut mem_size,
                std::ptr::null_mut(),
                0,
            )
        };
        if cpu_rc != 0
            || mem_rc != 0
            || cpu_size != size_of::<u32>()
            || mem_size != size_of::<u64>()
        {
            bail!("native host totals unavailable");
        }
        (u64::from(cpu), memory)
    };
    #[cfg(target_os = "linux")]
    let (cpu, memory) = {
        // SAFETY: query-only native sysconf keys, no pointer output.
        let cpu = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
        // SAFETY: query-only native sysconf keys.
        let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
        // SAFETY: query-only native sysconf keys.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let memory = u64::try_from(pages)?
            .checked_mul(u64::try_from(size)?)
            .ok_or_else(|| anyhow::anyhow!("host total overflow"))?;
        (u64::try_from(cpu)?, memory)
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let (cpu, memory) = (0_u64, 0_u64);
    let bytes = limit
        .memory_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| anyhow::anyhow!("quota overflow"))?;
    if u64::from(limit.vcpu).checked_add(1).is_none_or(|v| v > cpu)
        || bytes
            .checked_add(1024 * 1024 * 1024)
            .is_none_or(|v| v > memory)
    {
        bail!("configured host quota exceeds conservative static ceiling");
    }
    Ok(())
}

/// Bound the disk pool to the very same held volume. Reservations remain
/// charged across Stop; free bytes are only an extra veto, never credit.
pub(super) fn disk_guard(file: &File, limit: u64, charged: u64) -> Result<()> {
    let mut raw = MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: held descriptor and writable statvfs output.
    if unsafe { libc::fstatvfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful system call initialized output.
    let stat = unsafe { raw.assume_init() };
    let unit = stat.f_frsize as u128;
    let capacity = unit
        .checked_mul(stat.f_blocks as u128)
        .ok_or_else(|| anyhow::anyhow!("disk total overflow"))?;
    let available = unit
        .checked_mul(stat.f_bavail as u128)
        .ok_or_else(|| anyhow::anyhow!("disk free overflow"))?;
    let reserve = 1024_u128 * 1024 * 1024;
    if unit == 0
        || u128::from(limit) + reserve > capacity
        || u128::from(charged) + reserve > available
    {
        bail!("host disk budget unavailable or insufficient safety margin");
    }
    Ok(())
}
