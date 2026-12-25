//! OS account lookup and explicit platform storage qualification.

use anyhow::Result;
use anyhow::bail;
use std::ffi::CStr;
use std::ffi::CString;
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

pub(super) fn user_home(uid: u32) -> Result<CString> {
    let mut storage = vec![0_u8; 65_536];
    let mut record = MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    // SAFETY: function gets writable output slots and a bounded backing
    // buffer. We inspect only returned pointers inside that buffer.
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            record.as_mut_ptr(),
            storage.as_mut_ptr().cast(),
            storage.len(),
            &raw mut result,
        )
    };
    if status != 0 || !std::ptr::eq(result, record.as_ptr()) {
        bail!("OS account record for compute authority is not available");
    }
    // SAFETY: success with result pointing to record confirms initialization.
    let record = unsafe { record.assume_init() };
    if record.pw_uid != uid {
        bail!("OS account lookup identity mismatch");
    }
    let start = record.pw_dir.addr().checked_sub(storage.as_ptr().addr());
    let bytes = start
        .and_then(|offset| storage.get(offset..))
        .ok_or_else(|| anyhow::anyhow!("invalid OS home pointer"))?;
    let home = CStr::from_bytes_until_nul(bytes)?;
    #[cfg(target_os = "macos")]
    let prefix = b"/Users/";
    #[cfg(not(target_os = "macos"))]
    let prefix = b"/home/";
    let name = home
        .to_bytes()
        .strip_prefix(prefix)
        .ok_or_else(|| anyhow::anyhow!("OS home is outside qualified account layout"))?;
    if name.is_empty()
        || name.len() > 255
        || name == b"."
        || name == b".."
        || !name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!("unsupported account home component");
    }
    Ok(CString::new(name)?)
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
    use super::super::super::darwin_acl::explicit_no_acl;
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

pub(super) fn sync_file(file: &File) -> Result<()> {
    file.sync_all()?;
    #[cfg(target_os = "macos")]
    // SAFETY: F_FULLFSYNC takes no pointer or variadic argument; fd is held.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) } != 0 {
        return Err(io::Error::last_os_error().into());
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::publish_directory;
    use anyhow::Result;
    use std::fs;
    use std::io;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;

    #[test]
    fn account_directory_publication_preserves_existing_target_and_errno() -> Result<()> {
        let root = crate::testutil::TempDir::new(&std::env::temp_dir(), "admission-publish");
        let pending = root.join("pending");
        let final_name = root.join("final");
        fs::create_dir(&pending)?;
        fs::write(pending.join("evidence"), b"pending")?;
        // An ordinary rename could replace this empty directory; NOREPLACE may not.
        fs::create_dir(&final_name)?;
        let source_inode = fs::metadata(&pending)?.ino();
        let target_inode = fs::metadata(&final_name)?.ino();
        let parent = fs::File::open(root.path())?;
        let error = publish_directory(parent.as_raw_fd(), c"pending", c"final")
            .expect_err("existing publication target must not be replaced");
        assert_eq!(
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(libc::EEXIST)
        );
        assert_eq!(fs::metadata(&pending)?.ino(), source_inode);
        assert_eq!(fs::metadata(&final_name)?.ino(), target_inode);
        assert_eq!(fs::read(pending.join("evidence"))?, b"pending");

        fs::remove_dir(&final_name)?;
        publish_directory(parent.as_raw_fd(), c"pending", c"final")?;
        assert!(!pending.exists());
        assert_eq!(fs::metadata(&final_name)?.ino(), source_inode);
        assert_eq!(fs::read(final_name.join("evidence"))?, b"pending");
        Ok(())
    }
}
