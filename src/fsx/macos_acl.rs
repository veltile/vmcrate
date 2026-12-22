//! Read-only check for directory mutation rights that POSIX modes cannot show.

use anyhow::{Context as _, Result, ensure};
use std::ffi::{CString, c_char, c_int, c_void};
use std::io::Error;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::ptr::{NonNull, null_mut};

// Darwin <sys/acl.h>.
const ACL_TYPE_EXTENDED: c_int = 0x100;
const ACL_FIRST_ENTRY: c_int = 0;
const ACL_NEXT_ENTRY: c_int = -1;
const ACL_EXTENDED_ALLOW: c_int = 1;
const ACL_EXTENDED_DENY: c_int = 2;
const ACL_MUTATION_RIGHTS: u64 =
    (1 << 2) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 8) | (1 << 10) | (1 << 12) | (1 << 13);

unsafe extern "C" {
    fn acl_get_link_np(path: *const c_char, acl_type: c_int) -> *mut c_void;
    fn acl_free(acl: *mut c_void) -> c_int;
    fn acl_valid(acl: *mut c_void) -> c_int;
    fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
    fn acl_get_permset_mask_np(entry: *mut c_void, mask: *mut u64) -> c_int;
}

struct Acl(NonNull<c_void>);

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: the pointer came from acl_get_link_np and is freed exactly once.
        unsafe { acl_free(self.0.as_ptr()) };
    }
}

/// Be conservative about writable ACLs: even owner-only grants are rejected
/// rather than trying to resolve nested groups, inherited rules and deny order.
/// Read/search and deny entries do not grant mutation and are supported.
pub(crate) fn require_no_acl_mutation_grants(path: &Path) -> Result<()> {
    let bytes = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: bytes is a live terminated pathname. The successful allocation is
    // wrapped and freed below. This Darwin call does not follow the final link.
    let Some(acl) = NonNull::new(unsafe { acl_get_link_np(bytes.as_ptr(), ACL_TYPE_EXTENDED) })
    else {
        let error = Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            // Darwin uses ENOENT both for a missing path and an absent ACL.
            ensure!(
                std::fs::symlink_metadata(path)?.is_dir(),
                "ACL path is not a directory"
            );
            return Ok(());
        }
        return Err(error).context("cannot inspect directory ACL");
    };
    let acl = Acl(acl);
    // SAFETY: the owned ACL remains live for all borrowed entries.
    ensure!(
        unsafe { acl_valid(acl.0.as_ptr()) } == 0,
        "invalid directory ACL"
    );
    let mut entry_id = ACL_FIRST_ENTRY;
    loop {
        let mut entry = null_mut();
        // SAFETY: ACL is live, entry_id is FIRST or NEXT, and entry is writable.
        if unsafe { acl_get_entry(acl.0.as_ptr(), entry_id, &mut entry) } != 0 {
            let error = Error::last_os_error();
            // Darwin's iterator uses EINVAL for exhaustion of a valid ACL.
            if error.raw_os_error() == Some(libc::EINVAL) {
                return Ok(());
            }
            return Err(error).context("cannot iterate directory ACL");
        }
        require_non_mutating_entry(entry)?;
        entry_id = ACL_NEXT_ENTRY;
    }
}

fn require_non_mutating_entry(entry: *mut c_void) -> Result<()> {
    ensure!(!entry.is_null(), "missing directory ACL entry");
    let mut tag = 0;
    let mut mask = 0;
    // SAFETY: entry is borrowed from the live ACL iterator; outputs are writable.
    ensure!(
        unsafe { acl_get_tag_type(entry, &mut tag) } == 0
            && unsafe { acl_get_permset_mask_np(entry, &mut mask) } == 0,
        "cannot inspect directory ACL entry"
    );
    ensure!(
        tag == ACL_EXTENDED_DENY || (tag == ACL_EXTENDED_ALLOW && mask & ACL_MUTATION_RIGHTS == 0),
        "directory ACL grants mutation or contains an unknown entry"
    );
    Ok(())
}
