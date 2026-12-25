//! Owner/DACL construction and verification on held handles.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION,
    GetAce, GetAclInformation, GetSecurityDescriptorControl, GetTokenInformation,
    OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub(super) struct LocalAllocation(pub(super) *mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: pointers placed here are exclusively owned LocalAlloc outputs.
        unsafe { LocalFree(self.0) };
    }
}

pub(super) struct Account {
    sid: String,
}

impl Account {
    pub(super) fn current() -> io::Result<Self> {
        let sid = current_sid()?;
        Ok(Self { sid })
    }

    pub(super) fn descriptor(&self) -> io::Result<LocalAllocation> {
        make_descriptor(&self.sid)
    }

    pub(super) fn validate(&self, object: &File) -> io::Result<()> {
        let mut owner = ptr::null_mut();
        let mut dacl = ptr::null_mut();
        let mut security = ptr::null_mut();
        // SAFETY: live held file handle and the three writable output
        // pointers are valid; the resulting allocation owns all SID/ACL data.
        let code = unsafe {
            GetSecurityInfo(
                object.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                ptr::null_mut(),
                &raw mut dacl,
                ptr::null_mut(),
                &raw mut security,
            )
        };
        if code != 0 {
            return Err(win_error(code));
        }
        if security.is_null() || owner.is_null() || dacl.is_null() {
            let _guard = LocalAllocation(security);
            return Err(untrusted());
        }
        let _guard = LocalAllocation(security);
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: security points to the still-owned descriptor allocation.
        let descriptor_ok =
            unsafe { GetSecurityDescriptorControl(security, &raw mut control, &raw mut revision) };
        if descriptor_ok == 0 || control & SE_DACL_PROTECTED == 0 || sid_text(owner)? != self.sid {
            return Err(untrusted());
        }
        validate_single_ace(dacl, &self.sid)
    }
}

fn validate_single_ace(
    dacl: *const windows_sys::Win32::Security::ACL,
    expected_sid: &str,
) -> io::Result<()> {
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    let mut summary = ACL_SIZE_INFORMATION::default();
    // SAFETY: dacl points inside the held validated descriptor; summary
    // is writable for exactly its SDK layout.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut summary).cast(),
            u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).map_err(io::Error::other)?,
            AclSizeInformation,
        )
    };
    if ok == 0 || summary.AceCount != 1 {
        return Err(untrusted());
    }
    let mut entry = ptr::null_mut();
    // SAFETY: the ACL has one entry; GetAce returns its header pointer.
    let ok = unsafe { GetAce(dacl, 0, &raw mut entry) };
    if ok == 0 || entry.is_null() {
        return Err(untrusted());
    }
    // SAFETY: every ACE starts with its SDK header; its tag/size must
    // justify the larger ordinary-allow ACE view.
    let header = unsafe { &*entry.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
    if header.AceType != ACCESS_ALLOWED_ACE_TYPE
        || header.AceFlags != 0
        || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
    {
        return Err(untrusted());
    }
    // SAFETY: the kernel-supplied ordinary-allow ACE currently resides
    // inside the still-owned ACL; tag and minimum size were checked.
    let allow = unsafe { &*entry.cast::<ACCESS_ALLOWED_ACE>() };
    if allow.Mask != FILE_ALL_ACCESS
        || sid_text((&raw const allow.SidStart).cast_mut().cast())? != expected_sid
    {
        return Err(untrusted());
    }
    Ok(())
}

fn untrusted() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "NTFS state owner or protected DACL does not match",
    )
}

pub(super) fn win_error(code: u32) -> io::Error {
    i32::try_from(code).map_or_else(
        |_| io::Error::other("unexpected Windows status"),
        io::Error::from_raw_os_error,
    )
}

fn make_descriptor(sid: &str) -> io::Result<LocalAllocation> {
    let sddl = format!("O:{sid}D:P(A;;0x{FILE_ALL_ACCESS:x};;;{sid})");
    let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut descriptor = ptr::null_mut();
    // SAFETY: SDDL is NUL-terminated and descriptor is a writable pointer slot.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    };
    if ok == 0 || descriptor.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(LocalAllocation(descriptor))
    }
}

fn current_sid() -> io::Result<String> {
    let mut token = ptr::null_mut();
    // SAFETY: process pseudo-handle is valid, output is writable.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful OpenProcessToken returns a fresh owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut buffer = [0usize; 32];
    let buffer_size = u32::try_from(size_of_val(&buffer)).map_err(io::Error::other)?;
    let mut size = 0;
    // SAFETY: buffer is properly aligned, writable for buffer_size bytes.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            buffer_size,
            &raw mut size,
        )
    };
    if ok == 0 || (size as usize) < size_of::<TOKEN_USER>() || size > buffer_size {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful TokenUser initialized the SDK structure and SID
    // storage, both live within buffer until sid_text returns.
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    sid_text(user.User.Sid)
}

fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = ptr::null_mut();
    // SAFETY: caller obtains SID only from a live SDK token or descriptor.
    let ok = unsafe { ConvertSidToStringSidW(sid, &raw mut text) };
    if ok == 0 || text.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _guard = LocalAllocation(text.cast());
    for index in 0..192 {
        // SAFETY: ConvertSidToStringSidW guarantees a NUL terminator;
        // stop at it (192 is the conservative SID string bound).
        if unsafe { *text.add(index) } == 0 {
            // SAFETY: all index code units have been observed before NUL.
            return String::from_utf16(unsafe { std::slice::from_raw_parts(text, index) })
                .map_err(io::Error::other);
        }
    }
    Err(io::Error::other("unexpectedly long SID"))
}
