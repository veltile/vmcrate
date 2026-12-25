//! Descriptor-relative NTFS effects. No operation takes a mutable full path.

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io;
use std::mem::offset_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::ptr;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT, FILE_WRITE_THROUGH, NTCREATEFILE_CREATE_DISPOSITION,
    NtCreateFile, NtFlushBuffersFileEx, RtlNtStatusToDosErrorNoTeb,
};
use windows_sys::Win32::Foundation::{
    NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_NAME_OPENED, FILE_RENAME_INFO, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileRenameInfo, GetDriveTypeW, GetFileInformationByHandle,
    GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, SYNCHRONIZE,
    SetFileInformationByHandle, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::SystemServices::FILE_PERSISTENT_ACLS;
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

use super::security::win_error;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Directory,
    File,
}

/// One exact ordinary Win32 component, never an ADS or a DOS-device name.
pub(super) fn component(name: &OsStr) -> io::Result<Vec<u16>> {
    let name = name.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    // State/log names are an ASCII contract; do not normalize an alias.
    if name.is_empty()
        || name.len() > 120
        || name.ends_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsafe NTFS state name",
        ));
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let numbered_device = stem.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.as_bytes()[3].is_ascii_digit();
    if numbered_device || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DOS device name is not NTFS state",
        ));
    }
    Ok(OsStr::new(name).encode_wide().collect())
}

#[derive(Clone, Copy)]
pub(super) struct OpenRequest {
    pub access: u32,
    pub disposition: NTCREATEFILE_CREATE_DISPOSITION,
    pub kind: Kind,
    pub descriptor: Option<*const c_void>,
}

pub(super) fn open_relative(
    directory: &File,
    name: &[u16],
    request: OpenRequest,
) -> io::Result<File> {
    let OpenRequest {
        access,
        disposition,
        kind,
        descriptor,
    } = request;
    let length = u16::try_from(size_of_val(name)).map_err(io::Error::other)?;
    let text = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).map_err(io::Error::other)?,
        RootDirectory: directory.as_raw_handle(),
        ObjectName: &raw const text,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: descriptor.unwrap_or(ptr::null()).cast(),
        SecurityQualityOfService: ptr::null(),
    };
    let options = FILE_OPEN_REPARSE_POINT
        | FILE_SYNCHRONOUS_IO_NONALERT
        | match kind {
            Kind::Directory => FILE_DIRECTORY_FILE,
            Kind::File => FILE_NON_DIRECTORY_FILE | FILE_WRITE_THROUGH,
        };
    let share = match kind {
        Kind::Directory => FILE_SHARE_READ | FILE_SHARE_WRITE,
        Kind::File => FILE_SHARE_READ,
    };
    let mut status = IO_STATUS_BLOCK::default();
    let mut handle = ptr::null_mut();
    // SAFETY: the parent is a live directory handle; all pointed-to SDK
    // structures and name data stay valid for this synchronous NtCreateFile.
    let code = unsafe {
        NtCreateFile(
            &raw mut handle,
            access | SYNCHRONIZE,
            &raw const attrs,
            &raw mut status,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options,
            ptr::null(),
            0,
        )
    };
    check(code)?;
    if handle.is_null() {
        return Err(io::Error::other("NTFS open returned no handle"));
    }
    // SAFETY: a successful NtCreateFile returned a unique closable handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub(super) fn inspect(file: &File, kind: Kind, serial: Option<u32>) -> io::Result<u32> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file is live and info is a writable SDK result.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) };
    if ok == 0 {
        return Err(stage_error(
            "GetFileInformationByHandle",
            io::Error::last_os_error(),
        ));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0)
            != matches!(kind, Kind::Directory)
        || matches!(kind, Kind::File) && info.nNumberOfLinks != 1
        || serial.is_some_and(|value| value != info.dwVolumeSerialNumber)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "foreign NTFS object, alias, or reparse point",
        ));
    }
    require_fixed_local_drive(file)?;
    let mut fs_name = [0u16; 16];
    let mut flags = 0;
    // SAFETY: file remains live; only supplied output is fs_name, within
    // the exact 16-code-unit bound passed to Win32.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut flags,
            fs_name.as_mut_ptr(),
            16,
        )
    };
    if ok == 0 {
        return Err(stage_error(
            "GetVolumeInformationByHandleW",
            io::Error::last_os_error(),
        ));
    }
    if fs_name[..5] != [78, 84, 70, 83, 0] || flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "protected state requires NTFS",
        ));
    }
    Ok(info.dwVolumeSerialNumber)
}

fn require_fixed_local_drive(file: &File) -> io::Result<()> {
    let mut name = [0u16; 1024];
    // SAFETY: live held handle and one writable UTF-16 output of the
    // declared capacity. This path is diagnostic only, never reopened.
    let len = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            name.as_mut_ptr(),
            1024,
            FILE_NAME_OPENED | VOLUME_NAME_DOS,
        )
    };
    if len == 0 {
        return Err(stage_error(
            "GetFinalPathNameByHandleW",
            io::Error::last_os_error(),
        ));
    }
    let prefix = [92, 92, 63, 92]; // \?\
    if !(7..1024).contains(&len)
        || name[..4] != prefix
        || !(u16::from(b'A')..=u16::from(b'Z')).contains(&name[4])
        || name[5..7] != [u16::from(b':'), u16::from(b'\\')]
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "state handle is not on a drive-letter local volume",
        ));
    }
    let drive = [name[4], name[5], name[6], 0];
    // SAFETY: drive describes exactly one NUL-terminated drive root.
    if unsafe { GetDriveTypeW(drive.as_ptr()) } != DRIVE_FIXED {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "state handle is not on a fixed local drive",
        ));
    }
    Ok(())
}

pub(super) fn rename_new(file: &File, directory: &File, target: &[u16]) -> io::Result<()> {
    let prefix = offset_of!(FILE_RENAME_INFO, FileName);
    let total = prefix + size_of_val(target);
    let mut bytes = vec![
        0usize;
        total
            .div_ceil(size_of::<usize>())
            .max(size_of::<FILE_RENAME_INFO>().div_ceil(size_of::<usize>()))
    ];
    let info = bytes.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: bytes is aligned and allocated for the SDK header and all
    // code units. Name length is in bytes and lacks a trailing NUL by spec.
    unsafe {
        (*info).Anonymous.ReplaceIfExists = false;
        (*info).RootDirectory = directory.as_raw_handle();
        (*info).FileNameLength = u32::try_from(size_of_val(target)).map_err(io::Error::other)?;
        ptr::copy_nonoverlapping(
            target.as_ptr(),
            bytes.as_mut_ptr().cast::<u8>().add(prefix).cast(),
            target.len(),
        );
    }
    // SAFETY: held handles and populated variable-size rename request
    // stay live for the synchronous API call.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileRenameInfo,
            info.cast(),
            u32::try_from(total).map_err(io::Error::other)?,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Ordinary flags zero request the native data, metadata, and underlying
/// storage flush, on either the held file or directory. Unsupported or
/// unsuccessful effects remain unconfirmed; never assume a Win32 fallback.
pub(super) fn flush(file: &File) -> io::Result<()> {
    let mut result = IO_STATUS_BLOCK::default();
    // SAFETY: live synchronous handle; zero flags and no parameter buffer.
    check(unsafe { NtFlushBuffersFileEx(file.as_raw_handle(), 0, ptr::null(), 0, &raw mut result) })
}

/// Preserve the OS diagnostic in a fixed phase label without logging
/// caller paths or payload bytes. Only wrap errors at operation boundaries;
/// direct relative-open errors keep raw status for future classification.
pub(super) fn stage_error(stage: &'static str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), OperationError { stage, error })
}

#[derive(Debug)]
struct OperationError {
    stage: &'static str,
    error: io::Error,
}

impl std::fmt::Display for OperationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {} (os={:?})",
            self.stage,
            self.error,
            self.error.raw_os_error()
        )
    }
}
impl std::error::Error for OperationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

fn check(code: NTSTATUS) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        // SAFETY: conversion is a pure translation of the NT status code.
        let error = unsafe { RtlNtStatusToDosErrorNoTeb(code) };
        if error == 0 {
            Err(io::Error::other("non-final NT status"))
        } else {
            Err(win_error(error))
        }
    }
}
