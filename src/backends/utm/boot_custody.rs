//! Pin the actual UTM boot files, not just the names in its plist.

use std::ffi::CStr;
use std::fs::File;
use std::path::Path;

use anyhow::{Result, bail};
use std::os::unix::fs::MetadataExt as _;

use super::OwnedImport;
use super::native::hold_package;
use super::prepare::{held_boot_digest, held_child, plain_inventory};

/// UTM consumes its own paths rather than our descriptors. Only a native
/// runtime which can preserve these exact entries through handoff may start.
#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct BootMedia {
    bundle: File,
    config: File,
    data: File,
    kernel: File,
    initramfs: File,
}

impl BootMedia {
    pub(super) fn read(receipt: &OwnedImport) -> Result<Self> {
        let (bundle, config) = hold_package(receipt)?;
        let data = held_child(&bundle, c"Data", libc::O_RDONLY | libc::O_DIRECTORY)?;
        let kernel = member(&data, c"Image")?;
        let initramfs = member(&data, c"outer.cpio")?;
        let proof = Self {
            bundle,
            config,
            data,
            kernel,
            initramfs,
        };
        proof.verify(receipt)?;
        Ok(proof)
    }

    pub(super) fn verify(&self, receipt: &OwnedImport) -> Result<()> {
        let (bundle, config) = hold_package(receipt)?;
        plain_inventory(Path::new(&receipt.package))?;
        same_file(&bundle, &self.bundle)?;
        same_file(&config, &self.config)?;
        let data = held_child(&bundle, c"Data", libc::O_RDONLY | libc::O_DIRECTORY)?;
        same_file(&data, &self.data)?;
        same_file(&member(&data, c"Image")?, &self.kernel)?;
        same_file(&member(&data, c"outer.cpio")?, &self.initramfs)?;
        if held_boot_digest(&self.kernel, &self.initramfs, None)? != receipt.boot_digest {
            bail!("UTM boot media content no longer matches the import receipt");
        }
        // Reopen the visible entries to detect replacement while hashing
        // the original descriptors.
        let data_after = held_child(&bundle, c"Data", libc::O_RDONLY | libc::O_DIRECTORY)?;
        same_file(&data_after, &self.data)?;
        same_file(&member(&data_after, c"Image")?, &self.kernel)?;
        same_file(&member(&data_after, c"outer.cpio")?, &self.initramfs)?;
        Ok(())
    }

    /// UTM uses names, not our fds. The reviewed profile trusts the local
    /// owner and provider; their deliberately concurrent modification is
    /// not prevented by this read-only admission. Require exact readonly
    /// media and an owner-controlled Data directory, otherwise refuse.
    pub(super) fn require_native_custody(&self) -> Result<()> {
        let data = self.data.metadata()?;
        // SAFETY: geteuid requires no arguments.
        let uid = unsafe { libc::geteuid() };
        if !data.is_dir() || data.uid() != uid || data.mode() & 0o022 != 0 {
            bail!("UTM Data directory is not owner-controlled");
        }
        for file in [&self.kernel, &self.initramfs] {
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.nlink() != 1
                || metadata.uid() != uid
                || metadata.mode() & 0o222 != 0
            {
                bail!("UTM boot media must be exact owned read-only files; no start was sent");
            }
        }
        Ok(())
    }
}

fn member(directory: &File, name: &CStr) -> Result<File> {
    held_child(directory, name, libc::O_RDONLY | libc::O_NONBLOCK)
}

fn same_file(actual: &File, retained: &File) -> Result<()> {
    let actual = actual.metadata()?;
    let retained = retained.metadata()?;
    if (actual.dev(), actual.ino()) != (retained.dev(), retained.ino()) {
        bail!("UTM boot object changed identity during verification");
    }
    Ok(())
}
