//! Recoverable, exact-inventory retirement of private import staging.

use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File, Metadata};
use std::io::ErrorKind;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail};

use super::prepare::{held_child, private_state_directory, state_root};
use super::{ControlProgress, DirectoryIdentity, OwnedImport, StageInventory, StageMember};

const DIRECTORY: i32 = libc::O_RDONLY | libc::O_DIRECTORY;
const MEMBER: i32 = libc::O_RDONLY | libc::O_NONBLOCK;

fn directory_id(meta: &Metadata) -> DirectoryIdentity {
    DirectoryIdentity {
        device: meta.dev(),
        inode: meta.ino(),
    }
}

fn owner_uid() -> u32 {
    // SAFETY: geteuid requires no arguments.
    unsafe { libc::geteuid() }
}

fn member_id(file: &File) -> Result<StageMember> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != owner_uid() || meta.mode() & 0o077 != 0
    {
        bail!("UTM staging member is not an exact private regular file");
    }
    Ok(StageMember {
        identity: directory_id(&meta),
        size: meta.len(),
        modified_s: meta.mtime(),
        modified_ns: meta.mtime_nsec(),
        changed_s: meta.ctime(),
        changed_ns: meta.ctime_nsec(),
    })
}

pub(super) fn inventory(stage: &File) -> Result<StageInventory> {
    let data = held_child(stage, c"Data", DIRECTORY)?;
    Ok(StageInventory {
        bundle: directory_id(&stage.metadata()?),
        data: directory_id(&data.metadata()?),
        config: member_id(&held_child(stage, c"config.plist", MEMBER)?)?,
        kernel: member_id(&held_child(&data, c"Image", MEMBER)?)?,
        initramfs: member_id(&held_child(&data, c"outer.cpio", MEMBER)?)?,
    })
}

fn check_directory(dir: &File, expected: DirectoryIdentity) -> Result<()> {
    let meta = dir.metadata()?;
    if !meta.is_dir()
        || meta.uid() != owner_uid()
        || meta.mode() & 0o077 != 0
        || directory_id(&meta) != expected
    {
        bail!("UTM staging directory does not match the exact private import inventory");
    }
    Ok(())
}

fn child_or_absent(parent: &File, name: &CStr, flags: i32) -> Result<Option<File>> {
    match held_child(parent, name, flags) {
        Ok(file) => Ok(Some(file)),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn check_names(
    path: &Path,
    dir: &File,
    expected: DirectoryIdentity,
    allowed: &[&OsStr],
) -> Result<()> {
    check_directory(dir, expected)?;
    let check_path = || -> Result<()> {
        let meta = path.symlink_metadata()?;
        if !meta.is_dir() || directory_id(&meta) != expected {
            bail!("UTM staging path no longer resolves to the retained directory");
        }
        Ok(())
    };
    check_path()?;
    for entry in fs::read_dir(path)? {
        if !allowed.contains(&entry?.file_name().as_os_str()) {
            bail!("UTM staging has an unrecorded entry; conservative retirement refused");
        }
    }
    check_path()
}

fn check_member(parent: &File, name: &CStr, expected: StageMember) -> Result<bool> {
    let Some(file) = child_or_absent(parent, name, MEMBER)? else {
        return Ok(false);
    };
    if member_id(&file)? != expected {
        bail!("UTM staging member changed since import; conservative retirement refused");
    }
    Ok(true)
}

fn unlink(parent: &File, name: &CStr, flags: i32) -> Result<()> {
    // SAFETY: this operates on a retained parent descriptor with one C
    // basename and never follows links, using either unlink or rmdir.
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), flags) } != 0 {
        return Err(std::io::Error::last_os_error()).context("retire exact UTM staging member");
    }
    Ok(())
}

pub(super) fn retire(root: &Path, receipt: &OwnedImport) -> Result<()> {
    if receipt.progress != ControlProgress::DeleteConfirmed {
        bail!("UTM staging retirement requires durable confirmed deletion");
    }
    if !super::lower_hex(receipt.reservation(), 32) {
        bail!("UTM staging reservation is not canonical");
    }
    let inventory = receipt
        .staging
        .context("UTM staging has no exact inventory")?;
    retire_inventory(root, receipt.reservation(), inventory, unlink)
}

/// `DeleteConfirmed` is the durable journal intent to retire only the
/// recorded inventory. Entries absent after that intent need no unlink;
/// every present entry is checked before any new effect. On interruption,
/// the same intent processes only the exact remaining members.
fn retire_inventory(
    root: &Path,
    token: &str,
    inventory: StageInventory,
    mut remove: impl FnMut(&File, &CStr, i32) -> Result<()>,
) -> Result<()> {
    state_root(root)?;
    let parent = private_state_directory(root)?;
    let basename = CString::new(format!("utm-stage-{token}.utm"))?;
    let Some(stage) = child_or_absent(&parent, &basename, DIRECTORY)? else {
        parent.sync_all()?;
        return Ok(());
    };
    let path = root.join(OsStr::from_bytes(basename.as_bytes()));
    check_names(
        &path,
        &stage,
        inventory.bundle,
        &[OsStr::new("Data"), OsStr::new("config.plist")],
    )?;
    check_member(&stage, c"config.plist", inventory.config)?;
    if let Some(data) = child_or_absent(&stage, c"Data", DIRECTORY)? {
        retire_data(&path, &stage, &data, inventory, &mut remove)?;
    }
    if check_member(&stage, c"config.plist", inventory.config)? {
        remove(&stage, c"config.plist", 0)?;
    }
    stage.sync_all()?;
    let current = held_child(&parent, &basename, DIRECTORY)?;
    check_directory(&current, inventory.bundle)?;
    remove(&parent, &basename, libc::AT_REMOVEDIR)?;
    parent.sync_all()?;
    Ok(())
}

fn retire_data(
    stage_path: &Path,
    stage: &File,
    data: &File,
    inventory: StageInventory,
    remove: &mut impl FnMut(&File, &CStr, i32) -> Result<()>,
) -> Result<()> {
    check_names(
        &stage_path.join("Data"),
        data,
        inventory.data,
        &[OsStr::new("Image"), OsStr::new("outer.cpio")],
    )?;
    for (name, expected) in [
        (c"Image", inventory.kernel),
        (c"outer.cpio", inventory.initramfs),
    ] {
        check_member(data, name, expected)?;
    }
    for (name, expected) in [
        (c"Image", inventory.kernel),
        (c"outer.cpio", inventory.initramfs),
    ] {
        if check_member(data, name, expected)? {
            remove(data, name, 0)?;
        }
    }
    data.sync_all()?;
    check_directory(&held_child(stage, c"Data", DIRECTORY)?, inventory.data)?;
    remove(stage, c"Data", libc::AT_REMOVEDIR)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    use std::path::PathBuf;

    const TOKEN: &str = "b4c9c77bf76940c9321dc9785a3ea34b";

    #[allow(clippy::unwrap_used)] // Private fixture setup.
    fn fixture() -> (crate::testutil::TempDir, PathBuf, PathBuf, StageInventory) {
        let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "utm-stage-retire");
        let root = fixture.path().canonicalize().unwrap().join("base/p/worker");
        let stage = root.join(format!("utm-stage-{TOKEN}.utm"));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(stage.join("Data"))
            .unwrap();
        for (name, bytes) in [
            ("config.plist", b"fixture-config".as_slice()),
            ("Data/Image", b"fixture-kernel".as_slice()),
            ("Data/outer.cpio", b"fixture-initramfs".as_slice()),
        ] {
            let path = stage.join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
        }
        let expected = inventory(&File::open(&stage).unwrap()).unwrap();
        (fixture, root, stage, expected)
    }

    fn stop_after(interrupt_after: usize) -> impl FnMut(&File, &CStr, i32) -> Result<()> {
        let mut effects = 0;
        move |dir, name, flags| {
            unlink(dir, name, flags)?;
            effects += 1;
            if effects == interrupt_after {
                bail!("fixture interrupted after unlink");
            }
            Ok(())
        }
    }

    #[test]
    fn recorded_inventory_recovers_after_each_individual_removal() {
        for interrupt_after in 1..=5 {
            let (_fixture, root, stage, expected) = fixture();
            let error =
                retire_inventory(&root, TOKEN, expected, stop_after(interrupt_after)).unwrap_err();
            assert!(format!("{error:#}").contains("fixture interrupted"));
            retire_inventory(&root, TOKEN, expected, unlink).unwrap();
            retire_inventory(&root, TOKEN, expected, unlink).unwrap();
            assert!(!stage.exists());
        }
    }

    #[test]
    fn foreign_post_resume_member_is_retained_without_removing_other_members() {
        let (_fixture, root, stage, expected) = fixture();
        fs::remove_file(stage.join("Data/Image")).unwrap();
        fs::write(stage.join("Data/Image"), b"foreign").unwrap();
        fs::set_permissions(stage.join("Data/Image"), fs::Permissions::from_mode(0o400)).unwrap();
        assert!(retire_inventory(&root, TOKEN, expected, unlink).is_err());
        assert_eq!(fs::read(stage.join("Data/Image")).unwrap(), b"foreign");
        assert!(stage.join("Data/outer.cpio").exists() && stage.join("config.plist").exists());
    }
}
