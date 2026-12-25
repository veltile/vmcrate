//! Held-directory NTFS storage candidate. Wiring the public Windows state
//! and log seams is gated on a native validation of durability and recovery.

mod open;
mod security;

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Component, Path, Prefix};
use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_OPEN, FILE_OPEN_IF};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    READ_CONTROL,
};

use open::{Kind, OpenRequest, stage_error};
use security::Account;

// Exported only across the private fsx/state/logging seam.
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct ProtectedDirectory {
    directory: File,
    account: Account,
    volume: u32,
}

#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum EffectError {
    BeforeEffect(io::Error),
    Unconfirmed(io::Error),
}

impl From<io::Error> for EffectError {
    fn from(value: io::Error) -> Self {
        Self::BeforeEffect(value)
    }
}

impl std::fmt::Display for EffectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BeforeEffect(error) => write!(f, "private NTFS operation refused: {error}"),
            Self::Unconfirmed(error) => write!(
                f,
                "private NTFS effect unconfirmed; preserve state: {error}"
            ),
        }
    }
}

impl std::error::Error for EffectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::BeforeEffect(error) | Self::Unconfirmed(error) => Some(error),
        }
    }
}

impl ProtectedDirectory {
    /// Admit one provisioned private state root. The rollout check occurs
    /// before parsing, opening or creating any path, and cannot be overridden
    /// with configuration or environment. Paths below the drive root are
    /// component-walked relative to held native directory handles.
    pub(crate) fn open_qualified(path: &Path) -> io::Result<Self> {
        require_native_qualification()?;
        open_provisioned(path)
    }

    pub(crate) fn open_child(&self, name: &OsStr) -> io::Result<Self> {
        Self::open_under(&self.directory, name)
    }

    /// Create exclusively under a held parent already chosen by the caller.
    /// This never adopts an existing directory or resolves the path again.
    pub(super) fn create_under(parent: &File, name: &OsStr) -> io::Result<Self> {
        let volume = open::inspect(parent, Kind::Directory, None)
            .map_err(|error| stage_error("inspect anchor directory", error))?;
        let account =
            Account::current().map_err(|error| stage_error("resolve account SID", error))?;
        let descriptor = account
            .descriptor()
            .map_err(|error| stage_error("construct private descriptor", error))?;
        let directory = open::open_relative(
            parent,
            &open::component(name)?,
            OpenRequest {
                access: FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                disposition: FILE_CREATE,
                kind: Kind::Directory,
                descriptor: Some(descriptor.0.cast_const()),
            },
        )
        .map_err(|error| stage_error("NtCreateFile private directory FILE_CREATE", error))?;
        Self::validate(directory, account, volume)
    }

    pub(super) fn open_under(parent: &File, name: &OsStr) -> io::Result<Self> {
        let volume = open::inspect(parent, Kind::Directory, None)?;
        let account = Account::current()?;
        let directory = open::open_relative(
            parent,
            &open::component(name)?,
            OpenRequest {
                access: FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                disposition: FILE_OPEN,
                kind: Kind::Directory,
                descriptor: None,
            },
        )?;
        Self::validate(directory, account, volume)
    }

    fn validate(directory: File, account: Account, volume: u32) -> io::Result<Self> {
        open::inspect(&directory, Kind::Directory, Some(volume))
            .map_err(|error| stage_error("inspect private directory", error))?;
        account
            .validate(&directory)
            .map_err(|error| stage_error("validate private directory owner/DACL", error))?;
        Ok(Self {
            directory,
            account,
            volume,
        })
    }

    pub(crate) fn append(&self, name: &OsStr, bytes: &[u8]) -> Result<(), EffectError> {
        if bytes.len() > 64 * 1024 || bytes.is_empty() {
            return Err(EffectError::BeforeEffect(
                io::ErrorKind::InvalidInput.into(),
            ));
        }
        let descriptor = self
            .account
            .descriptor()
            .map_err(|error| stage_error("append private descriptor", error))?;
        let mut file = open::open_relative(
            &self.directory,
            &open::component(name)?,
            OpenRequest {
                access: FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
                disposition: FILE_OPEN_IF,
                kind: Kind::File,
                descriptor: Some(descriptor.0.cast_const()),
            },
        )
        .map_err(|error| {
            EffectError::Unconfirmed(stage_error("append NtCreateFile FILE_OPEN_IF", error))
        })?;
        self.validate_file(&file).map_err(|error| {
            EffectError::Unconfirmed(stage_error("append private file validation", error))
        })?;
        let prior = file
            .metadata()
            .map_err(|error| EffectError::Unconfirmed(stage_error("append metadata", error)))?
            .len();
        let incoming = u64::try_from(bytes.len()).map_err(io::Error::other)?;
        if prior.saturating_add(incoming) > 8 * 1024 * 1024 {
            return Err(EffectError::Unconfirmed(io::Error::other(
                "private NTFS log reached its bound after possible FILE_OPEN_IF creation; rotation is not qualified",
            )));
        }
        // The opened handle does not carry FILE_WRITE_DATA, so NTFS only
        // appends. No concurrent writers share this handle's target.
        let written = file
            .write(bytes)
            .map_err(|error| EffectError::Unconfirmed(stage_error("append write", error)))?;
        if written != bytes.len() {
            return Err(EffectError::Unconfirmed(io::Error::other(
                "short NTFS append; do not replay",
            )));
        }
        open::flush(&file).map_err(|error| {
            EffectError::Unconfirmed(stage_error("append full file flush", error))
        })?;
        open::flush(&self.directory).map_err(|error| {
            EffectError::Unconfirmed(stage_error("append full directory flush", error))
        })
    }

    /// Publish an immutable record. Never replace a prior record or remove a
    /// staging file after an ambiguous write/rename/flush.
    pub(crate) fn publish_new(
        &self,
        staging: &OsStr,
        target: &OsStr,
        bytes: &[u8],
    ) -> Result<(), EffectError> {
        let staging = open::component(staging)?;
        let target = open::component(target)?;
        let same = String::from_utf16_lossy(&staging)
            .eq_ignore_ascii_case(&String::from_utf16_lossy(&target));
        if same || bytes.is_empty() || bytes.len() > 4 * 1024 * 1024 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let descriptor = self
            .account
            .descriptor()
            .map_err(|error| stage_error("publish private descriptor", error))?;
        let mut file = open::open_relative(
            &self.directory,
            &staging,
            OpenRequest {
                access: FILE_GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES,
                disposition: FILE_CREATE,
                kind: Kind::File,
                descriptor: Some(descriptor.0.cast_const()),
            },
        )
        .map_err(|error| {
            EffectError::Unconfirmed(stage_error(
                "publish NtCreateFile FILE_CREATE staging",
                error,
            ))
        })?;
        self.validate_file(&file).map_err(|error| {
            EffectError::Unconfirmed(stage_error("publish staging validation", error))
        })?;
        file.write_all(bytes).map_err(|error| {
            EffectError::Unconfirmed(stage_error("publish staging write", error))
        })?;
        open::flush(&file).map_err(|error| {
            EffectError::Unconfirmed(stage_error("publish full file flush", error))
        })?;
        self.rename_staging(&file, &staging, &target, bytes)
            .map_err(EffectError::Unconfirmed)
    }

    fn rename_staging(
        &self,
        source: &File,
        staging: &[u16],
        target: &[u16],
        expected: &[u8],
    ) -> io::Result<()> {
        // Both the parent and source deny DELETE sharing. Prove the exact
        // source name under that parent before the same-directory operation.
        let observed = self
            .observe_same_file(source, staging)
            .map_err(|error| stage_error("publish exact staging identity", error))?;
        drop(observed);
        open::rename_new(source, target).map_err(|error| {
            stage_error(
                "publish held NtSetInformationFile same-directory no-replace rename",
                error,
            )
        })?;
        self.verify_publication(source, staging, target, expected)
            .map_err(|error| stage_error("publish exact held readback", error))?;
        open::flush(source)
            .map_err(|error| stage_error("publish full renamed file flush", error))?;
        open::flush(&self.directory)
            .map_err(|error| stage_error("publish full directory flush", error))?;
        self.verify_publication(source, staging, target, expected)
            .map_err(|error| stage_error("publish final exact held readback", error))
    }

    fn observe_same_file(&self, source: &File, name: &[u16]) -> io::Result<File> {
        let observed = open::observe_file(&self.directory, name)?;
        self.validate_file(&observed)?;
        open::require_same_file(source, &observed)?;
        Ok(observed)
    }

    fn verify_publication(
        &self,
        source: &File,
        staging: &[u16],
        target: &[u16],
        expected: &[u8],
    ) -> io::Result<()> {
        let mut observed = self.observe_same_file(source, target)?;
        let size = u64::try_from(expected.len()).map_err(io::Error::other)?;
        if observed.metadata()?.len() != size {
            return Err(io::Error::other(
                "published NTFS record size does not match staged bytes",
            ));
        }
        let mut bytes = vec![0u8; expected.len()];
        observed.read_exact(&mut bytes)?;
        if bytes != expected {
            return Err(io::Error::other(
                "published NTFS record does not match staged bytes",
            ));
        }
        open::require_absent_file(&self.directory, staging)
    }

    fn validate_file(&self, file: &File) -> io::Result<()> {
        open::inspect(file, Kind::File, Some(self.volume))
            .map_err(|error| stage_error("inspect private file", error))?;
        self.account
            .validate(file)
            .map_err(|error| stage_error("validate private file owner/DACL", error))
    }
}

// Keep closed until native NTFS acceptance demonstrates ACL isolation,
// no-replace publication, readback, durable directory flush, and recovery.
fn require_native_qualification() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "protected NTFS state has not passed native qualification",
    ))
}

fn open_provisioned(path: &Path) -> io::Result<ProtectedDirectory> {
    let mut components = path.components().peekable();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "state requires an absolute drive path",
        ));
    };
    let Prefix::Disk(drive) = prefix.kind() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UNC, device, and verbatim paths are not state roots",
        ));
    };
    if components.next() != Some(Component::RootDir) || components.peek().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "drive root cannot itself be private state",
        ));
    }
    let drive = format!("{}:\\", char::from(drive.to_ascii_uppercase()));
    let mut held = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(drive)?;
    let volume = open::inspect(&held, Kind::Directory, None)?;
    while let Some(part) = components.next() {
        let Component::Normal(name) = part else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "non-normal state directory component",
            ));
        };
        if components.peek().is_none() {
            return ProtectedDirectory::open_under(&held, name);
        }
        held = open::open_relative(
            &held,
            &open::component(name)?,
            OpenRequest {
                access: FILE_GENERIC_READ,
                disposition: FILE_OPEN,
                kind: Kind::Directory,
                descriptor: None,
            },
        )?;
        open::inspect(&held, Kind::Directory, Some(volume))?;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "missing private state directory",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };

    #[test]
    fn state_names_reject_aliases_traversal_and_alternate_streams() {
        for name in [
            "",
            ".",
            "..",
            "a/b",
            r"a\\b",
            "a:",
            "abc:evil",
            "AUX.log",
            "com1.json",
            "a.",
        ] {
            assert!(open::component(OsStr::new(name)).is_err(), "{name:?}");
        }
        assert!(open::component(OsStr::new("state-v1.json")).is_ok());
    }

    #[test]
    fn protected_native_ntfs_effects_hold_directory_and_never_replace_existing_records()
    -> io::Result<()> {
        let root = crate::testutil::TempDir::new(&std::env::temp_dir(), "held-ntfs-fixture");
        let anchor = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(root.path())
            .map_err(|error| stage_error("fixture open anchor", error))?;
        let protected = ProtectedDirectory::create_under(&anchor, OsStr::new("protected"))
            .map_err(|error| stage_error("fixture create protected directory", error))?;
        let audit = OsStr::new("audit.log");
        // A positive fixture requires actual effect success, including
        // both flushes. Unconfirmed must not be hidden by a later OS error.
        protected
            .append(audit, b"first\n")
            .map_err(|error| io::Error::other(format!("fixture positive append: {error}")))?;
        assert_eq!(
            std::fs::read(root.join("protected/audit.log"))
                .map_err(|error| stage_error("fixture audit readback", error))?,
            b"first\n"
        );
        protected
            .publish_new(
                OsStr::new("intent.tmp"),
                OsStr::new("intent.json"),
                b"immutable",
            )
            .map_err(|error| io::Error::other(format!("fixture positive publish: {error}")))?;
        assert_eq!(
            std::fs::read(root.join("protected/intent.json"))
                .map_err(|error| stage_error("fixture publication readback", error))?,
            b"immutable"
        );
        let second = protected.publish_new(
            OsStr::new("second.tmp"),
            OsStr::new("intent.json"),
            b"other",
        );
        assert!(
            matches!(&second, Err(EffectError::Unconfirmed(error)) if error.kind() == io::ErrorKind::AlreadyExists),
            "{second:?}"
        );
        assert_eq!(std::fs::read(root.join("protected/second.tmp"))?, b"other");
        assert_eq!(
            std::fs::symlink_metadata(root.join("protected/intent.tmp"))
                .unwrap_err()
                .raw_os_error(),
            Some(2)
        );
        assert_eq!(
            std::fs::read(root.join("protected/intent.json"))
                .map_err(|error| stage_error("fixture no-replace readback", error))?,
            b"immutable"
        );
        Ok(())
    }

    #[test]
    fn native_rename_stays_in_held_parent_for_short_and_maximum_names() -> io::Result<()> {
        let root = crate::testutil::TempDir::new(&std::env::temp_dir(), "held-rename-fixture");
        let anchor = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(root.path())?;
        let first = ProtectedDirectory::create_under(&anchor, OsStr::new("first"))?;
        let second = ProtectedDirectory::create_under(&anchor, OsStr::new("second"))?;
        for name in ["x".to_owned(), "x".repeat(120)] {
            // Both ordinary directories contain the same target name. No
            // process-CWD mutation or name-only adoption enters the operation.
            second
                .publish_new(OsStr::new("sibling.tmp"), OsStr::new(&name), b"sibling")
                .map_err(io::Error::other)?;
            first
                .publish_new(OsStr::new("first.tmp"), OsStr::new(&name), b"first")
                .map_err(io::Error::other)?;
            assert_eq!(std::fs::read(root.join("first").join(&name))?, b"first");
            assert_eq!(std::fs::read(root.join("second").join(&name))?, b"sibling");
            for path in ["first/first.tmp", "second/sibling.tmp"] {
                assert_eq!(
                    std::fs::symlink_metadata(root.join(path))
                        .unwrap_err()
                        .raw_os_error(),
                    Some(2)
                );
            }
        }
        // Independently prove two held files with the same simple target
        // name in distinct directories are not the same custody object.
        let name = open::component(OsStr::new("x"))?;
        let source = open::observe_file(&first.directory, &name)?;
        assert_eq!(
            second.observe_same_file(&source, &name).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        Ok(())
    }
}
