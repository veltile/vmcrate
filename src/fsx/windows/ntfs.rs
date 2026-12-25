//! Held-directory NTFS storage candidate. Wiring the public Windows state
//! and log seams is gated on a native validation of durability and recovery.

mod open;
mod security;

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Component, Path, Prefix};
use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_OPEN, FILE_OPEN_IF};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    READ_CONTROL,
};

use open::{Kind, OpenRequest};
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
        let volume = open::inspect(parent, Kind::Directory, None)?;
        let account = Account::current()?;
        let descriptor = account.descriptor()?;
        let directory = open::open_relative(
            parent,
            &open::component(name)?,
            OpenRequest {
                access: FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                disposition: FILE_CREATE,
                kind: Kind::Directory,
                descriptor: Some(descriptor.0.cast_const()),
            },
        )?;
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
        open::inspect(&directory, Kind::Directory, Some(volume))?;
        account.validate(&directory)?;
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
        let descriptor = self.account.descriptor()?;
        let mut file = open::open_relative(
            &self.directory,
            &open::component(name)?,
            OpenRequest {
                access: FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
                disposition: FILE_OPEN_IF,
                kind: Kind::File,
                descriptor: Some(descriptor.0.cast_const()),
            },
        )?;
        self.validate_file(&file)
            .map_err(EffectError::Unconfirmed)?;
        let prior = file.metadata().map_err(EffectError::Unconfirmed)?.len();
        let incoming = u64::try_from(bytes.len()).map_err(io::Error::other)?;
        if prior.saturating_add(incoming) > 8 * 1024 * 1024 {
            return Err(EffectError::BeforeEffect(io::Error::other(
                "private NTFS log reached its bound; rotation is not qualified",
            )));
        }
        // The opened handle does not carry FILE_WRITE_DATA, so NTFS only
        // appends. No concurrent writers share this handle's target.
        let written = file.write(bytes).map_err(EffectError::Unconfirmed)?;
        if written != bytes.len() {
            return Err(EffectError::Unconfirmed(io::Error::other(
                "short NTFS append; do not replay",
            )));
        }
        open::flush_directory(&self.directory).map_err(EffectError::Unconfirmed)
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
        let descriptor = self.account.descriptor()?;
        let mut file = open::open_relative(
            &self.directory,
            &staging,
            OpenRequest {
                access: FILE_GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES,
                disposition: FILE_CREATE,
                kind: Kind::File,
                descriptor: Some(descriptor.0.cast_const()),
            },
        )?;
        self.validate_file(&file)
            .map_err(EffectError::Unconfirmed)?;
        file.write_all(bytes).map_err(EffectError::Unconfirmed)?;
        file.sync_all().map_err(EffectError::Unconfirmed)?;
        open::rename_new(&file, &self.directory, &target).map_err(EffectError::Unconfirmed)?;
        open::flush_directory(&self.directory).map_err(EffectError::Unconfirmed)
    }

    fn validate_file(&self, file: &File) -> io::Result<()> {
        open::inspect(file, Kind::File, Some(self.volume))?;
        self.account.validate(file)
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
            .open(root.path())?;
        let name = OsStr::new("protected");
        let protected = ProtectedDirectory::create_under(&anchor, name)?;
        let audit = OsStr::new("audit.log");
        let append = protected.append(audit, b"first\n");
        assert!(
            matches!(append, Ok(()) | Err(EffectError::Unconfirmed(_))),
            "{append:?}"
        );
        assert_eq!(std::fs::read(root.join("protected/audit.log"))?, b"first\n");
        let published = protected.publish_new(
            OsStr::new("intent.tmp"),
            OsStr::new("intent.json"),
            b"immutable",
        );
        assert!(
            matches!(published, Ok(()) | Err(EffectError::Unconfirmed(_))),
            "{published:?}"
        );
        assert_eq!(
            std::fs::read(root.join("protected/intent.json"))?,
            b"immutable"
        );
        let second = protected.publish_new(
            OsStr::new("second.tmp"),
            OsStr::new("intent.json"),
            b"other",
        );
        assert!(second.is_err(), "{second:?}");
        assert_eq!(
            std::fs::read(root.join("protected/intent.json"))?,
            b"immutable"
        );
        Ok(())
    }
}
