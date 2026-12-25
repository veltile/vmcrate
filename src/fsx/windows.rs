//! Fail-closed Windows implementation of the [`crate::fsx`] filesystem seam.
//!
//! vmcrate state files carry POSIX guarantees the tool refuses to lose:
//! `0o600` secrets, `O_NOFOLLOW` temp files, atomic rename plus directory
//! fsync so a successful write survives power loss. Until held-directory
//! NTFS opens, ownership and DACL validation, and durable relative publication
//! are jointly available and qualified, no state operation may fall back
//! to a pathname-based write or replace.
//!
//! Compiled on non-Unix targets and for test builds everywhere, so the
//! fail-closed contract is unit-testable on Unix hosts too.

// Dedicated held-handle port, not yet used by the pathname-based facade.
#[cfg(windows)]
#[allow(dead_code)]
pub(crate) mod ntfs;

use std::fs;
use std::io;
use std::path::Path;

const UNSUPPORTED: &str = "atomic state-file writes (POSIX permissions + fsync durability) are not supported on Windows hosts yet";

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, UNSUPPORTED)
}

/// Fail closed: no ACL-aware directory creation yet.
// The same strict-lint ping-pong as the `fsx` seam records it: the parent chain
// is not exported, so neither `pub` nor private compiles clean; allowed per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn create_dir_all(_dir: &Path, _mode: u32) -> io::Result<()> {
    Err(unsupported())
}

/// Fail closed: no `O_NOFOLLOW`-equivalent temp-file creation yet.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn create_new_file(_path: &Path, _mode: u32) -> io::Result<fs::File> {
    Err(unsupported())
}

/// Fail closed: no atomic replace bound to a verified NTFS parent handle.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn rename_over(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// Fail closed: directory fsync has no portable Windows equivalent here yet.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn sync_dir(_dir: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// Fail closed: symlink creation is out of scope on Windows hosts.
// Mirror of the Unix seam (same surface on both sides); no platform-neutral
// caller yet, so silence dead_code on targets where tests don't compile.
#[allow(dead_code)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn symlink(_original: &Path, _link: &Path) -> io::Result<()> {
    Err(unsupported())
}

/// Fail closed: POSIX mode bits do not exist on NTFS; report, don't fake.
// Mirror of the Unix seam (same surface on both sides); no platform-neutral
// caller yet, so silence dead_code on targets where tests don't compile.
#[allow(dead_code)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn file_mode(_path: &Path) -> io::Result<u32> {
    Err(unsupported())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs on every host the crate is tested on: on Unix because the module
    /// compiles under `cfg(test)`, on Windows because it is the real seam.
    #[test]
    fn every_seam_operation_fails_closed_with_unsupported() {
        let probe = std::env::temp_dir();
        let results = [
            create_dir_all(&probe, 0o700),
            create_new_file(&probe.join("vmcrate-seam-probe"), 0o600).map(|_| ()),
            rename_over(&probe.join("a"), &probe.join("b")),
            sync_dir(&probe),
            symlink(&probe.join("a"), &probe.join("b")),
            file_mode(&probe).map(|_| ()),
        ];
        for result in results {
            let error = result.unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::Unsupported,
                "seam must fail closed, got: {error}"
            );
            assert!(
                error
                    .to_string()
                    .contains("not supported on Windows hosts yet"),
                "error must name the gap: {error}"
            );
        }
    }

    #[test]
    fn refused_storage_calls_never_create_replace_or_truncate_state() -> io::Result<()> {
        let root = crate::testutil::TempDir::new(&std::env::temp_dir(), "ntfs-state-closed");
        let previous = root.join("committed");
        let staging = root.join("staging");
        let missing = root.join("absent");
        fs::write(&previous, b"committed receipt")?;
        fs::write(&staging, b"staging receipt")?;
        assert_eq!(
            create_dir_all(&missing, 0o700).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            create_new_file(&missing, 0o600).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            create_new_file(&previous, 0o600).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            rename_over(&staging, &previous).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            sync_dir(root.as_ref()).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert!(!missing.try_exists()?);
        assert_eq!(fs::read(&previous)?, b"committed receipt");
        assert_eq!(fs::read(&staging)?, b"staging receipt");
        Ok(())
    }
}
