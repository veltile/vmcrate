//! Read-only adapter for the current managed Firecracker stop receipt.
//!
//! The provider is the writer. vmcrate compares the current scoped receipt
//! to the project's own identity before resuming or authorizing deletion.
//! Process-only and flat legacy receipts may remain as history.

use super::ProjectStopBinding;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const MAX_EVIDENCE: u64 = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumePointer {
    attempt_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum StopMode {
    GuestShutdownAcceptedAndTerminalObserved,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopReceipt {
    schema: u8,
    name: String,
    owner_run_id: String,
    generation: String,
    attempt_id: String,
    disk_id: String,
    flush: String,
    stopped_unix: u64,
    firecracker_stop_mode: StopMode,
}

pub(super) fn identifier(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn verify(root: &Path, binding: &ProjectStopBinding<'_>) -> Result<()> {
    super::validate_instance_name(binding.name)?;
    if !identifier(binding.attempt)
        || !identifier(binding.generation)
        || !identifier(binding.disk)
        || binding.owner.is_empty()
    {
        bail!("invalid project stop binding");
    }
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root)
        .context("cannot hold the vmicro state directory")?;
    check_private(&root, true)?;
    let receipts = open_relative(&root, "receipts", true)?;
    let for_machine = open_relative(&receipts, binding.name, true)?;
    let resume = read_evidence(&for_machine, "resume.json")?;
    let current: ResumePointer =
        serde_json::from_slice(&resume).context("invalid current resume receipt pointer")?;
    if current.attempt_id != binding.attempt {
        bail!("current resume receipt points to a different attempt");
    }
    let filename = format!("{}.json", binding.attempt);
    let receipt: StopReceipt = serde_json::from_slice(&read_evidence(&for_machine, &filename)?)
        .context("not a typed guest shutdown receipt")?;
    match receipt.firecracker_stop_mode {
        StopMode::GuestShutdownAcceptedAndTerminalObserved => {}
    }
    if receipt.schema != 1
        || receipt.stopped_unix == 0
        || receipt.flush != "confirmed"
        || receipt.name != binding.name
        || receipt.owner_run_id != binding.owner
        || receipt.generation != binding.generation
        || receipt.attempt_id != binding.attempt
        || receipt.disk_id != binding.disk
    {
        bail!("guest shutdown receipt does not match the exact project stop binding");
    }
    // Detect pointer replacement during the read. The project lock orders
    // this check against other vmcrate actions; vmicro still owns its own
    // final admission check under its lifecycle lock.
    if read_evidence(&for_machine, "resume.json")? != resume {
        bail!("resume receipt pointer changed during verification");
    }
    Ok(())
}

fn read_evidence(parent: &File, leaf: &str) -> Result<Vec<u8>> {
    let file = open_relative(parent, leaf, false)?;
    let mut bytes = Vec::new();
    file.take(MAX_EVIDENCE + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_EVIDENCE {
        bail!("invalid lifecycle evidence size");
    }
    Ok(bytes)
}

fn open_relative(parent: &File, leaf: &str, directory: bool) -> Result<File> {
    let leaf = CString::new(leaf)?;
    let flags = libc::O_RDONLY
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_CLOEXEC
        | if directory { libc::O_DIRECTORY } else { 0 };
    // SAFETY: the descriptor and NUL-terminated name remain live for openat.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), leaf.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("cannot open private lifecycle evidence {:?}", leaf));
    }
    // SAFETY: successful openat transferred a fresh owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    check_private(&file, directory)?;
    Ok(file)
}

fn check_private(file: &File, directory: bool) -> Result<()> {
    let metadata = file.metadata()?;
    // SAFETY: geteuid has no memory or ownership preconditions.
    let effective_owner = unsafe { libc::geteuid() };
    if (directory && !metadata.is_dir())
        || (!directory && (!metadata.is_file() || metadata.nlink() != 1))
        || metadata.uid() != effective_owner
        || metadata.mode() & 0o022 != 0
    {
        bail!("lifecycle evidence does not have the required type and owner");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::os::unix::fs::symlink;

    const BINDING: ProjectStopBinding<'static> = ProjectStopBinding {
        name: "worker",
        owner: "project",
        generation: "11111111111111111111111111111111",
        attempt: "22222222222222222222222222222222",
        disk: "33333333333333333333333333333333",
    };

    fn positive() -> serde_json::Value {
        json!({
            "schema":1, "name":BINDING.name, "owner_run_id":BINDING.owner,
            "generation":BINDING.generation, "attempt_id":BINDING.attempt,
            "disk_id":BINDING.disk, "flush":"confirmed", "stopped_unix":1,
            "firecracker_stop_mode":"guest_shutdown_accepted_and_terminal_observed"
        })
    }

    fn evidence() -> (crate::testutil::TempDir, std::path::PathBuf) {
        let root = crate::testutil::TempDir::new(&std::env::temp_dir(), "linux-stop-proof");
        let machine = root.join("receipts/worker");
        fs::create_dir_all(&machine).unwrap();
        fs::write(
            machine.join("resume.json"),
            json!({"attempt_id": BINDING.attempt}).to_string(),
        )
        .unwrap();
        let receipt_path = machine.join(format!("{}.json", BINDING.attempt));
        fs::write(&receipt_path, positive().to_string()).unwrap();
        (root, receipt_path)
    }

    #[test]
    fn exact_current_typed_receipt_needed() {
        let (root, receipt) = evidence();
        assert!(verify(root.path(), &BINDING).is_ok());
        for (key, value) in [
            ("schema", json!(0)),
            ("name", json!("other")),
            ("owner_run_id", json!("foreign")),
            ("generation", json!(BINDING.disk)),
            ("attempt_id", json!(BINDING.disk)),
            ("disk_id", json!(BINDING.generation)),
            ("stopped_unix", json!(0)),
            ("flush", json!("skipped")),
            (
                "firecracker_stop_mode",
                json!("requested_sigterm_and_terminal_observed"),
            ),
            ("firecracker_stop_mode", serde_json::Value::Null),
            ("extra", json!(1)),
        ] {
            let mut data = positive();
            data[key] = value;
            fs::write(&receipt, data.to_string()).unwrap();
            assert!(verify(root.path(), &BINDING).is_err(), "{key}");
        }
        fs::write(&receipt, positive().to_string()).unwrap();
        fs::write(
            root.join("receipts/worker/resume.json"),
            json!({"attempt_id":BINDING.generation}).to_string(),
        )
        .unwrap();
        assert!(verify(root.path(), &BINDING).is_err());
    }

    #[test]
    fn evidence_is_never_read_through_links_or_legacy_fallback() {
        let (root, receipt) = evidence();
        let flat = root.join("receipts/worker.json");
        fs::rename(&receipt, &flat).unwrap();
        assert!(verify(root.path(), &BINDING).is_err());
        symlink(&flat, &receipt).unwrap();
        assert!(verify(root.path(), &BINDING).is_err());
        fs::remove_file(&receipt).unwrap();
        fs::hard_link(&flat, &receipt).unwrap();
        assert!(verify(root.path(), &BINDING).is_err());
        let machine = root.join("receipts/worker");
        let off_tree = root.join("old");
        fs::rename(&machine, &off_tree).unwrap();
        symlink(&off_tree, &machine).unwrap();
        assert!(verify(root.path(), &BINDING).is_err());
    }
}
