//! Standard output of the project commands.
//!
//! Rust ignores `SIGPIPE`, so a closed reader (`vmcrate project status |
//! head -1`) turns a `println!` into a panic. Every project command writes
//! through this module instead, under two rules:
//!
//! * a closed reader is the reader's decision, not a failure: writes become
//!   no-ops and a read-only command simply ends;
//! * a mutating command is never interrupted by it — the effects finish, and
//!   the outcome is then reported on stderr ([`rescue`]) so it is not lost;
//!
//! Any other write failure (a full disk, an I/O error) means the result could
//! not be delivered. That is reported as `uncertain`: the caller must not
//! assume anything about a command whose report it never received.

use std::{
    io::{ErrorKind, Write as _},
    sync::atomic::{AtomicBool, Ordering},
};

use super::exit::{Failure, FailureContext as _};

static READER_CLOSED: AtomicBool = AtomicBool::new(false);

/// Whether the reader went away and further writes are dropped.
fn reader_closed() -> bool {
    READER_CLOSED.load(Ordering::Relaxed)
}

/// Write bytes to stdout. `Ok(())` once the reader is gone; any other write
/// failure is a typed `uncertain` failure.
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn bytes(bytes: &[u8]) -> anyhow::Result<()> {
    if reader_closed() {
        return Ok(());
    }
    let mut stdout = std::io::stdout().lock();
    let result = stdout.write_all(bytes).and_then(|()| stdout.flush());
    drop(stdout);
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::BrokenPipe => {
            READER_CLOSED.store(true, Ordering::Relaxed);
            Ok(())
        }
        Err(error) => {
            Err(error).kind_with(Failure::Uncertain, || "cannot write to stdout".to_owned())
        }
    }
}

/// Write text to stdout (no trailing newline is added).
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn text(text: impl AsRef<str>) -> anyhow::Result<()> {
    bytes(text.as_ref().as_bytes())
}

/// Write one line to stdout.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn line(text: impl AsRef<str>) -> anyhow::Result<()> {
    let mut line = String::with_capacity(text.as_ref().len() + 1);
    line.push_str(text.as_ref());
    line.push('\n');
    bytes(line.as_bytes())
}

/// Report the outcome of a mutating command on stderr, but only once the
/// stdout reader is gone: a closed pipe must never hide what happened.
// CLI console contract: this function writes the pinned stderr protocol line.
#[allow(clippy::print_stderr)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn rescue(text: impl AsRef<str>) {
    if reader_closed() {
        eprintln!("{}", text.as_ref());
    }
}
