//! Diagnostic only. A static pinned app keeps the genuine OpenSession stream.
use super::host_session::{HeldOpen, Proposal, canonical};
use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read as _, Write as _},
    process::{Command, Stdio},
};

const ENGINE: &str = "/usr/libexec/veltile-root-hold-proof/vmicro";
const HOLD: &[u8] = b"verified-physical-headroom-hold\n";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Valid,
    Replay,
    Alias,
    Writable,
    WrongParent,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    proposal: Proposal,
    spawn: Vec<u8>,
    mode: Mode,
}

#[derive(Serialize)]
struct Child<'a> {
    proposal: &'a Proposal,
    spawn: &'a [u8],
    opened: &'a [u8],
    mode: &'a Mode,
}

fn child(fixture: &Fixture, held: &HeldOpen) -> Result<bool> {
    held.verify()?;
    let data = canonical(&Child {
        proposal: &fixture.proposal,
        spawn: &fixture.spawn,
        opened: held.original_reply(),
        mode: &fixture.mode,
    })?;
    let mut engine = Command::new(ENGINE)
        .arg("__qualify-root-hold")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    engine
        .stdin
        .take()
        .context("missing child stdin")?
        .write_all(&data)?;
    // This is an exact pinned diagnostic binary; its stdout is a single
    // fixed marker on verified HOLD and the runner owns an outer deadline.
    let result = engine.wait_with_output()?;
    held.verify()?;
    if result.status.success() && result.stdout == HOLD {
        return Ok(true);
    }
    if !result.status.success() && result.stdout.is_empty() {
        return Ok(false);
    }
    bail!("engine diagnostic output contradicted its terminal status")
}

pub(crate) fn run() -> Result<()> {
    let mut raw = Vec::new();
    std::io::stdin()
        .take(256 * 1024 + 1)
        .read_to_end(&mut raw)?;
    if raw.is_empty() || raw.len() > 256 * 1024 {
        bail!("invalid diagnostic fixture extent");
    }
    let fixture: Fixture = serde_json::from_slice(&raw)?;
    let held = HeldOpen::open(fixture.proposal.clone())?;
    match fixture.mode {
        Mode::Valid => {
            if !child(&fixture, &held)? {
                bail!("valid exchange refused");
            }
        }
        Mode::Replay => {
            if !child(&fixture, &held)? || child(&fixture, &held)? {
                bail!("replay did not preserve one-use session");
            }
        }
        Mode::Alias | Mode::Writable | Mode::WrongParent => {
            if child(&fixture, &held)? {
                bail!("negative fixture unexpectedly accepted");
            }
        }
    }
    held.verify()?;
    std::io::stdout().write_all(b"root-hold-scenario-qualified\n")?;
    Ok(())
}
