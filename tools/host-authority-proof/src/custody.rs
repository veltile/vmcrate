//! Read-only custody helpers for the enrolled v2 listener.
mod chain;
mod inspection;
mod native;

use anyhow::{Result, bail};
use std::fs::File;
use std::io::Read as _;

use chain::same_inode;
#[cfg(feature = "root-hold-qualification")]
pub(crate) use inspection::fixture_initialize;
pub(crate) use inspection::serve_effect_v2;

fn read_policy(file: &File) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    file.take(8193).read_to_end(&mut raw)?;
    if raw.is_empty() || raw.len() > 8192 {
        bail!("host policy size invalid");
    }
    Ok(raw)
}
