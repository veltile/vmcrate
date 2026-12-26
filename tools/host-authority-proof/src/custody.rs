//! Read-only custody helpers for the enrolled v2 listener.
mod chain;
mod inspection;
mod native;
#[cfg(target_arch = "aarch64")]
mod v3_worker_exec;
#[cfg(target_arch = "aarch64")]
pub(crate) use v3_worker_exec::{
    ManagementCgroup, ManagementSeal, PinnedWorkerImage, VerifiedBrokerProcess, pidfd_identity,
    process_birth, require_root_namespace,
};
#[cfg(target_arch = "aarch64")]
mod v3_enrollment;
#[cfg(target_arch = "aarch64")]
pub(crate) use v3_enrollment::{
    CatalogPaths, EnrollmentCustody, PendingProvision, ProvisionCustody,
};
#[cfg(all(test, target_arch = "aarch64"))]
pub(crate) use v3_worker_exec::{BrokerProcessSeal, WORKER_PATH};

use anyhow::{Result, bail};
use std::fs::File;
use std::io::Read as _;

use chain::same_inode;
pub(crate) use inspection::serve_effect_v2;
#[cfg(target_arch = "aarch64")]
pub(crate) use inspection::{V3Accepted, V3TransportIdentity, serve_effect_v3};

fn read_policy(file: &File) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    file.take(8193).read_to_end(&mut raw)?;
    if raw.is_empty() || raw.len() > 8192 {
        bail!("host policy size invalid");
    }
    Ok(raw)
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn require_no_acl(file: &File, directory: bool) -> anyhow::Result<()> {
    native::acl(file, directory)
}
