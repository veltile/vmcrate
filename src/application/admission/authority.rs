//! An administrator's fixed per-UID enrollment authorizes account-level
//! compute quota only. It isn't a guarantee of physical host capacity.

use super::journal::Attempt;
use super::journal::Compute;
use super::journal::ConfirmedStart;
use super::journal::Request;
#[cfg(unix)]
use super::journal::storage::Genesis;
use super::journal::storage::Journal;
use crate::application::exit;
use crate::application::exit::Failure;
#[cfg(unix)]
use crate::application::exit::FailureContext as _;
#[cfg(any(unix, test))]
use anyhow::Context as _;
use anyhow::Result;
#[cfg(any(unix, test))]
use anyhow::bail;
#[cfg(any(unix, test))]
use serde::Deserialize;

#[cfg(target_os = "linux")]
mod host_client;
#[cfg(unix)]
mod host_profile;
#[cfg(unix)]
mod unix;

#[cfg(any(unix, test))]
const SCHEMA: &str = "veltile.dev/account-compute-authority/v1";

#[cfg(any(unix, test))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Enrollment {
    Installing,
    Enabled,
}

/// The app cannot inventory older binaries or alternate data roots. The
/// administrator must certify a fresh cooperating scope before provisioning.
#[cfg(any(unix, test))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum PriorConsumers {
    CertifiedEmpty,
}

#[cfg(any(unix, test))]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: String,
    uid: u32,
    installation: [u8; 16],
    enrollment: Enrollment,
    prior_consumers: PriorConsumers,
    vcpu: u16,
    memory_mib: u64,
}

#[cfg(any(unix, test))]
impl Policy {
    fn decode(bytes: &[u8], uid: u32) -> Result<Self> {
        let policy: Self = serde_json::from_slice(bytes).context("invalid account enrollment")?;
        if policy.schema != SCHEMA
            || policy.uid == 0
            || policy.uid != uid
            || policy.installation == [0; 16]
            || !(1..=256).contains(&policy.vcpu)
            || !(128..=1_048_576).contains(&policy.memory_mib)
        {
            bail!("account enrollment identity, version or finite quota is invalid");
        }
        Ok(policy)
    }

    #[cfg(unix)]
    const fn genesis(&self) -> Genesis {
        Genesis {
            version: 1,
            install: self.installation,
            limit: Compute::new(self.vcpu, self.memory_mib),
        }
    }
}

/// P1 host service never issues an effect permit. A configured or unknown
/// global namespace cannot silently fall back to the per-UID preview.
#[allow(clippy::redundant_pub_crate)]
#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
pub(crate) fn fence_host_mode() -> Result<()> {
    #[cfg(unix)]
    {
        use host_profile::Presence;
        let presence = host_profile::discover().kind_with(Failure::Denied, || {
            "host authority custody unavailable".into()
        })?;
        if presence == Presence::Configured {
            #[cfg(target_os = "linux")]
            let _ = host_client::query(host_client::Operation::BeginApply);
            return exit::fail(
                Failure::Denied,
                "host authority configured; checked effect permit unavailable",
            );
        }
        host_profile::require_unconfigured().kind_with(Failure::Denied, || {
            "host authority changed or custody unavailable".into()
        })?;
    }
    Ok(())
}

/// Private P1 diagnostics; no default advertised support.
pub(crate) fn host_status() -> Result<i32> {
    #[cfg(target_os = "linux")]
    {
        let result = host_client::query(host_client::Operation::Inspect)
            .kind_with(Failure::Denied, || "host inspection unavailable".into())?;
        crate::application::out::line(serde_json::to_string(&result)?)?;
        Ok(0)
    }
    #[cfg(not(target_os = "linux"))]
    exit::fail(
        Failure::Unsupported,
        "host inspection unavailable on this platform",
    )
}

#[derive(Clone, Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct PlannedStart {
    pub(crate) name: String,
    pub(crate) generation: String,
    pub(crate) attempt: String,
    pub(crate) cpu: u32,
    pub(crate) memory_mib: u32,
}

impl PlannedStart {
    fn request(&self, owner: &str) -> Result<Request> {
        Ok(Request {
            target: self.target(owner),
            compute: Compute::new(u16::try_from(self.cpu)?, self.memory_mib.into()),
        })
    }

    fn target(&self, owner: &str) -> Attempt {
        Attempt {
            owner: owner.to_owned(),
            machine: self.name.clone(),
            generation: self.generation.clone(),
            nonce: self.attempt.clone(),
        }
    }
}

#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct AccountAuthority {
    journal: Journal,
    #[cfg(unix)]
    custody: unix::Custody,
}

impl AccountAuthority {
    /// `None` is the ordinary, unenrolled preview (no quota claim). An
    /// installed but invalid/pending policy or store is a typed refusal.
    #[cfg(unix)]
    pub(crate) fn discover() -> Result<Option<Self>> {
        fence_host_mode()?;
        unix::discover().map_err(|error| {
            if exit::exit_code(&error) == Failure::Invalid.code() {
                exit::error(
                    Failure::Denied,
                    format!("account authority unavailable: {error:#}"),
                )
            } else {
                error
            }
        })
    }

    /// Windows has no enrolled production account profile.
    #[cfg(not(unix))]
    #[allow(clippy::unnecessary_wraps)] // Same result contract as the Unix call site.
    pub(crate) const fn discover() -> Result<Option<Self>> {
        Ok(None)
    }

    pub(crate) fn reserve(&mut self, owner: &str, starts: &[PlannedStart]) -> Result<()> {
        if starts.is_empty() {
            return Ok(());
        }
        #[cfg(unix)]
        self.custody.revalidate(self.journal.held())?;
        let requests = starts
            .iter()
            .map(|start| start.request(owner))
            .collect::<Result<Vec<_>>>()?;
        let sample = pressure();
        self.journal
            .reserve_static(sample, &requests)
            .map_err(|error| {
                exit::error(
                    Failure::Denied,
                    format!("account budget refused: {error:?}"),
                )
            })?;
        #[cfg(unix)]
        self.custody.revalidate(self.journal.held())?;
        Ok(())
    }

    pub(crate) fn check_dispatch(&self, owner: &str, start: &PlannedStart) -> Result<()> {
        #[cfg(unix)]
        self.custody.revalidate(self.journal.held())?;
        self.journal
            .require_reserved(&start.request(owner)?)
            .map_err(|error| {
                exit::error(
                    Failure::Denied,
                    format!("account permit is not active: {error:?}"),
                )
            })?;
        pressure()
            .require_normal(std::time::Instant::now())
            .map_err(|error| {
                exit::error(
                    Failure::Denied,
                    format!("account launch deferred: {error:?}"),
                )
            })
    }

    pub(crate) fn commit(&mut self, owner: &str, exact_ready: &PlannedStart) -> Result<()> {
        #[cfg(unix)]
        self.custody.revalidate(self.journal.held())?;
        self.journal
            .commit(ConfirmedStart(exact_ready.target(owner)))
            .map_err(|error| {
                exit::error(
                    Failure::Uncertain,
                    format!("account budget commit unconfirmed: {error:?}"),
                )
            })?;
        #[cfg(unix)]
        self.custody.revalidate(self.journal.held())?;
        Ok(())
    }
}

#[cfg(unix)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn initialize(confirm: bool) -> Result<i32> {
    if !confirm {
        crate::application::out::line(
            "account quota initialization requires --confirm and an administrator's Installing policy",
        )?;
        return Ok(0);
    }
    fence_host_mode()?;
    unix::initialize().kind_with(Failure::Denied, || "account installation refused".into())?;
    crate::application::out::line(
        "account quota ledger installed; administrator must enable this exact installation before Apply",
    )?;
    Ok(0)
}

#[cfg(not(unix))]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn initialize(_confirm: bool) -> Result<i32> {
    exit::fail(
        Failure::Unsupported,
        "account compute authority is unavailable on this platform",
    )
}

#[cfg(target_os = "macos")]
fn pressure() -> super::journal::StaticPressure {
    use super::journal::Pressure;
    use super::journal::StaticPressure;
    use std::time::Instant;

    let captured = Instant::now();
    let mut level = 0_i32;
    let mut length = size_of::<i32>();
    // SAFETY: the C name is NUL terminated and both writable inputs remain
    // in scope. No new data is passed to this observation-only sysctl.
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.memorystatus_vm_pressure_level".as_ptr(),
            (&raw mut level).cast(),
            &raw mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    let pressure = match (result, length, level) {
        (0, len, 1) if len == size_of::<i32>() => Pressure::Normal,
        (0, len, 2 | 4) if len == size_of::<i32>() => Pressure::Warn,
        _ => Pressure::Unknown,
    };
    StaticPressure { pressure, captured }
}

#[cfg(not(target_os = "macos"))]
fn pressure() -> super::journal::StaticPressure {
    // No qualified classifier for these kernels. PSI and free bytes aren't
    // promoted to a Normal pressure verdict.
    super::journal::StaticPressure {
        pressure: super::journal::Pressure::Unknown,
        captured: std::time::Instant::now(),
    }
}

#[cfg(test)]
mod tests {
    use super::Policy;
    use serde_json::json;

    #[test]
    fn policy_refuses_nonmatching_uid_zero_quota_and_unknown_schema() {
        let policy = json!({
            "schema":super::SCHEMA, "uid":1000, "installation":vec![1; 16],
            "enrollment":"enabled", "vcpu":8, "memory_mib":4096,
            "prior_consumers":"certified_empty"
        });
        let raw = serde_json::to_vec(&policy).unwrap();
        assert!(Policy::decode(&raw, 1000).is_ok());
        assert!(Policy::decode(&raw, 1001).is_err());
        for (name, value) in [
            ("schema", json!("v0")),
            ("vcpu", json!(0)),
            ("uid", json!(0)),
            ("prior_consumers", json!("unknown")),
        ] {
            let mut invalid = policy.clone();
            invalid[name] = value;
            assert!(Policy::decode(&serde_json::to_vec(&invalid).unwrap(), 1000).is_err());
        }
    }
}
