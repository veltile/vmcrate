//! Account quota ledger. Directory and installation custody are proved by
//! the adapter before handing the exact file to this module.

pub(super) mod storage;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vz_terminal;

use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io;
use std::time::Duration;
use std::time::Instant;

const MAX_CLAIMS: usize = 1_024;
const MAX_AGE: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Refusal {
    Invalid,
    Capacity,
    UnknownHeadroom,
    #[cfg(any(target_os = "macos", test))]
    Pressure,
    Stale,
    Identity,
    #[cfg(any(unix, test))]
    Busy,
    Corrupt,
    Uncertain,
}

impl From<io::Error> for Refusal {
    fn from(_: io::Error) -> Self {
        Self::Uncertain
    }
}

type Decision<T> = Result<T, Refusal>;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Compute {
    vcpu: u16,
    memory_mib: u64,
}

impl Compute {
    pub(super) const fn new(vcpu: u16, memory_mib: u64) -> Self {
        Self { vcpu, memory_mib }
    }

    const fn available(self, used: Self) -> Option<Self> {
        Some(Self::new(
            match self.vcpu.checked_sub(used.vcpu) {
                Some(value) => value,
                None => return None,
            },
            match self.memory_mib.checked_sub(used.memory_mib) {
                Some(value) => value,
                None => return None,
            },
        ))
    }

    fn add(self, other: Self) -> Decision<Self> {
        Ok(Self::new(
            self.vcpu.checked_add(other.vcpu).ok_or(Refusal::Invalid)?,
            self.memory_mib
                .checked_add(other.memory_mib)
                .ok_or(Refusal::Invalid)?,
        ))
    }

    const fn valid(self) -> bool {
        self.vcpu > 0 && self.memory_mib > 0
    }

    const fn fits(self, maximum: Self) -> bool {
        self.vcpu <= maximum.vcpu && self.memory_mib <= maximum.memory_mib
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Pressure {
    #[cfg(any(target_os = "macos", test))]
    Normal,
    #[cfg(any(target_os = "macos", test))]
    Warn,
    Unknown,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug)]
struct Sample {
    captured: Instant,
    pressure: Pressure,
    /// Conservative live headroom. The broker additionally charges all
    /// commitments, even if the source counted them already. An OS
    /// estimate alone cannot populate this field.
    memory_mib: Option<u64>,
}

#[cfg(test)]
impl Sample {
    fn admit(self, now: Instant, requested: Compute) -> Decision<()> {
        match self.pressure {
            Pressure::Normal => {}
            Pressure::Warn => return Err(Refusal::Pressure),
            Pressure::Unknown => return Err(Refusal::UnknownHeadroom),
        }
        let age = now
            .checked_duration_since(self.captured)
            .ok_or(Refusal::Stale)?;
        if age > MAX_AGE {
            return Err(Refusal::Stale);
        }
        if requested.memory_mib > self.memory_mib.ok_or(Refusal::UnknownHeadroom)? {
            return Err(Refusal::Capacity);
        }
        Ok(())
    }
}

/// Current pressure is only a safety veto. It does not confer RAM bytes
/// and never changes the certified static account quota.
#[derive(Clone, Copy, Debug)]
pub(super) struct StaticPressure {
    pub(super) pressure: Pressure,
    pub(super) captured: Instant,
}

impl StaticPressure {
    pub(super) fn require_normal(self, now: Instant) -> Decision<()> {
        let age = now
            .checked_duration_since(self.captured)
            .ok_or(Refusal::Stale)?;
        if age > MAX_AGE {
            return Err(Refusal::Stale);
        }
        match self.pressure {
            #[cfg(any(target_os = "macos", test))]
            Pressure::Normal => Ok(()),
            #[cfg(any(target_os = "macos", test))]
            Pressure::Warn => Err(Refusal::Pressure),
            Pressure::Unknown => Err(Refusal::UnknownHeadroom),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    pub(super) owner: String,
    pub(super) machine: String,
    pub(super) generation: String,
    pub(super) nonce: String,
}

impl Attempt {
    fn valid(&self) -> bool {
        let id = |s: &str, length| {
            s.len() == length
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && s.bytes().any(|b| b != b'0')
        };
        self.owner
            .strip_prefix('p')
            .is_some_and(|owner| id(owner, 64))
            && crate::security::check_vm_name(&self.machine).is_ok()
            && id(&self.generation, 32)
            && id(&self.nonce, 32)
    }

    fn same_machine(&self, other: &Self) -> bool {
        self.owner == other.owner && self.machine == other.machine
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub(super) target: Attempt,
    pub(super) compute: Compute,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Reserved,
    Running,
    Released,
}

#[derive(Clone, Copy, Debug)]
struct Claim {
    compute: Compute,
    phase: Phase,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Reserve(Vec<Request>),
    Commit(Attempt),
    Release { target: Attempt, receipt: String },
}

/// A Ready observation correlated with the exact reserved attempt. Only the
/// shared Apply path may promote a reservation after guest and disk checks.
#[derive(Debug)]
pub(super) struct ConfirmedStart(pub(super) Attempt);

#[cfg(test)]
#[derive(Debug)]
struct ConfirmedStop {
    target: Attempt,
    receipt: String,
}

#[derive(Debug)]
struct Ledger {
    limit: Compute,
    claims: BTreeMap<Attempt, Claim>,
    terminal_receipts: BTreeSet<String>,
}

impl Ledger {
    #[cfg(any(unix, test))]
    const fn new(limit: Compute) -> Decision<Self> {
        if !limit.valid() {
            return Err(Refusal::Invalid);
        }
        Ok(Self {
            limit,
            claims: BTreeMap::new(),
            terminal_receipts: BTreeSet::new(),
        })
    }

    fn committed(&self) -> Decision<Compute> {
        self.claims
            .values()
            .filter(|claim| claim.phase != Phase::Released)
            .try_fold(Compute::default(), |sum, claim| sum.add(claim.compute))
    }

    fn proposed(&self, requests: &[Request]) -> Decision<Compute> {
        if requests.is_empty() || requests.len() > MAX_CLAIMS - self.claims.len() {
            return Err(Refusal::Invalid);
        }
        let mut batch = Vec::<&Attempt>::new();
        let mut requested = Compute::default();
        for request in requests {
            let target = &request.target;
            if !target.valid() || !request.compute.valid() {
                return Err(Refusal::Invalid);
            }
            if self.claims.contains_key(target)
                || self.claims.iter().any(|(other, claim)| {
                    claim.phase != Phase::Released && target.same_machine(other)
                })
                || batch.iter().any(|other| target.same_machine(other))
            {
                return Err(Refusal::Identity);
            }
            batch.push(target);
            requested = requested.add(request.compute)?;
        }
        let remaining = self
            .limit
            .available(self.committed()?)
            .ok_or(Refusal::Corrupt)?;
        if !requested.fits(remaining) {
            return Err(Refusal::Capacity);
        }
        Ok(requested)
    }

    fn replay(&mut self, event: &Event) -> Decision<()> {
        match event {
            Event::Reserve(requests) => {
                self.proposed(requests)?;
                for request in requests {
                    self.claims.insert(
                        request.target.clone(),
                        Claim {
                            compute: request.compute,
                            phase: Phase::Reserved,
                        },
                    );
                }
            }
            Event::Commit(target) => {
                let claim = self.claims.get_mut(target).ok_or(Refusal::Identity)?;
                if claim.phase != Phase::Reserved {
                    return Err(Refusal::Identity);
                }
                claim.phase = Phase::Running;
            }
            Event::Release { target, receipt } => {
                let claim = self.claims.get_mut(target).ok_or(Refusal::Identity)?;
                if claim.phase == Phase::Released
                    || !valid_receipt(receipt)
                    || !self.terminal_receipts.insert(receipt.clone())
                {
                    return Err(Refusal::Identity);
                }
                claim.phase = Phase::Released;
            }
        }
        Ok(())
    }
}

fn valid_receipt(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        && value.bytes().any(|byte| byte != b'0')
}
