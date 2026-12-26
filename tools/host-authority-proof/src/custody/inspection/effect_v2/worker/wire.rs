//! Private worker envelope, not a public CLI or provider permit.
use crate::ledger::Budget;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub(super) type Digest = [u8; 32];
const SCHEMA: &str = "veltile.dev/private-worker-observation/v1";
pub(super) const FILES: usize = 7;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Intent {
    Create,
    Resume,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Predecessor {
    pub attempt: String,
    pub terminal_v3_sha256: Digest,
    pub launch_commit_sha256: Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub uid: u32,
    pub owner: String,
    pub scope_key: String,
    pub machine: String,
    pub generation: String,
    pub disk: String,
    pub attempt: String,
    pub intent: Intent,
    pub budget: Budget,
    pub spec_sha256: Digest,
    pub manifest_sha256: Digest,
    pub image_sha256: Digest,
    pub predecessor: Option<Predecessor>,
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value.bytes().any(|b| b != b'0')
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn machine_name(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    !value.is_empty()
        && value.len() <= 40
        && value
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && ![
            "locks",
            "images",
            "receipts",
            "reservations",
            "terminals",
            "vz-stop",
            "firecracker",
            "vmicro.log",
            "logs",
        ]
        .contains(&lower.as_str())
        && !lower.starts_with("workspace-")
}

fn boot(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
        && value.bytes().any(|b| b != b'0' && b != b'-')
}

fn nonzero(digests: &[Digest]) -> bool {
    digests.iter().all(|v| *v != [0; 32])
}

pub(super) fn canonical(value: &impl Serialize) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&serde_json::to_value(value)?)?)
}

impl Target {
    fn validate(&self) -> Result<()> {
        if self.uid == 0
            || !self.owner.strip_prefix('p').is_some_and(|v| hex(v, 64))
            || !hex(&self.scope_key, 64)
            || !machine_name(&self.machine)
            || !hex(&self.generation, 32)
            || !hex(&self.disk, 32)
            || !hex(&self.attempt, 32)
            || !self.budget.valid()
            || !nonzero(&[self.spec_sha256, self.manifest_sha256, self.image_sha256])
        {
            bail!("invalid worker target");
        }
        match (&self.intent, &self.predecessor) {
            (Intent::Create, None) if self.attempt == self.disk => {}
            (Intent::Resume, Some(previous))
                if hex(&previous.attempt, 32)
                    && previous.attempt != self.attempt
                    && self.disk != self.attempt
                    && nonzero(&[previous.terminal_v3_sha256, previous.launch_commit_sha256]) => {}
            _ => bail!("invalid exact worker predecessor"),
        }
        Ok(())
    }

    pub(super) fn digest(&self) -> Result<Digest> {
        Ok(Sha256::digest(canonical(self)?).into())
    }
}

/// Exact descriptor incarnation from the independently held broker inventory.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileSeal {
    pub device: u64,
    pub inode: u64,
    pub mount: u64,
    pub birth_seconds: i64,
    pub birth_nanos: u32,
}
impl FileSeal {
    fn valid(self) -> bool {
        self.device != 0
            && self.inode != 0
            && self.mount != 0
            && self.birth_seconds > 0
            && self.birth_nanos < 1_000_000_000
    }
}

/// Only one private observation stage is supported. It cannot be interpreted
/// as an effect, and the future effect protocol must not reuse this schema.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Envelope {
    pub schema: String,
    pub stage: String,
    pub installation: [u8; 16],
    pub boot_id: String,
    pub broker_incarnation: Digest,
    pub session_nonce: Digest,
    pub dispatch_id: Digest,
    pub event_sha256: Digest,
    pub ledger_tip_sha256: Digest,
    pub target_sha256: Digest,
    pub seals: [FileSeal; FILES],
    pub manifest_sha256: Digest,
    pub journal_sha256: Digest,
    pub anchor_sha256: Digest,
    pub deadline_ms: u64,
    pub target: Target,
}

impl Envelope {
    pub(super) fn parse(bytes: &[u8], now: u64) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > 64 * 1024 {
            bail!("private worker frame exceeds limit");
        }
        let value: Self = serde_json::from_slice(bytes)?;
        if canonical(&value)? != bytes
            || value.schema != SCHEMA
            || value.stage != "observe_dispatch"
            || !boot(&value.boot_id)
            || value.installation == [0; 16]
            || value.deadline_ms <= now
            || value.deadline_ms - now > 20_000
            || !nonzero(&[
                value.broker_incarnation,
                value.session_nonce,
                value.dispatch_id,
                value.event_sha256,
                value.ledger_tip_sha256,
                value.target_sha256,
                value.manifest_sha256,
                value.journal_sha256,
                value.anchor_sha256,
            ])
            || value.target.digest()? != value.target_sha256
            || value.target.manifest_sha256 != value.manifest_sha256
            || value.seals.iter().any(|s| !s.valid())
        {
            bail!("noncanonical or invalid worker binding");
        }
        for (i, seal) in value.seals.iter().enumerate() {
            if value.seals[..i]
                .iter()
                .any(|prior| (prior.device, prior.inode) == (seal.device, seal.inode))
            {
                bail!("worker descriptor roles alias");
            }
        }
        value.target.validate()?;
        Ok(value)
    }
}

/// Expected digest MUST be derived from independently verified native v3
/// committed event + enrolled installation. A request may not construct it.
/// No live constructor exists in this slice.
#[derive(Debug)]
pub(super) struct Expected {
    envelope_sha256: Digest,
}

impl Expected {
    pub(super) fn require(&self, bytes: &[u8]) -> Result<()> {
        let observed: Digest = Sha256::digest(bytes).into();
        if observed != self.envelope_sha256 {
            bail!("independent durable dispatch differs");
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn fixture() -> Envelope {
    let target = Target {
        uid: 1001,
        owner: format!("p{}", "1".repeat(64)),
        scope_key: "2".repeat(64),
        machine: "linux.test".into(),
        generation: "3".repeat(32),
        disk: "4".repeat(32),
        attempt: "4".repeat(32),
        intent: Intent::Create,
        budget: Budget {
            vcpu: 1,
            memory_mib: 512,
            disk_bytes: 4096,
        },
        spec_sha256: [5; 32],
        manifest_sha256: [6; 32],
        image_sha256: [7; 32],
        predecessor: None,
    };
    Envelope {
        schema: SCHEMA.into(),
        stage: "observe_dispatch".into(),
        installation: [1; 16],
        boot_id: "12345678-1234-1234-1234-123456789abc".into(),
        broker_incarnation: [8; 32],
        session_nonce: [9; 32],
        dispatch_id: [10; 32],
        event_sha256: [11; 32],
        ledger_tip_sha256: [12; 32],
        target_sha256: target.digest().unwrap(),
        seals: std::array::from_fn(|i| FileSeal {
            device: 1,
            inode: i as u64 + 2,
            mount: 3,
            birth_seconds: 10,
            birth_nanos: 0,
        }),
        manifest_sha256: [6; 32],
        journal_sha256: [13; 32],
        anchor_sha256: [14; 32],
        deadline_ms: 1000,
        target,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_worker_binding_and_independent_pin() -> Result<()> {
        let input = fixture();
        let raw = canonical(&input)?;
        assert_eq!(Envelope::parse(&raw, 1)?, input);
        let expected = Expected {
            envelope_sha256: Sha256::digest(&raw).into(),
        };
        expected.require(&raw)?;
        let mut tampered = input.clone();
        tampered.event_sha256 = [42; 32];
        let changed = canonical(&tampered)?;
        assert!(expected.require(&changed).is_err());
        assert!(Envelope::parse(&raw, 1000).is_err());
        tampered = input.clone();
        tampered.stage = "dispatch".into();
        assert!(Envelope::parse(&canonical(&tampered)?, 1).is_err());
        let mut extra = raw;
        extra.push(b'\n');
        assert!(Envelope::parse(&extra, 1).is_err());
        Ok(())
    }

    #[test]
    fn refuses_target_substitution_paths_resume_and_duplicate_descriptors() -> Result<()> {
        let original = fixture();
        for key in ["target", "scope", "resume", "alias", "empty"] {
            let mut value = original.clone();
            match key {
                "target" => value.target.uid = 1002,
                "scope" => {
                    value.target.scope_key = "../x".into();
                    value.target_sha256 = value.target.digest()?;
                }
                "resume" => {
                    value.target.intent = Intent::Resume;
                    value.target_sha256 = value.target.digest()?;
                }
                "alias" => value.seals[1] = value.seals[0],
                "empty" => value.dispatch_id = [0; 32],
                _ => unreachable!(),
            }
            assert!(Envelope::parse(&canonical(&value)?, 1).is_err(), "{key}");
        }
        Ok(())
    }
}
