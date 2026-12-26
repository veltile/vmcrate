//! Distinct host-wide wire schema and immutable generation binding.
use super::Budget;
use super::Digest;
use super::PurgeProof;
use super::TerminalProof;
use super::nonzero;
use super::valid_id;
use serde::Deserialize;
use serde::Serialize;

pub const SCHEMA: &str = "veltile.dev/host-generation-lease/v1";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    MacVz,
    LinuxFirecracker,
}

/// The administrator's new installation, never inferred from an empty store.
/// This is not a physical host-pool allocation or a same-UID security boundary.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    pub schema: String,
    pub installation: [u8; 16],
    pub authorized_uids: Vec<u32>,
    pub certified_fresh: bool,
    pub enabled: bool,
    pub coordinator_sha256: Digest,
    pub engine_sha256: Digest,
    pub provider: Provider,
    pub limit: Budget,
}

impl Genesis {
    pub(crate) fn valid(&self) -> bool {
        self.schema == SCHEMA
            && self.installation != [0; 16]
            && self.certified_fresh
            && self.enabled
            && !self.authorized_uids.is_empty()
            && self.authorized_uids.len() <= 128
            && self.authorized_uids.iter().all(|uid| *uid > 0)
            && self.authorized_uids.windows(2).all(|w| w[0] < w[1])
            && nonzero(self.coordinator_sha256)
            && nonzero(self.engine_sha256)
            && self.limit.valid()
            && self.limit.vcpu <= 4096
            && self.limit.memory_mib <= 16_777_216
            && self.limit.disk_bytes <= 1_u64 << 50
    }
}

/// Hashes/identities supplied by a future native held-descriptor adapter.
/// In these fixtures they are just model values, not qualified OS evidence.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeSeal {
    pub installation: [u8; 16],
    pub uid: u32,
    pub coordinator_sha256: Digest,
    pub engine_sha256: Digest,
    pub provider: Provider,
    pub canonical_state_path_sha256: Digest,
    pub state_device: u64,
    pub state_inode: u64,
    pub state_mount_id: u64,
    pub state_birth_identity: Digest,
}

impl ScopeSeal {
    fn matches(&self, genesis: &Genesis) -> bool {
        self.installation == genesis.installation
            && genesis.authorized_uids.binary_search(&self.uid).is_ok()
            && self.coordinator_sha256 == genesis.coordinator_sha256
            && self.engine_sha256 == genesis.engine_sha256
            && self.provider == genesis.provider
            && nonzero(self.canonical_state_path_sha256)
            && self.state_device > 0
            && self.state_inode > 0
            && self.state_mount_id > 0
            && nonzero(self.state_birth_identity)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseKey {
    pub uid: u32,
    pub owner: String,
    pub machine: String,
    pub generation: String,
}

impl LeaseKey {
    pub(crate) fn same_machine(&self, other: &Self) -> bool {
        self.uid == other.uid && self.owner == other.owner && self.machine == other.machine
    }
}

/// All immutable facts must match a durable generation lease. An attempt
/// never acquires a second lease just because its state path has changed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub key: LeaseKey,
    pub scope: ScopeSeal,
    pub disk_id: String,
    pub manifest_sha256: Digest,
    pub image_sha256: Digest,
    pub compute: Budget,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub binding: Binding,
    pub attempt: String,
}

impl Target {
    pub(crate) fn valid(&self, genesis: &Genesis) -> bool {
        self.binding.key.uid == self.binding.scope.uid
            && self.binding.key.owner.len() == 65
            && self.binding.key.owner.starts_with('p')
            && self.binding.key.owner.as_bytes()[1..]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            && !self.binding.key.machine.is_empty()
            && self.binding.key.machine.len() <= 40
            && self
                .binding
                .key
                .machine
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && valid_id(&self.binding.key.generation)
            && valid_id(&self.attempt)
            && self.binding.scope.matches(genesis)
            && valid_id(&self.binding.disk_id)
            && nonzero(self.binding.manifest_sha256)
            && nonzero(self.binding.image_sha256)
            && self.binding.compute.valid()
    }
}

/// A proof digest is a commitment to bytes verified by an adapter under
/// held custody, not proof by itself. Future production callers must not
/// deserialize arbitrary events as authorization to mutate the ledger.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetiredAttempt {
    pub attempt: String,
    pub(crate) terminal_chain_sha256: Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Event {
    Reserve(Vec<Target>),
    Dispatch(Target),
    Commit {
        target: Target,
        start_sha256: Digest,
    },
    Stop {
        target: Target,
        proof: TerminalProof,
    },
    Resume {
        previous: Target,
        previous_terminal_sha256: Digest,
        next_attempt: String,
    },
    Cancel {
        target: Target,
        never_dispatched_sha256: Digest,
    },
    Purge {
        target: Target,
        retired: Vec<RetiredAttempt>,
        proof: PurgeProof,
    },
}
