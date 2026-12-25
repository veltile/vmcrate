//! Commitments emitted only after future provider-specific held validation.
//! The model checks exact shape and cross-record links; it does not prove
//! the real files, helper death, guest ACK or deletion itself.

use super::Digest;
use super::Provider;
use super::nonzero;
use crate::Decision;
use crate::Refusal;
use serde::Deserialize;
use serde::Serialize;
use sha2::Digest as _;
use sha2::Sha256;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum TerminalProof {
    MacVz {
        stop_receipt: Digest,
        terminal: Digest,
        stop_intent: Digest,
        flush_witness: Digest,
    },
    LinuxFirecracker {
        terminal: Digest,
        child_wait: Digest,
        stop_intent: Digest,
        guest_ack: Digest,
        launch_commit: Digest,
    },
}

impl TerminalProof {
    pub(crate) fn verify_kind(&self, provider: Provider) -> Decision<()> {
        let valid = match self {
            Self::MacVz {
                stop_receipt,
                terminal,
                stop_intent,
                flush_witness,
            } => {
                provider == Provider::MacVz
                    && [stop_receipt, terminal, stop_intent, flush_witness]
                        .into_iter()
                        .all(|hash| nonzero(*hash))
            }
            Self::LinuxFirecracker {
                terminal,
                child_wait,
                stop_intent,
                guest_ack,
                launch_commit,
            } => {
                provider == Provider::LinuxFirecracker
                    && [terminal, child_wait, stop_intent, guest_ack, launch_commit]
                        .into_iter()
                        .all(|hash| nonzero(*hash))
            }
        };
        valid.then_some(()).ok_or(Refusal::Identity)
    }

    pub(crate) fn digest(&self) -> Decision<Digest> {
        commitment(b"veltile-host-generation-terminal-v1\0", self)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum PurgeProof {
    MacVz {
        prepared: Digest,
        completed: Digest,
        terminal_chain: TerminalProof,
    },
    LinuxFirecracker {
        plan: Digest,
        ledger_tip: Digest,
        completion: Digest,
        terminal_chain: TerminalProof,
    },
}

impl PurgeProof {
    pub(crate) fn verify(&self, provider: Provider, exact: &TerminalProof) -> Decision<()> {
        exact.verify_kind(provider)?;
        let valid = match self {
            Self::MacVz {
                prepared,
                completed,
                terminal_chain,
            } => {
                provider == Provider::MacVz
                    && terminal_chain == exact
                    && nonzero(*prepared)
                    && nonzero(*completed)
            }
            Self::LinuxFirecracker {
                plan,
                ledger_tip,
                completion,
                terminal_chain,
            } => {
                provider == Provider::LinuxFirecracker
                    && terminal_chain == exact
                    && [plan, ledger_tip, completion]
                        .into_iter()
                        .all(|hash| nonzero(*hash))
            }
        };
        valid.then_some(()).ok_or(Refusal::Identity)
    }

    pub(crate) fn digest(&self) -> Decision<Digest> {
        commitment(b"veltile-host-generation-purge-v1\0", self)
    }
}

fn commitment<T: Serialize>(domain: &[u8], value: &T) -> Decision<Digest> {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(serde_json::to_vec(value).map_err(|_| Refusal::Invalid)?);
    Ok(hash.finalize().into())
}
