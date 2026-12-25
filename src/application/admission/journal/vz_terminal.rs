//! Exact VZ terminal receipt normalization. The platform source must
//! separately prove custody and supply both raw files and the independent
//! kernel observation of the specific helper identity.

use super::Attempt;
use super::ConfirmedStop;
use super::Decision;
use super::Refusal;
use serde::Deserialize;
use sha2::Digest as _;
use sha2::Sha256;

const MAX_WITNESS_BYTES: usize = 16 * 1024;

#[derive(Debug)]
struct Helper {
    pid: u32,
    proc_start: u64,
}

impl Helper {
    const fn equals(&self, other: &Self) -> bool {
        self.pid > 1
            && self.proc_start > 0
            && self.pid == other.pid
            && self.proc_start == other.proc_start
    }
}

#[derive(Debug)]
struct StopTarget<'a> {
    attempt: &'a Attempt,
    disk_id: &'a str,
    spawn_claim_id: &'a str,
    helper: Helper,
}

#[derive(Debug)]
enum KernelDeath {
    /// Verified for the held original helper, not for a freshly resolved
    /// numeric PID and not inferred from an absent path.
    Confirmed(Helper),
    Unknown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt<'a> {
    schema: u8,
    name: &'a str,
    owner_run_id: &'a str,
    generation: &'a str,
    attempt_id: &'a str,
    disk_id: &'a str,
    stopped_unix: u64,
    flush: &'a str,
    #[serde(borrow)]
    vz_retirement_proof: Retirement<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retirement<'a> {
    schema: u8,
    spawn_claim_id: &'a str,
    terminal_sha256: &'a str,
    helper_pid: u32,
    helper_proc_start: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Terminal<'a> {
    schema: u8,
    name: &'a str,
    generation: &'a str,
    attempt_id: &'a str,
    monotonic_ns: u64,
    stop_reason: &'a str,
    spawn_claim_id: &'a str,
    flush_outcome: &'a str,
    provider_state: &'a str,
}

fn prove_stop(
    target: &StopTarget<'_>,
    death: &KernelDeath,
    receipt_bytes: &[u8],
    terminal_bytes: &[u8],
) -> Decision<ConfirmedStop> {
    if !matches!(death, KernelDeath::Confirmed(identity) if identity.equals(&target.helper)) {
        return Err(Refusal::Uncertain);
    }
    if !target.attempt.valid()
        || !valid_id(target.disk_id)
        || !valid_id(target.spawn_claim_id)
        || receipt_bytes.len() > MAX_WITNESS_BYTES
        || terminal_bytes.len() > MAX_WITNESS_BYTES
    {
        return Err(Refusal::Invalid);
    }
    let receipt: Receipt<'_> =
        serde_json::from_slice(receipt_bytes).map_err(|_| Refusal::Corrupt)?;
    let terminal: Terminal<'_> =
        serde_json::from_slice(terminal_bytes).map_err(|_| Refusal::Corrupt)?;
    if !receipt.matches(target, terminal_bytes) || !terminal.matches(target) {
        return Err(Refusal::Identity);
    }
    Ok(ConfirmedStop {
        target: target.attempt.clone(),
        receipt: format!("{:x}", Sha256::digest(receipt_bytes)),
    })
}

fn valid_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && value.bytes().any(|b| b != b'0')
}

impl Receipt<'_> {
    fn matches(&self, target: &StopTarget<'_>, terminal: &[u8]) -> bool {
        self.schema == 1
            && self.name == target.attempt.machine
            && self.owner_run_id == target.attempt.owner
            && self.generation == target.attempt.generation
            && self.attempt_id == target.attempt.nonce
            && self.disk_id == target.disk_id
            && self.stopped_unix > 0
            && self.flush == "confirmed"
            && self.vz_retirement_proof.matches(target, terminal)
    }
}

impl Retirement<'_> {
    fn matches(&self, target: &StopTarget<'_>, terminal: &[u8]) -> bool {
        self.schema == 1
            && self.spawn_claim_id == target.spawn_claim_id
            && target.helper.equals(&Helper {
                pid: self.helper_pid,
                proc_start: self.helper_proc_start,
            })
            && self.terminal_sha256 == format!("{:x}", Sha256::digest(terminal))
    }
}

impl Terminal<'_> {
    fn matches(&self, target: &StopTarget<'_>) -> bool {
        self.schema == 1
            && self.name == target.attempt.machine
            && self.generation == target.attempt.generation
            && self.attempt_id == target.attempt.nonce
            && self.monotonic_ns > 0
            && self.stop_reason == "requested"
            && self.spawn_claim_id == target.spawn_claim_id
            && matches!(self.flush_outcome, "unknown" | "skipped" | "confirmed")
            && self.provider_state == "stopped"
    }
}

mod tests {
    use super::Attempt;
    use super::Helper;
    use super::KernelDeath;
    use super::Refusal;
    use super::StopTarget;
    use super::prove_stop;
    use serde_json::Value;
    use serde_json::json;
    use sha2::Digest as _;
    use sha2::Sha256;

    fn fixture() -> (Attempt, String, String, Value, Value) {
        let attempt = Attempt {
            owner: format!("p{}", "1".repeat(64)),
            machine: "dev".into(),
            generation: "2".repeat(32),
            nonce: "3".repeat(32),
        };
        let disk = "4".repeat(32);
        let spawn = "5".repeat(32);
        let terminal = json!({
            "schema": 1, "name": attempt.machine, "generation": attempt.generation,
            "attempt_id": attempt.nonce, "monotonic_ns": 1, "stop_reason": "requested",
            "spawn_claim_id": spawn, "flush_outcome": "unknown", "provider_state": "stopped"
        });
        let receipt = json!({
            "schema": 1, "name": attempt.machine, "owner_run_id": attempt.owner,
            "generation": attempt.generation, "attempt_id": attempt.nonce,
            "disk_id": disk, "stopped_unix": 1, "flush": "confirmed",
            "vz_retirement_proof": {
                "schema": 1, "spawn_claim_id": spawn, "helper_pid": 42, "helper_proc_start": 23,
                "terminal_sha256": format!("{:x}", Sha256::digest(encode(&terminal)))
            }
        });
        (attempt, disk, spawn, receipt, terminal)
    }

    fn encode(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    fn helper() -> Helper {
        Helper {
            pid: 42,
            proc_start: 23,
        }
    }

    #[test]
    fn exact_vz_evidence_normalizes_only_the_receipt_bytes_observed_for_this_attempt() {
        let (attempt, disk, spawn, receipt, terminal) = fixture();
        let target = StopTarget {
            attempt: &attempt,
            disk_id: &disk,
            spawn_claim_id: &spawn,
            helper: helper(),
        };
        let receipt = encode(&receipt);
        let result = prove_stop(
            &target,
            &KernelDeath::Confirmed(helper()),
            &receipt,
            &encode(&terminal),
        )
        .unwrap();
        assert_eq!(result.target, attempt);
        assert_eq!(result.receipt, format!("{:x}", Sha256::digest(receipt)));
    }

    #[test]
    fn absent_wrong_or_reused_helper_and_foreign_or_unflushed_receipt_cannot_release() {
        let (attempt, disk, spawn, receipt, terminal) = fixture();
        let target = StopTarget {
            attempt: &attempt,
            disk_id: &disk,
            spawn_claim_id: &spawn,
            helper: helper(),
        };
        for death in [
            KernelDeath::Unknown,
            KernelDeath::Confirmed(Helper {
                pid: 42,
                proc_start: 99,
            }),
        ] {
            assert_eq!(
                prove_stop(&target, &death, &encode(&receipt), &encode(&terminal)).unwrap_err(),
                Refusal::Uncertain,
            );
        }
        for (field, replacement) in [
            ("attempt_id", json!("0".repeat(32))),
            ("disk_id", json!("6".repeat(32))),
            ("flush", json!("skipped")),
            ("owner_run_id", json!("foreign")),
        ] {
            let mut foreign = receipt.clone();
            foreign[field] = replacement;
            assert_eq!(
                prove_stop(
                    &target,
                    &KernelDeath::Confirmed(helper()),
                    &encode(&foreign),
                    &encode(&terminal)
                )
                .unwrap_err(),
                Refusal::Identity,
            );
        }
    }

    #[test]
    fn ordinary_current_stop_receipt_has_no_retirement_proof_and_cannot_fund_growth() {
        let (attempt, disk, spawn, mut receipt, terminal) = fixture();
        receipt
            .as_object_mut()
            .unwrap()
            .remove("vz_retirement_proof");
        let target = StopTarget {
            attempt: &attempt,
            disk_id: &disk,
            spawn_claim_id: &spawn,
            helper: helper(),
        };
        let verdict = prove_stop(
            &target,
            &KernelDeath::Confirmed(helper()),
            &encode(&receipt),
            &encode(&terminal),
        );
        assert_eq!(verdict.unwrap_err(), Refusal::Corrupt);
    }

    #[test]
    fn different_terminal_bytes_or_a_terminal_without_requested_stop_are_refused() {
        let (attempt, disk, spawn, mut receipt, mut terminal) = fixture();
        let target = StopTarget {
            attempt: &attempt,
            disk_id: &disk,
            spawn_claim_id: &spawn,
            helper: helper(),
        };
        terminal["stop_reason"] = json!("stopped");
        let bytes = encode(&terminal);
        for update in [false, true] {
            if update {
                receipt["vz_retirement_proof"]["terminal_sha256"] =
                    json!(format!("{:x}", Sha256::digest(&bytes)));
            }
            assert_eq!(
                prove_stop(
                    &target,
                    &KernelDeath::Confirmed(helper()),
                    &encode(&receipt),
                    &bytes
                )
                .unwrap_err(),
                Refusal::Identity,
            );
        }
    }
}
