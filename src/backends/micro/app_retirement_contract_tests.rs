//! App-side receipt contract fixture for the future bound Linux Purge port.
//! This module cannot dispatch a provider or archive any app metadata.

use serde::Deserialize;
use sha2::Digest as _;
use sha2::Sha256;

const SCHEMA: &str = "veltile.dev/firecracker-purge-completion/v2";

#[derive(Clone, Debug)]
struct Expected<'a> {
    name: &'a str,
    owner: &'a str,
    generation: &'a str,
    attempt: &'a str,
    disk: &'a str,
    terminal: &'a str,
    plan: &'a str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply<'a> {
    schema: &'a str,
    name: &'a str,
    owner_run_id: &'a str,
    generation: &'a str,
    attempt_id: &'a str,
    disk_id: &'a str,
    terminal_sha256: &'a str,
    plan_sha256: &'a str,
    completion_sha256: &'a str,
}

#[derive(Debug, Eq, PartialEq)]
struct Acknowledged {
    completion_sha256: String,
}

fn check(
    exit_code: i32,
    expected: &Expected<'_>,
    output: &[u8],
    held_completion: &[u8],
) -> Option<Acknowledged> {
    const MAX_REPLY: usize = 4_096;
    const MAX_COMPLETION: usize = 64 * 1024;
    if exit_code != 0
        || output.len() > MAX_REPLY
        || held_completion.is_empty()
        || held_completion.len() > MAX_COMPLETION
    {
        return None;
    }
    let reply: Reply<'_> = serde_json::from_slice(output).ok()?;
    let completion_sha256 = format!("{:x}", Sha256::digest(held_completion));
    if !reply.binds(expected) || reply.completion_sha256 != completion_sha256 {
        return None;
    }
    Some(Acknowledged { completion_sha256 })
}

impl Reply<'_> {
    fn binds(&self, expected: &Expected<'_>) -> bool {
        self.schema == SCHEMA
            && self.name == expected.name
            && crate::security::check_vm_name(self.name).is_ok()
            && self.owner_run_id == expected.owner
            && self
                .owner_run_id
                .strip_prefix('p')
                .is_some_and(|id| valid_hex(id, 64))
            && self.generation == expected.generation
            && valid_hex(self.generation, 32)
            && self.attempt_id == expected.attempt
            && valid_hex(self.attempt_id, 32)
            && self.disk_id == expected.disk
            && valid_hex(self.disk_id, 32)
            && self.terminal_sha256 == expected.terminal
            && valid_hex(self.terminal_sha256, 64)
            && self.plan_sha256 == expected.plan
            && valid_hex(self.plan_sha256, 64)
    }
}

fn valid_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value.bytes().any(|byte| byte != b'0')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn fixture(expected: &Expected<'_>, raw: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "schema": SCHEMA,
        "name": expected.name,
        "owner_run_id": expected.owner,
        "generation": expected.generation,
        "attempt_id": expected.attempt,
        "disk_id": expected.disk,
        "terminal_sha256": expected.terminal,
        "plan_sha256": expected.plan,
        "completion_sha256": format!("{:x}", Sha256::digest(raw)),
    })
}

fn with_expected(run: impl FnOnce(Expected<'_>)) {
    run(Expected {
        name: "dev",
        owner: &format!("p{}", "1".repeat(64)),
        generation: &"2".repeat(32),
        attempt: &"3".repeat(32),
        disk: &"4".repeat(32),
        terminal: &"5".repeat(64),
        plan: &"6".repeat(64),
    });
}

#[test]
fn split_app_retirement_is_not_acknowledged_by_exit_zero_or_changed_completion() {
    with_expected(|expected| {
        let raw = b"synthetic independently verified completion";
        let reply = serde_json::to_vec(&fixture(&expected, raw)).unwrap();
        assert_eq!(
            check(0, &expected, &reply, raw).unwrap().completion_sha256,
            format!("{:x}", Sha256::digest(raw))
        );
        assert_eq!(check(0, &expected, b"{}", raw), None);
        assert_eq!(
            check(0, &expected, &reply, b"different completion bytes"),
            None
        );
        assert_eq!(check(1, &expected, &reply, raw), None);
        assert_eq!(check(0, &expected, &reply, b""), None);
    });
}

#[test]
fn split_app_retirement_requires_exact_owner_generation_attempt_disk_and_plan() {
    with_expected(|expected| {
        let raw = b"synthetic independently verified completion";
        for field in [
            "schema",
            "name",
            "owner_run_id",
            "generation",
            "attempt_id",
            "disk_id",
            "terminal_sha256",
            "plan_sha256",
        ] {
            let mut reply = fixture(&expected, raw);
            reply[field] = serde_json::json!("foreign");
            assert_eq!(
                check(0, &expected, &serde_json::to_vec(&reply).unwrap(), raw),
                None
            );
        }
    });
}
