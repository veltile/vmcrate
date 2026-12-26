//! Shared strict stopped-status verifier for test-only Stop/retirement readers.
//! Composition replaces retirement's identical private validator with this one.

use super::Key;
use anyhow::{Result, bail};

pub(in crate::backends::micro) fn check_stopped_status(
    raw: &[u8],
    key: &Key,
    pid: u32,
) -> Result<()> {
    if raw.len() > 4096 {
        bail!("provider stopped observation exceeds the exact status bound");
    }
    let value: serde_json::Value = serde_json::from_slice(raw)?;
    let image = value["image"]
        .as_str()
        .is_some_and(|value| !value.is_empty());
    let expected = serde_json::json!({
        "schema_version":2,"name":key.name,"state":"stopped","generation":key.generation,
        "attempt_id":key.attempt,"owner_run_id":key.owner,"disk_id":key.disk,"pid":pid,
        "image":value["image"],"agent":{"peer":"unknown","exec2":false,"flush":false}
    });
    if !image || raw.strip_suffix(b"\n") != Some(serde_json::to_vec(&expected)?.as_slice()) {
        bail!("provider observation is not exact stopped state");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_stop_status_refuses_extra_duplicate_wrong_agent_pid_and_noncanonical_bytes()
    -> Result<()> {
        let key = Key {
            name: "worker".into(),
            owner: format!("p{}", "a".repeat(64)),
            generation: "b".repeat(32),
            attempt: "c".repeat(32),
            disk: "c".repeat(32),
            image_digest: format!("sha256:{}", "d".repeat(64)),
        };
        let exact = serde_json::json!({
            "schema_version":2,"name":key.name,"state":"stopped","generation":key.generation,
            "attempt_id":key.attempt,"owner_run_id":key.owner,"disk_id":key.disk,"pid":42,
            "image":"/fixture","agent":{"peer":"unknown","exec2":false,"flush":false}
        });
        let frame = |value: &serde_json::Value| -> Result<Vec<u8>> {
            let mut bytes = serde_json::to_vec(value)?;
            bytes.push(b'\n');
            Ok(bytes)
        };
        let raw = frame(&exact)?;
        check_stopped_status(&raw, &key, 42)?;
        assert!(check_stopped_status(&raw, &key, 43).is_err());
        for (field, value) in [
            ("extra", serde_json::json!(true)),
            ("image", serde_json::json!("")),
            (
                "agent",
                serde_json::json!({"peer":"v2","exec2":true,"flush":true}),
            ),
        ] {
            let mut wrong = exact.clone();
            wrong[field] = value;
            assert!(check_stopped_status(&frame(&wrong)?, &key, 42).is_err());
        }
        let mut duplicate = b"{\"pid\":42,".to_vec();
        duplicate.extend_from_slice(&raw[1..]);
        assert!(check_stopped_status(&duplicate, &key, 42).is_err());
        assert!(check_stopped_status(&raw[..raw.len() - 1], &key, 42).is_err());
        let mut spaced = raw;
        spaced.insert(0, b' ');
        assert!(check_stopped_status(&spaced, &key, 42).is_err());
        Ok(())
    }
}
