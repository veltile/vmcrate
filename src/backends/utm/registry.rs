//! Exact UUID registry readback; no dependency on the package path.

use anyhow::{Context as _, Result, bail};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum Registration {
    Registered,
    Absent,
}

pub(super) fn parse(bytes: &[u8], uuid: &str) -> Result<Registration> {
    if bytes.len() > 256 || !super::canonical_uuid(uuid) {
        bail!("UTM registry reply exceeded its bound or the expected UUID is invalid");
    }
    let text = std::str::from_utf8(bytes).context("UTM registry reply is not UTF-8")?;
    let mut fields = text.split('\n');
    if fields.next() != Some("VELTILE_UTM_REGISTRY_V1") || fields.next() != Some(uuid) {
        bail!("UTM registry reply did not prove the exact UUID");
    }
    let registration = match fields.next() {
        Some("registered") => Registration::Registered,
        Some("absent") => Registration::Absent,
        _ => bail!("UTM registry reply has no known result"),
    };
    if fields.next() != Some("") || fields.next().is_some() {
        bail!("UTM registry reply is incomplete or has additional fields");
    }
    Ok(registration)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "16E71E6A-33FE-4EFA-A603-882EC3E3D869";

    #[test]
    fn only_a_complete_successful_exact_uuid_reply_can_prove_absence() {
        let absent = format!("VELTILE_UTM_REGISTRY_V1\n{UUID}\nabsent\n");
        let registered = absent.replace("absent", "registered");
        assert_eq!(
            parse(absent.as_bytes(), UUID).unwrap(),
            Registration::Absent
        );
        assert_eq!(
            parse(registered.as_bytes(), UUID).unwrap(),
            Registration::Registered
        );
        for invalid in [
            String::new(),
            absent.trim_end().to_owned(),
            absent.repeat(2),
            absent.replace(UUID, "foreign"),
            absent.replace("absent", "unavailable"),
            "No such file or directory".into(),
        ] {
            assert!(parse(invalid.as_bytes(), UUID).is_err());
        }
    }
}
