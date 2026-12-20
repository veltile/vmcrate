//! Shared Tart-compatible roster table decoding — pre-removal history: Vetu, the removed predecessor driver, used the same table shape.
//! Provider transport, host admission, and state interpretation stay separate.

use anyhow::{Result, bail};

/// Read the state label from the Tart/Vetu roster table, returning no label on failure.
pub(super) fn parse_list_state(out: &str, name: &str) -> Option<String> {
    for (i, line) in out.lines().enumerate() {
        if i == 0 {
            continue; // the header line
        }
        let mut it = line.split_whitespace();
        let _source = it.next()?;
        let vm = it.next()?;
        if vm == name {
            return line.split_whitespace().last().map(str::to_string);
        }
    }
    None
}

/// Strict parser for lifecycle decisions. Empty or malformed output is an
/// error, distinct from a valid listing that does not contain the VM.
pub(super) fn parse_list_state_checked(out: &str, name: &str) -> Result<Option<String>> {
    let mut lines = out.lines().filter(|line| !line.trim().is_empty());
    let header = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("backend list returned empty status output"))?;
    let header: Vec<_> = header.split_whitespace().collect();
    if !header
        .iter()
        .any(|field| field.eq_ignore_ascii_case("name"))
        || !header
            .iter()
            .any(|field| field.eq_ignore_ascii_case("state"))
    {
        bail!("backend list returned an unrecognized status header");
    }
    for (line_number, line) in lines.enumerate() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 4 {
            bail!(
                "backend list returned malformed status row {}",
                line_number + 2
            );
        }
        if fields[1] == name {
            return Ok(Some(fields[fields.len() - 1].to_string()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST_OUT: &str = "Source Name                       Disk  Size  Accessed       State\n\
local  sandbox-dev                50 GB 32 GB 8 hours ago  running\n\
OCI    ghcr.io/cirruslabs/macos-tahoe-base:latest   50 GB 33 GB 10 hours ago stopped";

    #[test]
    fn parse_list_state_parses_rows() {
        // awk equivalent: NR>1 && $2==n {print $NF}
        assert_eq!(
            parse_list_state(LIST_OUT, "sandbox-dev").as_deref(),
            Some("running")
        );
        assert_eq!(
            parse_list_state(LIST_OUT, "ghcr.io/cirruslabs/macos-tahoe-base:latest").as_deref(),
            Some("stopped")
        );
        assert_eq!(parse_list_state(LIST_OUT, "nope"), None);
    }

    #[test]
    fn checked_status_parser_distinguishes_absent_vm_from_malformed_output() {
        assert_eq!(
            parse_list_state_checked(LIST_OUT, "sandbox-dev")
                .unwrap()
                .as_deref(),
            Some("running")
        );
        assert_eq!(parse_list_state_checked(LIST_OUT, "missing").unwrap(), None);
        assert!(parse_list_state_checked("", "missing").is_err());
        assert!(parse_list_state_checked("some unrelated output\n", "missing").is_err());
        assert!(parse_list_state_checked("Source Name Disk State\nlocal vm\n", "vm").is_err());
    }

    #[test]
    fn matched_literal_is_not_checked_absence() {
        let rows = "Source Name Disk State\nlocal demo 1 missing\n";
        assert_eq!(
            parse_list_state_checked(rows, "demo").unwrap().as_deref(),
            Some("missing")
        );
        assert_eq!(parse_list_state_checked(rows, "other").unwrap(), None);
    }
}
