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
    // Tart 2.x writes Source and Name first, with State last. The cells
    // in between can contain spaces (disk sizes, relative access times).
    if header.len() < 4
        || !header[0].eq_ignore_ascii_case("source")
        || !header[1].eq_ignore_ascii_case("name")
        || !header[header.len() - 1].eq_ignore_ascii_case("state")
        || header[2..header.len() - 1]
            .iter()
            .any(|field| field.eq_ignore_ascii_case("name") || field.eq_ignore_ascii_case("state"))
    {
        bail!("backend list returned an unrecognized status header");
    }
    let mut matched = None;
    for (line_number, line) in lines.enumerate() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < header.len() {
            bail!(
                "backend list returned malformed status row {}",
                line_number + 2
            );
        }
        if fields[1] == name {
            if matched.is_some() {
                bail!("backend list returned more than one status row for VM '{name}'");
            }
            matched = fields.last().copied();
        }
    }
    Ok(matched.map(str::to_string))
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
    fn checked_status_parser_accepts_header_only_roster() {
        assert_eq!(
            parse_list_state_checked("Source Name Disk Size Accessed State\n", "demo").unwrap(),
            None
        );
    }

    #[test]
    fn checked_status_parser_rejects_unknown_column_order() {
        for header in [
            "Name Source Disk State",
            "Source Name State Disk",
            "Source Name Name State",
        ] {
            let roster = format!("{header}\n");
            assert!(parse_list_state_checked(&roster, "demo").is_err());
        }
    }

    #[test]
    fn checked_status_parser_requires_one_row_for_the_requested_vm() {
        let rows = "Source Name Disk State\nlocal demo 1 running\nlocal demo 1 stopped\n";
        assert!(parse_list_state_checked(rows, "demo").is_err());
    }

    #[test]
    fn checked_status_parser_checks_rows_after_the_requested_vm() {
        let rows = "Source Name Disk Size Accessed State\nlocal demo 1 1 today running\nlocal incomplete 1 stopped\n";
        assert!(parse_list_state_checked(rows, "demo").is_err());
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
