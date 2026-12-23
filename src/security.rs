//! Token security — the fail-closed whitelist for user-facing names.
//!
//! Every token that ends up as a file name under the state dir or inside a
//! guest shell snippet goes through [`check_vm_name`] / [`check_ssh_user`]:
//! alphanumerics plus `_`, `-`, `.`; the first character may not be `.` or
//! `-` (no dotfiles, no option-like names). Fail closed at the boundary.
//!
//! The legacy host-mount admission policy (`ALLOWED_MOUNT_ROOTS`, secret
//! scanning, sanitized copies) was removed together with the legacy mount
//! surface; the declarative `project` path never mounts host directories.

use anyhow::{Result, bail};

/// The character whitelist shared by every user-facing token that ends up as
/// a file name or inside a guest shell snippet: VM names, SSH users. The
/// first character may not be `.` or `-` (no dotfiles, no option-like names).
fn valid_token(name: &str) -> bool {
    !name.is_empty()
        && name.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// A VM name becomes a file name under the state dir (`<name>.conf`) and is
/// interpolated into guest shell snippets — anything outside the whitelist
/// would be a host path traversal or a guest shell injection. Fail closed at
/// the boundary: the project loader and the metadata readers call this.
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn check_vm_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("VM name is empty");
    }
    if name.len() > 128 {
        bail!("VM name '{name}' is longer than 128 characters");
    }
    if !valid_token(name) {
        bail!(
            "VM name '{name}': use letters, digits, '_', '-', '.' and start with a letter, digit or '_' (no '/', spaces or quotes)"
        );
    }
    Ok(())
}

/// `SSH_USER` becomes the ssh target (`user@ip`) and is interpolated into the
/// expect script on the host — the same whitelist as VM names.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn check_ssh_user(user: &str) -> Result<()> {
    if user.is_empty() {
        bail!("SSH user is empty");
    }
    if user.len() > 64 || !valid_token(user) {
        bail!(
            "SSH user '{user}': use letters, digits, '_', '-', '.' (no spaces, quotes or shell characters)"
        );
    }
    Ok(())
}

#[cfg(test)]
mod token_policy_tests {
    use super::*;

    #[test]
    fn vm_names_reject_traversal_and_shell_metacharacters() {
        for bad in [
            "",        // empty
            "../evil", // host path traversal
            "a/b",     // path separator
            "/abs",    // absolute path
            "a b",     // whitespace breaks argv and ssh targets
            "a'b",     // breaks the single-quoted guest preamble
            "a\"b",    // breaks the expect Tcl string
            "a$(id)b", // command substitution
            "a`id`b",  // command substitution
            "a;b",     // shell separator
            "a|b",     // shell pipe
            ".hidden", // dotfile state entries
            "-flag",   // option-like name
        ] {
            assert!(check_vm_name(bad).is_err(), "must reject '{bad}'");
        }
        for good in ["sandbox-dev", "my_proj-2.0", "Web1", "x_1-y.z"] {
            assert!(check_vm_name(good).is_ok(), "must accept '{good}'");
        }
        let long = "a".repeat(129);
        assert!(
            check_vm_name(&long).is_err(),
            "over-long names are rejected"
        );
    }

    #[test]
    fn ssh_user_rejects_injection_into_expect_and_targets() {
        for bad in [
            "",
            "a b",
            "a;b",
            "a'b",
            "a\"b",
            "a$(id)b",
            "user@host",
            "a/b",
        ] {
            assert!(check_ssh_user(bad).is_err(), "must reject '{bad}'");
        }
        assert!(check_ssh_user("admin").is_ok());
        assert!(check_ssh_user("deploy_user.v2").is_ok());
    }

    #[test]
    fn token_length_boundaries_are_exact() {
        // exactly at the limit is accepted, one more is rejected — the
        // boundary is part of the contract, not an implementation detail
        let name128 = "a".repeat(128);
        assert!(check_vm_name(&name128).is_ok());
        assert!(check_vm_name(&format!("{name128}a")).is_err());

        let user64 = "u".repeat(64);
        assert!(check_ssh_user(&user64).is_ok());
        assert!(check_ssh_user(&format!("{user64}u")).is_err());
    }
}
