//! Explicit SSH pairing for Tart guests on their shared network.

use crate::config::Config;
use crate::state::State;
use crate::ui;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[cfg(test)]
fn sanitize_vm(vm: &str) -> String {
    vm.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Push a new hosts file: scp to a guest tmp path, then
/// `sudo sh -c 'cat tmp > /etc/hosts'` with the password filled by expect
/// (`-tt` so sudo can prompt on the pseudo-tty). The in-place `cat >` keeps
/// the original owner and permissions of /etc/hosts.
fn pair_key_path(state: &State, a: &str, b: &str) -> PathBuf {
    let (x, y) = if a <= b { (a, b) } else { (b, a) };
    state.dir.join("pair-keys").join(format!("{x}__{y}"))
}

/// Generate (or reuse) an ed25519 keypair on the host for a→b trust.
fn ensure_keypair(state: &State, a: &str, b: &str) -> Result<PathBuf> {
    let path = pair_key_path(state, a, b);
    if path.is_file() {
        return Ok(path);
    }
    fs::create_dir_all(path.parent().unwrap())?;
    let out = Command::new("ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-C"])
        .arg(format!("vmcrate-pair {a}->{b}"))
        .arg("-f")
        .arg(&path)
        .output()
        .context("failed to run ssh-keygen")?;
    if !out.status.success() {
        bail!(
            "ssh-keygen failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(path)
}

/// Try BatchMode ssh first (the key is installed), fall back to the expect
/// password fill — neither puts the password into argv.
fn ssh_batch_or_expect(cfg: &Config, state: &State, vm: &str, remote: &str) -> Result<()> {
    let ip = crate::api::vm_ip(cfg, vm).unwrap_or_default();
    if ip.is_empty() {
        bail!("VM '{vm}' is not running or has no IP");
    }
    let user = state.conf_value(vm, "SSH_USER", "")?;
    let batch = Command::new("ssh")
        .args(crate::ssh::ssh_opts(state, vm))
        .args(["-o", "BatchMode=yes"])
        .arg(format!("{user}@{ip}"))
        .arg(remote)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("failed to spawn ssh")?;
    if batch.success() {
        return Ok(());
    }
    crate::ssh::run_expect_ssh(cfg, state, vm, remote)
}

/// Pair two guests: a keypair is generated on the host, the public half is
/// authorized on `b`, and the private half stays on the host unless
/// `push_key` explicitly copies it into `a` (an informed, warned-about risk).
pub fn pair(cfg: &Config, state: &State, a: &str, b: &str, push_key: bool) -> Result<()> {
    crate::api::require_vm_peer_network(cfg, a)?;
    crate::api::require_vm_peer_network(cfg, b)?;
    if a == b {
        bail!("pairing a VM with itself makes no sense");
    }
    for vm in [a, b] {
        if !crate::api::vm_running(cfg, vm) {
            bail!("VM '{vm}' is not running — pair after compose up");
        }
    }
    let key = ensure_keypair(state, a, b)?;
    let pub_key = fs::read_to_string(key.with_extension("pub"))?
        .trim_end()
        .to_string();
    let tag = format!("vmcrate-pair={a}");
    let remote = format!(
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && \
         chmod 600 ~/.ssh/authorized_keys && \
         (grep -qF '{tag}' ~/.ssh/authorized_keys || echo '{pub_key} {tag}' >> ~/.ssh/authorized_keys)"
    );
    ssh_batch_or_expect(cfg, state, b, &remote)?;
    if push_key {
        let secret_name = format!("pair-{b}");
        let private = fs::read(&key)?;
        crate::secrets::store_bytes(state, a, &secret_name, &private)?;
        crate::secrets::push(cfg, state, a, Some(&secret_name))?;
        ui::warn(format!(
            "the private pair key was pushed into '{a}' (~/vmcrate-secrets/{secret_name}) — guest access to '{a}' grants access to '{b}'"
        ));
    }
    crate::logging::audit("net_paired", a, &format!("-> {b} (push_key={push_key})"));
    ui::info(format!("paired: {a} -> {b} (public key authorized on {b})"));
    Ok(())
}

/// Remove the pairing: the authorized line leaves `b`, the host keypair and
/// any pushed copy in `a` are deleted.
pub fn unpair(cfg: &Config, state: &State, a: &str, b: &str) -> Result<()> {
    let tag = format!("vmcrate-pair={a}");
    if crate::api::vm_running(cfg, b) {
        // grep -v may legitimately produce an empty file — allow its exit code
        let remote = format!(
            "touch ~/.ssh/authorized_keys && \
             (grep -v '{tag}' ~/.ssh/authorized_keys > ~/.ssh/authorized_keys.tmp || true) && \
             mv ~/.ssh/authorized_keys.tmp ~/.ssh/authorized_keys && \
             chmod 600 ~/.ssh/authorized_keys"
        );
        ssh_batch_or_expect(cfg, state, b, &remote)?;
    }
    let key = pair_key_path(state, a, b);
    let _ = fs::remove_file(&key);
    let _ = fs::remove_file(key.with_extension("pub"));
    let secret_name = format!("pair-{b}");
    if crate::secrets::remove(state, a, &secret_name)? {
        let _ = crate::secrets::remove_in_guest(cfg, state, a, &secret_name);
    }
    crate::logging::audit("net_unpaired", a, &format!("-> {b}"));
    ui::info(format!("unpaired: {a} -> {b}"));
    Ok(())
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn sanitize_vm_is_filesystem_safe() {
        assert_eq!(sanitize_vm("sandbox-a"), "sandbox-a");
        assert_eq!(sanitize_vm("my proj/x:y"), "my-proj-x-y");
    }

    #[test]
    fn pair_key_path_is_canonical_regardless_of_argument_order() {
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        let dir = crate::testutil::TempDir::new(
            &std::path::Path::new(&base).join("Dev"),
            "vmcrate-net-pair",
        );
        let state = State::new(dir.path());
        let ab = pair_key_path(&state, "sandbox-a", "sandbox-b");
        let reverse_key = pair_key_path(&state, "sandbox-b", "sandbox-a");
        assert_eq!(ab, reverse_key, "one pair — one key file");
        assert!(ab.to_string_lossy().contains("sandbox-a__sandbox-b"));
    }
}
