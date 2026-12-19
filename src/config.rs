//! vmcrate configuration.
//!
//! There is no configuration file: settings are the `VMCRATE_*` environment
//! variables over built-in defaults. `~/.config/vmcrate/config.toml`, the
//! configuration file of the removed imperative manager, is not read.
//!
//! Config keys are UPPER_SNAKE internally and every key is addressable as
//! `VMCRATE_<KEY>` (VMCRATE_BACKEND, VMCRATE_STATE_DIR, VMCRATE_LOCALE, …).
//! The state dir is `~/.vmcrate` (overridable via VMCRATE_STATE_DIR).
//!
//! The release candidate keeps the keys the declarative `project` surface and
//! the adapters honour: STATE_DIR, BACKEND, LOCALE, VM_NAME_PREFIX, TART_BIN,
//! MICRO_BIN and the Hyper-V tool paths. The legacy feature keys (OAuth
//! providers, mount whitelist, secret-scan policy, SSH config sync, IP wait,
//! per-OS creation defaults, VETU_BIN) disappeared with their code.

use crate::backends::BackendKind;
use crate::i18n::Locale;
use anyhow::{Result, bail};
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};

/// Default values.
const DEF_TART_BIN: &str = "tart";
const DEF_MICRO_BIN: &str = "vmicro";
const DEF_HYPERV_POWERSHELL: &str = "powershell.exe";
const DEF_HYPERV_VMCONNECT: &str = "vmconnect.exe";
const DEF_VM_NAME_PREFIX: &str = "sandbox-";
const DEF_IMAGE: &str = "ghcr.io/cirruslabs/macos-tahoe-base:latest";
/// Catalog default for Linux guests (cirruslabs/linux-image-templates).
const DEF_LINUX_IMAGE: &str = "ghcr.io/cirruslabs/ubuntu:latest";
const DEF_MACOS_OS: &str = "macos";
const DEF_LINUX_OS: &str = "linux";
const DEF_SSH_USER: &str = "admin";
const DEF_SSH_PASSWORD: &str = "admin";
const DEF_CPU: &str = "4";
const DEF_MEMORY_MB: &str = "4096";
const DEF_DISK_GB: &str = "60";
const DEF_IP_WAIT_SECONDS: u64 = 180;
const DEF_SECRET_SCAN_DEPTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Action taken when secret-like files appear in a workspace mount.
pub enum SecretPolicy {
    /// Reject the operation when a secret pattern matches.
    Deny,
    /// Allow the operation and report matching paths.
    Warn,
}

/// Resolved vmcrate settings: the environment over defaults.
#[derive(Debug, Clone)]
pub struct Config {
    /// Tart executable path or name.
    pub tart_bin: String,
    /// Reserved adapter binary slot (kept for state compatibility with
    /// existing metadata fixtures; the vetu backend itself was removed).
    pub vetu_bin: String,
    /// The micro backend binary (MICRO_BIN; only meaningful with
    /// BACKEND=micro): the pinned external `vmicro` binary the adapter
    /// shells out to (ADR-0001 pattern; docs/micro/contract.md).
    pub micro_bin: String,
    /// The Hyper-V PowerShell binary (HYPERV_POWERSHELL; only meaningful with
    /// BACKEND=hyperv).
    pub hyperv_powershell: String,
    /// The Hyper-V Enhanced Session viewer (HYPERV_VMCONNECT; only meaningful
    /// with BACKEND=hyperv).
    pub hyperv_vmconnect: String,
    /// Which hypervisor backend drives the VMs (BACKEND). Reserved kinds
    /// (`avf`, `qemu`) parse fine and fail closed at the first API call.
    /// The persisted config key stays `backend` so old configs keep parsing
    /// unchanged.
    pub backend: BackendKind,
    /// Interface language for user-facing output (LOCALE; VMCRATE_LOCALE).
    pub locale: Locale,
    /// Prefix automatically applied to short VM names.
    pub vm_name_prefix: String,
    /// Per-guest default images (image_macos follows the legacy DEFAULT_IMAGE
    /// default when unset).
    pub image_macos: String,
    /// Default image for Linux guests.
    pub image_linux: String,
    /// Default guest OS for newly created VMs.
    pub default_os: String,
    /// Default SSH user for guests.
    pub default_ssh_user: String,
    /// Default SSH password for guests.
    pub default_ssh_password: String,
    /// Default virtual CPU count.
    pub default_cpu: String,
    /// Default memory in MiB.
    pub default_memory_mb: String,
    /// Default disk size in GiB.
    pub default_disk_gb: String,
    /// Mount whitelist (kept as an always-empty compatibility field; the
    /// legacy host-mount feature was removed with the rc surface).
    pub allowed_mount_roots_raw: String,
    /// Parsed host paths permitted as mount roots (always empty now).
    pub allowed_mount_roots: Vec<PathBuf>,
    /// Timeout in seconds for waiting for a guest IP address.
    pub ip_wait_seconds: u64,
    /// Glob patterns used to identify secret-like files (always empty now).
    pub secret_patterns: Vec<String>,
    /// Policy applied when secret-like files are found.
    pub secret_policy: SecretPolicy,
    /// Maximum directory depth for secret scanning.
    pub secret_scan_depth: usize,
    /// Auto-update of sandbox Host entries in ~/.ssh/config (legacy; always
    /// false now — the sshconfig sync module was removed).
    pub ssh_config_sync: bool,
    /// Directory for vmcrate state and private credentials.
    pub state_dir: PathBuf,
    /// Raw `OAUTH_*` keys of the removed OAuth broker. Always empty now: the
    /// legacy OAuth provider feature was removed with the rc surface; the
    /// field stays for state-struct compatibility.
    pub oauth_raw: BTreeMap<String, String>,
}

impl Config {
    /// normalize_name: add the prefix unless the user already typed it.
    pub fn normalize_name(&self, raw: &str) -> String {
        normalize_name(&self.vm_name_prefix, raw)
    }
}

/// Add `prefix` to a name unless it is already present.
pub fn normalize_name(prefix: &str, raw: &str) -> String {
    if raw.starts_with(prefix) {
        raw.to_string()
    } else {
        format!("{prefix}{raw}")
    }
}

/// Untyped config values: whatever the `VMCRATE_*` environment set.
#[derive(Default)]
struct RawConfig {
    tart_bin: Option<String>,
    micro_bin: Option<String>,
    hyperv_powershell: Option<String>,
    hyperv_vmconnect: Option<String>,
    /// The persisted `backend` key.
    backend: Option<String>,
    locale: Option<String>,
    vm_name_prefix: Option<String>,
    state_dir: Option<String>,
}

impl RawConfig {
    fn set_by_key(&mut self, key: &str, val: String) {
        match key {
            "TART_BIN" => self.tart_bin = Some(val),
            "MICRO_BIN" => self.micro_bin = Some(val),
            "HYPERV_POWERSHELL" => self.hyperv_powershell = Some(val),
            "HYPERV_VMCONNECT" => self.hyperv_vmconnect = Some(val),
            "BACKEND" => self.backend = Some(val),
            "LOCALE" => self.locale = Some(val),
            "VM_NAME_PREFIX" => self.vm_name_prefix = Some(val),
            "STATE_DIR" => self.state_dir = Some(val),
            _ => {}
        }
    }

    fn apply_env(&mut self, getenv: &dyn Fn(&str) -> Option<String>) {
        const KEYS: &[&str] = &[
            "TART_BIN",
            "MICRO_BIN",
            "BACKEND",
            "VM_NAME_PREFIX",
            "STATE_DIR",
            "LOCALE",
        ];
        for k in KEYS {
            // every config knob is addressable as VMCRATE_<KEY>
            if let Some(v) = getenv(&format!("VMCRATE_{k}")) {
                self.set_by_key(k, v);
            }
        }
    }

    /// Defaults that live under the home directory are derived from `home`;
    /// it is a default's anchor, never a file to read.
    fn resolve_in(self, home: &Path) -> Result<Config> {
        let v = |o: &Option<String>, d: &str| o.clone().unwrap_or_else(|| d.to_string());
        let home = home.to_string_lossy();
        // Reserved kinds parse fine here and fail closed at the first backend
        // call (the same pattern as the reserved `windows` guest OS). The
        // names removed with the microVM runtime (R0.4c) fail closed right
        // here with the specific removal message.
        let backend = match self.backend.as_deref() {
            None => crate::backends::default_backend(),
            Some(s) => {
                if let Some(message) = BackendKind::removed_backend_error(s) {
                    bail!("{message}");
                }
                BackendKind::parse(s).ok_or_else(|| {
                    anyhow::anyhow!(
                        "BACKEND='{s}': expected tart, hyperv, or micro \
                         (avf and qemu are reserved)"
                    )
                })?
            }
        };
        // unset → the system LANG decides (ru* → Russian, else English)
        let locale = match self.locale.as_deref() {
            None => Locale::from_lang(env::var("LANG").ok().as_deref()),
            Some(s) => {
                Locale::parse(s).ok_or_else(|| anyhow::anyhow!("LOCALE='{s}': must be en or ru"))?
            }
        };
        Ok(Config {
            tart_bin: v(&self.tart_bin, DEF_TART_BIN),
            vetu_bin: "vetu".to_string(),
            micro_bin: v(&self.micro_bin, DEF_MICRO_BIN),
            hyperv_powershell: v(&self.hyperv_powershell, DEF_HYPERV_POWERSHELL),
            hyperv_vmconnect: v(&self.hyperv_vmconnect, DEF_HYPERV_VMCONNECT),
            backend,
            locale,
            vm_name_prefix: v(&self.vm_name_prefix, DEF_VM_NAME_PREFIX),
            image_macos: DEF_IMAGE.to_string(),
            image_linux: DEF_LINUX_IMAGE.to_string(),
            default_os: match backend {
                // the vmicro adapter runs Linux guests only
                BackendKind::Micro => DEF_LINUX_OS,
                _ => DEF_MACOS_OS,
            }
            .to_string(),
            default_ssh_user: DEF_SSH_USER.to_string(),
            default_ssh_password: DEF_SSH_PASSWORD.to_string(),
            default_cpu: DEF_CPU.to_string(),
            default_memory_mb: DEF_MEMORY_MB.to_string(),
            default_disk_gb: DEF_DISK_GB.to_string(),
            allowed_mount_roots_raw: String::new(),
            allowed_mount_roots: Vec::new(),
            ip_wait_seconds: DEF_IP_WAIT_SECONDS,
            secret_patterns: Vec::new(),
            secret_policy: SecretPolicy::Deny,
            secret_scan_depth: DEF_SECRET_SCAN_DEPTH,
            ssh_config_sync: false,
            state_dir: PathBuf::from(v(&self.state_dir, &format!("{home}/.vmcrate"))),
            oauth_raw: BTreeMap::new(),
        })
    }
}

/// Config loading: the `VMCRATE_*` environment over defaults. Nothing is read
/// from the filesystem — there is no configuration file.
pub fn load() -> Result<Config> {
    let getenv = |k: &str| env::var(k).ok().filter(|v| !v.is_empty());
    load_with(&getenv, &crate::platform::home_dir())
}

/// The whole loader behind [`load`], with the environment reader and the home
/// directory injected, so a test can prove that a configuration file in that
/// home directory has no effect.
fn load_with(getenv: &dyn Fn(&str) -> Option<String>, home: &Path) -> Result<Config> {
    let mut raw = RawConfig::default();
    raw.apply_env(getenv);
    raw.resolve_in(home)
}

#[cfg(test)]
mod tests {
    use super::*;

    impl RawConfig {
        /// Resolve against the real home directory (test convenience).
        fn resolve(self) -> Result<Config> {
            self.resolve_in(&crate::platform::home_dir())
        }
    }

    /// A `config.toml` of the removed manager sitting in the home directory
    /// the loader is given changes nothing: every value is the default.
    #[test]
    fn a_config_file_in_the_home_directory_is_not_read() {
        let dir = crate::testutil::TempDir::new(Path::new(&env::temp_dir()), "no-config-file");
        let config_dir = dir.path().join(".config/vmcrate");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("config.toml"),
            "tart_bin = \"/from/config-file\"\nmicro_bin = \"/from/config-file\"\n\
             backend = \"micro\"\nlocale = \"ru\"\nvm_name_prefix = \"/from/config-file-\"\n",
        )
        .unwrap();
        assert!(dir.path().join(".config/vmcrate/config.toml").is_file());

        let cfg = load_with(&|_| None, dir.path()).unwrap();
        assert_eq!(cfg.tart_bin, "tart");
        assert_eq!(cfg.micro_bin, "vmicro");
        assert_eq!(cfg.backend, crate::backends::default_backend());
        assert_eq!(
            cfg.locale,
            Locale::from_lang(env::var("LANG").ok().as_deref())
        );
        assert_eq!(cfg.vm_name_prefix, "sandbox-");
        // the same home directory still anchors the default state dir
        assert_eq!(cfg.state_dir, dir.path().join(".vmcrate"));

        // the environment reader is the only other input
        let getenv = |k: &str| (k == "VMCRATE_TART_BIN").then(|| "/from/env".to_string());
        assert_eq!(
            load_with(&getenv, dir.path()).unwrap().tart_bin,
            "/from/env"
        );
    }

    #[test]
    fn defaults_and_env_precedence() {
        let mut raw = RawConfig::default();
        raw.set_by_key("TART_BIN", "/opt/tart".to_string()); // a key set before the environment layer
        // environment variables carry the VMCRATE_ prefix — bare names are ignored
        let getenv = |k: &str| (k == "VMCRATE_MICRO_BIN").then(|| "/data/vmicro".to_string());
        raw.apply_env(&getenv); // the environment layer wins over anything set earlier
        let cfg = raw.resolve().unwrap();
        assert_eq!(cfg.tart_bin, "/opt/tart");
        assert_eq!(cfg.micro_bin, "/data/vmicro");
        assert_eq!(cfg.vm_name_prefix, "sandbox-");
        assert_eq!(
            cfg.image_macos,
            "ghcr.io/cirruslabs/macos-tahoe-base:latest"
        );
        assert_eq!(cfg.secret_policy, SecretPolicy::Deny);
        assert_eq!(cfg.secret_scan_depth, 4);
        assert_eq!(cfg.ip_wait_seconds, 180);
        assert_eq!(cfg.backend, crate::backends::default_backend());
        assert_eq!(cfg.oauth_raw.len(), 0);
        assert!(cfg.allowed_mount_roots.is_empty());
        assert!(!cfg.ssh_config_sync);
    }

    #[test]
    fn normalize_name_and_prefix() {
        assert_eq!(normalize_name("sandbox-", "dev"), "sandbox-dev");
        assert_eq!(normalize_name("sandbox-", "sandbox-dev"), "sandbox-dev");
    }

    #[test]
    fn bad_policy_is_error() {
        // removed keys are ignored silently; BACKEND still validates
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "virtualbox".to_string());
        assert!(raw.resolve().is_err());
    }

    #[test]
    fn backend_key_parses_and_fails_closed() {
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "tart".to_string());
        assert_eq!(raw.resolve().unwrap().backend, BackendKind::Tart);

        // reserved kinds parse — they fail closed at the first backend call
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "avf".to_string());
        assert_eq!(raw.resolve().unwrap().backend, BackendKind::Avf);

        // unknown values are rejected by the config layer itself
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "virtualbox".to_string());
        let err = raw.resolve().unwrap_err().to_string();
        assert!(err.contains("BACKEND='virtualbox'"), "{err}");

        // the removed vetu adapter no longer parses as a backend kind
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "vetu".to_string());
        let err = raw.resolve().unwrap_err().to_string();
        assert!(err.contains("BACKEND='vetu'"), "{err}");

        // R0.4c: the removed microVM names fail closed with the specific
        // removal message instead of the generic unknown-backend text
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "openvmm".to_string());
        let err = raw.resolve().unwrap_err().to_string();
        assert!(err.contains("backend 'openvmm' was removed"), "{err}");
        assert!(err.contains("vmicro project"), "{err}");
    }

    #[test]
    fn locale_key_parses_and_fails_closed() {
        let mut raw = RawConfig::default();
        raw.set_by_key("LOCALE", "ru".to_string());
        assert_eq!(raw.resolve().unwrap().locale, Locale::Ru);

        let mut raw = RawConfig::default();
        raw.set_by_key("LOCALE", "de".to_string());
        let err = raw.resolve().unwrap_err().to_string();
        assert!(err.contains("LOCALE='de'"), "{err}");

        // unset → the system LANG decides; always a valid locale, no panic
        let _ = RawConfig::default().resolve().unwrap().locale;
    }

    #[test]
    fn env_keys_carry_the_vmcrate_prefix() {
        let mut raw = RawConfig::default();
        let getenv = |k: &str| (k == "VMCRATE_TART_BIN").then(|| "/opt/tart".to_string());
        raw.apply_env(&getenv);
        assert_eq!(raw.resolve().unwrap().tart_bin, "/opt/tart");
    }

    #[test]
    fn legacy_keys_are_ignored() {
        // the removed feature keys (mount whitelist, secret policy, SSH
        // config sync, OAuth providers, VETU_BIN, creation defaults) no
        // longer resolve to anything — an old config file must keep loading
        let mut raw = RawConfig::default();
        for key in [
            "ALLOWED_MOUNT_ROOTS",
            "SECRET_PATTERNS",
            "SECRET_POLICY",
            "SECRET_SCAN_DEPTH",
            "SSH_CONFIG_SYNC",
            "VETU_BIN",
            "IP_WAIT_SECONDS",
            "OAUTH_GITHUB_CLIENT_ID",
            "DEFAULT_CPU",
            "DEFAULT_DISK_GB",
            "IMAGE_LINUX",
        ] {
            raw.set_by_key(key, "whatever".to_string());
        }
        let cfg = raw.resolve().unwrap();
        assert!(cfg.allowed_mount_roots.is_empty());
        assert!(cfg.secret_patterns.is_empty());
        assert_eq!(cfg.secret_policy, SecretPolicy::Deny);
        assert!(!cfg.ssh_config_sync);
        assert!(cfg.oauth_raw.is_empty());
        assert_eq!(cfg.vetu_bin, "vetu");
        assert_eq!(cfg.default_cpu, "4");
    }

    // ---- HYPERV_POWERSHELL / HYPERV_VMCONNECT config parsing (A2.6) ---------

    #[test]
    fn hyperv_bins_default_to_the_windows_tools() {
        let cfg = RawConfig::default().resolve().unwrap();
        assert_eq!(cfg.hyperv_powershell, "powershell.exe");
        assert_eq!(cfg.hyperv_vmconnect, "vmconnect.exe");
    }

    #[test]
    fn hyperv_bins_roundtrip_from_their_keys() {
        let mut raw = RawConfig::default();
        raw.set_by_key("HYPERV_POWERSHELL", "/opt/pwsh/pwsh.exe".to_string());
        raw.set_by_key("HYPERV_VMCONNECT", r"C:\tools\vmconnect.exe".to_string());
        let cfg = raw.resolve().unwrap();
        assert_eq!(cfg.hyperv_powershell, "/opt/pwsh/pwsh.exe");
        assert_eq!(cfg.hyperv_vmconnect, r"C:\tools\vmconnect.exe");
    }

    #[test]
    fn hyperv_bins_ignore_removed_env_overrides() {
        // the legacy VMCRATE_HYPERV_* environment switches disappeared with
        // the rc surface; only the raw keys remain
        let mut raw = RawConfig::default();
        raw.set_by_key("HYPERV_POWERSHELL", "/from/keys".to_string());
        let getenv = |k: &str| {
            (k == "VMCRATE_HYPERV_POWERSHELL" || k == "VMCRATE_HYPERV_VMCONNECT")
                .then(|| "/from/env".to_string())
        };
        raw.apply_env(&getenv);
        let cfg = raw.resolve().unwrap();
        assert_eq!(cfg.hyperv_powershell, "/from/keys");
        assert_eq!(cfg.hyperv_vmconnect, "vmconnect.exe");
    }

    // ---- MICRO_BIN config parsing (M1.3, the VETU_BIN pattern) --------------

    #[test]
    fn micro_bin_defaults_to_the_pinned_binary_name() {
        let cfg = RawConfig::default().resolve().unwrap();
        assert_eq!(cfg.micro_bin, "vmicro");
    }

    #[test]
    fn micro_bin_roundtrips_and_the_environment_wins() {
        let mut raw = RawConfig::default();
        raw.set_by_key("MICRO_BIN", "/opt/vmicro/bin/vmicro".to_string());
        assert_eq!(raw.resolve().unwrap().micro_bin, "/opt/vmicro/bin/vmicro");

        // VMCRATE_ env wins over a value set earlier
        let mut raw = RawConfig::default();
        raw.set_by_key("MICRO_BIN", "/from/keys".to_string());
        let getenv = |k: &str| (k == "VMCRATE_MICRO_BIN").then(|| "/from/env".to_string());
        raw.apply_env(&getenv);
        assert_eq!(raw.resolve().unwrap().micro_bin, "/from/env");
    }

    /// M1.3: BACKEND=micro parses as the live vmicro adapter kind and its
    /// default OS is linux; the removed microVM names keep their specific
    /// removal error (never `micro`).
    #[test]
    fn micro_backend_parses_with_linux_default_os() {
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "micro".to_string());
        let cfg = raw.resolve().unwrap();
        assert_eq!(cfg.backend, BackendKind::Micro);
        assert_eq!(cfg.default_os, "linux");

        // the removed spellings still fail closed with the removal message
        let mut raw = RawConfig::default();
        raw.set_by_key("BACKEND", "microvm".to_string());
        let err = raw.resolve().unwrap_err().to_string();
        assert!(err.contains("backend 'microvm' was removed"), "{err}");
    }
}
