//! vmcrate configuration.
//!
//! Source priority (weakest to strongest):
//!   defaults → config.toml (~/.config/vmcrate/config.toml)
//!          → VMCRATE_* environment variables (on top of everything).
//!
//! Config keys are UPPER_SNAKE internally (TOML is snake_case, flattened one
//! level: `[image] linux = …` → IMAGE_LINUX); environment variables carry the
//! `VMCRATE_` prefix (VMCRATE_BACKEND, VMCRATE_STATE_DIR, VMCRATE_LOCALE, …).
//! The state dir is `~/.vmcrate` (overridable via VMCRATE_STATE_DIR).
//!
//! The release candidate keeps the keys the declarative `project` surface and
//! the adapters honour: STATE_DIR, BACKEND, LOCALE, VM_NAME_PREFIX, TART_BIN,
//! MICRO_BIN and the Hyper-V tool paths. The legacy feature keys (OAuth
//! providers, mount whitelist, secret-scan policy, SSH config sync, IP wait,
//! per-OS creation defaults, VETU_BIN) disappeared with their code.

use crate::backends::BackendKind;
use crate::i18n::Locale;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::{env, fs};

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

/// Resolved vmcrate settings from defaults, file configuration, and environment.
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
    /// Raw `OAUTH_*` keys collected from config.toml and the environment.
    /// Always empty now: the legacy OAuth provider feature was removed with
    /// the rc surface; the field stays for state-struct compatibility.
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

/// Untyped config values, filled layer by layer.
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

    fn apply_map(&mut self, m: &BTreeMap<String, String>) {
        for (k, v) in m {
            if !v.is_empty() {
                self.set_by_key(k, v.clone());
            }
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

    fn resolve(self) -> Result<Config> {
        let v = |o: &Option<String>, d: &str| o.clone().unwrap_or_else(|| d.to_string());
        let home = crate::platform::home_dir().to_string_lossy().to_string();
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

/// Config loading: config.toml → VMCRATE_* environment → defaults.
pub fn load() -> Result<Config> {
    let getenv = |k: &str| env::var(k).ok().filter(|v| !v.is_empty());
    let home = crate::platform::home_dir().to_string_lossy().to_string();
    let mut raw = RawConfig::default();

    let toml_path = Path::new(&home).join(".config/vmcrate/config.toml");
    if toml_path.is_file() {
        raw.apply_map(&read_toml(&toml_path)?);
    }

    raw.apply_env(&getenv);
    raw.resolve()
}

fn read_toml(p: &Path) -> Result<BTreeMap<String, String>> {
    let src = fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))?;
    let doc: BTreeMap<String, toml::Value> =
        toml::from_str(&src).with_context(|| format!("invalid TOML: {}", p.display()))?;
    Ok(toml_to_map(doc))
}

/// Top-level scalars and one-level tables: `[image] linux = …` → IMAGE_LINUX.
fn toml_to_map(doc: BTreeMap<String, toml::Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, val) in doc {
        let key = k.to_uppercase();
        match val {
            // one-level nested tables flatten into UPPER_SNAKE keys
            toml::Value::Table(t) => {
                for (sk, sv) in t {
                    if let Some(s) = value_to_string(sv) {
                        out.insert(format!("{key}_{sk}").to_uppercase(), s);
                    }
                }
            }
            _ => {
                if let Some(s) = value_to_string(val) {
                    out.insert(key, s);
                }
            }
        }
    }
    out
}

fn value_to_string(v: toml::Value) -> Option<String> {
    match v {
        toml::Value::String(s) => Some(s),
        toml::Value::Integer(i) => Some(i.to_string()),
        toml::Value::Float(f) => Some(f.to_string()),
        toml::Value::Boolean(b) => Some(b.to_string()),
        toml::Value::Datetime(d) => Some(d.to_string()),
        // Root/pattern arrays are joined with the same separator as the sh format.
        toml::Value::Array(a) => {
            let mut parts = Vec::new();
            for item in a {
                parts.push(value_to_string(item)?);
            }
            Some(parts.join(":"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_env_precedence() {
        let mut raw = RawConfig::default();
        raw.set_by_key("TART_BIN", "/opt/tart".to_string()); // as if from config.toml
        // environment variables carry the VMCRATE_ prefix — bare names are ignored
        let getenv = |k: &str| (k == "VMCRATE_MICRO_BIN").then(|| "/data/vmicro".to_string());
        raw.apply_env(&getenv); // env wins over everything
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

    #[test]
    fn toml_keys_map_and_booleans_stringify() {
        let dir = crate::testutil::TempDir::new(Path::new(&env::temp_dir()), "toml");
        let f = dir.path().join("c.toml");
        fs::write(&f, "state_dir = \"/s\"\nmicro_bin = \"/m\"\n").unwrap();
        let m = read_toml(&f).unwrap();
        assert_eq!(m["STATE_DIR"], "/s");
        assert_eq!(m["MICRO_BIN"], "/m");
    }

    #[test]
    fn toml_image_table_flattens() {
        // state_dir is top-level; linux lives inside the [image] table — the
        // flattened key is simply unknown now (kept parsing, dropped effect)
        let src = "state_dir = \"/s\"\n\n[image]\nlinux = \"ghcr.io/x/ubuntu:24.04\"\n";
        let doc: BTreeMap<String, toml::Value> = toml::from_str(src).unwrap();
        let m = toml_to_map(doc);
        assert_eq!(m["IMAGE_LINUX"], "ghcr.io/x/ubuntu:24.04");
        assert_eq!(m["STATE_DIR"], "/s");
    }

    // ---- HYPERV_POWERSHELL / HYPERV_VMCONNECT config parsing (A2.6) ---------

    #[test]
    fn hyperv_bins_default_to_the_windows_tools() {
        let cfg = RawConfig::default().resolve().unwrap();
        assert_eq!(cfg.hyperv_powershell, "powershell.exe");
        assert_eq!(cfg.hyperv_vmconnect, "vmconnect.exe");
    }

    #[test]
    fn hyperv_bins_roundtrip_from_toml_keys() {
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
        // the rc surface; only the config-file keys remain
        let mut raw = RawConfig::default();
        raw.set_by_key("HYPERV_POWERSHELL", "/from/toml".to_string());
        let getenv = |k: &str| {
            (k == "VMCRATE_HYPERV_POWERSHELL" || k == "VMCRATE_HYPERV_VMCONNECT")
                .then(|| "/from/env".to_string())
        };
        raw.apply_env(&getenv);
        let cfg = raw.resolve().unwrap();
        assert_eq!(cfg.hyperv_powershell, "/from/toml");
        assert_eq!(cfg.hyperv_vmconnect, "vmconnect.exe");
    }

    // ---- MICRO_BIN config parsing (M1.3, the VETU_BIN pattern) --------------

    #[test]
    fn micro_bin_defaults_to_the_pinned_binary_name() {
        let cfg = RawConfig::default().resolve().unwrap();
        assert_eq!(cfg.micro_bin, "vmicro");
    }

    #[test]
    fn micro_bin_roundtrips_from_toml_and_env_keys() {
        // TOML key
        let mut raw = RawConfig::default();
        raw.set_by_key("MICRO_BIN", "/opt/vmicro/bin/vmicro".to_string());
        assert_eq!(raw.resolve().unwrap().micro_bin, "/opt/vmicro/bin/vmicro");

        // VMCRATE_ env wins over the TOML layer
        let mut raw = RawConfig::default();
        raw.set_by_key("MICRO_BIN", "/from/toml".to_string());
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
