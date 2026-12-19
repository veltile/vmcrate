//! No-I/O Vetu registration off Linux. Retain the descriptive backend
//! kind, while every result-shaped operation refuses the unsupported host.

use super::{Backend, BackendKind, RunMode};
use crate::config::Config;
use anyhow::Result;
use std::{fmt, path::Path};

pub(super) static VETU: UnsupportedVetu = UnsupportedVetu;
pub(super) struct UnsupportedVetu;

#[derive(Debug)]
pub(crate) struct VetuRequiresLinux;

impl fmt::Display for VetuRequiresLinux {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("backend 'vetu' requires a Linux host")
    }
}

impl std::error::Error for VetuRequiresLinux {}

fn requires_linux<T>() -> Result<T> {
    Err(VetuRequiresLinux.into())
}

impl Backend for UnsupportedVetu {
    fn kind(&self) -> BackendKind {
        BackendKind::Vetu
    }

    fn require(&self, _cfg: &Config) -> Result<()> {
        requires_linux()
    }

    fn version(&self, _cfg: &Config) -> String {
        "unavailable".to_string()
    }

    fn list(&self, _cfg: &Config) -> Result<Vec<String>> {
        requires_linux()
    }

    fn exists(&self, _cfg: &Config, _name: &str) -> Result<bool> {
        requires_linux()
    }

    fn state(&self, _cfg: &Config, _name: &str) -> Option<String> {
        // The legacy human info view displays None as "missing".
        Some("unknown".into())
    }

    fn state_checked(&self, _cfg: &Config, _name: &str) -> Result<Option<String>> {
        requires_linux()
    }

    fn state_checked_timeout(
        &self,
        _cfg: &Config,
        _name: &str,
        _timeout: std::time::Duration,
    ) -> Result<Option<String>> {
        requires_linux()
    }

    fn running(&self, _cfg: &Config, _name: &str) -> bool {
        false
    }

    fn ip(&self, _cfg: &Config, _name: &str) -> Option<String> {
        None
    }

    fn require_running(&self, _cfg: &Config, _name: &str) -> Result<String> {
        requires_linux()
    }

    fn pull(&self, _cfg: &Config, _image: &str) -> Result<()> {
        requires_linux()
    }

    fn clone(&self, _cfg: &Config, _image: &str, _name: &str) -> Result<()> {
        requires_linux()
    }

    fn set_resources(&self, _cfg: &Config, _name: &str, _cpu: &str, _memory: &str) -> Result<()> {
        requires_linux()
    }

    fn set_disk_size(&self, _cfg: &Config, _name: &str, _disk_gb: &str) -> Result<()> {
        requires_linux()
    }

    fn stop(&self, _cfg: &Config, _name: &str) {}

    fn stop_checked(
        &self,
        _cfg: &Config,
        _name: &str,
        _timeout: std::time::Duration,
    ) -> Result<()> {
        requires_linux()
    }

    fn delete(&self, _cfg: &Config, _name: &str) {}

    fn delete_checked_timeout(
        &self,
        _cfg: &Config,
        _name: &str,
        _timeout: std::time::Duration,
    ) -> Result<()> {
        requires_linux()
    }

    fn run_detached(&self, _cfg: &Config, _args: &[String], _log_file: &Path) -> Result<u32> {
        requires_linux()
    }

    fn run_mode_from_ps(&self, _ps: &[String], _name: &str) -> Option<RunMode> {
        None
    }

    fn build_run_args(
        &self,
        _gui: bool,
        _os: &str,
        _rosetta: &str,
        _mounts: &[crate::state::Mount],
        _vm_sync_root: &Path,
    ) -> Vec<String> {
        Vec::new()
    }

    fn describe_run(&self, _cfg: &Config, _args: &[String]) -> String {
        VetuRequiresLinux.to_string()
    }
}
