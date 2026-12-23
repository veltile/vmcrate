//! Execution context: config + state + shared command helpers.

use crate::config::Config;
use crate::state::State;
use anyhow::Result;

/// Shared resolved configuration and state for a command invocation.
#[derive(Debug)]
pub struct Ctx {
    /// Loaded user and environment configuration.
    pub cfg: Config,
    /// Filesystem state store.
    pub state: State,
}

impl Ctx {
    /// Load configuration and construct a state handle without creating any
    /// state directories. The whole released surface is read-only
    /// admission + observation: state is created only by the provider
    /// adapters under an exclusive operation lock.
    ///
    /// # Errors
    ///
    /// Returns the [`crate::config::load`] errors (a removed backend name, an
    /// unknown `BACKEND`, or an invalid `LOCALE`).
    pub fn from_env_read_only() -> Result<Self> {
        let cfg = crate::config::load()?;
        let state = State::new(cfg.state_dir.clone());
        Ok(Self { cfg, state })
    }

    /// Configuration with the backend recorded for one VM. Older metadata
    /// keeps using the process-wide backend selection. A per-VM conf naming
    /// a backend removed with the microVM runtime (R0.4c) fails closed with
    /// the specific removal message.
    ///
    /// # Errors
    ///
    /// Returns an error when the VM conf cannot be read, names a backend
    /// removed with the microVM runtime, or records an unknown `BACKEND`.
    // Structural debt (r11-s4c inventory): nested dispatch/teardown block; extraction deferred to a dedicated brief.
    #[allow(clippy::excessive_nesting)]
    pub fn config_for_vm(&self, name: &str) -> Result<Config> {
        let mut cfg = self.cfg.clone();
        if self.state.conf_file(name).exists() {
            let conf = self.state.read_conf(name)?;
            if let Some(value) = conf.get("BACKEND") {
                if let Some(message) = crate::backends::BackendKind::removed_backend_error(value) {
                    return Err(anyhow::anyhow!("VM '{name}': {message}"));
                }
                cfg.backend = crate::backends::BackendKind::parse(value)
                    .ok_or_else(|| anyhow::anyhow!("VM '{name}' has unknown BACKEND='{value}'"))?;
            }
        }
        Ok(cfg)
    }
}
