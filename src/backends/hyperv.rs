//! The Hyper-V backend: Microsoft Hyper-V driven through its PowerShell
//! surface (`powershell.exe -NoProfile -NonInteractive -Command …`).
//! Implementation behind `crate::api` — domain code never imports this
//! module directly.
//!
//! Status: `implemented (shim-tested)`. Every operation is covered by the
//! shim suite in this module (a fake `powershell.exe` that logs argv and
//! simulates the Hyper-V cmdlets with `FAKE_*` failure modes). No live
//! Hyper-V host is exercised by CI — the PowerShell contract below is
//! assembled from pinned upstream cmdlet semantics and still awaits a live
//! Windows host gate.
//!
//! cfg posture (the `fsx::windows` seam pattern, mirrored): the real adapter
//! compiles on Windows hosts **and for test builds everywhere**, so the
//! PowerShell shim suite runs in the macOS/Linux gate; production Unix
//! builds compile only the fail-closed stub ([`other_impl`]), which refuses
//! every operation with a clear Windows-host error. The single admission
//! decision stays in `backends::select` (Hyper-V).
//!
//! PowerShell contract (one `-Command` script per operation; every name and
//! path travels single-quote-escaped via [`windows_impl::ps_quote`]):
//!
//! - op — script (abridged) — notes
//! - require — `Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All` (fallback `Microsoft-Hyper-V`) must be `Enabled`, then `Get-Command Get-VM` must exist — exit 21 = feature off, exit 22 = management tools missing
//! - version — `'PowerShell ' + $PSVersionTable.PSVersion.ToString()` — the driving PowerShell version — Hyper-V itself has no CLI version
//! - clone — `New-VHD -ParentPath … -Path … -Differencing` (else `Copy-Item -LiteralPath` when the module is absent), then `New-VM -Name … -MemoryStartupBytes … -VHDPath …` — differencing disk keeps the parent read-only; full copy is the fallback
//! - set_resources — `Set-VM -Name … -ProcessorCount … -MemoryStartupBytes … -StaticMemory` — persisted in the VM config, mirrored into the registry marker
//! - set_disk_size — `Resize-VHD -LiteralPath … -SizeBytes …` behind a `Get-Command Resize-VHD` probe — exit 44 = Resize-VHD missing → fail closed (grow only — shrinking errors upstream)
//! - run_detached — `Start-VM -Name …` (detached PowerShell, output into the log file); GUI additionally spawns `vmconnect.exe localhost \<name\>` detached — the \<name\> here is the Hyper-V VM name — headless = Start-VM alone; GUI = Start-VM + the Enhanced Session viewer
//! - state_checked* — `try { (Get-VM -Name …).State } catch { 'NotFound' }` — `Running` → running, `NotFound` → absent, known off-ish states → stopped, anything else → error
//! - ip — `(Get-VMNetworkAdapter -VMName … — … IPAddresses
//! - stop` / `stop_checked — `Stop-VM -Name … -Force` — forced power-off inside the caller's deadline
//! - delete` / `delete_checked_timeout — `Remove-VM -Name … -Force`, then the per-VM state dir (differencing disk + marker) is removed — Remove-VM leaves the VHD behind on purpose — our dir carries it
//! - list` / `exists — the per-VM registry below (Get-VM state rides on `state_checked`) — vmcrate-managed VMs only — foreign host VMs never leak into `list`
//! - push mounts (A2.3) — `Enable-VMIntegrationService -VMName … -Name 'Guest Service Interface'`, then per file `Copy-VMFile -VMName … -FileSource Host -Source … -Destination … -CreateFullPath -Force` (chunked scripts, in-script retry until an internal deadline so a booting guest is waited out) — `host_mounts = limited`: one-way push-copy snapshot at start — no virtiofs, no live sync, `ro` is not enforceable on the guest copy, guest→host sync-back is not implemented (the adapter exposes no pull path and never will silently)
//!
//! Per-VM layout (this module is the vmcrate registry — Hyper-V keeps no
//! per-tool record): `$STATE_DIR/hyperv/\<vm\>/vm.conf` (0600 marker: base
//! image, parent disk, per-VM differencing disk, resources) plus the
//! differencing disk `disk.vhdx` in the same directory. Images are local
//! VHDX/VHD parent disks; remote registry references have no verified
//! Hyper-V download path and fail closed in `pull`.
//!
//! ## Mount push-copy semantics (A2.3, `host_mounts = limited`) — pre-removal history
//!
//! Pre-removal history (the `vmcrate mount` surface was removed with the legacy CLI;
//! no shipped path reaches this adapter — Unix builds compile only the fail-closed
//! stub), kept for the Windows work. Hyper-V has no shared-folder device, so mounts
//! were materialized as a **one-way snapshot copied into the guest at start**,
//! mirroring the tart integration points: `build_run_args` encodes each mount as a
//! `--push-mount=\<alias\>:\<source\>:\<os\>` run argument (the tart analogue is
//! `--dir=NAME:HOST_PATH`; sanitized mounts encode the secret-free copy under
//! `vm_sync_root`), and `run_detached` — which the start flow calls with those arguments — consumes the markers and drives `Copy-VMFile`. The honest limits of the capability:
//!
//! - **Snapshot, not a share.** The guest receives a copy at start; host
//!   edits afterwards never reach the guest and guest edits never reach the
//!   host (sync-back is out of scope — there is no pull path; anything that
//!   would request one fails closed). The `vmcrate mount add`/`sync` commands
//!   this described were removed; "applied on start" is gone with them.
//! - **`ro` is advisory here.** Files land writable in the guest; the
//!   read-only flag cannot be enforced through `Copy-VMFile`.
//! - **Content filters.** Only regular files are pushed (empty directories
//!   materialize nothing); host symlinks are never followed; the walk is
//!   deterministic and hard-capped (see [`windows_impl::PUSH_MAX_FILES`]).
//! - **Destinations.** Linux guests receive files under `/mnt/shared/\<alias\>/`
//!   (matching `GuestOs::Linux::mount_root`, which the start flow prints);
//!   Windows guests under `C:\ProgramData\vmcrate\mounts\\<alias\>\` (the
//!   provisional `Z:\` display root is a virtiofs concept that `Copy-VMFile`
//!   does not honor). macOS guests are a tart capability and fail closed.
//! - **Host paths are colon-free.** The mount-spec grammar
//!   (`PATH[:ALIAS][:flags]`) rejects `:` in host paths upstream — the same
//!   constraint as tart's `--dir` — so Windows drive-letter sources
//!   (`C:\proj`) cannot be pushed; the marker parser refuses rather than
//!   splits incorrectly.
//! - **Timing.** `Copy-VMFile` needs the `Guest Service Interface`
//!   integration service and a booted guest; each chunk's script enables the
//!   service (idempotent) and retries until an internal deadline, then fails
//!   the start closed. A VM that already booted may keep running after a
//!   failed push — the error points at `vmcrate stop`.

/// The singleton Hyper-V backend (stateless — the configuration carries settings).
pub(crate) static HYPERV: HyperVBackend = HyperVBackend;

/// Microsoft Hyper-V via its PowerShell management surface (Windows hosts,
/// Windows/Linux guests).
pub(crate) struct HyperVBackend;

/// The PowerShell adapter. Compiled on Windows hosts and for test builds
/// everywhere (`fsx::windows` seam posture), so the shim suite below runs in
/// the macOS/Linux gate; production Unix builds never see this module.
#[cfg(any(windows, test))]
mod windows_impl;

/// The Hyper-V adapter is Windows-only: PowerShell's Hyper-V surface
/// (`Get-VM`/`Start-VM`) does not exist on other hosts, so every operation
/// fails closed there — never degrade silently on a platform the contract
/// does not cover. Production Unix builds compile only this stub; test
/// builds compile the real adapter instead (see [`windows_impl`]).
#[cfg(not(any(windows, test)))]
mod other_impl {
    use super::HyperVBackend;
    use crate::backends::{Backend, BackendKind, RunMode};
    use crate::config::Config;
    use anyhow::Result;
    use std::path::Path;

    fn windows_only<T>() -> Result<T> {
        anyhow::bail!(
            "the 'hyperv' backend requires a Windows host: every operation shells out to \
             powershell.exe (Get-VM/Start-VM) and fails closed everywhere else"
        )
    }

    impl Backend for HyperVBackend {
        fn kind(&self) -> BackendKind {
            BackendKind::HyperV
        }

        fn require(&self, _cfg: &Config) -> Result<()> {
            windows_only()
        }

        fn version(&self, _cfg: &Config) -> String {
            "unavailable".to_string()
        }

        fn list(&self, _cfg: &Config) -> Result<Vec<String>> {
            windows_only()
        }

        fn exists(&self, _cfg: &Config, _name: &str) -> Result<bool> {
            windows_only()
        }

        fn state(&self, _cfg: &Config, _name: &str) -> Option<String> {
            None
        }

        fn state_checked(&self, _cfg: &Config, _name: &str) -> Result<Option<String>> {
            windows_only()
        }

        fn state_checked_timeout(
            &self,
            _cfg: &Config,
            _name: &str,
            _timeout: std::time::Duration,
        ) -> Result<Option<String>> {
            windows_only()
        }

        fn running(&self, _cfg: &Config, _name: &str) -> bool {
            false
        }

        fn ip(&self, _cfg: &Config, _name: &str) -> Option<String> {
            None
        }

        fn require_running(&self, _cfg: &Config, _name: &str) -> Result<String> {
            windows_only()
        }

        fn pull(&self, _cfg: &Config, _image: &str) -> Result<()> {
            windows_only()
        }

        fn clone(&self, _cfg: &Config, _image: &str, _name: &str) -> Result<()> {
            windows_only()
        }

        fn set_resources(
            &self,
            _cfg: &Config,
            _name: &str,
            _cpu: &str,
            _memory: &str,
        ) -> Result<()> {
            windows_only()
        }

        fn set_disk_size(&self, _cfg: &Config, _name: &str, _disk_gb: &str) -> Result<()> {
            windows_only()
        }

        fn stop(&self, _cfg: &Config, _name: &str) {}

        fn stop_checked(
            &self,
            _cfg: &Config,
            _name: &str,
            _timeout: std::time::Duration,
        ) -> Result<()> {
            windows_only()
        }

        fn delete(&self, _cfg: &Config, _name: &str) {}

        fn delete_checked_timeout(
            &self,
            _cfg: &Config,
            _name: &str,
            _timeout: std::time::Duration,
        ) -> Result<()> {
            windows_only()
        }

        fn run_detached(&self, _cfg: &Config, _args: &[String], _log_file: &Path) -> Result<u32> {
            windows_only()
        }

        fn run_mode_from_ps(&self, _ps: &[String], _name: &str) -> Option<RunMode> {
            None
        }

        fn build_run_args(
            &self,
            _gui: bool,
            _os: &str,
            _rosetta: &str,
            _mounts: crate::backends::RunMounts<'_>,
        ) -> Vec<String> {
            Vec::new()
        }

        fn describe_run(&self, _cfg: &Config, _args: &[String]) -> String {
            "Hyper-V backend is not enabled".to_string()
        }
    }
}
