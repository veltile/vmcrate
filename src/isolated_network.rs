//! Tart `--net-fd` attachment with a discard-only userspace datagram drain.
//!
//! This primitive intentionally has no forwarding sockets, NAT, DNS, or
//! fallback path. The datagram FD is the only network attachment passed to
//! Tart. A future broker must use a separate explicit host service channel.

#[cfg(unix)]
use anyhow::{Context, Result, bail};
#[cfg(unix)]
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Child, ExitStatus};
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::thread::JoinHandle;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
#[derive(Debug, Clone)]
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct IsolatedNetworkConfig {
    pub tart_bin: PathBuf,
    pub vm_name: String,
    pub log_path: PathBuf,
    /// Arguments are extra non-network run options. Network, mounts, and VM
    /// identity are controlled by this module and cannot be overridden.
    pub run_args: Vec<String>,
    pub home: Option<PathBuf>,
}

#[cfg(unix)]
struct IsolatedVm {
    child: Child,
    drainer: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl IsolatedVm {
    /// Launch is Unix-only by nature: it hands a datagram socketpair endpoint
    /// to Tart via `--net-fd` and clears CLOEXEC in `pre_exec`. Non-Unix
    /// hosts fail closed instead of launching an unisolated VM (house
    /// pattern of `fsx::windows` / `backends::BackendKind::select`).
    #[cfg(unix)]
    pub(crate) fn launch(config: &IsolatedNetworkConfig) -> Result<Self> {
        validate_config(config)?;
        let (host_fd, peer_fd) =
            datagram_pair().context("isolated launch stage: create Unix datagram socketpair")?;
        let actual_fd = peer_fd.as_raw_fd();
        let mut command = Command::new(&config.tart_bin);
        command
            .arg("run")
            .args(["--no-graphics", "--no-audio", "--no-clipboard"]);
        command.arg(format!("--net-fd={actual_fd}"));
        command.args(&config.run_args).arg(&config.vm_name);
        command.env_clear();
        command.env("PATH", "/usr/bin:/bin:/opt/homebrew/bin");
        if let Some(home) = &config.home {
            command.env("HOME", home);
        }
        let log = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&config.log_path)
            .with_context(|| {
                format!(
                    "cannot create private Tart log {}",
                    config.log_path.display()
                )
            })?;
        let stderr = log
            .try_clone()
            .context("cannot duplicate Tart log handle")?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr));
        // Rust's child FD setup honors CLOEXEC. Clear it only for the exact
        // peer descriptor immediately before exec; do not assume FD 3.
        unsafe {
            command.pre_exec(move || clear_cloexec(actual_fd));
        }
        let mut child = command
            .spawn()
            .context("isolated launch stage: spawn Tart with selected datagram FD")?;
        drop(peer_fd);
        let drainer = thread::Builder::new()
            .name(format!("vmcrate-netdrain-{}", child.id()))
            .spawn(move || drain_and_drop(host_fd))
            .context("isolated launch stage: start discard-only network drainer")?;
        // A launch can fail immediately (invalid Tart options, absent VM).
        thread::sleep(Duration::from_millis(100));
        if let Some(status) = child
            .try_wait()
            .context("isolated launch stage: inspect Tart child after spawn")?
        {
            let _ = drainer.join();
            bail!("Tart isolated-network launch exited immediately ({status})");
        }
        Ok(Self {
            child,
            drainer: Some(drainer),
        })
    }

    /// Fail closed: the isolated network attachment depends on Unix datagram
    /// socketpairs and exec-time descriptor control.
    #[cfg(not(unix))]
    pub fn launch(_config: &IsolatedNetworkConfig) -> Result<Self> {
        bail!(
            "isolated Tart network launches require Unix datagram socketpairs and \
             --net-fd descriptor passing; Windows hosts are not supported yet"
        )
    }

    /// Stop only the Tart child owned by this handle. It does not issue
    /// `tart stop <name>`, which could affect a later VM generation.
    pub(crate) fn stop(&mut self) -> Result<ExitStatus> {
        if let Some(status) = self
            .child
            .try_wait()
            .context("cannot inspect owned Tart process")?
        {
            self.join_drainer();
            return Ok(status);
        }
        self.child
            .kill()
            .context("cannot stop owned Tart process")?;
        let status = self
            .child
            .wait()
            .context("cannot reap owned Tart process")?;
        self.join_drainer();
        Ok(status)
    }

    /// The PID of the owned Tart child and the kernel start time that makes
    /// it unforgeable against PID reuse. `None` once the child has exited or
    /// the kernel cannot report its start time.
    pub(crate) fn held_identity(&self) -> Option<crate::backends::tart::ProcessIdentity> {
        crate::backends::tart::process_identity(self.child.id())
    }

    /// Wait for the owned child to exit on its own (the guest powered off).
    /// Never signals it: a managed stop is requested through the guest agent
    /// by the caller, and this handle only observes the result. `Ok(None)`
    /// means the deadline elapsed with the child still running — the outcome
    /// is then unknown and nothing here releases or kills anything.
    pub(crate) fn wait_exit_until(
        &mut self,
        deadline: std::time::Instant,
    ) -> Result<Option<ExitStatus>> {
        loop {
            if let Some(status) = self
                .child
                .try_wait()
                .context("cannot inspect owned Tart process")?
            {
                self.join_drainer();
                return Ok(Some(status));
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(50).min(remaining));
        }
    }

    fn join_drainer(&mut self) {
        if let Some(join) = self.drainer.take() {
            let _ = join.join();
        }
    }
}

/// A detached holder for one isolated Tart machine. The VM's only network
/// attachment is the host end of a datagram socketpair, and this process is
/// what keeps that end open and drained: while it lives the wire is dead by
/// construction, and if it dies the socket closes and the guest still has no
/// network. The holder owns nothing else — it publishes the child's identity
/// once and then reports the exit status.
#[cfg(unix)]
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct HolderConfig {
    pub tart_bin: PathBuf,
    pub vm_name: String,
    pub log_path: PathBuf,
    pub home: Option<PathBuf>,
    /// Where the holder publishes `{pid, start_seconds}` of the Tart child
    /// as soon as it is running (0600, exclusive and synced). It is retained
    /// after child exit as attempt evidence, not a liveness assertion.
    pub runtime_path: PathBuf,
}

/// Entry point of the hidden holder process. Returns the Tart child's exit
/// status code; a launch failure is an error. A published identity remains
/// immutable evidence even after the directly owned child exits.
#[cfg(unix)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn serve_holder(config: &HolderConfig) -> Result<i32> {
    let mut vm = IsolatedVm::launch(&IsolatedNetworkConfig {
        tart_bin: config.tart_bin.clone(),
        vm_name: config.vm_name.clone(),
        log_path: config.log_path.clone(),
        run_args: Vec::new(),
        home: config.home.clone(),
    })?;
    let Some(identity) = vm.held_identity() else {
        // The child was reaped between launch and publication: report, never
        // publish an identity that no longer exists.
        let status = vm.stop()?;
        bail!("Tart child exited before its identity could be published ({status})");
    };
    publish_identity(&config.runtime_path, &identity)?;
    // 366 days: the holder observation window. `Duration::from_days` is
    // still an unstable library feature on the pinned toolchain, so the
    // seconds form stays.
    #[allow(clippy::duration_suboptimal_units)]
    let status = vm
        .wait_exit_until(std::time::Instant::now() + Duration::from_secs(86_400 * 366))?
        .context("Tart child outlived the holder observation window")?;
    // The holder never kills the VM on exit: Drop only acts while the child
    // is running, and the child has just exited.
    drop(vm);
    // Retain the exact publication. A later observer must check the kernel
    // and the recorded attempt; no pathname deletion follows child exit.
    Ok(status.code().unwrap_or(1))
}

/// Write the held identity so a later CLI process can verify it against the
/// kernel's own record instead of trusting this file.
#[cfg(unix)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn publish_identity(
    path: &std::path::Path,
    identity: &crate::backends::tart::ProcessIdentity,
) -> Result<()> {
    write_new_private_record(path, &serde_json::to_string(identity)?)
}

/// Exclusive, durable publication within an already-existing owner-private
/// directory. A crash can leave an incomplete record (which a reader must
/// refuse); a pre-existing record is never opened for writing or replaced.
#[cfg(unix)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn write_new_private_record(path: &std::path::Path, text: &str) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::MetadataExt as _;
    let parent = path.parent().context("record path has no parent")?;
    let leaf = path.file_name().context("record path has no filename")?;
    let leaf = std::ffi::CString::new(leaf.as_encoded_bytes())?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)?;
    let before = dir.metadata()?;
    // SAFETY: geteuid is a read-only process credential query.
    let uid = unsafe { libc::geteuid() };
    if !before.is_dir() || before.mode() & 0o777 != 0o700 || before.uid() != uid {
        bail!("record directory must be owner-private mode 0700");
    }
    // SAFETY: held directory fd and NUL-terminated single-component name;
    // O_EXCL never opens or overwrites an existing record.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("cannot exclusively publish Tart record");
    }
    // SAFETY: successful openat created a new fd solely owned by this call.
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    dir.sync_all()?;
    let held = file.metadata()?;
    let named = fs::symlink_metadata(path)?;
    let after = fs::symlink_metadata(parent)?;
    if !after.is_dir()
        || (after.dev(), after.ino()) != (before.dev(), before.ino())
        || !named.is_file()
        || (named.dev(), named.ino()) != (held.dev(), held.ino())
        || crate::state::read_vm_metadata(path)?.as_deref() != Some(text)
    {
        bail!("Tart publication changed during creation; retaining its record");
    }
    Ok(())
}

/// Read immutable launch evidence without conflating a malformed file with
/// its absence. The holder may still be writing a newly created record.
#[cfg(unix)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn read_published_identity(
    path: &std::path::Path,
) -> Result<Option<crate::backends::tart::ProcessIdentity>> {
    crate::state::read_vm_metadata(path)?
        .map(|bytes| serde_json::from_str(&bytes).context("malformed Tart launch publication"))
        .transpose()
}

#[cfg(unix)]
impl Drop for IsolatedVm {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        self.join_drainer();
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::items_after_test_module)] // test module precedes staged helpers; moving them would churn the file
mod tests {
    use super::{clear_cloexec, datagram_pair, read_published_identity};
    use crate::backends::tart::ProcessIdentity;
    use std::fs;
    use std::mem::size_of;
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use std::time::Duration;

    #[test]
    fn reading_publication_never_removes_or_rewrites_evidence() {
        let dir = crate::testutil::TempDir::new(&std::env::temp_dir(), "tart-publication-retained");
        let path = dir.join("runtime.json");
        let identity = ProcessIdentity {
            pid: 4242,
            start_seconds: 7,
        };
        assert!(read_published_identity(&path).unwrap().is_none());
        let bytes = serde_json::to_vec(&identity).unwrap();
        fs::write(&path, &bytes).unwrap();
        assert_eq!(read_published_identity(&path).unwrap(), Some(identity));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        fs::write(&path, b"{").unwrap();
        assert!(read_published_identity(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"{");
    }

    #[test]
    // Structural debt (r11-s5 inventory): long socket-fixture sequence whose assertion order stays untouched; a behavior-preserving split needs its own reviewed brief.
    #[allow(clippy::too_many_lines)]
    fn selected_datagram_fd_stays_connected_across_exec() {
        let (host, peer) = datagram_pair().unwrap();
        let peer_fd = peer.as_raw_fd();
        let mut actual_type = 0;
        let mut type_len = libc::socklen_t::try_from(size_of::<libc::c_int>()).unwrap();
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    peer_fd,
                    libc::SOL_SOCKET,
                    libc::SO_TYPE,
                    (&raw mut actual_type).cast(),
                    &raw mut type_len,
                )
            },
            0
        );
        assert_eq!(actual_type, libc::SOCK_DGRAM);
        let mut peer_address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut peer_address_len =
            libc::socklen_t::try_from(size_of::<libc::sockaddr_storage>()).unwrap();
        assert_eq!(
            unsafe {
                libc::getpeername(
                    peer_fd,
                    (&raw mut peer_address).cast(),
                    &raw mut peer_address_len,
                )
            },
            0,
            "socketpair peer must be connected before exec"
        );
        assert_eq!(libc::c_int::from(peer_address.ss_family), libc::AF_UNIX);
        assert_ne!(
            unsafe { libc::fcntl(peer_fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0,
            "socketpair descriptors must start close-on-exec"
        );

        // Exercise the same exact-FD CLOEXEC clear used for Tart. The Python
        // child verifies socket type/peer and sends a datagram back.
        let fd_arg = peer_fd.to_string();
        let mut child = Command::new("python3");
        child
            .arg("-c")
            .arg("import socket,sys; s=socket.socket(fileno=int(sys.argv[1])); assert s.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)==socket.SOCK_DGRAM; s.getpeername(); s.send(b'fd-survived-exec')")
            .arg(fd_arg);
        unsafe {
            child.pre_exec(move || clear_cloexec(peer_fd));
        }
        let mut process = child.spawn().expect("spawn FD verification helper");
        drop(peer);

        let mut pollfd = libc::pollfd {
            fd: host.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(
            unsafe {
                libc::poll(
                    &raw mut pollfd,
                    1,
                    i32::try_from(Duration::from_secs(2).as_millis()).unwrap(),
                )
            },
            1,
            "child datagram did not reach connected host endpoint"
        );
        let mut bytes = [0u8; 64];
        let received =
            unsafe { libc::recv(host.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len(), 0) };
        assert_eq!(&bytes[..received.cast_unsigned()], b"fd-survived-exec");
        assert!(process.wait().unwrap().success());

        let host_flags = unsafe { libc::fcntl(host.as_raw_fd(), libc::F_GETFL) };
        assert!(host_flags >= 0);
        assert_eq!(host_flags & libc::O_NONBLOCK, 0);

        let mut read_timeout: libc::timeval = unsafe { std::mem::zeroed() };
        let mut read_timeout_len =
            libc::socklen_t::try_from(std::mem::size_of::<libc::timeval>()).unwrap();
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    host.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw mut read_timeout).cast(),
                    &raw mut read_timeout_len,
                )
            },
            0
        );
        assert_eq!((read_timeout.tv_sec, read_timeout.tv_usec), (0, 0));
    }
}

#[cfg(unix)]
fn validate_config(config: &IsolatedNetworkConfig) -> Result<()> {
    if config.vm_name.is_empty()
        || config.vm_name.contains('/')
        || config.vm_name.bytes().any(|b| b.is_ascii_control())
    {
        bail!("invalid Tart VM name for isolated launch");
    }
    if config.tart_bin.as_os_str().is_empty() {
        bail!("Tart binary path is empty");
    }
    if config.log_path.as_os_str().is_empty() {
        bail!("isolated Tart log path is empty");
    }
    if config
        .run_args
        .iter()
        .any(|arg| arg.starts_with("--net-") || arg.starts_with("--dir") || arg == "--rosetta")
    {
        bail!(
            "isolated Tart launch does not accept alternate networking, mounts, or Rosetta arguments"
        );
    }
    if let Some(parent) = config.log_path.parent() {
        let meta = fs::symlink_metadata(parent).with_context(|| {
            format!("cannot inspect private log directory {}", parent.display())
        })?;
        if !meta.is_dir() || meta.file_type().is_symlink() || meta.permissions().mode() & 0o077 != 0
        {
            bail!("isolated Tart log directory must be a real directory with mode 0700");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn datagram_pair() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1, -1];
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("cannot create Unix datagram pair");
    }
    // SAFETY: socketpair returned two owned descriptors.
    let host = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let peer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    // Darwin libc does not expose SOCK_CLOEXEC. Set close-on-exec immediately
    // after socketpair and clear it only for the selected Tart child in
    // pre_exec. The descriptors are not exposed to any other code path.
    for fd in [host.as_raw_fd(), peer.as_raw_fd()] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error())
                .context("cannot protect network FDs from exec inheritance");
        }
    }
    Ok((host, peer))
}

#[cfg(unix)]
fn clear_cloexec(fd: libc::c_int) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("F_GETFD failed for selected Tart network descriptor: {error}"),
        ));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("F_SETFD failed to clear CLOEXEC on selected Tart network descriptor: {error}"),
        ));
    }
    Ok(())
}

#[cfg(unix)]
// Taking ownership is the contract: the drainer thread reads the descriptor
// dry and then closes it by dropping it.
#[allow(clippy::needless_pass_by_value)]
fn drain_and_drop(fd: OwnedFd) {
    let raw = fd.as_raw_fd();
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return;
    }
    let mut buffer = vec![0u8; 65535];
    let mut pollfd = libc::pollfd {
        fd: raw,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let rc = unsafe { libc::poll(&raw mut pollfd, 1, 100) };
        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }
        loop {
            let n = unsafe { libc::recv(raw, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
            if n > 0 {
                // Intentionally discard data. No response or forwarding path.
                continue;
            }
            if n == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::WouldBlock {
                break;
            }
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if pollfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            break;
        }
    }
}
