//! Native read-only broker service. No activation or dispatch API in P1.
use super::{
    HostAuthority,
    chain::{Chain, Shape},
};
use crate::PeerIdentity;
mod shutdown;
use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use shutdown::{Ready, Shutdown};
use std::{
    fs,
    io::{self, Read as _, Write as _},
    os::fd::{AsRawFd as _, FromRawFd as _},
    os::unix::{
        fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    time::Duration,
};

const SOCKET: &str = "/run/veltile/host-authority-v1.sock";
const SCHEMA: &str = "veltile.dev/host-authority-inspection/v1";
const MAX: usize = 64 * 1024;

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Inspect,
    BeginApply,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    operation: Operation,
}
fn parse(raw: &[u8]) -> Result<Request> {
    let request: Request = serde_json::from_slice(raw)?;
    if request.schema != SCHEMA {
        bail!("inspection schema refused");
    }
    Ok(request)
}

#[derive(Debug)]
struct Executable {
    peer_pidfd: fs::File,
    pid: i32,
    uid: u32,
    gid: u32,
    executable: fs::File,
    snapshot: ExeSnapshot,
    sha256: [u8; 32],
}
fn live(fd: &fs::File) -> Result<()> {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one initialized poll descriptor, nonblocking observation.
    if unsafe { libc::poll(&raw mut poll, 1, 0) } != 0 || poll.revents != 0 {
        bail!("accepted peer no longer live");
    }
    Ok(())
}
fn credentials(stream: &UnixStream) -> Result<libc::ucred> {
    let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut len = libc::socklen_t::try_from(size_of::<libc::ucred>())?;
    // SAFETY: held stream, exact bounded output.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            cred.as_mut_ptr().cast(),
            &raw mut len,
        )
    } != 0
        || len as usize != size_of::<libc::ucred>()
    {
        bail!("missing native peer credentials");
    }
    // SAFETY: successful exact-sized getsockopt.
    Ok(unsafe { cred.assume_init() })
}
fn proc_identity() -> Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fixed procfs path and exact initialized output on success.
    if unsafe { libc::statfs(c"/proc".as_ptr(), stat.as_mut_ptr()) } != 0 {
        bail!("native procfs unavailable");
    }
    // SAFETY: statfs succeeded.
    let stat = unsafe { stat.assume_init() };
    if i128::from(stat.f_type) != i128::from(libc::PROC_SUPER_MAGIC) {
        bail!("procfs identity refused");
    }
    Ok(())
}
#[derive(Debug, PartialEq, Eq)]
struct ExeSnapshot {
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    nlink: u64,
    len: u64,
    ctime: i64,
    ctime_nsec: i64,
    mtime: i64,
    mtime_nsec: i64,
}
fn snapshot(file: &fs::File) -> Result<ExeSnapshot> {
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != 0
        || m.mode() & 0o7022 != 0
        || m.nlink() != 1
        || m.ino() == 0
        || m.len() == 0
        || m.len() > 128 * 1024 * 1024
    {
        bail!("fixed installed executable owner or extent refused");
    }
    super::native::acl(file, false)?;
    Ok(ExeSnapshot {
        dev: m.dev(),
        ino: m.ino(),
        uid: m.uid(),
        gid: m.gid(),
        mode: m.mode(),
        nlink: m.nlink(),
        len: m.len(),
        ctime: m.ctime(),
        ctime_nsec: m.ctime_nsec(),
        mtime: m.mtime(),
        mtime_nsec: m.mtime_nsec(),
    })
}
fn executable_digest(mut file: &fs::File) -> Result<(ExeSnapshot, [u8; 32])> {
    let prior = snapshot(file)?;
    let mut hash = Sha256::new();
    let count = io::copy(&mut (&mut file).take(prior.len + 1), &mut hash)?;
    if count != prior.len || snapshot(file)? != prior {
        bail!("peer executable changed");
    }
    Ok((prior, hash.finalize().into()))
}
fn native_pidfd(stream: &UnixStream) -> Result<fs::File> {
    let mut fd = -1_i32;
    let mut len = libc::socklen_t::try_from(size_of::<i32>())?;
    // SAFETY: kernel returns a fresh same-stream pidfd on success.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&raw mut fd).cast(),
            &raw mut len,
        )
    };
    if rc != 0 || fd < 0 {
        bail!("same-stream peer pidfd unavailable");
    }
    // SAFETY: adopt on success before any subsequent shape rejection.
    let peer = unsafe { fs::File::from_raw_fd(fd) };
    if len as usize != size_of::<i32>() {
        bail!("same-stream pidfd output size");
    }
    // SAFETY: fixed owned fd, F_GETFD has no third argument.
    let flags = unsafe { libc::fcntl(peer.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        bail!("peer pidfd must be CLOEXEC");
    }
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: held fd and writable initialized output on success.
    if unsafe { libc::fstatfs(peer.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        bail!("pidfs unavailable");
    }
    // SAFETY: fstatfs succeeded.
    if unsafe { info.assume_init() }.f_type != 0x5049_4446 {
        bail!("peer identity must be actual pidfs");
    }
    live(&peer)?;
    Ok(peer)
}
fn native_executable(stream: &UnixStream, uid: u32) -> Result<Executable> {
    proc_identity()?;
    let cred = credentials(stream)?;
    if cred.uid != uid || cred.pid <= 0 {
        bail!("peer UID/PID mismatch");
    }
    let pidfd = native_pidfd(stream)?;
    let fdinfo = fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    let mut pids = fdinfo.lines().filter_map(|line| line.strip_prefix("Pid:"));
    if pids.next().and_then(|v| v.trim().parse::<i32>().ok()) != Some(cred.pid)
        || pids.next().is_some()
    {
        bail!("same-stream pidfd identity mismatch");
    }
    // /proc/<pid>/exe is a kernel magic link, intentionally opened only
    // while the matching same-stream pidfd is still live.
    let executable = fs::File::open(format!("/proc/{}/exe", cred.pid))?;
    let (snapshot, sha256) = executable_digest(&executable)?;
    let held = Executable {
        peer_pidfd: pidfd,
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
        executable,
        snapshot,
        sha256,
    };
    held.revalidate(stream)?;
    Ok(held)
}
impl Executable {
    fn revalidate(&self, stream: &UnixStream) -> Result<()> {
        live(&self.peer_pidfd)?;
        let cred = credentials(stream)?;
        if (cred.pid, cred.uid, cred.gid) != (self.pid, self.uid, self.gid) {
            bail!("accepted peer credentials changed");
        }
        let current = native_pidfd(stream)?;
        let prior = self.peer_pidfd.metadata()?;
        let actual = current.metadata()?;
        if prior.ino() == 0 || (prior.dev(), prior.ino()) != (actual.dev(), actual.ino()) {
            bail!("accepted peer PIDFS inode changed");
        }
        let other = fs::File::open(format!("/proc/{}/exe", self.pid))?;
        super::same_inode(&self.executable, &other)?;
        let (current_snapshot, digest) = executable_digest(&other)?;
        if current_snapshot != self.snapshot
            || snapshot(&self.executable)? != self.snapshot
            || digest != self.sha256
        {
            bail!("peer executable metadata/digest changed");
        }
        live(&self.peer_pidfd)?;
        live(&current)
    }
}
fn response(
    stream: &UnixStream,
    peer: &PeerIdentity,
    request: Request,
    exe: &Executable,
) -> Result<Value> {
    let mut authority = HostAuthority::open()?;
    if !authority
        .source
        .policy
        .authorized_uids
        .contains(&peer.uid())
        || exe.sha256 != authority.source.policy.coordinator_sha256
    {
        bail!("peer not authorized by fixed host policy");
    }
    let summary = authority.summary()?;
    exe.revalidate(stream)?;
    let operation = match request.operation {
        Operation::Inspect => "inspect",
        Operation::BeginApply => "begin_apply",
    };
    let status = match request.operation {
        Operation::Inspect => "observed",
        Operation::BeginApply => "hold",
    };
    Ok(json!({
        "schema":SCHEMA,"operation":operation,"status":status,
        "growth_authorized":false,"pressure":"unknown",
        "charged":{"vcpu":summary.charged.vcpu,"memory_mib":summary.charged.memory_mib,"disk_bytes":summary.charged.disk_bytes},
        "remaining_quota":{"vcpu":summary.remaining_quota.vcpu,"memory_mib":summary.remaining_quota.memory_mib,"disk_bytes":summary.remaining_quota.disk_bytes},
        "active_leases":summary.active_leases,"stopped_leases":summary.stopped_leases,
    }))
}
fn send(stream: &mut UnixStream, value: &Value) -> Result<()> {
    let body = serde_json::to_vec(value)?;
    if body.is_empty() || body.len() > MAX {
        bail!("inspection response size");
    }
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(&u32::try_from(body.len())?.to_be_bytes())?;
    stream.write_all(&body)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    Ok(())
}
fn serve_one(mut stream: UnixStream) -> Result<()> {
    let peer = PeerIdentity::receive(stream.try_clone()?)?;
    let request = parse(peer.payload())?;
    let exe = native_executable(&stream, peer.uid())?;
    let value = response(&stream, &peer, request, &exe)?;
    exe.revalidate(&stream)?;
    send(&mut stream, &value)?;
    // Fixed authenticated inspection receipt only; never emit request bytes,
    // paths, executable hashes, policy contents or a grant.
    let operation = value["operation"]
        .as_str()
        .context("inspection operation")?;
    let status = value["status"].as_str().context("inspection status")?;
    writeln!(
        io::stdout().lock(),
        "HOST_AUTHORITY_INSPECTION uid={} operation={operation} status={status} growth_authorized=false",
        peer.uid()
    )?;
    Ok(())
}
fn fixed_socket_dir() -> Result<Chain> {
    let mut chain = Chain::root()?;
    for part in [c"run", c"veltile"] {
        if !chain.step(part, Shape::admin_dir())? {
            bail!("fixed inspection run directory absent");
        }
    }
    chain.revalidate()?;
    Ok(chain)
}
fn socket_inode() -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(SOCKET)?;
    if !meta.file_type().is_socket() || meta.uid() != 0 || meta.nlink() != 1 {
        bail!("inspection socket custody");
    }
    Ok(meta)
}
/// Run only the fixed, manually provisioned inspection endpoint. No service
/// installation, policy creation, automatic cleanup or effect authority.
pub(crate) fn serve() -> Result<()> {
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
        bail!("root inspection service required");
    }
    // Handle a controlled process stop before binding the inspection endpoint.
    let shutdown = Shutdown::install()?;
    // Refuse absent, incomplete or malformed installation before bind.
    drop(HostAuthority::open()?);
    let chain = fixed_socket_dir()?;
    match fs::symlink_metadata(SOCKET) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => bail!("inspection socket present or inaccessible; no replacement"),
    }
    let listener = UnixListener::bind(Path::new(SOCKET)).context("fixed inspection socket bind")?;
    listener.set_nonblocking(true)?;
    let original = socket_inode()?;
    chain.revalidate()?;
    // Root-owned parent excludes unprivileged replacement; credentials
    // and actual pinned client executable determine authorized response.
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o666))?;
    loop {
        chain.revalidate()?;
        let now = socket_inode()?;
        if now.dev() != original.dev() || now.ino() != original.ino() || now.mode() & 0o777 != 0o666
        {
            bail!("inspection listener name changed");
        }
        match shutdown.wait(Some(&listener), 500)? {
            Ready::Shutdown => {
                chain.revalidate()?;
                let final_socket = socket_inode()?;
                if (
                    final_socket.dev(),
                    final_socket.ino(),
                    final_socket.mode() & 0o777,
                ) != (original.dev(), original.ino(), 0o666)
                {
                    bail!("inspection socket changed during shutdown");
                }
                return Ok(());
            }
            Ready::Timeout => continue,
            Ready::Listener => {}
        }
        let (stream, _) = match listener.accept() {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error.into()),
        };
        stream.set_nonblocking(false)?;
        chain.revalidate()?;
        let accepted = socket_inode()?;
        if accepted.dev() != original.dev() || accepted.ino() != original.ino() {
            bail!("inspection socket changed while accepting");
        }
        // Malformed/disallowed connection is dropped without data/effects.
        let _ = serve_one(stream);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_inspection_wire() {
        let i = br#"{"schema":"veltile.dev/host-authority-inspection/v1","operation":"inspect"}"#;
        assert!(parse(i).is_ok());
        assert!(
            parse(
                br#"{"schema":"veltile.dev/host-authority-inspection/v1","operation":"authorize"}"#
            )
            .is_err()
        );
        assert!(parse(br#"{"schema":"veltile.dev/host-authority-inspection/v1","operation":"inspect","uid":1001}"#).is_err());
        assert!(
            parse(
                br#"{"schema":"veltile.dev/host-authority-inspection/v1","operation":"inspect"}{}"#
            )
            .is_err()
        );
    }
}
