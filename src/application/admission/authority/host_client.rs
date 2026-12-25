//! P1 read-only inspection client. There is intentionally no permit type.
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read as _, Write as _},
    os::fd::{AsRawFd as _, FromRawFd as _},
    os::unix::{
        fs::{FileTypeExt as _, MetadataExt as _},
        net::UnixStream,
    },
    time::{Duration, Instant},
};
const SOCKET: &str = "/run/veltile/host-authority-v1.sock";
const SCHEMA: &str = "veltile.dev/host-authority-inspection/v1";
const MAX: usize = 64 * 1024;
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Operation {
    Inspect,
    BeginApply,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Quota {
    vcpu: u32,
    memory_mib: u64,
    disk_bytes: u64,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct InspectionReply {
    schema: String,
    operation: String,
    status: String,
    growth_authorized: bool,
    pressure: String,
    charged: Quota,
    remaining_quota: Quota,
    active_leases: usize,
    stopped_leases: usize,
}
fn socket() -> Result<fs::Metadata> {
    for parent in ["/", "/run", "/run/veltile"] {
        let d = fs::symlink_metadata(parent)?;
        if !d.is_dir() || d.uid() != 0 || d.mode() & 0o7022 != 0 {
            bail!("unqualified inspection socket ancestor");
        }
    }
    let m = fs::symlink_metadata(SOCKET)?;
    if !m.file_type().is_socket() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o777 != 0o666 {
        bail!("unqualified inspection socket");
    }
    Ok(m)
}
fn verify_peer(stream: &UnixStream) -> Result<()> {
    let mut cred = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut len = libc::socklen_t::try_from(size_of::<libc::ucred>())?;
    // SAFETY: native held socket, exact writable credentials output.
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
        bail!("inspection peer credentials unavailable");
    }
    // SAFETY: success plus exact output size.
    let cred = unsafe { cred.assume_init() };
    if cred.uid != 0 || cred.pid <= 0 {
        bail!("inspection peer is not root");
    }
    Ok(())
}
fn parse(raw: &[u8], operation: Operation) -> Result<InspectionReply> {
    let status: InspectionReply = serde_json::from_slice(raw)?;
    let (op, expected) = match operation {
        Operation::Inspect => ("inspect", "observed"),
        Operation::BeginApply => ("begin_apply", "hold"),
    };
    if status.schema != SCHEMA
        || status.operation != op
        || status.status != expected
        || status.growth_authorized
        || status.pressure != "unknown"
    {
        bail!("inspection reply cannot authorize growth");
    }
    Ok(status)
}
fn connect_bounded() -> Result<UnixStream> {
    // SAFETY: creates a fresh Unix socket; no external descriptor or endpoint.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: fd was returned by successful socket.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    // SAFETY: zeroed sockaddr_un is initialized before connect.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX)?;
    if SOCKET.len() >= addr.sun_path.len() {
        bail!("fixed socket path length");
    }
    for (dst, src) in addr.sun_path.iter_mut().zip(SOCKET.bytes()) {
        *dst = libc::c_char::try_from(src)?;
    }
    // SAFETY: initialized fixed Unix address and owned nonblocking socket.
    let ret = unsafe {
        libc::connect(
            stream.as_raw_fd(),
            (&raw const addr).cast(),
            libc::socklen_t::try_from(size_of::<libc::sockaddr_un>())?,
        )
    };
    if ret != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error.into());
        }
        let mut poll = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: exact pollfd, bounded wait; interrupted/error refuses.
        if unsafe { libc::poll(&raw mut poll, 1, 2000) } != 1 || poll.revents != libc::POLLOUT {
            bail!("inspection socket connect timeout");
        }
        let mut code = 0_i32;
        let mut len = libc::socklen_t::try_from(size_of::<i32>())?;
        // SAFETY: initialized bounded output.
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut code).cast(),
                &raw mut len,
            )
        } != 0
            || len as usize != size_of::<i32>()
            || code != 0
        {
            bail!("inspection socket connection refused");
        }
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}
fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| anyhow::anyhow!("inspection response deadline"))
}
fn read_bounded(stream: &mut UnixStream, mut target: &mut [u8], deadline: Instant) -> Result<()> {
    while !target.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let n = stream.read(target)?;
        if n == 0 {
            bail!("inspection reply truncated");
        }
        target = &mut target[n..];
    }
    Ok(())
}
pub(super) fn query(operation: Operation) -> Result<InspectionReply> {
    let prior = socket()?;
    let mut stream = connect_bounded()?;
    verify_peer(&stream)?;
    let after = socket()?;
    if prior.dev() != after.dev() || prior.ino() != after.ino() {
        bail!("inspection socket identity changed");
    }
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let body = serde_json::to_vec(&serde_json::json!({"schema":SCHEMA,"operation":operation}))?;
    stream.write_all(&u32::try_from(body.len())?.to_be_bytes())?;
    stream.write_all(&body)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut header = [0; 4];
    read_bounded(&mut stream, &mut header, deadline)?;
    let len = u32::from_be_bytes(header) as usize;
    if !(1..=MAX).contains(&len) {
        bail!("inspection reply size");
    }
    let mut raw = vec![0; len];
    read_bounded(&mut stream, &mut raw, deadline)?;
    stream.set_read_timeout(Some(remaining(deadline)?))?;
    let mut extra = [0; 1];
    if stream.read(&mut extra)? != 0 {
        bail!("multiple inspection replies");
    }
    verify_peer(&stream)?;
    let now = socket()?;
    if now.dev() != prior.dev() || now.ino() != prior.ino() {
        bail!("inspection socket identity changed");
    }
    parse(&raw, operation)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reply_never_authorizes_growth() {
        let mut v = serde_json::json!({"schema":SCHEMA,"operation":"begin_apply","status":"hold","growth_authorized":false,"pressure":"unknown","charged":{"vcpu":0,"memory_mib":0,"disk_bytes":0},"remaining_quota":{"vcpu":1,"memory_mib":256,"disk_bytes":4096},"active_leases":0,"stopped_leases":0});
        assert!(parse(&serde_json::to_vec(&v).unwrap(), Operation::BeginApply).is_ok());
        v["growth_authorized"] = true.into();
        assert!(parse(&serde_json::to_vec(&v).unwrap(), Operation::BeginApply).is_err());
    }
}
