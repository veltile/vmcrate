//! Same-stream native peer and fixed socket ancestry checks.
mod effect_v2;
#[cfg(target_arch = "aarch64")]
mod effect_v3;
#[cfg(target_arch = "aarch64")]
pub(crate) use effect_v3::{V3Accepted, V3TransportIdentity, serve as serve_effect_v3};
mod shutdown;
pub(crate) use effect_v2::serve as serve_effect_v2;

use super::chain::{Chain, Shape};
use anyhow::{Result, bail};
use sha2::{Digest as _, Sha256};
use std::{
    fs,
    io::{self, Read as _},
    os::fd::{AsRawFd as _, FromRawFd as _},
    os::unix::{fs::MetadataExt as _, net::UnixStream},
};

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
    verify_pidfd_shape(&peer)?;
    Ok(peer)
}

fn verify_pidfd_shape(peer: &fs::File) -> Result<()> {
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
    live(peer)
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

#[cfg(test)]
mod tests {
    use super::{credentials, native_executable, verify_pidfd_shape};
    use std::{fs::File, io, os::unix::net::UnixStream};

    #[test]
    fn native_peer_rejects_foreign_uid_before_any_executable_lookup() -> io::Result<()> {
        let (_app, broker) = UnixStream::pair()?;
        let actual = credentials(&broker).map_err(io::Error::other)?.uid;
        assert!(native_executable(&broker, actual ^ 1).is_err());
        Ok(())
    }

    #[test]
    fn ordinary_cloexec_descriptor_is_not_pidfs() -> io::Result<()> {
        let ordinary = File::open("/dev/null")?;
        assert!(verify_pidfd_shape(&ordinary).is_err());
        Ok(())
    }
}
