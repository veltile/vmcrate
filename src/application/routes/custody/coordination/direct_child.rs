//! Direct no-provider host child lifetime helpers. A live pinned peer is
//! not a route permit; there is no admitted production worker command.
use super::{PinnedEngineImage, image_hash};
use anyhow::{Result, bail};
use std::{
    fs::File,
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            fs::{FileExt as _, MetadataExt as _},
            net::UnixStream,
            process::CommandExt as _,
        },
    },
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

const SO_PEERPIDFD: libc::c_int = 77;
const PIDFS_MAGIC: i128 = 0x5049_4446;
// Linux v6.6 asm-generic/unistd.h and x86 syscall_64.tbl; close_range.h.
const SYS_CLOSE_RANGE: libc::c_long = 436;
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;

fn hold() -> io::Error {
    io::Error::other("HOLD: direct route child identity unconfirmed")
}

fn pidfd(pid: u32) -> io::Result<OwnedFd> {
    if !cfg!(any(target_arch = "aarch64", target_arch = "x86_64")) {
        return Err(hold());
    }
    // SAFETY: pidfd_open returns a new owned descriptor on success.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful pidfd_open transfers one owned fd.
    let fd = unsafe { OwnedFd::from_raw_fd(i32::try_from(raw).map_err(io::Error::other)?) };
    require_live_pidfs(&fd)?;
    Ok(fd)
}

fn require_live_pidfs(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: held descriptor; F_GETFD reads flags and takes no third arg.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        return Err(hold());
    }
    let mut info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: live descriptor and writable statfs output.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful syscall initialized result.
    if i128::from(unsafe { info.assume_init() }.f_type) != PIDFS_MAGIC {
        return Err(hold());
    }
    let mut event = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: held pidfd and one initialized pollfd. Exit or any error refuses.
    if unsafe { libc::poll(&raw mut event, 1, 0) } != 0 || event.revents != 0 {
        return Err(hold());
    }
    Ok(())
}

fn peer_pidfd(stream: &UnixStream) -> io::Result<OwnedFd> {
    let mut fd: libc::c_int = -1;
    let size = libc::socklen_t::try_from(size_of::<libc::c_int>()).map_err(io::Error::other)?;
    let mut actual = size;
    // SAFETY: live stream and initialized writable buffers; kernel transfers fd.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&raw mut fd).cast(),
            &raw mut actual,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if fd < 0 {
        return Err(hold());
    }
    // SAFETY: successful SO_PEERPIDFD produced this new fd.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if actual != size {
        return Err(hold());
    }
    require_live_pidfs(&fd)?;
    Ok(fd)
}

fn peer_credentials(stream: &UnixStream) -> io::Result<libc::ucred> {
    let mut result = MaybeUninit::<libc::ucred>::uninit();
    let size = libc::socklen_t::try_from(size_of::<libc::ucred>()).map_err(io::Error::other)?;
    let mut actual = size;
    // SAFETY: live stream with writable credentials and length output.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            result.as_mut_ptr().cast(),
            &raw mut actual,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if actual != size {
        return Err(hold());
    }
    // SAFETY: successful syscall produced exact-size credentials.
    Ok(unsafe { result.assume_init() })
}

fn birth(pid: u32) -> io::Result<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let (_, fields) = stat.rsplit_once(") ").ok_or_else(hold)?;
    fields
        .split_whitespace()
        .nth(19)
        .and_then(|f| f.parse().ok())
        .filter(|&n| n != 0)
        .ok_or_else(hold)
}

fn identical_pidfs(a: &OwnedFd, b: &OwnedFd) -> io::Result<bool> {
    let a = File::from(a.try_clone()?).metadata()?;
    let b = File::from(b.try_clone()?).metadata()?;
    Ok(a.ino() != 0 && (a.dev(), a.ino()) == (b.dev(), b.ino()))
}

fn same_executable(a: &File, b: &File) -> io::Result<bool> {
    let a = a.metadata()?;
    let b = b.metadata()?;
    Ok(a.is_file()
        && b.is_file()
        && (
            a.dev(),
            a.ino(),
            a.len(),
            a.ctime(),
            a.ctime_nsec(),
            a.mtime(),
            a.mtime_nsec(),
        ) == (
            b.dev(),
            b.ino(),
            b.len(),
            b.ctime(),
            b.ctime_nsec(),
            b.mtime(),
            b.mtime_nsec(),
        ))
}

fn check_native_elf(image: &File) -> Result<()> {
    let mut header = [0_u8; 20];
    image.read_exact_at(&mut header, 0)?;
    let machine = u16::from_le_bytes([header[18], header[19]]);
    let matches_arch = (cfg!(target_arch = "x86_64") && machine == 62)
        || (cfg!(target_arch = "aarch64") && machine == 183);
    if &header[..4] != b"\x7fELF" || header[4] != 2 || header[5] != 1 || !matches_arch {
        bail!("HOLD: direct route child requires reviewed native ELF image");
    }
    Ok(())
}

fn read_only_cloexec(file: &File) -> io::Result<()> {
    // SAFETY: fcntl getters act on live fd, no third parameter.
    let (status, flags) = unsafe {
        (
            libc::fcntl(file.as_raw_fd(), libc::F_GETFL),
            libc::fcntl(file.as_raw_fd(), libc::F_GETFD),
        )
    };
    if status < 0
        || flags < 0
        || status & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY
        || flags & libc::FD_CLOEXEC == 0
    {
        return Err(hold());
    }
    Ok(())
}

/// Constructed from pinned held native image and exact private descriptors.
/// No production command or authority exists; callers cannot pass arbitrary
/// executable paths or replace the inherited descriptors.
struct PreparedDirectChild<'a> {
    command: Command,
    image: &'a PinnedEngineImage,
    directory: &'a File,
    parent: &'a OwnedFd,
}
impl PreparedDirectChild<'_> {
    // A production command requires independent P2 enrollment; only the
    // exact fixture constructs command arguments for now.
    #[cfg(test)]
    const fn fixture_command(&mut self) -> &mut Command {
        &mut self.command
    }

    fn spawn(mut self) -> Result<Child> {
        self.image.verify()?;
        read_only_cloexec(self.directory)?;
        require_live_pidfs(self.parent)?;
        // Borrowed image/directory/parent descriptions remain alive through
        // successful exec or its failure; no numeric descriptor reuse.
        Ok(self.command.spawn()?)
    }
}

fn direct_command<'a>(
    image: &'a PinnedEngineImage,
    directory: &'a File,
    parent: &'a OwnedFd,
) -> Result<PreparedDirectChild<'a>> {
    image.verify()?;
    check_native_elf(&image.held)?;
    read_only_cloexec(directory)?;
    read_only_cloexec(&image.held)?;
    let uid = super::checked(super::storage::uid())?;
    let pin = super::checked(super::storage::Inode::of(directory))?;
    super::checked(super::storage::verify(directory, uid, true, pin))?;
    require_live_pidfs(parent)?;
    let current = pidfd(std::process::id())?;
    if !identical_pidfs(parent, &current)? {
        bail!("HOLD: inherited parent PIDFS is not this process");
    }
    let inherited = [directory.as_raw_fd(), parent.as_raw_fd()];
    let exec_fd = image.held.as_raw_fd();
    if exec_fd < 3
        || inherited[0] < 3
        || inherited[1] < 3
        || inherited[0] == inherited[1]
        || inherited.contains(&exec_fd)
    {
        bail!("HOLD: direct route descriptor inventory differs");
    }
    let mut command = Command::new(format!("/proc/self/fd/{exec_fd}"));
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: only async-signal-safe syscalls in the child; mark every nonstdio
    // fd CLOEXEC, then clear only the two exact capabilities. The ELF exec
    // alias resolves the still-held image fd before exec closes it.
    unsafe {
        command.pre_exec(move || close_unintended(inherited));
    }
    Ok(PreparedDirectChild {
        command,
        image,
        directory,
        parent,
    })
}

fn close_unintended(inherited: [RawFd; 2]) -> io::Result<()> {
    // SAFETY: Linux close_range CLOEXEC on the child fd table; no lock transfer.
    if unsafe { libc::syscall(SYS_CLOSE_RANGE, 3_u32, u32::MAX, CLOSE_RANGE_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    for fd in inherited {
        // SAFETY: exact live inherited capabilities in the child only.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Proof borrows a still-unreaped direct Child, never a caller numeric PID.
struct HeldChildPeer<'a> {
    child: &'a Child,
    image: &'a PinnedEngineImage,
    descriptor: OwnedFd,
    birth: u64,
}
impl<'a> HeldChildPeer<'a> {
    fn capture(child: &'a Child, image: &'a PinnedEngineImage) -> Result<Self> {
        let descriptor = pidfd(child.id())?;
        let birth = birth(child.id())?;
        let held = Self {
            child,
            image,
            descriptor,
            birth,
        };
        held.verify_live()?;
        Ok(held)
    }

    fn verify_live(&self) -> Result<()> {
        require_live_pidfs(&self.descriptor)?;
        self.image.verify()?;
        let exe = File::open(format!("/proc/{}/exe", self.child.id()))?;
        if birth(self.child.id())? != self.birth
            || !same_executable(&exe, &self.image.held)?
            || image_hash(&self.image.held)? != self.image.expected
            || !same_executable(
                &File::open(format!("/proc/{}/exe", self.child.id()))?,
                &self.image.held,
            )?
        {
            bail!("HOLD: direct route child birth or executable differs");
        }
        require_live_pidfs(&self.descriptor)?;
        Ok(())
    }

    fn verify_stream(&self, stream: &UnixStream) -> Result<()> {
        let peer = peer_pidfd(stream)?;
        let cred = peer_credentials(stream)?;
        // SAFETY: geteuid has no arguments and reads local kernel identity.
        if cred.uid != unsafe { libc::geteuid() }
            || u32::try_from(cred.pid)? != self.child.id()
            || !identical_pidfs(&peer, &self.descriptor)?
        {
            bail!("HOLD: stream peer is not held direct route child");
        }
        self.verify_live()?;
        require_live_pidfs(&peer)?;
        Ok(())
    }
}

fn wait_owned_child(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            // Preserve the caller's Child; no PID signal, force or fake exit.
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "exact route child remains HOLD",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

mod wire;

#[cfg(test)]
mod tests;
