//! Orderly stop of the private inspection process, not a provider stop.
use anyhow::{Result, bail};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::net::UnixListener;

pub(super) struct Shutdown(File);
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Ready {
    Listener,
    Shutdown,
    Timeout,
}
impl Shutdown {
    pub(super) fn install() -> Result<Self> {
        let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: valid native mask output, initialized by sigemptyset before use.
        if unsafe { libc::sigemptyset(mask.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: successful sigemptyset initialized the mask.
        let mut mask = unsafe { mask.assume_init() };
        // SAFETY: valid initialized signal mask and fixed signal.
        if unsafe { libc::sigaddset(&raw mut mask, libc::SIGTERM) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        // Process-lifetime mask on the single-threaded service entry point;
        // the test calls this only in its own process. Do not unblock a newly
        // pending termination signal while unwinding service shutdown.
        // SAFETY: fixed valid mask, no old mask requested.
        let rc = unsafe {
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const mask, std::ptr::null_mut())
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc).into());
        }
        // SAFETY: new owned signal descriptor, no existing fd modified.
        let fd =
            unsafe { libc::signalfd(-1, &raw const mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: successful signalfd returned fresh owned fd.
        Ok(Self(unsafe { File::from_raw_fd(fd) }))
    }
    fn consume(&self) -> Result<()> {
        let mut info = std::mem::MaybeUninit::<libc::signalfd_siginfo>::uninit();
        // SAFETY: held signal fd and bounded writable exact native record.
        let n = unsafe {
            libc::read(
                self.0.as_raw_fd(),
                info.as_mut_ptr().cast(),
                std::mem::size_of::<libc::signalfd_siginfo>(),
            )
        };
        if usize::try_from(n)? != std::mem::size_of::<libc::signalfd_siginfo>() {
            bail!("incomplete inspection shutdown signal");
        }
        // SAFETY: complete native signalfd_siginfo delivered.
        let info = unsafe { info.assume_init() };
        // SAFETY: fixed getter, no side effects. The service runs only as root.
        let uid = unsafe { libc::geteuid() };
        if info.ssi_signo != u32::try_from(libc::SIGTERM)?
            || info.ssi_uid != uid
            || info.ssi_pid == 0
        {
            bail!("inspection shutdown sender refused");
        }
        Ok(())
    }
    pub(super) fn wait(&self, listener: Option<&UnixListener>, timeout_ms: i32) -> Result<Ready> {
        let mut fds = [
            libc::pollfd {
                fd: self.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: listener.map_or(-1, std::os::fd::AsRawFd::as_raw_fd),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: two initialized pollfds, bounded wait; absent listener fd -1 ignored.
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout_ms) };
        if rc < 0 {
            return Err(io::Error::last_os_error().into());
        }
        if rc == 0 {
            return Ok(Ready::Timeout);
        }
        if fds.iter().any(|p| p.revents & !libc::POLLIN != 0) {
            bail!("inspection poll custody refused");
        }
        if fds[0].revents == libc::POLLIN {
            self.consume()?;
            return Ok(Ready::Shutdown);
        }
        if listener.is_some() && fds[1].revents == libc::POLLIN {
            return Ok(Ready::Listener);
        }
        bail!("inspection poll without qualified event")
    }
}
