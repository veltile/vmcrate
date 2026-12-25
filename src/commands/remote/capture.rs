//! Nonblocking collection of one engine result, using the original deadline.

use crate::application::exit::{Failure, error};
use anyhow::{Context as _, Result};
use std::io::{ErrorKind, Read};
use std::os::fd::{AsFd, AsRawFd};
use std::process::{Child, ExitStatus};
use std::time::Duration;

use super::{Deadline, result_frame::MAX_RESULT_FRAME};

const DIAGNOSTIC_CAP: usize = 64 * 1024;

struct Capture<P> {
    pipe: P,
    bytes: Vec<u8>,
    cap: usize,
    eof: bool,
}

impl<P: AsFd + Read> Capture<P> {
    fn new(pipe: P, cap: usize) -> std::io::Result<Self> {
        let fd = pipe.as_fd().as_raw_fd();
        // SAFETY: the capture owns pipe, which keeps fd valid for both fcntl
        // operations. The flags change only the nonblocking read end.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: the owned pipe keeps its descriptor open; fcntl borrows it.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            pipe,
            bytes: Vec::new(),
            cap,
            eof: false,
        })
    }

    fn advance(&mut self) -> std::io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        let mut buffer = [0_u8; 8192];
        match self.pipe.read(&mut buffer) {
            Ok(0) => {
                self.eof = true;
                Ok(true)
            }
            Ok(count) if self.bytes.len() + count <= self.cap => {
                self.bytes.extend_from_slice(&buffer[..count]);
                Ok(true)
            }
            Ok(_) => Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "engine output exceeds cap",
            )),
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }
}

pub(super) fn read(
    child: &mut Child,
    deadline: &Deadline,
    name: &str,
) -> Result<(ExitStatus, Vec<u8>)> {
    let mut stdout = Capture::new(
        child.stdout.take().context("missing engine stdout")?,
        MAX_RESULT_FRAME,
    )?;
    let mut stderr = Capture::new(
        child.stderr.take().context("missing engine stderr")?,
        DIAGNOSTIC_CAP,
    )?;
    loop {
        let left = deadline
            .remaining()
            .ok_or_else(|| Deadline::exhausted(name))?;
        let status = child
            .try_wait()
            .with_context(|| format!("{name}: wait for vmicro exec"))?;
        if let Some(status) = status
            && (!status.success() || stdout.eof && stderr.eof)
        {
            return Ok((status, stdout.bytes));
        }
        let progress = stdout
            .advance()
            .and_then(|out| stderr.advance().map(|err| out || err))
            .map_err(|cause| {
                error(
                    Failure::Uncertain,
                    format!("{name}: invalid engine output: {cause}"),
                )
            })?;
        if !progress {
            std::thread::sleep(left.min(Duration::from_millis(5)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_covers_pipe_eof_even_after_engine_exit() {
        use std::process::{Command, Stdio};
        use std::time::Instant;

        let mut child = Command::new("/bin/sh")
            .args(["-c", "(sleep 1) & exit 0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let begin = Instant::now();
        let deadline = Deadline(begin + Duration::from_millis(70));
        assert!(read(&mut child, &deadline, "fixture").is_err());
        assert!(begin.elapsed() < Duration::from_millis(800));
        let _ = child.wait().unwrap();
    }
}
