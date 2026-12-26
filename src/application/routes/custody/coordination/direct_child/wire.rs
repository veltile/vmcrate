//! Parent half of the existing VTH1 host-channel wire. The engine exclusively
//! decodes the record inventory. No route authority is obtained from bytes.
use std::{
    fs::File,
    io,
    os::{
        fd::{AsRawFd, RawFd},
        unix::net::UnixStream,
    },
    time::{Duration, Instant},
};

const FRAME_BYTES: usize = 72;

#[derive(Clone, Copy)]
pub(super) enum Stage {
    Hello,
    Records,
    Receipt,
}
#[derive(Clone, Copy)]
pub(super) struct Frame {
    pub(super) stage: Stage,
    pub(super) nonce: [u8; 32],
    pub(super) digest: [u8; 32],
}
impl Frame {
    pub(super) fn bytes(self) -> io::Result<[u8; FRAME_BYTES]> {
        if self.nonce == [0; 32] || self.digest == [0; 32] {
            return Err(hold());
        }
        let (stage, count) = match self.stage {
            Stage::Hello => (1, 0),
            Stage::Records => (2, 3),
            Stage::Receipt => (3, 0),
        };
        let mut bytes = [0; FRAME_BYTES];
        bytes[..4].copy_from_slice(b"VTH1");
        bytes[4] = 1;
        bytes[5] = stage;
        bytes[6] = count;
        bytes[8..40].copy_from_slice(&self.nonce);
        bytes[40..].copy_from_slice(&self.digest);
        Ok(bytes)
    }
}
fn hold() -> io::Error {
    io::Error::other("HOLD: route parent frame differs")
}
fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "route parent frame expired",
        ));
    }
    Ok(left)
}

fn narrow_abi<T: TryFrom<usize>>(value: usize) -> io::Result<T> {
    T::try_from(value).map_err(|_| hold())
}
fn widen_abi<T: TryInto<usize>>(value: T) -> io::Result<usize> {
    value.try_into().map_err(|_| hold())
}

fn send_fragment(
    stream: &UnixStream,
    bytes: &[u8],
    rights: Option<[RawFd; 3]>,
) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    let mut ancillary = [0_usize; 8];
    // SAFETY: zero is valid for unused msghdr fields.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    if let Some(rights) = rights {
        let length = u32::try_from(size_of_val(&rights)).map_err(io::Error::other)?;
        // SAFETY: CMSG helpers compute ABI lengths, no memory access.
        let space =
            usize::try_from(unsafe { libc::CMSG_SPACE(length) }).map_err(io::Error::other)?;
        if space > size_of_val(&ancillary) {
            return Err(hold());
        }
        msg.msg_control = ancillary.as_mut_ptr().cast();
        msg.msg_controllen = narrow_abi(space)?;
        // SAFETY: aligned bounded control buffer sized for exactly three ints.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            if cmsg.is_null() {
                return Err(hold());
            }
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = narrow_abi(widen_abi(libc::CMSG_LEN(length))?)?;
            std::ptr::copy_nonoverlapping(
                rights.as_ptr(),
                libc::CMSG_DATA(cmsg).cast::<RawFd>(),
                3,
            );
        }
    }
    // SAFETY: live stream and initialized iov/control remain valid through syscall.
    let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const msg, libc::MSG_NOSIGNAL) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(sent).map_err(io::Error::other)
}

fn send_once(
    stream: &UnixStream,
    frame: Frame,
    records: Option<[&File; 3]>,
    deadline: Instant,
) -> io::Result<()> {
    let rights = if let Some(files) = records {
        if !matches!(frame.stage, Stage::Records) {
            return Err(hold());
        }
        for file in files {
            super::read_only_cloexec(file)?;
        }
        let fds = files.map(AsRawFd::as_raw_fd);
        if fds[0] == fds[1] || fds[0] == fds[2] || fds[1] == fds[2] {
            return Err(hold());
        }
        Some(fds)
    } else {
        if matches!(frame.stage, Stage::Records) {
            return Err(hold());
        }
        None
    };
    let bytes = frame.bytes()?;
    let mut offset = 0;
    while offset < bytes.len() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        // Rights are attached to the first byte only; never resend a bundle.
        let sent = send_fragment(
            stream,
            &bytes[offset..],
            if offset == 0 { rights } else { None },
        )?;
        if sent == 0 || sent > bytes.len() - offset {
            return Err(hold());
        }
        offset += sent;
    }
    remaining(deadline)?;
    Ok(())
}

pub(super) fn send(
    stream: &UnixStream,
    frame: Frame,
    records: Option<[&File; 3]>,
    cap: Instant,
) -> io::Result<()> {
    let result = send_once(stream, frame, records, cap);
    if result.is_err() {
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
    result
}

fn receive_no_rights_once(stream: &UnixStream, frame: Frame, deadline: Instant) -> io::Result<()> {
    if matches!(frame.stage, Stage::Records) {
        return Err(hold());
    }
    let mut bytes = [0; FRAME_BYTES];
    let mut offset = 0;
    while offset < bytes.len() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let mut iov = libc::iovec {
            iov_base: bytes[offset..].as_mut_ptr().cast(),
            iov_len: bytes.len() - offset,
        };
        // SAFETY: zeroed control length and pointer intentionally request no
        // ancillary data. Linux discards any passed rights and sets MSG_CTRUNC.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        // SAFETY: valid held stream and writable iov for the syscall duration.
        let got =
            unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 || msg.msg_controllen != 0 {
            return Err(hold());
        }
        let got = usize::try_from(got).map_err(io::Error::other)?;
        if got == 0 || got > bytes.len() - offset {
            return Err(hold());
        }
        offset += got;
    }
    remaining(deadline)?;
    if bytes != frame.bytes()? {
        return Err(hold());
    }
    Ok(())
}

pub(super) fn receive_no_rights(stream: &UnixStream, frame: Frame, cap: Instant) -> io::Result<()> {
    let result = receive_no_rights_once(stream, frame, cap);
    if result.is_err() {
        let _ = stream.shutdown(std::net::Shutdown::Both);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_rejects_unexpected_rights_and_wrong_receipt() -> io::Result<()> {
        let frame = Frame {
            stage: Stage::Receipt,
            nonce: [3; 32],
            digest: [4; 32],
        };
        let cap = Instant::now() + Duration::from_secs(2);
        let (a, b) = UnixStream::pair()?;
        // Harmless kernel descriptor, not a route capability. A parent
        // receipt accepts no ancillary data even if its bytes match.
        let file = File::open("/dev/null")?;
        let copies = [file.try_clone()?, file.try_clone()?, file];
        let fds = copies.each_ref().map(AsRawFd::as_raw_fd);
        assert_eq!(send_fragment(&a, &frame.bytes()?, Some(fds))?, FRAME_BYTES);
        assert!(receive_no_rights(&b, frame, cap).is_err());
        let (a, b) = UnixStream::pair()?;
        let wrong = Frame {
            nonce: [9; 32],
            ..frame
        };
        send(&a, wrong, None, cap)?;
        assert!(receive_no_rights(&b, frame, cap).is_err());
        Ok(())
    }
}
