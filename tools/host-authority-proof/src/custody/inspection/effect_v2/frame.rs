//! One canonical request and an exact ancillary descriptor allowlist.
//! Every received descriptor is adopted before any validation can fail.
use super::wire::MAX_FRAME;
use anyhow::{Context as _, Result, bail};
use std::{
    fs::File,
    io::{self, Write as _},
    os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

const IO_LIMIT: Duration = Duration::from_secs(2);

// Linux GNU and MUSL use different integer widths for ancillary lengths.
fn abi_length<Source: TryInto<Target>, Target>(length: Source) -> Result<Target> {
    length
        .try_into()
        .map_err(|_| anyhow::anyhow!("ancillary length exceeds platform ABI"))
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|value| !value.is_zero())
        .context("host effect frame deadline exceeded")
}

fn adopt_rights(header: *mut libc::cmsghdr, count: usize, owned: &mut Vec<OwnedFd>) -> bool {
    let mut valid = count.is_multiple_of(size_of::<i32>());
    // SAFETY: kernel supplied this SCM_RIGHTS payload in the validated
    // control-buffer header; each delivered fd belongs to this call.
    let data = unsafe { libc::CMSG_DATA(header).cast::<i32>() };
    for index in 0..count / size_of::<i32>() {
        // SAFETY: bounded by the CMSG payload length; no alignment assumed.
        let fd = unsafe { data.add(index).read_unaligned() };
        if fd < 0 {
            valid = false;
            continue;
        }
        // SAFETY: a delivered SCM_RIGHTS fd is newly owned.
        owned.push(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    valid
}

fn ancillary(msg: &libc::msghdr) -> Result<Vec<OwnedFd>> {
    let mut owned = Vec::new();
    let mut invalid = false;
    // SAFETY: recvmsg initialized the fixed aligned control buffer in msg.
    // CMSG helpers traverse within its returned msg_controllen.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !header.is_null() {
        // SAFETY: the header is in the returned aligned control buffer.
        let cmsg = unsafe { &*header };
        // SAFETY: CMSG_LEN(0) is a pure platform layout calculation.
        let prefix = unsafe { libc::CMSG_LEN(0) } as usize;
        let start = msg.msg_control as usize;
        let control_len: usize = abi_length(msg.msg_controllen)?;
        let header_len: usize = abi_length(cmsg.cmsg_len)?;
        let end = start
            .checked_add(control_len)
            .context("ancillary extent overflow")?;
        let at = header as usize;
        if at < start
            || header_len < prefix
            || at.checked_add(header_len).is_none_or(|last| last > end)
        {
            bail!("malformed ancillary header");
        }
        if cmsg.cmsg_level == libc::SOL_SOCKET && cmsg.cmsg_type == libc::SCM_RIGHTS {
            // Always adopt every complete delivered descriptor, even
            // after an earlier header was found invalid.
            invalid |= !adopt_rights(header, header_len - prefix, &mut owned);
        } else {
            invalid = true;
        }
        // SAFETY: platform traversal stays within the returned control buffer.
        header = unsafe { libc::CMSG_NXTHDR(msg, header) };
    }
    if invalid || msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
        bail!("unexpected or truncated ancillary message");
    }
    Ok(owned)
}

fn recv(stream: &UnixStream, bytes: &mut [u8], deadline: Instant) -> Result<(usize, Vec<OwnedFd>)> {
    stream.set_read_timeout(Some(remaining(deadline)?))?;
    let mut control = [0_usize; 16];
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: zero initialization of the plain C descriptor; fields below
    // point to live, bounded writable buffers for the synchronous syscall.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = abi_length(size_of_val(&control))?;
    // SAFETY: stream and buffers are live and valid, kernel sets CLOEXEC on
    // all delivered fds before returning to userspace.
    let rc = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if rc < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let fds = ancillary(&msg)?;
    Ok((usize::try_from(rc)?, fds))
}

fn read_exact(
    stream: &UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
    first_fds: Option<&mut Vec<OwnedFd>>,
) -> Result<()> {
    let mut first = first_fds;
    while !bytes.is_empty() {
        let (count, fds) = recv(stream, bytes, deadline)?;
        if let Some(target) = first.take() {
            *target = fds;
        } else if !fds.is_empty() {
            bail!("ancillary fds outside first header read");
        }
        if count == 0 || count > bytes.len() {
            bail!("incomplete host effect frame");
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}

pub(super) fn receive(stream: &UnixStream) -> Result<(Vec<u8>, Vec<File>)> {
    receive_for(stream, None)
}

/// Private inherited worker channel; the public v2 frame count is unchanged.
#[cfg(all(test, target_arch = "aarch64"))]
pub(super) fn receive_worker(stream: &UnixStream) -> Result<(Vec<u8>, Vec<File>)> {
    receive_for(stream, Some(super::worker::FILE_COUNT))
}

fn receive_for(stream: &UnixStream, exact: Option<usize>) -> Result<(Vec<u8>, Vec<File>)> {
    let deadline = Instant::now() + IO_LIMIT;
    let mut header = [0; 4];
    let mut fds = Vec::new();
    read_exact(stream, &mut header, deadline, Some(&mut fds))?;
    match exact {
        Some(count) if fds.len() != count => bail!("wrong private worker descriptor count"),
        None if !matches!(fds.len(), 0 | 3) => {
            bail!("host effect requires zero or precisely three descriptors")
        }
        _ => {}
    }
    let len = u32::from_be_bytes(header) as usize;
    if !(1..=MAX_FRAME).contains(&len) {
        bail!("invalid host effect frame size");
    }
    let mut bytes = vec![0; len];
    read_exact(stream, &mut bytes, deadline, None)?;
    let (count, extra) = recv(stream, &mut [0; 1], deadline)?;
    if count != 0 || !extra.is_empty() {
        bail!("multiple requests or ancillary data after frame");
    }
    let mut files = Vec::new();
    for fd in fds {
        // SAFETY: exact owned descriptor; these fcntl commands take no third argument.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        let status = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || status < 0
            || flags & libc::FD_CLOEXEC == 0
            || status & libc::O_ACCMODE != libc::O_RDONLY
            || status & libc::O_PATH != 0
        {
            bail!("host effect requires read-only ordinary CLOEXEC descriptor");
        }
        files.push(File::from(fd));
    }
    Ok((bytes, files))
}

pub(super) fn send(mut stream: &UnixStream, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        bail!("invalid host effect response size");
    }
    let deadline = Instant::now() + IO_LIMIT;
    let header = u32::try_from(bytes.len())?.to_be_bytes();
    for mut data in [header.as_slice(), bytes] {
        while !data.is_empty() {
            stream.set_write_timeout(Some(remaining(deadline)?))?;
            let n = stream.write(data)?;
            if n == 0 || n > data.len() {
                bail!("incomplete host effect response");
            }
            data = &data[n..];
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Shutdown;

    #[test]
    fn plain_frame_is_exact_and_extra_bytes_are_refused() {
        let (reader, writer) = UnixStream::pair().unwrap();
        send(&writer, b"{}").unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
        let (bytes, fds) = receive(&reader).unwrap();
        assert_eq!(bytes, b"{}");
        assert!(fds.is_empty());
        let (reader, mut writer) = UnixStream::pair().unwrap();
        send(&writer, b"{}").unwrap();
        writer.write_all(b"x").unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
        assert!(receive(&reader).is_err());
    }

    fn send_header(stream: &UnixStream, fds: &[i32]) {
        let mut header = 2_u32.to_be_bytes();
        let mut iov = libc::iovec {
            iov_base: header.as_mut_ptr().cast(),
            iov_len: header.len(),
        };
        let mut control = [0_usize; 16];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        let extent = u32::try_from(size_of_val(fds)).unwrap();
        // SAFETY: fixed aligned buffer with enough capacity for the given test FDs.
        unsafe {
            msg.msg_controllen = abi_length(libc::CMSG_SPACE(extent)).unwrap();
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            assert!(!cmsg.is_null());
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = abi_length(libc::CMSG_LEN(extent)).unwrap();
            std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(cmsg).cast(), fds.len());
            assert_eq!(
                libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL),
                4
            );
        }
        let mut stream = stream;
        stream.write_all(b"{}").unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
    }

    #[test]
    fn native_ancillary_shape_and_read_only_flags() {
        let file = File::open("/dev/null").unwrap();
        let (reader, writer) = UnixStream::pair().unwrap();
        send_header(&writer, &[file.as_raw_fd(); 3]);
        let (body, received) = receive(&reader).unwrap();
        assert_eq!(body, b"{}");
        assert_eq!(received.len(), 3);
        let (reader, writer) = UnixStream::pair().unwrap();
        send_header(&writer, &[file.as_raw_fd()]);
        assert!(receive(&reader).is_err());
        let writable = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap();
        let (reader, writer) = UnixStream::pair().unwrap();
        send_header(&writer, &[writable.as_raw_fd(); 3]);
        assert!(receive(&reader).is_err());
    }
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn worker_frame_exact_role_count_and_v2_peer_rule_are_separate() {
        let file = File::open("/dev/null").unwrap();
        let (reader, writer) = UnixStream::pair().unwrap();
        send_header(&writer, &[file.as_raw_fd(); 7]);
        let (_, received) = receive_worker(&reader).unwrap();
        assert_eq!(received.len(), 7);
        let (reader, writer) = UnixStream::pair().unwrap();
        send_header(&writer, &[file.as_raw_fd(); 7]);
        assert!(receive(&reader).is_err());
        let (reader, writer) = UnixStream::pair().unwrap();
        send_header(&writer, &[file.as_raw_fd(); 3]);
        assert!(receive_worker(&reader).is_err());
    }
}
