//! Linux bounded V3 framing. One Open followed by one Command on the
//! same socket; any received rights are owned before rejecting a frame.
use anyhow::{Context as _, Result, bail};
use host_command::MAX_FRAME;
use std::{
    fs::File,
    io::{self, Write as _},
    mem::size_of,
    os::{
        fd::{AsRawFd as _, FromRawFd as _, OwnedFd},
        unix::net::UnixStream,
    },
    time::Duration,
};

pub(super) fn boot_ms() -> Result<u64> {
    let mut raw = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: bounded writable timespec, Linux boot clock only.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, raw.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful query initialized raw.
    let raw = unsafe { raw.assume_init() };
    let seconds = u64::try_from(raw.tv_sec)?;
    let nanos = u64::try_from(raw.tv_nsec)?;
    if nanos >= 1_000_000_000 {
        bail!("invalid host boot clock");
    }
    seconds
        .checked_mul(1000)
        .and_then(|ms| ms.checked_add(nanos / 1_000_000))
        .context("host clock overflow")
}

fn remaining(deadline: u64) -> Result<Duration> {
    let ms = deadline
        .checked_sub(boot_ms()?)
        .filter(|left| *left > 0)
        .context("native frame deadline")?;
    Ok(Duration::from_millis(ms))
}
fn length<Source: TryInto<Target>, Target>(value: Source) -> Result<Target> {
    value
        .try_into()
        .map_err(|_| anyhow::anyhow!("ancillary length exceeds platform ABI"))
}

fn adopt(header: *mut libc::cmsghdr, count: usize, owned: &mut Vec<OwnedFd>) -> bool {
    let mut valid = count.is_multiple_of(size_of::<i32>());
    // SAFETY: kernel delivered a complete control header in the checked extent.
    let bytes = unsafe { libc::CMSG_DATA(header) };
    for index in 0..count / size_of::<i32>() {
        let mut raw = [0u8; size_of::<i32>()];
        // SAFETY: each fixed byte range lies inside checked payload. Do not
        // assume CMSG_DATA alignment on either GNU or MUSL.
        unsafe {
            std::ptr::copy_nonoverlapping(
                bytes.add(index * raw.len()),
                raw.as_mut_ptr(),
                raw.len(),
            );
        }
        let fd = i32::from_ne_bytes(raw);
        if fd < 0 {
            valid = false;
            continue;
        }
        // SAFETY: received SCM_RIGHTS owns the fresh descriptor, even if
        // a separate framing or descriptor count check subsequently refuses.
        owned.push(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    valid
}

fn ancillary(msg: &libc::msghdr) -> Result<Vec<OwnedFd>> {
    let mut owned = Vec::new();
    let mut invalid = false;
    // SAFETY: recvmsg initialized the retained aligned control buffer.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !header.is_null() {
        // SAFETY: kernel supplied the header inside the returned buffer.
        let cmsg = unsafe { &*header };
        // SAFETY: CMSG_LEN is a pure layout computation.
        let prefix: usize = length(unsafe { libc::CMSG_LEN(0) })?;
        let control_len: usize = length(msg.msg_controllen)?;
        let header_len: usize = length(cmsg.cmsg_len)?;
        let start = msg.msg_control as usize;
        let end = start
            .checked_add(control_len)
            .context("ancillary extent overflow")?;
        let at = header as usize;
        if at < start
            || header_len < prefix
            || at.checked_add(header_len).is_none_or(|last| last > end)
        {
            bail!("malformed native ancillary header");
        }
        if cmsg.cmsg_level == libc::SOL_SOCKET && cmsg.cmsg_type == libc::SCM_RIGHTS {
            invalid |= !adopt(header, header_len - prefix, &mut owned);
        } else {
            invalid = true;
        }
        // SAFETY: platform helper traverses only the retained control extent.
        header = unsafe { libc::CMSG_NXTHDR(msg, header) };
    }
    if invalid || msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
        bail!("unexpected native ancillary data");
    }
    Ok(owned)
}

fn read(stream: &UnixStream, bytes: &mut [u8], deadline: u64) -> Result<(usize, Vec<OwnedFd>)> {
    stream.set_read_timeout(Some(remaining(deadline)?))?;
    let mut control = [0usize; 16];
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: zero C descriptor; fields point to fixed live output buffers.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = length(std::mem::size_of_val(&control))?;
    // SAFETY: bounded native receive with atomic CLOEXEC for all delivered fds.
    let rc = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if rc < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let fds = ancillary(&msg)?;
    Ok((usize::try_from(rc)?, fds))
}

fn exact(
    stream: &UnixStream,
    mut bytes: &mut [u8],
    deadline: u64,
    first: Option<&mut Vec<OwnedFd>>,
) -> Result<()> {
    let mut first = first;
    while !bytes.is_empty() {
        let (count, fds) = read(stream, bytes, deadline)?;
        if let Some(target) = first.take() {
            *target = fds;
        } else if !fds.is_empty() {
            bail!("ancillary outside first frame header");
        }
        if count == 0 || count > bytes.len() {
            bail!("incomplete native frame");
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}

fn receive(stream: &UnixStream, deadline: u64, command: bool) -> Result<(Vec<u8>, Vec<File>)> {
    let mut header = [0u8; 4];
    let mut fds = Vec::new();
    exact(stream, &mut header, deadline, Some(&mut fds))?;
    if fds.len() > if command { 1 } else { 0 } {
        bail!("unexpected native descriptor count");
    }
    let len = usize::try_from(u32::from_be_bytes(header))?;
    if !(1..=MAX_FRAME).contains(&len) {
        bail!("invalid V3 frame extent");
    }
    let mut raw = vec![0; len];
    exact(stream, &mut raw, deadline, None)?;
    if command {
        let mut trailing = [0u8; 1];
        let (count, extra) = read(stream, &mut trailing, deadline)?;
        if count != 0 || !extra.is_empty() {
            bail!("V3 Command must terminate exact write half");
        }
    }
    Ok((raw, fds.into_iter().map(File::from).collect()))
}

pub(super) fn open(stream: &UnixStream, deadline: u64) -> Result<Vec<u8>> {
    let (raw, files) = receive(stream, deadline, false)?;
    if !files.is_empty() {
        bail!("V3 Open carries no descriptors");
    }
    Ok(raw)
}
pub(super) fn command(stream: &UnixStream, deadline: u64) -> Result<(Vec<u8>, Vec<File>)> {
    receive(stream, deadline, true)
}
fn write(mut stream: &UnixStream, mut data: &[u8], deadline: u64) -> Result<()> {
    while !data.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        let count = stream.write(data)?;
        if count == 0 || count > data.len() {
            bail!("incomplete V3 reply");
        }
        data = &data[count..];
    }
    Ok(())
}
pub(super) fn send(stream: &UnixStream, raw: &[u8], deadline: u64, terminal: bool) -> Result<()> {
    if raw.is_empty() || raw.len() > MAX_FRAME {
        bail!("invalid V3 reply extent");
    }
    write(stream, &u32::try_from(raw.len())?.to_be_bytes(), deadline)?;
    write(stream, raw, deadline)?;
    if terminal {
        stream.shutdown(std::net::Shutdown::Write)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Shutdown;

    fn deadline() -> u64 {
        boot_ms().unwrap() + 2000
    }
    #[test]
    fn v3_open_keeps_stream_then_command_requires_half_close() {
        let (root, client) = UnixStream::pair().unwrap();
        send(&client, b"open", deadline(), false).unwrap();
        assert_eq!(open(&root, deadline()).unwrap(), b"open");
        send(&root, b"opened", deadline(), false).unwrap();
        assert_eq!(open(&client, deadline()).unwrap(), b"opened");
        send(&client, b"command", deadline(), true).unwrap();
        let (raw, fds) = command(&root, deadline()).unwrap();
        assert_eq!(raw, b"command");
        assert!(fds.is_empty());
        send(&root, b"complete", deadline(), true).unwrap();
        let (raw, fds) = command(&client, deadline()).unwrap();
        assert_eq!(raw, b"complete");
        assert!(fds.is_empty());
    }

    #[test]
    fn v3_command_extra_bytes_after_exact_body_are_refused() {
        let (root, mut client) = UnixStream::pair().unwrap();
        send(&client, b"command", deadline(), false).unwrap();
        client.write_all(b"x").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        assert!(command(&root, deadline()).is_err());
    }

    fn right_frame(stream: &UnixStream, count: usize) {
        let file = File::open("/dev/null").unwrap();
        let rights = vec![file.as_raw_fd(); count];
        let mut header = 2u32.to_be_bytes();
        let mut iov = libc::iovec {
            iov_base: header.as_mut_ptr().cast(),
            iov_len: header.len(),
        };
        let mut control = [0usize; 16];
        let extent = u32::try_from(std::mem::size_of_val(rights.as_slice())).unwrap();
        // SAFETY: fixture control contains exact delivered SCM_RIGHTS bytes.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = length(libc::CMSG_SPACE(extent)).unwrap();
            let header = libc::CMSG_FIRSTHDR(&msg);
            assert!(!header.is_null());
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = length(libc::CMSG_LEN(extent)).unwrap();
            std::ptr::copy_nonoverlapping(
                rights.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(header),
                usize::try_from(extent).unwrap(),
            );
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
    fn v3_open_refuses_rights_and_command_accepts_only_one() {
        let (root, client) = UnixStream::pair().unwrap();
        right_frame(&client, 1);
        assert!(open(&root, deadline()).is_err());
        let (root, client) = UnixStream::pair().unwrap();
        right_frame(&client, 2);
        assert!(command(&root, deadline()).is_err());
        let (root, client) = UnixStream::pair().unwrap();
        right_frame(&client, 1);
        let (raw, files) = command(&root, deadline()).unwrap();
        assert_eq!(raw, b"{}");
        assert_eq!(files.len(), 1);
        // SAFETY: exact owned descriptor getter.
        let flags = unsafe { libc::fcntl(files[0].as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    }
}
