//! Bounded canonical pre-envelope challenge on the actual inherited stream.
use super::super::{ProcessSeal, canonical};
use crate::{Decision, Refusal, ledger::Digest};
use serde::Serialize;
use std::{
    io::{self, Write as _},
    os::{fd::AsRawFd as _, unix::net::UnixStream},
    time::Duration,
};

const MAX_FRAME: usize = 16 * 1024;
const SCHEMA: &str = "veltile.dev/private-worker-handshake/v1";

#[derive(Clone, Debug, Serialize)]
pub(super) struct Challenge {
    schema: &'static str,
    stage: &'static str,
    pub(super) installation: [u8; 16],
    pub(super) boot_id: String,
    pub(super) broker_incarnation: Digest,
    pub(super) session_nonce: Digest,
    pub(super) dispatch_id: Digest,
    pub(super) challenge: Digest,
    pub(super) deadline_ms: u64,
    pub(super) broker: ProcessSeal,
    pub(super) worker: ProcessSeal,
    pub(super) broker_sha256: Digest,
    pub(super) worker_sha256: Digest,
    pub(super) enrollment_sha256: Digest,
}
impl Challenge {
    pub(super) fn new(
        target: &super::super::AuthorizedTarget,
        worker: ProcessSeal,
        challenge: Digest,
    ) -> Self {
        Self {
            schema: SCHEMA,
            stage: "challenge",
            installation: target.policy.policy.installation,
            boot_id: target.session.boot_id.clone(),
            broker_incarnation: target.session.broker_incarnation,
            session_nonce: target.session.session_nonce,
            dispatch_id: target.session.dispatch_id,
            challenge,
            deadline_ms: target.session.deadline_ms,
            broker: target.policy.broker,
            worker,
            broker_sha256: target.policy.policy.broker_sha256,
            worker_sha256: target.policy.worker_sha256,
            enrollment_sha256: target.policy.enrollment_sha256,
        }
    }
    pub(super) fn for_operation(
        record: &super::super::op_wire::OpIntent,
        authorization: &super::super::AuthorizedExisting<'_>,
        worker: ProcessSeal,
        challenge: Digest,
    ) -> Self {
        Self {
            schema: SCHEMA,
            stage: "challenge",
            installation: record.installation,
            boot_id: record.boot_id.clone(),
            broker_incarnation: record.broker_incarnation,
            session_nonce: record.session_nonce,
            dispatch_id: record.op_id,
            challenge,
            deadline_ms: record.deadline_ms,
            broker: authorization.broker,
            worker,
            broker_sha256: authorization.broker_sha256,
            worker_sha256: authorization.worker_sha256,
            enrollment_sha256: record.enrollment_sha256,
        }
    }
    fn challenge_bytes(&self) -> Decision<Vec<u8>> {
        canonical(self)
    }
    fn hello_bytes(&self) -> Decision<Vec<u8>> {
        let mut hello = self.clone();
        hello.stage = "hello";
        canonical(&hello)
    }
    pub(super) fn exchange(&self, stream: &UnixStream) -> Decision<()> {
        let bytes = self.challenge_bytes()?;
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Err(Refusal::Invalid);
        }
        write_until(
            stream,
            &u32::try_from(bytes.len())
                .map_err(|_| Refusal::Invalid)?
                .to_be_bytes(),
            self.deadline_ms,
        )?;
        write_until(stream, &bytes, self.deadline_ms)?;
        let got = receive(stream, self.deadline_ms)?;
        if got != self.hello_bytes()? {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
}

fn remaining(deadline: u64) -> Decision<Duration> {
    let now = super::boottime_ms()?;
    let ms = deadline
        .checked_sub(now)
        .filter(|left| *left > 0 && *left <= super::super::MAX_DEADLINE_MS)
        .ok_or(Refusal::Stale)?;
    Ok(Duration::from_millis(ms))
}

pub(super) fn write_until(
    mut stream: &UnixStream,
    mut bytes: &[u8],
    deadline: u64,
) -> Decision<()> {
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        let count = stream.write(bytes)?;
        if count == 0 || count > bytes.len() {
            return Err(Refusal::Uncertain);
        }
        bytes = &bytes[count..];
    }
    Ok(())
}

fn recv(stream: &UnixStream, bytes: &mut [u8], deadline: u64) -> Decision<usize> {
    stream.set_read_timeout(Some(remaining(deadline)?))?;
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: zero-init plain C msghdr; there is intentionally no ancillary
    // buffer. Linux discards received rights which cannot fit; MSG_CTRUNC
    // then makes the complete handshake invalid without retaining an FD.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    // SAFETY: synchronous receive into live bounded memory.
    let count = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if count < 0 {
        return Err(io::Error::last_os_error().into());
    }
    if msg.msg_controllen != 0 || msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
        return Err(Refusal::Identity);
    }
    usize::try_from(count).map_err(|_| Refusal::Uncertain)
}
fn read_exact(stream: &UnixStream, mut bytes: &mut [u8], deadline: u64) -> Decision<()> {
    while !bytes.is_empty() {
        let count = recv(stream, bytes, deadline)?;
        if count == 0 || count > bytes.len() {
            return Err(Refusal::Uncertain);
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}

fn receive(stream: &UnixStream, deadline: u64) -> Decision<Vec<u8>> {
    let mut header = [0u8; 4];
    read_exact(stream, &mut header, deadline)?;
    let len = usize::try_from(u32::from_be_bytes(header)).map_err(|_| Refusal::Invalid)?;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err(Refusal::Invalid);
    }
    let mut raw = vec![0; len];
    read_exact(stream, &mut raw, deadline)?;
    let mut trailing = [0u8; 1];
    // HELLO is the worker's only output on FD3. It must half-close writes,
    // so no extra byte, frame or right can hide behind the valid response.
    if recv(stream, &mut trailing, deadline)? != 0 {
        return Err(Refusal::Identity);
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs::File, net::Shutdown};
    fn abi_length<S: TryInto<T>, T>(length: S) -> T {
        length.try_into().ok().expect("fixture ABI length")
    }

    fn fixture() -> Challenge {
        Challenge {
            schema: SCHEMA,
            stage: "challenge",
            installation: [1; 16],
            boot_id: "12345678-1234-1234-1234-123456789abc".into(),
            broker_incarnation: [7; 32],
            session_nonce: [8; 32],
            dispatch_id: [9; 32],
            challenge: [18; 32],
            deadline_ms: 1000,
            broker: ProcessSeal {
                pid: 100,
                birth: 1,
                pidfd_device: 1,
                pidfd_inode: 40,
            },
            worker: ProcessSeal {
                pid: 101,
                birth: 2,
                pidfd_device: 1,
                pidfd_inode: 41,
            },
            broker_sha256: [14; 32],
            worker_sha256: [3; 32],
            enrollment_sha256: [15; 32],
        }
    }

    #[test]
    fn canonical_worker_challenge_and_hello_match_shared_goldens() {
        let challenge = fixture();
        assert_eq!(
            challenge.challenge_bytes().unwrap(),
            include_bytes!("challenge.json")
        );
        assert_eq!(
            challenge.hello_bytes().unwrap(),
            include_bytes!("hello.json")
        );
    }

    #[test]
    fn worker_hello_requires_exact_half_close_and_no_trailing_bytes() {
        let raw = fixture().hello_bytes().unwrap();
        for extra in [false, true] {
            let (read, mut write) = UnixStream::pair().unwrap();
            write
                .write_all(&(u32::try_from(raw.len()).unwrap()).to_be_bytes())
                .unwrap();
            write.write_all(&raw).unwrap();
            if extra {
                write.write_all(b"x").unwrap();
            }
            write.shutdown(Shutdown::Write).unwrap();
            let result = receive(&read, super::super::boottime_ms().unwrap() + 2000);
            if extra {
                assert_eq!(result, Err(Refusal::Identity));
            } else {
                assert_eq!(result.unwrap(), raw);
            }
        }
    }

    #[test]
    fn worker_hello_refuses_rights_even_if_canonical_frame() {
        let raw = fixture().hello_bytes().unwrap();
        let (read, mut write) = UnixStream::pair().unwrap();
        let file = File::open("/dev/null").unwrap();
        let mut header = u32::try_from(raw.len()).unwrap().to_be_bytes();
        let mut iov = libc::iovec {
            iov_base: header.as_mut_ptr().cast(),
            iov_len: header.len(),
        };
        let mut control = [0usize; 8];
        // SAFETY: fixed initialized control and data buffer for precisely one right.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = abi_length(libc::CMSG_SPACE(4));
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            assert!(!cmsg.is_null());
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = abi_length(libc::CMSG_LEN(4));
            let fd = file.as_raw_fd().to_ne_bytes();
            std::ptr::copy_nonoverlapping(fd.as_ptr(), libc::CMSG_DATA(cmsg), fd.len());
            assert_eq!(
                libc::sendmsg(write.as_raw_fd(), &msg, libc::MSG_NOSIGNAL),
                4
            );
        }
        write.write_all(&raw).unwrap();
        write.shutdown(Shutdown::Write).unwrap();
        assert_eq!(
            receive(&read, super::super::boottime_ms().unwrap() + 2000),
            Err(Refusal::Identity)
        );
        assert!(file.metadata().is_ok());
    }
}
