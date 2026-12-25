//! Kernel-authenticated Unix transport peer credentials. Request JSON cannot
//! select the UID of an admission transaction.
use anyhow::{Result, bail};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct PeerIdentity {
    uid: u32,
    // Own the single accepted connection; only the broker receives it.
    _connection: Option<UnixStream>,
    payload: Vec<u8>,
    binding: Arc<()>,
}
impl PeerIdentity {
    fn native_uid(stream: &UnixStream) -> Result<u32> {
        #[cfg(target_os = "linux")]
        let uid = {
            let mut creds = std::mem::MaybeUninit::<libc::ucred>::uninit();
            let mut len = libc::socklen_t::try_from(size_of::<libc::ucred>())?;
            // SAFETY: held connected socket, writable exact-size credentials and length.
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    creds.as_mut_ptr().cast(),
                    &raw mut len,
                )
            };
            if rc != 0 || len as usize != size_of::<libc::ucred>() {
                bail!("native Unix peer credentials unavailable");
            }
            // SAFETY: successful exact-sized getsockopt initialized ucred.
            let creds = unsafe { creds.assume_init() };
            if creds.pid <= 0 {
                bail!("unqualified peer PID");
            }
            creds.uid
        };
        #[cfg(target_os = "macos")]
        let uid = {
            let mut uid = 0;
            let mut gid = 0;
            // SAFETY: held connected stream, valid bounded output pointers.
            if unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut uid, &raw mut gid) } != 0 {
                bail!("native Unix peer credentials unavailable");
            }
            uid
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let uid = {
            let _ = stream;
            0
        };
        if uid == 0 {
            bail!("host lease consumer must be a native authenticated nonroot account");
        }
        Ok(uid)
    }
    /// One bounded length-prefixed request from a kernel-authenticated
    /// accepted socket; never a detached or reusable UID assertion.
    pub fn receive(mut stream: UnixStream) -> Result<Self> {
        let uid = Self::native_uid(&stream)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut header = [0; 4];
        read_frame(&mut stream, &mut header, deadline)?;
        let len = u32::from_be_bytes(header) as usize;
        if !(1..=64 * 1024).contains(&len) {
            bail!("invalid broker request size");
        }
        let mut payload = vec![0; len];
        read_frame(&mut stream, &mut payload, deadline)?;
        // Exact one request per connection: the client must half-close.
        let mut extra = [0; 1];
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        if stream.read(&mut extra)? != 0 || Self::native_uid(&stream)? != uid {
            bail!("broker connection contains multiple requests or changed identity");
        }
        Ok(Self {
            uid,
            _connection: Some(stream),
            payload,
            binding: Arc::new(()),
        })
    }
    pub(crate) fn verify_binding(&self, binding: &Arc<()>) -> Result<()> {
        if !Arc::ptr_eq(&self.binding, binding) {
            bail!("native proof belongs to a different accepted request");
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn fixture_binding(&self) -> Arc<()> {
        Arc::clone(&self.binding)
    }
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
    pub const fn uid(&self) -> u32 {
        self.uid
    }
    #[cfg(test)]
    pub(crate) fn fixture(uid: u32) -> Self {
        Self {
            uid,
            _connection: None,
            payload: Vec::new(),
            binding: Arc::new(()),
        }
    }
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|value| !value.is_zero())
        .ok_or_else(|| anyhow::anyhow!("broker request deadline exceeded"))
}
fn read_frame(stream: &mut UnixStream, mut buffer: &mut [u8], deadline: Instant) -> Result<()> {
    while !buffer.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let count = stream.read(buffer)?;
        if count == 0 {
            bail!("incomplete broker request");
        }
        buffer = &mut buffer[count..];
    }
    Ok(())
}

pub(crate) fn authorize_target(
    peer: &PeerIdentity,
    target: &crate::Target,
    policy: &crate::Policy,
) -> Result<()> {
    if peer.uid() != target.binding.key.uid || !target.valid(policy) {
        bail!("authenticated peer or exact host lease binding refused");
    }
    Ok(())
}
