//! Private Linux root v2 session broker. Authentication and verified Create
//! preparation exist; physical headroom and provider dispatch deliberately do not.
mod enrollment;
mod frame;
mod peer;
mod target;
mod wire;
#[cfg(feature = "root-hold-qualification")]
pub(crate) use enrollment::fixture_initialize;

use super::{
    fixed_socket_dir, proc_identity,
    shutdown::{Ready, Shutdown},
};
use anyhow::{Context as _, Result, bail};
use enrollment::Enrollment;
use peer::NativePeer;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read as _},
    os::unix::{
        fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use target::{DeriveTarget, HeldTarget};
use wire::{Identity, Proposal, Request};

const SOCKET: &str = "/run/veltile/host-effect-v2.sock";
const SESSION_MAX: usize = 64;
const SESSION_TTL: Duration = Duration::from_secs(20);

fn now_ms() -> Result<u64> {
    let mut value = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: initialized output on success, same-kernel monotonic clock.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, value.as_mut_ptr()) } != 0 {
        bail!("host boot clock unavailable");
    }
    // SAFETY: clock_gettime succeeded.
    let time = unsafe { value.assume_init() };
    if time.tv_sec < 0 || !(0..1_000_000_000).contains(&time.tv_nsec) {
        bail!("invalid boot clock");
    }
    u64::try_from(time.tv_sec)?
        .checked_mul(1000)
        .and_then(|v| v.checked_add(u64::try_from(time.tv_nsec / 1_000_000).ok()?))
        .context("boot clock overflow")
}

fn boot_id() -> Result<String> {
    proc_identity()?;
    let mut text = String::new();
    File::open("/proc/sys/kernel/random/boot_id")?
        .take(38)
        .read_to_string(&mut text)?;
    let id = text
        .strip_suffix('\n')
        .context("boot identifier missing terminator")?;
    if id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
        || id == "00000000-0000-0000-0000-000000000000"
    {
        bail!("invalid native boot identifier");
    }
    Ok(id.to_owned())
}

fn nonce() -> Result<String> {
    let mut bytes = [0; 32];
    let mut filled = 0;
    while filled < bytes.len() {
        // SAFETY: bounded remaining output, nonblocking kernel random.
        let count = unsafe {
            libc::getrandom(
                bytes[filled..].as_mut_ptr().cast(),
                bytes.len() - filled,
                libc::GRND_NONBLOCK,
            )
        };
        if count <= 0 {
            bail!("kernel random source unavailable");
        }
        let n = usize::try_from(count)?;
        if n > bytes.len() - filled {
            bail!("invalid kernel random count");
        }
        filled += n;
    }
    if bytes == [0; 32] {
        bail!("invalid kernel random nonce");
    }
    Ok(wire::hex(&bytes))
}

#[derive(Debug)]
struct Session {
    app: NativePeer,
    proposal: Proposal,
    identity: Identity,
    expires: Instant,
    enrolled: Arc<Enrollment>,
}

impl Session {
    fn live(&self) -> Result<()> {
        if Instant::now() >= self.expires
            || now_ms()? >= self.identity.deadline_ms
            || self.identity.host_boot_id != boot_id()?
            || self.identity.installation != wire::hex(&self.enrolled.policy().installation)
        {
            bail!("expired or changed host session");
        }
        self.app.revalidate()
    }
}

#[derive(Debug)]
struct Sessions<T>(BTreeMap<String, T>);
impl<T> Sessions<T> {
    fn new() -> Self {
        Self(BTreeMap::new())
    }
    fn insert(&mut self, key: String, value: T) -> Result<()> {
        if self.0.len() >= SESSION_MAX || self.0.contains_key(&key) {
            bail!("host effect session table full or duplicate nonce");
        }
        self.0.insert(key, value);
        Ok(())
    }
    fn consume(&mut self, key: &str) -> Result<T> {
        self.0
            .remove(key)
            .context("missing or already consumed host effect session")
    }
    fn retain(&mut self, mut live: impl FnMut(&T) -> bool) {
        self.0.retain(|_, value| live(value));
    }
}

struct Broker {
    enrolled: Arc<Enrollment>,
    incarnation: String,
    boot: String,
    sessions: Sessions<Session>,
}

impl Broker {
    fn open(&mut self, stream: UnixStream, proposal: Proposal, fds: Vec<File>) -> Result<()> {
        if !fds.is_empty() || self.sessions.0.len() >= SESSION_MAX {
            bail!("OpenSession accepts no descriptors or exhausted session table");
        }
        proposal.validate()?;
        self.enrolled.verify_fresh()?;
        let app = NativePeer::authenticate(stream, self.enrolled.policy().coordinator_sha256)?;
        if !self.enrolled.policy().authorized_uids.contains(&app.uid()) || self.boot != boot_id()? {
            bail!("application peer not enrolled in current boot");
        }
        let identity = Identity {
            session_nonce: nonce()?,
            installation: wire::hex(&self.enrolled.policy().installation),
            host_boot_id: self.boot.clone(),
            broker_incarnation: self.incarnation.clone(),
            proposal_sha256: proposal.digest()?,
            deadline_ms: now_ms()?
                .checked_add(u64::try_from(SESSION_TTL.as_millis())?)
                .context("session deadline overflow")?,
        };
        let session = Session {
            app,
            proposal,
            identity,
            expires: Instant::now() + SESSION_TTL,
            enrolled: Arc::clone(&self.enrolled),
        };
        session.live()?;
        let key = session.identity.session_nonce.clone();
        // Insert before returning any session description. This is an in-memory
        // non-authorizing correlation key; no reservation was written.
        self.sessions.insert(key.clone(), session)?;
        let session = self
            .sessions
            .0
            .get(&key)
            .context("inserted session missing")?;
        let response = wire::opened(&session.identity)?;
        if let Err(error) = frame::send(&session.app.stream, &response)
            .and_then(|()| Ok(session.app.stream.shutdown(std::net::Shutdown::Write)?))
        {
            let _ = self.sessions.consume(&key);
            return Err(error);
        }
        #[cfg(feature = "root-hold-qualification")]
        eprintln!("ROOT_HOLD_AUDIT opened");
        Ok(())
    }

    fn prepare(&mut self, stream: UnixStream, request: Request, fds: Vec<File>) -> Result<()> {
        let Request::PrepareCreate {
            session_nonce,
            installation,
            host_boot_id,
            broker_incarnation,
            proposal_sha256,
            spawn_bytes,
            ..
        } = request
        else {
            bail!("wrong engine request");
        };
        if fds.len() != 3 {
            bail!("PrepareCreate requires precisely three read-only fds");
        }
        let _ = wire::decode_hex::<32>(&session_nonce)?;
        let engine = NativePeer::authenticate(stream, self.enrolled.policy().engine_sha256)?;
        if !self
            .enrolled
            .policy()
            .authorized_uids
            .contains(&engine.uid())
        {
            bail!("engine peer not enrolled");
        }
        // Consumption occurs even if later validation refuses. No token can
        // be retried as another engine request in this daemon incarnation.
        let session = self.sessions.consume(&session_nonce)?;
        if installation != session.identity.installation
            || host_boot_id != session.identity.host_boot_id
            || broker_incarnation != session.identity.broker_incarnation
            || proposal_sha256 != session.identity.proposal_sha256
        {
            bail!("wrong session identity or exact proposal commitment");
        }
        session.live()?;
        engine.require_direct_child(&session.app)?;
        let held = HeldTarget::derive(DeriveTarget {
            uid: engine.uid(),
            proposal: &session.proposal,
            spawn: &spawn_bytes,
            descriptors: fds,
            policy: session.enrolled.policy(),
            deadline: session.expires,
        })?;
        session.live()?;
        engine.require_direct_child(&session.app)?;
        held.revalidate()?;
        // Actual Linux Safety refuses before any journal/anchor mutation.
        // This closed adapter does not contain any permit/dispatch reply.
        session.enrolled.prepare(&held.target)?;
        held.revalidate()?;
        session.live()?;
        engine.require_direct_child(&session.app)?;
        session.enrolled.verify_fresh()?;
        session.live()?;
        frame::send(&engine.stream, &wire::hold(&session.identity)?)?;
        engine.stream.shutdown(std::net::Shutdown::Write)?;
        #[cfg(feature = "root-hold-qualification")]
        eprintln!("ROOT_HOLD_AUDIT prepared_hold");
        Ok(())
    }

    fn accept(&mut self, stream: UnixStream) -> Result<()> {
        // The socket is publicly connectable so enrolled, nonroot UIDs can
        // reach it. Reject unlisted native peers before reading even a frame
        // header or adopting SCM_RIGHTS. This is not role authentication.
        peer::require_enrolled_uid(&stream, &self.enrolled.policy().authorized_uids)?;
        stream.set_nonblocking(false)?;
        let (body, fds) = frame::receive(&stream)?;
        match Request::parse(&body)? {
            Request::OpenSession { proposal, .. } => self.open(stream, proposal, fds),
            request @ Request::PrepareCreate { .. } => self.prepare(stream, request, fds),
        }
    }
}

fn socket_inode() -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(SOCKET)?;
    if !meta.file_type().is_socket() || meta.uid() != 0 || meta.nlink() != 1 {
        bail!("host effect socket custody refused");
    }
    Ok(meta)
}

pub(crate) fn serve() -> Result<()> {
    let shutdown = Shutdown::install()?;
    let enrolled = Arc::new(Enrollment::open()?);
    let chain = fixed_socket_dir()?;
    match fs::symlink_metadata(SOCKET) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => bail!("v2 effect socket present or inaccessible; no replacement"),
    }
    let boot = boot_id()?;
    let incarnation = nonce()?;
    let listener = UnixListener::bind(Path::new(SOCKET))?;
    listener.set_nonblocking(true)?;
    let original = socket_inode()?;
    chain.revalidate()?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o666))?;
    let mut broker = Broker {
        enrolled,
        incarnation,
        boot,
        sessions: Sessions::new(),
    };
    loop {
        broker
            .sessions
            .retain(|session| Instant::now() < session.expires && session.app.live_peer().is_ok());
        chain.revalidate()?;
        let current = socket_inode()?;
        if (current.dev(), current.ino(), current.mode() & 0o777)
            != (original.dev(), original.ino(), 0o666)
        {
            bail!("host effect listener name changed");
        }
        match shutdown.wait(Some(&listener), 500)? {
            Ready::Shutdown => {
                // Drop all ungranted sessions, held streams and shared
                // enrollment guard. Never delete a pathname on shutdown.
                broker.sessions.retain(|_| false);
                return Ok(());
            }
            Ready::Timeout => continue,
            Ready::Listener => {}
        }
        let (stream, _) = match listener.accept() {
            Ok(value) => value,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error.into()),
        };
        chain.revalidate()?;
        let accepted = socket_inode()?;
        if (accepted.dev(), accepted.ino()) != (original.dev(), original.ino()) {
            bail!("effect listener changed during accept");
        }
        // Failed or malformed requests receive no data and no grant. A
        // bounded, authenticated HOLD is the only prepare response.
        let result = broker.accept(stream);
        #[cfg(feature = "root-hold-qualification")]
        if let Err(error) = &result {
            let message = error.to_string();
            let code = match message.as_str() {
                "effect peer UID not enrolled" => "uid_refused",
                "effect peer executable pin mismatch" => "pin_refused",
                "engine is not the exact direct application child" => "parent_refused",
                "missing or already consumed host effect session" => "session_refused",
                "account authority inode changed; preserving records"
                | "held descriptor metadata differs from independently named object" => {
                    "alias_refused"
                }
                _ => "other_refused",
            };
            eprintln!("ROOT_HOLD_AUDIT {code}");
        }
        drop(result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn table_is_bounded_one_use_and_drains() {
        let mut table = Sessions::new();
        for n in 0..SESSION_MAX {
            table.insert(n.to_string(), n).unwrap();
        }
        assert!(table.insert("extra".into(), 0).is_err());
        assert_eq!(table.consume("0").unwrap(), 0);
        assert!(table.consume("0").is_err());
        table.retain(|n| *n < 2);
        assert_eq!(table.0.len(), 1);
        assert_eq!(table.consume("1").unwrap(), 1);
        assert!(table.0.is_empty());
    }
}
