//! V3 named root endpoint and exact two-phase native stream custody.
//! The administrator-owned enrollment and same-stream root PIDFD are the
//! trust boundary; no cross-UID executable hash is inferred by the app.
use super::{
    Pin, bounded_read, bounded_write, connect_path, hold, kernel_boot, live, no_acl, open_at, peer,
    pin, read_policy, remaining, require_eof, root_dir, same_peer, send_rights_header,
};
use host_command::{MAX_FRAME, MAX_MANIFEST, canonical, digest, hex};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io,
    os::{
        fd::{AsRawFd as _, OwnedFd},
        unix::{
            fs::{FileExt as _, FileTypeExt as _, MetadataExt as _},
            net::UnixStream,
        },
    },
    time::{Duration, Instant},
};

const SOCKET: &str = "/run/veltile/host-effect-v3.sock";
const SCHEMA: &str = "veltile.dev/root-worker-enrollment/v3-catalog";
const POLICY_SCHEMA: &str = "veltile.dev/host-generation-lease/v3-catalog";
type Digest = [u8; 32];

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Limit {
    vcpu: u32,
    memory_mib: u64,
    disk_bytes: u64,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Floor {
    cpu_milli: u64,
    memory_bytes: u64,
    disk_bytes: u64,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    installation: [u8; 16],
    schema: String,
    host_arch: String,
    certified_fresh: bool,
    enabled: bool,
    authorized_uids: Vec<u32>,
    coordinator_sha256: Digest,
    engine_sha256: Digest,
    broker_sha256: Digest,
    catalog_sha256: Digest,
    provider: String,
    limit: Limit,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PublicEnrollment {
    schema: String,
    policy: Policy,
    worker_sha256: Digest,
    tool_sha256: [Digest; 3],
    firecracker_version: String,
    jail_uid: u32,
    jail_gid: u32,
    floor: Floor,
    log_limit_bytes: u64,
}
impl PublicEnrollment {
    fn parse(raw: &[u8], uid: u32) -> io::Result<Self> {
        let value: Self = serde_json::from_slice(raw).map_err(io::Error::other)?;
        if canonical(&value).map_err(io::Error::other)? != raw || !value.valid(uid) {
            return Err(hold());
        }
        Ok(value)
    }
    fn valid(&self, uid: u32) -> bool {
        let p = &self.policy;
        let ids = [
            p.coordinator_sha256,
            p.engine_sha256,
            p.broker_sha256,
            p.catalog_sha256,
        ];
        let distinct = ids
            .iter()
            .enumerate()
            .all(|(index, id)| *id != [0; 32] && !ids[..index].contains(id));
        let tools = self
            .tool_sha256
            .iter()
            .enumerate()
            .all(|(index, id)| *id != [0; 32] && !self.tool_sha256[..index].contains(id));
        let authorized = uid != 0
            && !p.authorized_uids.is_empty()
            && p.authorized_uids.len() <= 128
            && !p.authorized_uids.contains(&0)
            && p.authorized_uids.windows(2).all(|w| w[0] < w[1])
            && p.authorized_uids.binary_search(&uid).is_ok();
        let resources = (1..=4096).contains(&p.limit.vcpu)
            && (1..=16_777_216).contains(&p.limit.memory_mib)
            && (1..=1_u64 << 50).contains(&p.limit.disk_bytes)
            && self.floor.cpu_milli > 0
            && self.floor.memory_bytes > 0
            && self.floor.disk_bytes > 0
            && self.log_limit_bytes == 32 * 1024 * 1024;
        self.schema == SCHEMA
            && p.schema == POLICY_SCHEMA
            && p.host_arch == "aarch64"
            && p.provider == "linux_firecracker"
            && p.installation != [0; 16]
            && p.enabled
            && p.certified_fresh
            && distinct
            && tools
            && authorized
            && resources
            && self.worker_sha256 == p.engine_sha256
            && self.firecracker_version == "1.19.0"
            && self.jail_uid != 0
            && self.jail_gid != 0
            && !p.authorized_uids.contains(&self.jail_uid)
    }
}

struct Namespace {
    root: File,
    etc: File,
    config: File,
    run: File,
    service: File,
    policy: File,
    socket: File,
    policy_bytes: Vec<u8>,
    installation: [u8; 16],
}
impl Namespace {
    fn open() -> io::Result<Self> {
        let root = File::open("/")?;
        let etc = open_at(&root, c"etc", true)?;
        let config = open_at(&etc, c"veltile-compute", true)?;
        let run = open_at(&root, c"run", true)?;
        let service = open_at(&run, c"veltile", true)?;
        for dir in [&root, &etc, &config, &run, &service] {
            root_dir(dir)?;
        }
        let selected = open_at(&config, c"host-v3.json", false)?;
        let meta = selected.metadata()?;
        if !meta.is_file() || meta.uid() != 0 || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o644
        {
            return Err(hold());
        }
        let policy = OpenOptions::new()
            .read(true)
            .open(format!("/proc/self/fd/{}", selected.as_raw_fd()))?;
        if pin(&policy)? != pin(&selected)? {
            return Err(hold());
        }
        let policy_bytes = read_policy(&policy)?;
        // SAFETY: native process credential getters, no effect.
        let uid = unsafe { libc::geteuid() };
        if uid != unsafe { libc::getuid() } {
            return Err(hold());
        }
        let installation = PublicEnrollment::parse(&policy_bytes, uid)?
            .policy
            .installation;
        let socket = open_at(&service, c"host-effect-v3.sock", false)?;
        let result = Self {
            root,
            etc,
            config,
            run,
            service,
            policy,
            socket,
            policy_bytes,
            installation,
        };
        result.verify()?;
        Ok(result)
    }
    fn verify(&self) -> io::Result<()> {
        for dir in [
            &self.root,
            &self.etc,
            &self.config,
            &self.run,
            &self.service,
        ] {
            root_dir(dir)?;
        }
        for (held, named) in [
            (&self.root, File::open("/")?),
            (&self.etc, open_at(&self.root, c"etc", true)?),
            (&self.config, open_at(&self.etc, c"veltile-compute", true)?),
            (&self.run, open_at(&self.root, c"run", true)?),
            (&self.service, open_at(&self.run, c"veltile", true)?),
            (&self.policy, open_at(&self.config, c"host-v3.json", false)?),
            (
                &self.socket,
                open_at(&self.service, c"host-effect-v3.sock", false)?,
            ),
        ] {
            if pin(held)? != pin(&named)? {
                return Err(hold());
            }
        }
        if self.policy.metadata()?.mode() & 0o7777 != 0o644
            || read_policy(&self.policy)? != self.policy_bytes
        {
            return Err(hold());
        }
        let meta = self.socket.metadata()?;
        if !meta.file_type().is_socket()
            || meta.uid() != 0
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o666
        {
            return Err(hold());
        }
        Ok(())
    }
}

fn absent_below(
    parent: &File,
    dir: &std::ffi::CStr,
    leaves: &[&std::ffi::CStr],
) -> io::Result<bool> {
    let child = match open_at(parent, dir, true) {
        Ok(child) => child,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return match open_at(parent, dir, true) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
                Ok(_) => Ok(false),
                Err(error) => Err(error),
            };
        }
        Err(error) => return Err(error),
    };
    root_dir(&child)?;
    if !absent_leaves(&child, leaves)? {
        return Ok(false);
    }
    let current = open_at(parent, dir, true)?;
    if pin(&current)? != pin(&child)? {
        return Err(hold());
    }
    root_dir(&current)?;
    absent_leaves(&current, leaves)
}
fn absent_leaves(parent: &File, leaves: &[&std::ffi::CStr]) -> io::Result<bool> {
    for leaf in leaves {
        match open_at(parent, leaf, false) {
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

fn header(body: &[u8]) -> io::Result<[u8; 4]> {
    if body.is_empty() || body.len() > MAX_FRAME {
        return Err(hold());
    }
    Ok(u32::try_from(body.len())
        .map_err(io::Error::other)?
        .to_be_bytes())
}
fn receive(stream: &mut UnixStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut frame = [0; 4];
    bounded_read(stream, &mut frame, deadline)?;
    let len = u32::from_be_bytes(frame) as usize;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err(hold());
    }
    let mut bytes = vec![0; len];
    bounded_read(stream, &mut bytes, deadline)?;
    Ok(bytes)
}
fn no_pending(stream: &UnixStream) -> io::Result<()> {
    let mut event = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: held stream and bounded immediate poll.
    if unsafe { libc::poll(&raw mut event, 1, 0) } != 0 || event.revents != 0 {
        return Err(hold());
    }
    Ok(())
}
fn manifest_pin(file: &File, expected: &str) -> io::Result<Pin> {
    // SAFETY: native descriptor flag observations only.
    let fd_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    let before = file.metadata()?;
    // SAFETY: exact native effective identity.
    let uid = unsafe { libc::geteuid() };
    if fd_flags < 0
        || fd_flags & libc::FD_CLOEXEC == 0
        || flags < 0
        || flags & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY
        || !before.is_file()
        || before.uid() != uid
        || before.nlink() != 1
        || before.mode() & 0o7022 != 0
        || before.len() == 0
        || before.len() > MAX_MANIFEST as u64
    {
        return Err(hold());
    }
    no_acl(file, false)?;
    let identity = pin(file)?;
    let mut bytes = vec![0; usize::try_from(before.len()).map_err(io::Error::other)?];
    file.read_exact_at(&mut bytes, 0)?;
    let after = file.metadata()?;
    if digest(&bytes) != expected
        || pin(file)? != identity
        || (
            before.len(),
            before.ctime(),
            before.ctime_nsec(),
            before.mtime(),
            before.mtime_nsec(),
        ) != (
            after.len(),
            after.ctime(),
            after.ctime_nsec(),
            after.mtime(),
            after.mtime_nsec(),
        )
    {
        return Err(hold());
    }
    Ok(identity)
}

/// Native dispatch boundary failure.
#[derive(Debug)]
pub(in crate::application) enum CommandFailure {
    Before,
    After,
}

/// Exact V3 held root stream. Command dispatch can consume it only once.
pub(in crate::application) struct V3RootStream {
    namespace: Namespace,
    stream: UnixStream,
    peer: OwnedFd,
    opened: bool,
}
impl V3RootStream {
    pub(in crate::application) fn available() -> io::Result<()> {
        if !cfg!(target_arch = "aarch64") {
            return Err(hold());
        }
        Namespace::open().map(|_| ())
    }
    /// Absence requires both fixed policy and socket leaves to be absent under
    /// safe named ancestors; unauthorized or malformed state is not absence.
    pub(in crate::application) fn confirmed_absent() -> io::Result<bool> {
        let root = File::open("/")?;
        root_dir(&root)?;
        let etc = open_at(&root, c"etc", true)?;
        let run = open_at(&root, c"run", true)?;
        root_dir(&etc)?;
        root_dir(&run)?;
        let policy = absent_below(
            &etc,
            c"veltile-compute",
            &[
                c"host-v3.json",
                c"host-v3-catalog.json",
                c"host-v3.pending",
                c"host-v3.plan.json",
                c"host-v3.initialized",
            ],
        )?;
        let socket = absent_below(&run, c"veltile", &[c"host-effect-v3.sock"])?;
        if pin(&etc)? != pin(&open_at(&root, c"etc", true)?)?
            || pin(&run)? != pin(&open_at(&root, c"run", true)?)?
        {
            return Err(hold());
        }
        Ok(policy && socket)
    }
    pub(in crate::application) fn now_ms() -> io::Result<u64> {
        super::boottime_ms()
    }
    pub(in crate::application) fn open() -> io::Result<Self> {
        if !cfg!(target_arch = "aarch64") {
            return Err(hold());
        }
        let namespace = Namespace::open()?;
        let stream = connect_path(SOCKET)?;
        let peer = peer(&stream)?;
        let result = Self {
            namespace,
            stream,
            peer,
            opened: false,
        };
        result.verify()?;
        Ok(result)
    }
    pub(in crate::application) fn installation(&self) -> String {
        hex(&self.namespace.installation)
    }
    pub(in crate::application) fn boot() -> io::Result<String> {
        kernel_boot()
    }
    pub(in crate::application) fn verify(&self) -> io::Result<()> {
        self.namespace.verify()?;
        if self.stream.peer_addr()?.as_pathname() != Some(std::path::Path::new(SOCKET)) {
            return Err(hold());
        }
        live(&self.peer)?;
        if !same_peer(&self.peer, &peer(&self.stream)?)? {
            return Err(hold());
        }
        Ok(())
    }
    pub(in crate::application) fn exchange_open(
        &mut self,
        body: &[u8],
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        self.verify()?;
        if self.opened {
            return Err(hold());
        }
        let deadline = deadline.min(Instant::now() + Duration::from_secs(2));
        bounded_write(&mut self.stream, &header(body)?, deadline)?;
        bounded_write(&mut self.stream, body, deadline)?;
        let reply = receive(&mut self.stream, deadline)?;
        self.verify()?;
        no_pending(&self.stream)?;
        self.opened = true;
        Ok(reply)
    }
    /// Consume the held stream. Any error from command dispatch onward is
    /// uncertainty; no caller may reconstruct another operation from it.
    pub(in crate::application) fn exchange_command(
        mut self,
        body: &[u8],
        manifest: Option<(&File, &str)>,
        deadline: Instant,
    ) -> Result<Vec<u8>, CommandFailure> {
        let prepare = || -> io::Result<([u8; 4], Option<Pin>)> {
            self.verify()?;
            if !self.opened {
                return Err(hold());
            }
            no_pending(&self.stream)?;
            let frame = header(body)?;
            let pin_before = manifest
                .map(|(file, expected)| manifest_pin(file, expected))
                .transpose()?;
            Ok((frame, pin_before))
        };
        let (frame, pin_before) = prepare().map_err(|_| CommandFailure::Before)?;
        let mut exchange = || -> io::Result<Vec<u8>> {
            if let Some((file, _)) = manifest {
                send_manifest_header(&mut self.stream, frame, file, deadline)?;
            } else {
                bounded_write(&mut self.stream, &frame, deadline)?;
            }
            bounded_write(&mut self.stream, body, deadline)?;
            self.stream.shutdown(std::net::Shutdown::Write)?;
            let reply = receive(&mut self.stream, deadline)?;
            require_eof(&self.stream, deadline)?;
            self.verify()?;
            if manifest
                .map(|(file, expected)| manifest_pin(file, expected))
                .transpose()?
                != pin_before
            {
                return Err(hold());
            }
            Ok(reply)
        };
        exchange().map_err(|_| CommandFailure::After)
    }
}

fn send_manifest_header(
    stream: &mut UnixStream,
    frame: [u8; 4],
    file: &File,
    deadline: Instant,
) -> io::Result<()> {
    stream.set_write_timeout(Some(remaining(deadline)?))?;
    let sent = send_rights_header(stream, &frame, [file])?;
    if sent == 0 || sent > frame.len() {
        return Err(hold());
    }
    bounded_write(stream, &frame[sent..], deadline)
}
#[cfg(test)]
mod tests {
    use super::{
        Floor, Limit, POLICY_SCHEMA, Policy, PublicEnrollment, SCHEMA, bounded_write, canonical,
        header, no_pending, receive,
    };
    use std::{
        io,
        os::unix::net::UnixStream,
        time::{Duration, Instant},
    };
    fn enrollment() -> PublicEnrollment {
        PublicEnrollment {
            schema: SCHEMA.into(),
            policy: Policy {
                installation: [1; 16],
                schema: POLICY_SCHEMA.into(),
                host_arch: "aarch64".into(),
                certified_fresh: true,
                enabled: true,
                authorized_uids: vec![1000],
                coordinator_sha256: [1; 32],
                engine_sha256: [2; 32],
                broker_sha256: [3; 32],
                catalog_sha256: [4; 32],
                provider: "linux_firecracker".into(),
                limit: Limit {
                    vcpu: 4,
                    memory_mib: 4096,
                    disk_bytes: 1 << 30,
                },
            },
            worker_sha256: [2; 32],
            tool_sha256: [[5; 32], [6; 32], [7; 32]],
            firecracker_version: "1.19.0".into(),
            jail_uid: 2000,
            jail_gid: 2000,
            floor: Floor {
                cpu_milli: 1000,
                memory_bytes: 1 << 20,
                disk_bytes: 1 << 20,
            },
            log_limit_bytes: 32 * 1024 * 1024,
        }
    }
    #[test]
    fn v3_public_enrollment_exact_policy_and_log_cap() {
        let valid = enrollment();
        let raw = canonical(&valid).unwrap();
        assert!(PublicEnrollment::parse(&raw, 1000).is_ok());
        assert!(PublicEnrollment::parse(&raw, 0).is_err());
        assert!(PublicEnrollment::parse(&raw, 1001).is_err());
        let mut changed = enrollment();
        changed.log_limit_bytes += 1;
        assert!(PublicEnrollment::parse(&canonical(&changed).unwrap(), 1000).is_err());
        changed = enrollment();
        changed.worker_sha256 = [0; 32];
        assert!(PublicEnrollment::parse(&canonical(&changed).unwrap(), 1000).is_err());
    }
    #[test]
    fn v3_open_challenge_frame_keeps_stream_open_without_extra_bytes() -> io::Result<()> {
        let (mut reader, mut writer) = UnixStream::pair()?;
        let deadline = Instant::now() + Duration::from_secs(1);
        let body = b"challenge";
        bounded_write(&mut writer, &header(body)?, deadline)?;
        bounded_write(&mut writer, body, deadline)?;
        assert_eq!(receive(&mut reader, deadline)?, body);
        no_pending(&reader)?;
        bounded_write(&mut writer, b"x", deadline)?;
        assert!(no_pending(&reader).is_err());
        Ok(())
    }
}
