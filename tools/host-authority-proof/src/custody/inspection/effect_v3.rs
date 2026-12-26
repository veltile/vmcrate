//! Native app-to-root V3 admission. One authenticated stream, one command.
//! All actual effects belong to the root journal/worker authority; no wire
//! value, challenge, PID number or app-owned descriptor grants a provider.
mod frame;
mod manifest;
mod service;
pub(crate) use service::serve;

use super::{
    effect_v2::peer::{NativePeer, require_enrolled_uid},
    fixed_socket_dir,
    shutdown::{Ready, Shutdown},
};
use crate::custody::{
    EnrollmentCustody, VerifiedBrokerProcess,
    chain::{self, Chain},
    native,
};
use anyhow::{Context as _, Result, bail};
use host_command::{
    HoldReason, MAX_AUTH_MS, MAX_OPERATION_MS, Operation, Outcome, Reply, Request, SCHEMA,
    SessionBinding, TargetKey, check_completed, hex,
};
use manifest::OwnerBinding;
pub(crate) use manifest::V3Manifest;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::{
    fs,
    io::{self, Read as _},
    os::{
        fd::{AsRawFd as _, FromRawFd as _},
        unix::{
            fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _},
            net::UnixListener,
        },
    },
    path::Path,
};

const SOCKET: &str = "/run/veltile/host-effect-v3.sock";

/// Closed, non-sensitive classification for native admission diagnostics.
/// Neither caller path, manifest, argv, credentials nor OS error text enters
/// the broker's audit output.
#[derive(Clone, Copy, Debug)]
enum AdmissionStage {
    Uid,
    Peer,
    Open,
    Command,
}
impl AdmissionStage {
    const fn label(self) -> &'static str {
        match self {
            Self::Uid => "uid",
            Self::Peer => "peer",
            Self::Open => "open",
            Self::Command => "command",
        }
    }
}
impl std::fmt::Display for AdmissionStage {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.label())
    }
}
impl std::error::Error for AdmissionStage {}
fn admission_stage(error: &anyhow::Error) -> &'static str {
    error
        .downcast_ref::<AdmissionStage>()
        .map_or("transport", |stage| stage.label())
}

/// Constructed from the already parsed root enrollment, never from a wire
/// request. Each native boundary rechecks exact retained enrollment bytes
/// and actual root broker process before using the immutable fields.
#[derive(Clone)]
pub(crate) struct V3TransportIdentity {
    pub(crate) installation: [u8; 16],
    pub(crate) authorized_uids: Vec<u32>,
    pub(crate) coordinator_sha256: [u8; 32],
    pub(crate) broker_sha256: [u8; 32],
    pub(crate) enrollment_sha256: [u8; 32],
}
#[derive(Deserialize)]
struct EnrollmentProjection {
    schema: String,
    policy: PolicyProjection,
}
#[derive(Deserialize)]
struct PolicyProjection {
    installation: [u8; 16],
    authorized_uids: Vec<u32>,
    coordinator_sha256: [u8; 32],
    broker_sha256: [u8; 32],
}
impl V3TransportIdentity {
    fn require_projection(&self, raw: &[u8]) -> Result<()> {
        // A2 independently parses the full exact canonical authority schema.
        // The listener additionally compares every transport field to the
        // actual held public document rather than trusting a copied DTO.
        let held: EnrollmentProjection = serde_json::from_slice(raw)?;
        if held.schema != "veltile.dev/root-worker-enrollment/v3-catalog"
            || held.policy.installation != self.installation
            || held.policy.authorized_uids != self.authorized_uids
            || held.policy.coordinator_sha256 != self.coordinator_sha256
            || held.policy.broker_sha256 != self.broker_sha256
            || <[u8; 32]>::from(Sha256::digest(raw)) != self.enrollment_sha256
        {
            bail!("V3 native transport policy projection differs");
        }
        Ok(())
    }
    fn require(&self, custody: &EnrollmentCustody, broker: &VerifiedBrokerProcess) -> Result<()> {
        custody.revalidate()?;
        broker.require()?;
        if self.installation == [0; 16]
            || self.coordinator_sha256 == [0; 32]
            || self.broker_sha256 == [0; 32]
            || self.coordinator_sha256 == self.broker_sha256
            || self.enrollment_sha256 == [0; 32]
            || self.authorized_uids.is_empty()
            || self.authorized_uids.contains(&0)
            || self
                .authorized_uids
                .windows(2)
                .any(|uids| uids[0] >= uids[1])
            || broker.sha256() != self.broker_sha256
        {
            bail!("retained V3 transport enrollment mismatch");
        }
        self.require_projection(custody.policy_bytes()?)?;
        custody.revalidate()?;
        broker.require()
    }
}
fn random_nonzero() -> Result<[u8; 32]> {
    let mut bytes = [0u8; 32];
    // SAFETY: fixed writable random buffer, no fallback entropy.
    if unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), libc::GRND_NONBLOCK) } != 32
        || bytes == [0; 32]
    {
        bail!("native broker entropy unavailable");
    }
    Ok(bytes)
}
fn boot_id() -> Result<String> {
    let mut raw = String::new();
    fs::File::open("/proc/sys/kernel/random/boot_id")?
        .take(129)
        .read_to_string(&mut raw)?;
    let boot = raw
        .strip_suffix('\n')
        .context("native boot identifier lacks terminator")?;
    if boot.len() != 36
        || !boot
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
    {
        bail!("native boot identifier malformed");
    }
    Ok(boot.to_owned())
}
fn absent(path: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => bail!("foreign or retained host socket; no replacement"),
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SocketSeal {
    dev: u64,
    ino: u64,
    mount: u64,
    mode: u32,
}
fn socket_seal(file: &fs::File) -> Result<SocketSeal> {
    let m = file.metadata()?;
    if !m.file_type().is_socket() || m.uid() != 0 || m.gid() != 0 || m.nlink() != 1 || m.ino() == 0
    {
        bail!("native V3 socket custody refused");
    }
    Ok(SocketSeal {
        dev: m.dev(),
        ino: m.ino(),
        mount: native::mount_id(file)?,
        mode: m.mode() & 0o7777,
    })
}
fn named_socket(directory: &Chain) -> Result<fs::File> {
    directory.revalidate()?;
    // SAFETY: fixed single leaf under held root run directory. O_PATH does
    // not connect or open a possible special filesystem node as data.
    let fd = unsafe {
        libc::openat(
            directory.last().as_raw_fd(),
            c"host-effect-v3.sock".as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful openat returned fresh ownership.
    let file = unsafe { fs::File::from_raw_fd(fd) };
    socket_seal(&file)?;
    native::same_mount(directory.last(), &file)?;
    directory.revalidate()?;
    Ok(file)
}
struct SocketHold {
    directory: Chain,
    file: fs::File,
    seal: SocketSeal,
}
impl SocketHold {
    fn require(&self) -> Result<()> {
        self.directory.revalidate()?;
        let named = named_socket(&self.directory)?;
        if socket_seal(&self.file)? != self.seal
            || socket_seal(&named)? != self.seal
            || self.seal.mode != 0o666
        {
            bail!("named V3 socket changed");
        }
        chain::same_inode(&self.file, &named)?;
        native::same_mount(&self.file, &named)?;
        self.directory.revalidate()
    }
    fn duplicate(&self) -> Result<Self> {
        self.require()?;
        let directory = fixed_socket_dir()?;
        chain::same_inode(self.directory.last(), directory.last())?;
        native::same_mount(self.directory.last(), directory.last())?;
        let held = Self {
            directory,
            file: self.file.try_clone()?,
            seal: self.seal,
        };
        held.require()?;
        Ok(held)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum V3Poll {
    Listener,
    Shutdown,
    Timeout,
}
pub(crate) struct V3Listener {
    listener: UnixListener,
    shutdown: Shutdown,
    socket: SocketHold,
    identity: V3TransportIdentity,
    boot: String,
    incarnation: [u8; 32],
}
impl V3Listener {
    pub(crate) fn bind(
        identity: V3TransportIdentity,
        custody: &EnrollmentCustody,
        broker: &VerifiedBrokerProcess,
    ) -> Result<Self> {
        identity.require(custody, broker)?;
        let directory = fixed_socket_dir()?;
        // The V2 HOLD endpoint has its own separate qualification history.
        // A V3 authority must never coexist with older native root listeners.
        for path in [
            "/run/veltile/host-authority-v1.sock",
            "/run/veltile/host-authority-v2.sock",
            "/run/veltile/host-effect-v2.sock",
            SOCKET,
        ] {
            absent(path)?;
        }
        let boot = boot_id()?;
        let incarnation = random_nonzero()?;
        let shutdown = Shutdown::install()?;
        let listener = UnixListener::bind(SOCKET)?;
        listener.set_nonblocking(true)?;
        let file = named_socket(&directory)?;
        let before = socket_seal(&file)?;
        directory.revalidate()?;
        let named_before = named_socket(&directory)?;
        chain::same_inode(&file, &named_before)?;
        native::same_mount(&file, &named_before)?;
        if socket_seal(&named_before)? != before {
            bail!("V3 socket changed before permissions");
        }
        // Root-owned protected directory, exact held/named identity checked
        // immediately before and after; no untrusted path can be chmod'd.
        fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o666))?;
        let seal = socket_seal(&file)?;
        if (before.dev, before.ino, before.mount) != (seal.dev, seal.ino, seal.mount)
            || seal.mode != 0o666
        {
            bail!("V3 listener replaced during bind");
        }
        let socket = SocketHold {
            directory,
            file,
            seal,
        };
        socket.require()?;
        let server = Self {
            listener,
            shutdown,
            socket,
            identity,
            boot,
            incarnation,
        };
        server.require(custody, broker)?;
        Ok(server)
    }
    fn require(&self, custody: &EnrollmentCustody, broker: &VerifiedBrokerProcess) -> Result<()> {
        self.identity.require(custody, broker)?;
        self.socket.require()?;
        for path in [
            "/run/veltile/host-authority-v1.sock",
            "/run/veltile/host-authority-v2.sock",
            "/run/veltile/host-effect-v2.sock",
        ] {
            absent(path)?;
        }
        if self.listener.local_addr()?.as_pathname() != Some(Path::new(SOCKET))
            || boot_id()? != self.boot
        {
            return Err(anyhow::anyhow!("native V3 listener identity changed"));
        }
        Ok(())
    }
    pub(crate) fn poll(
        &self,
        custody: &EnrollmentCustody,
        broker: &VerifiedBrokerProcess,
    ) -> Result<V3Poll> {
        self.require(custody, broker)?;
        match self.shutdown.wait(Some(&self.listener), 500)? {
            Ready::Listener => Ok(V3Poll::Listener),
            Ready::Shutdown => Ok(V3Poll::Shutdown),
            Ready::Timeout => Ok(V3Poll::Timeout),
        }
    }
    fn close(self, custody: &EnrollmentCustody, broker: &VerifiedBrokerProcess) -> Result<()> {
        self.require(custody, broker)?;
        let named = named_socket(&self.socket.directory)?;
        chain::same_inode(&self.socket.file, &named)?;
        native::same_mount(&self.socket.file, &named)?;
        if socket_seal(&named)? != self.socket.seal {
            bail!("V3 socket identity changed before orderly close");
        }
        // SAFETY: held root-only directory, exact locally created single leaf.
        // No live worker may be discarded to reach this explicit close.
        if unsafe {
            libc::unlinkat(
                self.socket.directory.last().as_raw_fd(),
                c"host-effect-v3.sock".as_ptr(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        self.socket.directory.revalidate()?;
        absent(SOCKET)?;
        custody.revalidate()?;
        broker.require()
    }
    pub(crate) fn accept(
        &self,
        custody: &EnrollmentCustody,
        broker: &VerifiedBrokerProcess,
    ) -> Result<Option<V3Accepted>> {
        self.require(custody, broker)?;
        let stream = match self.listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let deadline = frame::boot_ms()?
            .checked_add(MAX_AUTH_MS)
            .context("V3 auth deadline overflow")?;
        self.require(custody, broker)?;
        // Kernel UID is checked before reading even an Open header. The
        // full native executable and PIDFD proof follows on the same stream.
        require_enrolled_uid(&stream, &self.identity.authorized_uids)
            .context(AdmissionStage::Uid)?;
        stream.set_nonblocking(false)?;
        let peer = NativePeer::authenticate(stream, self.identity.coordinator_sha256)
            .context(AdmissionStage::Peer)?;
        if !self.identity.authorized_uids.contains(&peer.uid()) {
            bail!("V3 authenticated UID not enrolled");
        }
        peer.revalidate()?;
        let open =
            Request::parse(&frame::open(&peer.stream, deadline).context(AdmissionStage::Open)?)
                .context(AdmissionStage::Open)?;
        let Request::Open {
            target,
            request_nonce,
            ..
        } = open
        else {
            bail!("first V3 frame is not Open");
        };
        let target_sha256 = target.sha256()?;
        let owner = match OwnerBinding::open(peer.uid(), &target) {
            Ok(value) => value,
            Err(_) => {
                let refused = Reply::RefusedOpen {
                    schema: SCHEMA.into(),
                    request_nonce,
                    target_sha256,
                    reason: HoldReason::Identity,
                };
                frame::send(&peer.stream, &refused.encode()?, deadline, true)?;
                return Ok(None);
            }
        };
        let session = SessionBinding {
            installation: hex(&self.identity.installation),
            host_boot_id: self.boot.clone(),
            broker_incarnation: hex(&self.incarnation),
            session_nonce: hex(&random_nonzero()?),
            request_nonce,
            target_sha256,
            deadline_ms: deadline,
        };
        peer.revalidate()?;
        self.require(custody, broker)?;
        owner.verify(&target)?;
        let response = Reply::Opened {
            schema: SCHEMA.into(),
            session: session.clone(),
        };
        frame::send(&peer.stream, &response.encode()?, deadline, false)?;
        // No session map or reusable bearer. The challenge lives in this
        // native stack frame, bound to the one retained app connection.
        let (raw, mut descriptors) =
            frame::command(&peer.stream, deadline).context(AdmissionStage::Command)?;
        let command = Request::parse(&raw).context(AdmissionStage::Command)?;
        let Request::Command {
            session: echo,
            target: declared,
            command: operation,
            ..
        } = command
        else {
            bail!("second V3 frame is not Command");
        };
        if echo != session || declared != target || frame::boot_ms()? >= session.deadline_ms {
            bail!("V3 challenge or exact target mismatch");
        }
        peer.revalidate()?;
        self.require(custody, broker)?;
        owner.verify(&target)?;
        if descriptors.len() != operation.descriptor_count() {
            respond_hold(&peer, &session, HoldReason::Invalid)?;
            return Ok(None);
        }
        let manifest = if matches!(operation, Operation::Create) {
            let descriptor = descriptors.pop().context("Create manifest absent")?;
            match V3Manifest::open(&owner, &target, descriptor) {
                Ok(value) => Some(value),
                Err(_) => {
                    respond_hold(&peer, &session, HoldReason::Identity)?;
                    return Ok(None);
                }
            }
        } else {
            None
        };
        if !descriptors.is_empty() {
            bail!("unconsumed V3 descriptors");
        }
        let accepted = V3Accepted {
            peer,
            owner,
            manifest,
            target,
            operation,
            session,
            identity: self.identity.clone(),
            socket: self.socket.duplicate()?,
            response_deadline: frame::boot_ms()?
                .checked_add(MAX_OPERATION_MS)
                .context("V3 response deadline overflow")?,
            claimed: false,
            mutation_started: false,
        };
        accepted.revalidate(custody, broker, true)?;
        Ok(Some(accepted))
    }
}

fn respond_hold(peer: &NativePeer, session: &SessionBinding, reason: HoldReason) -> Result<()> {
    peer.revalidate()?;
    let response = Reply::Completed {
        schema: SCHEMA.into(),
        session: session.clone(),
        target_sha256: session.target_sha256.clone(),
        outcome: Outcome::Hold { reason },
    };
    frame::send(&peer.stream, &response.encode()?, session.deadline_ms, true)
}

/// Actual native peer and immutable one-command ticket. Not Clone or
/// Deserialize; only the exact V3Listener can mint it.
#[must_use = "the authenticated command stream must be completed or closed"]
pub(crate) struct V3Accepted {
    peer: NativePeer,
    owner: OwnerBinding,
    manifest: Option<V3Manifest>,
    target: TargetKey,
    operation: Operation,
    session: SessionBinding,
    identity: V3TransportIdentity,
    socket: SocketHold,
    response_deadline: u64,
    claimed: bool,
    mutation_started: bool,
}
impl V3Accepted {
    pub(crate) const fn uid(&self) -> u32 {
        self.peer.uid()
    }
    pub(crate) fn target(&self) -> &TargetKey {
        &self.target
    }
    pub(crate) fn operation(&self) -> &Operation {
        &self.operation
    }
    pub(crate) fn session(&self) -> &SessionBinding {
        &self.session
    }
    pub(crate) const fn operation_deadline_ms(&self) -> u64 {
        self.response_deadline
    }
    pub(crate) fn manifest(&self) -> Option<&V3Manifest> {
        self.manifest.as_ref()
    }
    pub(crate) fn owner_path(&self) -> &str {
        self.owner.path()
    }
    pub(crate) fn revalidate(
        &self,
        custody: &EnrollmentCustody,
        broker: &VerifiedBrokerProcess,
        admission: bool,
    ) -> Result<()> {
        self.identity.require(custody, broker)?;
        self.socket.require()?;
        self.peer.revalidate()?;
        if !self.identity.authorized_uids.contains(&self.uid())
            || self.session.host_boot_id != boot_id()?
            || self.session.installation != hex(&self.identity.installation)
            || self.session.target_sha256 != self.target.sha256()?
        {
            bail!("retained V3 session changed");
        }
        if admission {
            if frame::boot_ms()? >= self.session.deadline_ms {
                bail!("V3 admission expired");
            }
            self.owner.verify(&self.target)?;
            if let Some(manifest) = &self.manifest {
                manifest.verify()?;
            }
        }
        self.identity.require(custody, broker)?;
        self.peer.revalidate()
    }

    /// Consume the admission once before passing exact fields to native
    /// root authority. Further revalidation is observational, not a new
    /// admission. This method does not grant provider effects.
    pub(crate) fn require_before_effect(
        &mut self,
        custody: &EnrollmentCustody,
        broker: &VerifiedBrokerProcess,
    ) -> Result<()> {
        if self.claimed {
            bail!("V3 command already admitted");
        }
        self.revalidate(custody, broker, true)?;
        self.claimed = true;
        Ok(())
    }

    /// A native mutating operation crossed its own effect boundary. If the
    /// authoritative outcome becomes unknown, never report a pre-effect Hold.
    pub(crate) fn mark_mutation_started(&mut self) -> Result<()> {
        if !self.claimed
            || self.mutation_started
            || !matches!(
                self.operation,
                Operation::Create
                    | Operation::Exec { .. }
                    | Operation::Stop { .. }
                    | Operation::Purge { .. }
            )
        {
            bail!("V3 mutation state mismatch");
        }
        self.mutation_started = true;
        Ok(())
    }

    pub(crate) fn complete(
        self,
        outcome: Outcome,
        custody: &EnrollmentCustody,
        broker: &VerifiedBrokerProcess,
    ) -> Result<()> {
        // Admission TTL gates the effect, not the later terminal observation.
        self.revalidate(custody, broker, false)?;
        // The native root authority may be uncertain after starting an
        // operation. A Hold is only pre-effect; conservatively refuse that
        // classification after the separately marked mutation boundary.
        let outcome = if self.mutation_started && matches!(outcome, Outcome::Hold { .. }) {
            Outcome::Uncertain { dispatch_id: None }
        } else {
            outcome
        };
        require_completion_state(self.claimed, self.mutation_started, &outcome)?;
        let exact = Request::Command {
            schema: SCHEMA.into(),
            session: self.session.clone(),
            target: self.target.clone(),
            command: self.operation.clone(),
        };
        let response = Reply::Completed {
            schema: SCHEMA.into(),
            session: self.session.clone(),
            target_sha256: self.session.target_sha256.clone(),
            outcome,
        };
        check_completed(response.clone(), &exact)?;
        frame::send(
            &self.peer.stream,
            &response.encode()?,
            self.response_deadline,
            true,
        )?;
        // Broker activity may finish even when the app vanishes; a lost
        // terminal reply never refunds or retries a native operation.
        self.peer.revalidate()?;
        Ok(())
    }
}

fn require_completion_state(
    claimed: bool,
    mutation_started: bool,
    outcome: &Outcome,
) -> Result<()> {
    if !claimed && !matches!(outcome, Outcome::Hold { .. } | Outcome::Uncertain { .. }) {
        bail!("V3 success without native one-shot admission");
    }
    if !mutation_started
        && matches!(
            outcome,
            Outcome::Ready { .. }
                | Outcome::ExecResult { .. }
                | Outcome::Stopped { .. }
                | Outcome::Purged { .. }
        )
    {
        bail!("V3 mutating success without native effect marker");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v3_listener_native_api_is_compile_checked_without_bind() {
        let _bind = V3Listener::bind;
        let _poll = V3Listener::poll;
        let _accept = V3Listener::accept;
        let _claim = V3Accepted::require_before_effect;
        let _mutate = V3Accepted::mark_mutation_started;
        let _complete = V3Accepted::complete;
        let _uid = V3Accepted::uid;
        let _target = V3Accepted::target;
        let _operation = V3Accepted::operation;
        let _session = V3Accepted::session;
        let _manifest = V3Accepted::manifest;
        let _owner = V3Accepted::owner_path;
        let _path = V3Manifest::path;
        let _digest = V3Manifest::digest;
        let _bytes = V3Manifest::bytes;
        assert!(frame::boot_ms().unwrap() > 0);
    }
    #[test]
    fn v3_transport_policy_projection_refuses_copied_uid_or_pin() {
        let raw = serde_json::to_vec(&serde_json::json!({
            "schema":"veltile.dev/root-worker-enrollment/v3-catalog",
            "policy":{"installation":vec![1u8;16],"authorized_uids":[1001],
                "coordinator_sha256":vec![2u8;32],"broker_sha256":vec![3u8;32]},
        }))
        .unwrap();
        let good = V3TransportIdentity {
            installation: [1; 16],
            authorized_uids: vec![1001],
            coordinator_sha256: [2; 32],
            broker_sha256: [3; 32],
            enrollment_sha256: Sha256::digest(&raw).into(),
        };
        good.require_projection(&raw).unwrap();
        let mut wrong = good.clone();
        wrong.authorized_uids = vec![1002];
        assert!(wrong.require_projection(&raw).is_err());
        let mut wrong = good.clone();
        wrong.coordinator_sha256 = [4; 32];
        assert!(wrong.require_projection(&raw).is_err());
    }
    #[test]
    fn v3_mutating_success_requires_native_marker_not_only_claim() {
        let success = Outcome::Purged {
            terminal_v3_sha256: "1".repeat(64),
            retirement_sha256: "2".repeat(64),
        };
        assert!(require_completion_state(true, false, &success).is_err());
        assert!(require_completion_state(true, true, &success).is_ok());
        let observed = Outcome::Observed {
            state: host_command::Observation::Uncertain,
        };
        assert!(require_completion_state(true, false, &observed).is_ok());
        assert!(require_completion_state(false, false, &observed).is_err());
    }
}
