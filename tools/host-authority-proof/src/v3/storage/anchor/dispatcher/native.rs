//! Direct broker-owned worker birth. The exact child PIDFD remains in the
//! broker's custody even on exec/HELLO failure; no adoption, kill or retry.
mod handshake;
mod operation;
pub(super) use operation::{NativeOpOutcome, OpChildCustody, dispatch_operation};

use super::{
    Clock, DispatchEnvelope, DispatchTicket, NativeCapacity, PeerHold, ProcessSeal, VerifiedWorker,
    canonical,
    custody::{Held, HeldRootScope, Seal, SealedRecord, read_bytes},
    hash, hex,
};
use crate::{
    Decision, Refusal,
    custody::{
        ManagementCgroup, PinnedWorkerImage, VerifiedBrokerProcess, pidfd_identity, process_birth,
        require_root_namespace,
    },
    ledger::Digest,
};
use serde::Serialize;
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::{Read as _, Write as _},
    mem::MaybeUninit,
    net::Shutdown,
    os::{
        fd::{AsRawFd, FromRawFd as _, RawFd},
        unix::{
            fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _},
            net::UnixStream,
        },
    },
};

pub(super) struct NativeClock;
impl Clock for NativeClock {
    fn now_ms(&self) -> Decision<u64> {
        boottime_ms()
    }
}
fn boottime_ms() -> Decision<u64> {
    let mut time = MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: exact monotonic boot clock and writable output.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, time.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful clock_gettime initialized the output.
    let time = unsafe { time.assume_init() };
    let secs = u64::try_from(time.tv_sec).map_err(|_| Refusal::Stale)?;
    let nanos = u64::try_from(time.tv_nsec).map_err(|_| Refusal::Stale)?;
    if nanos >= 1_000_000_000 {
        return Err(Refusal::Stale);
    }
    secs.checked_mul(1000)
        .and_then(|base| base.checked_add(nanos / 1_000_000))
        .ok_or(Refusal::Stale)
}

pub(super) fn random_challenge() -> Decision<Digest> {
    let mut bytes = [0u8; 32];
    // SAFETY: exact writable random buffer; no fallbacks or weak entropy.
    if unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), libc::GRND_NONBLOCK) } != 32
        || bytes == [0; 32]
    {
        return Err(Refusal::Uncertain);
    }
    Ok(bytes)
}

fn cloexec(fd: RawFd) -> Decision<()> {
    // SAFETY: descriptor is held by caller; no effect.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        return Err(Refusal::Identity);
    }
    Ok(())
}

fn high_fd(fd: RawFd) -> Decision<File> {
    // SAFETY: held descriptor, duplicate at a non-colliding fixed lower bound.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 7) };
    if duplicate < 7 {
        return Err(Refusal::Uncertain);
    }
    // SAFETY: successful F_DUPFD_CLOEXEC created unique ownership.
    let file = unsafe { File::from_raw_fd(duplicate) };
    cloexec(file.as_raw_fd())?;
    Ok(file)
}

fn pipe() -> Decision<(File, File)> {
    let mut fds = [-1; 2];
    // SAFETY: exact two-int output, atomic CLOEXEC + nonblocking pipe.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: pipe2 success supplies two unique descriptors.
    let (read, write) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
    Ok((read, write))
}

fn checked_null() -> Decision<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/dev/null")?;
    let meta = file.metadata()?;
    if !meta.file_type().is_char_device() || meta.uid() != 0 || meta.rdev() != libc::makedev(1, 3) {
        return Err(Refusal::Identity);
    }
    cloexec(file.as_raw_fd())?;
    Ok(file)
}

fn child_wait_supported() -> Decision<()> {
    let mut action = MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: read current SIGCHLD disposition into valid output.
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), action.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful sigaction initialized action.
    let action = unsafe { action.assume_init() };
    if action.sa_sigaction != libc::SIG_DFL || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(Refusal::Identity);
    }
    Ok(())
}

#[repr(C)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

#[derive(Clone, Copy)]
struct ChildFiles {
    dispatch: RawFd,
    ready: RawFd,
    executable: RawFd,
    error: RawFd,
    null: RawFd,
}

fn child_fail(fd: RawFd, stage: u32) -> ! {
    // SAFETY: errno snapshot in this child only; no heap allocation, locks,
    // Rust formatting or unwinding after clone3.
    let errno = unsafe { *libc::__errno_location() };
    let mut raw = [0u8; 8];
    raw[..4].copy_from_slice(&stage.to_be_bytes());
    raw[4..].copy_from_slice(&errno.to_be_bytes());
    // SAFETY: fixed eight byte exec-error pipe record followed by _exit.
    unsafe {
        libc::write(fd, raw.as_ptr().cast(), raw.len());
        libc::_exit(127)
    }
}

// This branch runs only in the fork-like clone3 child (no CLONE_VM/FILES).
// All descriptors have been preduplicated >=7 in the parent.
#[derive(Clone, Copy)]
enum ChildEntry {
    Create,
    Operation,
}
fn child_exec(fds: ChildFiles, entry: ChildEntry) -> ! {
    // SAFETY: raw async-signal-safe descriptor syscalls; fixed destination
    // descriptors cannot alias the preduplicated input descriptors.
    unsafe {
        if libc::dup3(fds.error, 6, libc::O_CLOEXEC) < 0 {
            child_fail(fds.error, 1);
        }
        if libc::dup3(fds.dispatch, 3, 0) < 0
            || libc::dup3(fds.ready, 4, 0) < 0
            || libc::dup3(fds.executable, 5, libc::O_CLOEXEC) < 0
        {
            child_fail(6, 2);
        }
        for fd in [0, 1, 2] {
            if libc::dup3(fds.null, fd, 0) < 0 {
                child_fail(6, 3);
            }
        }
        if libc::syscall(libc::SYS_close_range, 7u32, u32::MAX, 0u32) != 0 {
            child_fail(6, 4);
        }
        let mut mask = MaybeUninit::<libc::sigset_t>::uninit();
        if libc::sigemptyset(mask.as_mut_ptr()) != 0
            || libc::sigprocmask(libc::SIG_SETMASK, mask.as_ptr(), std::ptr::null_mut()) != 0
        {
            child_fail(6, 5);
        }
        let args = [
            c"/usr/libexec/veltile/vmicro".as_ptr(),
            match entry {
                ChildEntry::Create => c"__host-worker-v3".as_ptr(),
                ChildEntry::Operation => c"__host-op-v3".as_ptr(),
            },
            std::ptr::null(),
        ];
        let env = [std::ptr::null::<libc::c_char>()];
        libc::syscall(
            libc::SYS_execveat,
            5,
            c"".as_ptr(),
            args.as_ptr(),
            env.as_ptr(),
            libc::AT_EMPTY_PATH,
        );
    }
    child_fail(6, 6)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WorkerExit {
    Exited(u8),
    Signaled { signal: u8, core_dump: bool },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum WorkerStage {
    Spawned,
    ExecObserved,
    IdentityObserved,
    HelloVerified,
    EnvelopeAttempted,
    EnvelopeSent,
    Reaped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
struct ExecFailure {
    stage: u32,
    errno: i32,
}

/// Must be retained by the broker's exact child reaper even if HELLO fails.
/// No Drop signal, numeric PID wait or child adoption. A failed HELLO closes
/// the only dispatch stream; no later envelope can be sent to the child.
#[must_use = "retain the original direct child custody until exact waitid terminal observation"]
pub(super) struct ChildCustody {
    pid: u32,
    pidfd: File,
    stream: Option<UnixStream>,
    ready: File,
    exec_error: File,
    image: PinnedWorkerImage,
    management: ManagementCgroup,
    attempted_hello: bool,
    verified: Option<ProcessSeal>,
    challenge: Option<Digest>,
    envelope_attempted: bool,
    stage: WorkerStage,
    exec_failure: Option<ExecFailure>,
    terminal: Option<WorkerExit>,
    observed: Option<WorkerExit>,
    wait_receipt: Option<Digest>,
    wait_hold: Option<WorkerWaitHold>,
    wait_record_attempted: bool,
    installation: [u8; 16],
    boot_id: String,
    dispatch_id: Digest,
    event_sha256: Digest,
    root_scope_key: String,
    dispatch_dir_seal: Seal,
    broker: ProcessSeal,
    broker_sha256: Digest,
}

fn require_broker(proof: &VerifiedBrokerProcess, target: &super::AuthorizedTarget) -> Decision<()> {
    super::require_native_broker(proof, target)
}

fn observe(
    pidfd: &File,
    pid: u32,
    parent: u32,
    image: &PinnedWorkerImage,
    management: &ManagementCgroup,
) -> Decision<ProcessSeal> {
    let (device, inode) = pidfd_identity(pidfd, pid, true).map_err(|_| Refusal::Identity)?;
    let birth = process_birth(pid, Some(parent)).map_err(|_| Refusal::Identity)?;
    management
        .require_member(pid)
        .map_err(|_| Refusal::Identity)?;
    image.require_running(pid).map_err(|_| Refusal::Identity)?;
    if process_birth(pid, Some(parent)).map_err(|_| Refusal::Identity)? != birth
        || pidfd_identity(pidfd, pid, true).map_err(|_| Refusal::Identity)? != (device, inode)
    {
        return Err(Refusal::Identity);
    }
    management
        .require_member(pid)
        .map_err(|_| Refusal::Identity)?;
    Ok(ProcessSeal {
        pid,
        birth,
        pidfd_device: device,
        pidfd_inode: inode,
    })
}

fn poll_pipe(file: &File, deadline: u64) -> Decision<()> {
    let remaining = deadline
        .checked_sub(boottime_ms()?)
        .filter(|ms| *ms > 0 && *ms <= super::MAX_DEADLINE_MS)
        .ok_or(Refusal::Stale)?;
    let timeout = i32::try_from(remaining).map_err(|_| Refusal::Stale)?;
    let mut poll = libc::pollfd {
        fd: file.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: exact held descriptor; bounded poll, no mutation.
    let count = unsafe { libc::poll(&raw mut poll, 1, timeout) };
    if count != 1
        || poll.revents & (libc::POLLIN | libc::POLLHUP) == 0
        || poll.revents & (libc::POLLERR | libc::POLLNVAL) != 0
    {
        return Err(Refusal::Uncertain);
    }
    Ok(())
}

fn abi_length<Source: TryInto<Target>, Target>(value: Source) -> Decision<Target> {
    value.try_into().map_err(|_| Refusal::Invalid)
}

fn send_reserved(
    stream: &UnixStream,
    body: &[u8],
    files: [&File; 7],
    deadline: u64,
) -> Decision<()> {
    if body.is_empty() || body.len() > 64 * 1024 {
        return Err(Refusal::Invalid);
    }
    let mut header = u32::try_from(body.len())
        .map_err(|_| Refusal::Invalid)?
        .to_be_bytes();
    let rights = files.map(AsRawFd::as_raw_fd);
    let mut control = [0usize; 16];
    let mut iov = libc::iovec {
        iov_base: header.as_mut_ptr().cast(),
        iov_len: header.len(),
    };
    // SAFETY: CMSG_SPACE/LEN compute bounded layout only.
    let length = u32::try_from(std::mem::size_of_val(&rights)).map_err(|_| Refusal::Invalid)?;
    let control_len = unsafe { libc::CMSG_SPACE(length) };
    let space: usize = abi_length(control_len)?;
    if space > std::mem::size_of_val(&control) {
        return Err(Refusal::Invalid);
    }
    // SAFETY: fixed initialized aligned control and data buffers.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = abi_length(control_len)?;
    // SAFETY: one CMSG fits initialized aligned storage, byte copy avoids
    // assumptions about platform-specific CMSG_DATA alignment.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(Refusal::Invalid);
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = abi_length(libc::CMSG_LEN(length))?;
        std::ptr::copy_nonoverlapping(
            rights.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            usize::try_from(length).map_err(|_| Refusal::Invalid)?,
        );
    }
    let ms = deadline
        .checked_sub(boottime_ms()?)
        .filter(|left| *left > 0 && *left <= super::MAX_DEADLINE_MS)
        .ok_or(Refusal::Stale)?;
    stream.set_write_timeout(Some(std::time::Duration::from_millis(ms)))?;
    // SAFETY: synchronous bounded exact ancillary send; no retry after sendmsg.
    let count = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
    let sent = usize::try_from(count).map_err(|_| Refusal::Uncertain)?;
    if sent == 0 || sent > header.len() {
        return Err(Refusal::Uncertain);
    }
    handshake::write_until(stream, &header[sent..], deadline)?;
    handshake::write_until(stream, body, deadline)?;
    stream.shutdown(Shutdown::Write)?;
    Ok(())
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum WaitKind {
    Exited { status: u8 },
    Signaled { signal: u8, core_dump: bool },
}
impl From<WorkerExit> for WaitKind {
    fn from(exit: WorkerExit) -> Self {
        match exit {
            WorkerExit::Exited(status) => Self::Exited { status },
            WorkerExit::Signaled { signal, core_dump } => Self::Signaled { signal, core_dump },
        }
    }
}
#[derive(Serialize)]
struct WorkerWaitReceipt<'a> {
    schema: &'static str,
    stage: &'static str,
    installation: [u8; 16],
    boot_id: &'a str,
    dispatch_id: Digest,
    event_sha256: Digest,
    root_scope_key: &'a str,
    pid: u32,
    pidfd_device: u64,
    pidfd_inode: u64,
    verified_birth: Option<u64>,
    worker_stage: WorkerStage,
    exec_failure: Option<ExecFailure>,
    wait: WaitKind,
}
struct WorkerWaitHold {
    file: Held,
    leaf: CString,
    digest: Digest,
}
impl WorkerWaitHold {
    fn require(&self, scope: &HeldRootScope) -> Decision<Digest> {
        scope.require()?;
        scope.dispatch.child(&self.leaf, &self.file)?;
        if hash(&read_bytes(&self.file.file, 4096)?) != self.digest {
            return Err(Refusal::Identity);
        }
        scope.dispatch.child(&self.leaf, &self.file)?;
        scope.require()?;
        Ok(self.digest)
    }
}
fn seal_wait_receipt(scope: &HeldRootScope, id: Digest, raw: &[u8]) -> Decision<WorkerWaitHold> {
    scope.require()?;
    if id == [0; 32] || raw.is_empty() || raw.len() > 4096 {
        return Err(Refusal::Invalid);
    }
    let leaf =
        CString::new(format!("{}.worker-wait.json", hex(id))).map_err(|_| Refusal::Invalid)?;
    // SAFETY: exact root-held dir, fixed derived single component,
    // O_EXCL forbids replacing or adopting any previous receipt.
    let fd = unsafe {
        libc::openat(
            scope.dispatch.file.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful openat supplies unique ownership.
    let mut writer = unsafe { File::from_raw_fd(fd) };
    let before = writer.metadata()?;
    if !before.is_file()
        || before.uid() != 0
        || before.nlink() != 1
        || before.mode() & 0o7777 != 0o600
    {
        return Err(Refusal::Identity);
    }
    writer.write_all(raw)?;
    writer.sync_all()?;
    // SAFETY: our exact newly created receipt; no pathname mutation.
    if unsafe { libc::fchmod(writer.as_raw_fd(), 0o400) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    writer.sync_all()?;
    scope.dispatch.file.sync_all()?;
    // SAFETY: exact named receipt reopened read-only nofollow.
    let fd = unsafe {
        libc::openat(
            scope.dispatch.file.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful openat supplies unique ownership.
    let file = unsafe { File::from_raw_fd(fd) };
    let held = Held::inspect(file, 0, 0o400, false)?;
    if (held.seal.device, held.seal.inode) != (before.dev(), before.ino())
        || read_bytes(&held.file, 4096)? != raw
    {
        return Err(Refusal::Uncertain);
    }
    // Keep the original writer owned through the independently reopened
    // named readback, matching exact statx birth/mount/inode custody.
    held.same(&writer)?;
    scope.dispatch.child(&leaf, &held)?;
    scope.require()?;
    held.same(&writer)?;
    drop(writer);
    Ok(WorkerWaitHold {
        file: held,
        leaf,
        digest: hash(raw),
    })
}
pub(super) struct Delivery<'a> {
    pub(super) worker: &'a VerifiedWorker,
    pub(super) sealed: &'a SealedRecord,
    pub(super) envelope: &'a DispatchEnvelope,
}
impl ChildCustody {
    fn wait_exec(&mut self, deadline: u64) -> Decision<()> {
        let mut raw = [0u8; 9];
        let mut used = 0;
        loop {
            poll_pipe(&self.exec_error, deadline)?;
            let count = self.exec_error.read(&mut raw[used..])?;
            if count == 0 {
                break;
            }
            used += count;
            if used == raw.len() {
                return Err(Refusal::Uncertain);
            }
        }
        if used == 0 {
            return Ok(());
        } // CLOEXEC closed on success; actual exe reverified next.
        if used == 8 {
            self.exec_failure = Some(ExecFailure {
                stage: u32::from_be_bytes(raw[..4].try_into().map_err(|_| Refusal::Corrupt)?),
                errno: i32::from_be_bytes(raw[4..8].try_into().map_err(|_| Refusal::Corrupt)?),
            });
        }
        Err(Refusal::Uncertain)
    }

    fn authenticate_inner(
        &mut self,
        ticket: &mut DispatchTicket<'_, NativeCapacity<'_, '_>, NativeClock>,
        broker_proof: &VerifiedBrokerProcess,
    ) -> Decision<VerifiedWorker> {
        ticket.require()?;
        self.wait_exec(ticket.target.session.deadline_ms)?;
        self.stage = WorkerStage::ExecObserved;
        let broker = ticket.target.policy.broker;
        require_broker(broker_proof, &ticket.target)?;
        // SAFETY: actual process identity getter.
        let current = u32::try_from(unsafe { libc::getpid() }).map_err(|_| Refusal::Identity)?;
        if current != broker.pid
            || process_birth(current, None).map_err(|_| Refusal::Identity)? != broker.birth
        {
            return Err(Refusal::Identity);
        }
        ticket.target.policy.broker_hold.require(broker)?;
        let worker = observe(
            &self.pidfd,
            self.pid,
            current,
            &self.image,
            &self.management,
        )?;
        if worker == broker || !worker.valid() {
            return Err(Refusal::Identity);
        }
        self.stage = WorkerStage::IdentityObserved;
        let challenge = random_challenge()?;
        let hello = handshake::Challenge::new(&ticket.target, worker, challenge);
        hello.exchange(self.stream.as_ref().ok_or(Refusal::Uncertain)?)?;
        ticket.require()?;
        if observe(
            &self.pidfd,
            self.pid,
            current,
            &self.image,
            &self.management,
        )? != worker
        {
            return Err(Refusal::Identity);
        }
        let held = self.pidfd.try_clone()?;
        cloexec(held.as_raw_fd())?;
        let verified = VerifiedWorker {
            process: worker,
            hold: PeerHold::Native(held),
            executable_sha256: ticket.target.policy.worker_sha256,
            challenge,
            dispatch_id: ticket.target.session.dispatch_id,
        };
        require_broker(broker_proof, &ticket.target)?;
        verified.require(&ticket.target)?;
        self.verified = Some(worker);
        self.challenge = Some(challenge);
        self.stage = WorkerStage::HelloVerified;
        Ok(verified)
    }

    pub(super) fn authenticate(
        &mut self,
        ticket: &mut DispatchTicket<'_, NativeCapacity<'_, '_>, NativeClock>,
        broker_proof: &VerifiedBrokerProcess,
    ) -> Decision<VerifiedWorker> {
        if self.attempted_hello {
            return Err(Refusal::Uncertain);
        }
        self.attempted_hello = true;
        let result = self.authenticate_inner(ticket, broker_proof);
        if result.is_err() {
            self.stream.take();
        }
        result
    }

    pub(super) fn exec_failure(&self) -> Option<(u32, i32)> {
        self.exec_failure
            .map(|failure| (failure.stage, failure.errno))
    }
    pub(super) const fn stage(&self) -> WorkerStage {
        self.stage
    }
    /// The immutable record and ticket, not an arbitrary byte/descriptor list,
    /// define the single delivery. Caller retains the exclusive journal
    /// borrow and this custody through consumed/Ready/uncertainty; this method
    /// cannot release either, and drop never authorizes a retry.
    pub(super) fn deliver_reserved(
        &mut self,
        ticket: &mut DispatchTicket<'_, NativeCapacity<'_, '_>, NativeClock>,
        broker: &VerifiedBrokerProcess,
        delivery: Delivery<'_>,
    ) -> Decision<()> {
        let worker = delivery.worker;
        if self.envelope_attempted
            || self.verified != Some(worker.process)
            || self.challenge != Some(worker.challenge)
        {
            return Err(Refusal::Uncertain);
        }
        self.envelope_attempted = true;
        self.stage = WorkerStage::EnvelopeAttempted;
        let result = self.deliver_inner(ticket, broker, delivery);
        if result.is_err() {
            self.stream.take();
        }
        result
    }
    fn deliver_inner(
        &mut self,
        ticket: &mut DispatchTicket<'_, NativeCapacity<'_, '_>, NativeClock>,
        broker: &VerifiedBrokerProcess,
        delivery: Delivery<'_>,
    ) -> Decision<()> {
        let Delivery {
            worker,
            sealed,
            envelope,
        } = delivery;
        require_broker(broker, &ticket.target)?;
        ticket.require()?;
        worker.require(&ticket.target)?;
        if observe(
            &self.pidfd,
            self.pid,
            ticket.target.policy.broker.pid,
            &self.image,
            &self.management,
        )? != worker.process
        {
            return Err(Refusal::Identity);
        }
        let record = ticket.record(worker)?;
        let raw = canonical(&record)?;
        if sealed.bytes()? != raw {
            return Err(Refusal::Identity);
        }
        envelope.require(&record, &raw)?;
        let body = canonical(envelope)?;
        require_broker(broker, &ticket.target)?;
        ticket.require()?;
        let deadline = ticket.target.session.deadline_ms;
        let files = [
            &ticket.target.root_scope.scope.file,
            &ticket.target.staged_assets.manifest.file,
            &ticket.target.staged_assets.kernel.file,
            &ticket.target.staged_assets.image.file,
            &ticket.view.store.file,
            &ticket.view.journal.file,
            &ticket.view.anchor.file,
        ];
        let stream = self.stream.as_ref().ok_or(Refusal::Uncertain)?;
        send_reserved(stream, &body, files, deadline)?;
        sealed.require()?;
        // Delivery cannot create a second record. Even if the subsequent
        // read-only observation refuses, durable charge and reaper persist.
        self.stage = WorkerStage::EnvelopeSent;
        Ok(())
    }
    pub(super) fn require_original_live(
        &self,
        broker: &VerifiedBrokerProcess,
        expected: ProcessSeal,
    ) -> Decision<()> {
        if self.stage != WorkerStage::EnvelopeSent || self.verified != Some(expected) {
            return Err(Refusal::Identity);
        }
        let root = broker.identity().map_err(|_| Refusal::Identity)?;
        if root.pid != self.broker.pid
            || root.birth != self.broker.birth
            || root.pidfd_device != self.broker.pidfd_device
            || root.pidfd_inode != self.broker.pidfd_inode
            || broker.sha256() != self.broker_sha256
        {
            return Err(Refusal::Identity);
        }
        if observe(
            &self.pidfd,
            self.pid,
            root.pid,
            &self.image,
            &self.management,
        )? != expected
        {
            return Err(Refusal::Identity);
        }
        broker.require().map_err(|_| Refusal::Identity)
    }
    pub(super) fn ready_reader(&self) -> Decision<&File> {
        if self.stage != WorkerStage::EnvelopeSent {
            return Err(Refusal::Uncertain);
        }
        Ok(&self.ready)
    }

    fn read_wait(&self, flags: libc::c_int) -> Decision<Option<WorkerExit>> {
        let identity =
            pidfd_identity(&self.pidfd, self.pid, false).map_err(|_| Refusal::Identity)?;
        if self
            .verified
            .is_some_and(|seal| (seal.pidfd_device, seal.pidfd_inode) != identity)
        {
            return Err(Refusal::Identity);
        }
        let fd = u32::try_from(self.pidfd.as_raw_fd()).map_err(|_| Refusal::Identity)?;
        let mut raw = MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: original direct child PIDFD and valid siginfo output.
        if unsafe { libc::waitid(libc::P_PIDFD, fd, raw.as_mut_ptr(), libc::WEXITED | flags) } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: success initialized siginfo; zero si_pid means no exit.
        let raw = unsafe { raw.assume_init() };
        // SAFETY: WEXITED only supplies SIGCHLD terminal variant.
        let pid = unsafe { raw.si_pid() };
        if pid == 0 {
            return Ok(None);
        }
        if u32::try_from(pid).ok() != Some(self.pid) || raw.si_signo != libc::SIGCHLD {
            return Err(Refusal::Uncertain);
        }
        // SAFETY: exact terminal SIGCHLD result.
        let status = unsafe { raw.si_status() };
        let outcome = match raw.si_code {
            libc::CLD_EXITED => {
                WorkerExit::Exited(u8::try_from(status).map_err(|_| Refusal::Uncertain)?)
            }
            libc::CLD_KILLED | libc::CLD_DUMPED if (1..128).contains(&status) => {
                WorkerExit::Signaled {
                    signal: u8::try_from(status).map_err(|_| Refusal::Uncertain)?,
                    core_dump: raw.si_code == libc::CLD_DUMPED,
                }
            }
            _ => return Err(Refusal::Uncertain),
        };
        Ok(Some(outcome))
    }
    /// Observe the exact original child without consuming its wait status.
    /// Worker terminal evidence is never the provider's v3 terminal proof.
    pub(super) fn observe_exit(&mut self) -> Decision<Option<WorkerExit>> {
        if let Some(terminal) = self.terminal {
            return Ok(Some(terminal));
        }
        let observed = self.read_wait(libc::WNOWAIT | libc::WNOHANG)?;
        if self.observed.is_some() && self.observed != observed {
            return Err(Refusal::Uncertain);
        }
        if observed.is_some() {
            self.observed = observed;
            self.stream.take();
        }
        Ok(observed)
    }

    /// Persist an immutable diagnostic wait receipt under the exact held
    /// root dispatch directory before consuming P_PIDFD wait. This is not a
    /// guest/Firecracker terminal, retirement receipt, or credit operation.
    fn require_wait_scope(
        &self,
        scope: &HeldRootScope,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<()> {
        let identity = broker.identity().map_err(|_| Refusal::Identity)?;
        if (
            identity.pid,
            identity.birth,
            identity.pidfd_device,
            identity.pidfd_inode,
        ) != (
            self.broker.pid,
            self.broker.birth,
            self.broker.pidfd_device,
            self.broker.pidfd_inode,
        ) || broker.sha256() != self.broker_sha256
        {
            return Err(Refusal::Identity);
        }
        scope.require()?;
        if scope.key != self.root_scope_key || scope.dispatch.seal != self.dispatch_dir_seal {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    pub(super) fn require_normal_wait(
        &self,
        scope: &HeldRootScope,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<Digest> {
        self.require_wait_scope(scope, broker)?;
        if self.terminal != Some(WorkerExit::Exited(0)) {
            return Err(Refusal::Uncertain);
        }
        let digest = self
            .wait_hold
            .as_ref()
            .ok_or(Refusal::Uncertain)?
            .require(scope)?;
        if self.wait_receipt != Some(digest) {
            return Err(Refusal::Identity);
        }
        Ok(digest)
    }
    pub(super) fn reap_after_record(
        &mut self,
        scope: &HeldRootScope,
        broker: &VerifiedBrokerProcess,
    ) -> Decision<Option<(WorkerExit, Digest)>> {
        if let (Some(terminal), Some(receipt)) = (self.terminal, self.wait_receipt) {
            self.require_wait_scope(scope, broker)?;
            if self
                .wait_hold
                .as_ref()
                .ok_or(Refusal::Uncertain)?
                .require(scope)?
                != receipt
            {
                return Err(Refusal::Identity);
            }
            return Ok(Some((terminal, receipt)));
        }
        if self.wait_record_attempted || self.wait_receipt.is_some() {
            return Err(Refusal::Uncertain);
        } // no repair/replay
        self.require_wait_scope(scope, broker)?;
        let Some(outcome) = self.observe_exit()? else {
            return Ok(None);
        };
        let (device, inode) =
            pidfd_identity(&self.pidfd, self.pid, false).map_err(|_| Refusal::Identity)?;
        self.wait_record_attempted = true;
        let raw = canonical(&WorkerWaitReceipt {
            schema: "veltile.dev/private-worker-wait/v1",
            stage: "worker_terminal_observed",
            installation: self.installation,
            boot_id: &self.boot_id,
            dispatch_id: self.dispatch_id,
            event_sha256: self.event_sha256,
            root_scope_key: &self.root_scope_key,
            pid: self.pid,
            pidfd_device: device,
            pidfd_inode: inode,
            verified_birth: self.verified.map(|seal| seal.birth),
            worker_stage: self.stage,
            exec_failure: self.exec_failure,
            wait: WaitKind::from(outcome),
        })?;
        let held = seal_wait_receipt(scope, self.dispatch_id, &raw)?;
        let digest = held.digest;
        self.wait_hold = Some(held);
        // A crash or mismatch here keeps durable receipt and charge; there
        // is no PID-based adoption or second receipt/reap attempt.
        self.wait_receipt = Some(digest);
        if self.read_wait(libc::WNOWAIT | libc::WNOHANG)? != Some(outcome)
            || self.read_wait(libc::WNOHANG)? != Some(outcome)
        {
            return Err(Refusal::Uncertain);
        }
        self.terminal = Some(outcome);
        self.stage = WorkerStage::Reaped;
        Ok(Some((outcome, digest)))
    }
}

impl DispatchTicket<'_, NativeCapacity<'_, '_>, NativeClock> {
    /// Called only after prepare's durable ReserveAndDispatch append. The
    /// returned direct child custody must be retained regardless of HELLO.
    pub(super) fn launch_worker(
        &mut self,
        broker_proof: &VerifiedBrokerProcess,
    ) -> Decision<ChildCustody> {
        if self.native_launch_started {
            return Err(Refusal::Uncertain);
        }
        self.native_launch_started = true;
        self.require()?;
        require_root_namespace().map_err(|_| Refusal::Identity)?;
        child_wait_supported()?;
        require_broker(broker_proof, &self.target)?;
        self.require()?;
        let launch = ChildLaunch {
            installation: self.target.policy.policy.installation,
            boot_id: self.target.session.boot_id.clone(),
            dispatch_id: self.target.session.dispatch_id,
            event_sha256: self.event_sha256,
            root_scope_key: self.target.root_scope.key.clone(),
            dispatch_dir_seal: self.target.root_scope.dispatch.seal,
            broker: self.target.policy.broker,
            broker_sha256: self.target.policy.policy.broker_sha256,
            worker_sha256: self.target.policy.worker_sha256,
            entry: ChildEntry::Create,
        };
        let prepared = prepare_child(&launch, broker_proof)?;
        require_broker(broker_proof, &self.target)?;
        self.require()?;
        clone_child(launch, prepared, broker_proof)
    }
}

struct ChildLaunch {
    installation: [u8; 16],
    boot_id: String,
    dispatch_id: Digest,
    event_sha256: Digest,
    root_scope_key: String,
    dispatch_dir_seal: Seal,
    broker: ProcessSeal,
    broker_sha256: Digest,
    worker_sha256: Digest,
    entry: ChildEntry,
}

struct PreparedChild {
    stream: UnixStream,
    child_stream: UnixStream,
    ready: File,
    child_ready: File,
    exec_error: File,
    child_error: File,
    null: File,
    image: PinnedWorkerImage,
    management: ManagementCgroup,
    mapped: [File; 5],
}
fn prepare_child(
    launch: &ChildLaunch,
    broker_proof: &VerifiedBrokerProcess,
) -> Decision<PreparedChild> {
    require_root_namespace().map_err(|_| Refusal::Identity)?;
    child_wait_supported()?;
    let broker_identity = broker_proof.identity().map_err(|_| Refusal::Identity)?;
    if (
        broker_identity.pid,
        broker_identity.birth,
        broker_identity.pidfd_device,
        broker_identity.pidfd_inode,
    ) != (
        launch.broker.pid,
        launch.broker.birth,
        launch.broker.pidfd_device,
        launch.broker.pidfd_inode,
    ) || broker_proof.sha256() != launch.broker_sha256
    {
        return Err(Refusal::Identity);
    }
    let management = broker_proof
        .worker_management()
        .map_err(|_| Refusal::Identity)?;
    let image = PinnedWorkerImage::open(launch.worker_sha256).map_err(|_| Refusal::Identity)?;
    let (stream, child_stream) = UnixStream::pair()?;
    cloexec(stream.as_raw_fd())?;
    cloexec(child_stream.as_raw_fd())?;
    let (ready, child_ready) = pipe()?;
    let (exec_error, child_error) = pipe()?;
    let null = checked_null()?;
    let mapped = [
        high_fd(child_stream.as_raw_fd())?,
        high_fd(child_ready.as_raw_fd())?,
        high_fd(image.file().as_raw_fd())?,
        high_fd(child_error.as_raw_fd())?,
        high_fd(null.as_raw_fd())?,
    ];
    image.revalidate().map_err(|_| Refusal::Identity)?;
    management.revalidate().map_err(|_| Refusal::Identity)?;
    management
        .require_member(u32::try_from(unsafe { libc::getpid() }).map_err(|_| Refusal::Identity)?)
        .map_err(|_| Refusal::Identity)?;
    broker_proof.require().map_err(|_| Refusal::Identity)?;
    Ok(PreparedChild {
        stream,
        child_stream,
        ready,
        child_ready,
        exec_error,
        child_error,
        null,
        image,
        management,
        mapped,
    })
}
fn clone_child(
    launch: ChildLaunch,
    prepared: PreparedChild,
    broker_proof: &VerifiedBrokerProcess,
) -> Decision<ChildCustody> {
    let PreparedChild {
        stream,
        child_stream: _child_stream,
        ready,
        child_ready: _child_ready,
        exec_error,
        child_error: _child_error,
        null: _null,
        image,
        management,
        mapped,
    } = prepared;
    let fds = ChildFiles {
        dispatch: mapped[0].as_raw_fd(),
        ready: mapped[1].as_raw_fd(),
        executable: mapped[2].as_raw_fd(),
        error: mapped[3].as_raw_fd(),
        null: mapped[4].as_raw_fd(),
    };
    image.revalidate().map_err(|_| Refusal::Identity)?;
    management.revalidate().map_err(|_| Refusal::Identity)?;
    broker_proof.require().map_err(|_| Refusal::Identity)?;
    let mut pidfd = -1i32;
    let args = CloneArgs {
        // Linux UAPI CLONE_INTO_CGROUP is a 64-bit flag (1 << 33).
        flags: u64::from(libc::CLONE_PIDFD as u32) | (1u64 << 33),
        pidfd: (&raw mut pidfd) as u64,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: u64::try_from(libc::SIGCHLD).map_err(|_| Refusal::Identity)?,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: u64::try_from(management.file().as_raw_fd()).map_err(|_| Refusal::Identity)?,
    };
    // SAFETY: Linux clone3 with no sharing flags, kernel atomically writes
    // child PIDFD. Child branch never returns or enters Rust runtime.
    let result = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &raw const args,
            std::mem::size_of::<CloneArgs>(),
        )
    };
    if result == 0 {
        child_exec(fds, launch.entry);
    }
    if result < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // The successful Linux clone3 ABI returns pid_t and a new valid FD.
    // No fallible post-clone custody proof occurs before returning ownership.
    if pidfd < 0 {
        return Err(Refusal::Uncertain);
    }
    // SAFETY: kernel supplied a unique descriptor atomically at clone.
    let pidfd = unsafe { File::from_raw_fd(pidfd) };
    let pid = u32::try_from(result).map_err(|_| Refusal::Uncertain)?;
    Ok(ChildCustody {
        pid,
        pidfd,
        stream: Some(stream),
        ready,
        exec_error,
        image,
        management,
        attempted_hello: false,
        verified: None,
        challenge: None,
        envelope_attempted: false,
        stage: WorkerStage::Spawned,
        exec_failure: None,
        terminal: None,
        observed: None,
        wait_receipt: None,
        wait_hold: None,
        wait_record_attempted: false,
        installation: launch.installation,
        boot_id: launch.boot_id,
        dispatch_id: launch.dispatch_id,
        event_sha256: launch.event_sha256,
        root_scope_key: launch.root_scope_key,
        dispatch_dir_seal: launch.dispatch_dir_seal,
        broker: launch.broker,
        broker_sha256: launch.broker_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_worker_boundary_is_compile_checked_without_launch() {
        let _launch = DispatchTicket::<NativeCapacity<'_, '_>, NativeClock>::launch_worker;
        let _authenticate = ChildCustody::authenticate;
        let _deliver = ChildCustody::deliver_reserved;
        let _observe = ChildCustody::observe_exit;
        let _reap = ChildCustody::reap_after_record;
        let _stage = ChildCustody::stage;
        let _ready = ChildCustody::ready_reader;
        let _broker_open = VerifiedBrokerProcess::open;
        let _broker_pidfd = VerifiedBrokerProcess::pidfd_clone;
        let _management_seal = VerifiedBrokerProcess::management_seal;
        let _exec_failure = ChildCustody::exec_failure;
        let _seal = crate::custody::ManagementSeal {
            device: 1,
            inode: 1,
            mount: 1,
        };
        let _broker_seal: Option<crate::custody::BrokerProcessSeal> = None;
        assert_eq!(crate::custody::WORKER_PATH, "/usr/libexec/veltile/vmicro");
        fn diagnostic(child: &ChildCustody) -> Option<(u32, i32)> {
            child.exec_failure.map(|error| (error.stage, error.errno))
        }
        let _diagnostic = diagnostic;
        assert!(NativeClock.now_ms().unwrap() > 0);
    }
    #[test]
    fn native_reserved_sender_delivers_seven_rights_and_half_close() {
        // Low-level transport fixture, not authority: actual delivery
        // accepts only independently held typed roles via the DispatchTicket.
        let files = [
            "/dev/null",
            "/dev/zero",
            "/dev/full",
            "/proc/self/status",
            "/proc/self/stat",
            "/proc/self/cgroup",
            "/proc/self/mountinfo",
        ]
        .map(|path| File::open(path).unwrap());
        let (mut receiver, sender) = UnixStream::pair().unwrap();
        let body = b"fixed transport specimen";
        send_reserved(
            &sender,
            body,
            files.each_ref(),
            boottime_ms().unwrap() + 2000,
        )
        .unwrap();
        let mut header = [0u8; 4];
        let mut iov = libc::iovec {
            iov_base: header.as_mut_ptr().cast(),
            iov_len: header.len(),
        };
        let mut control = [0usize; 16];
        // SAFETY: fixed aligned data and control buffers; CLOEXEC receive
        // returns exact new SCM_RIGHTS ownership into the initialized extent.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = abi_length(std::mem::size_of_val(&control)).unwrap();
        let count =
            unsafe { libc::recvmsg(receiver.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
        assert!((1..=4).contains(&count));
        assert_eq!(msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC), 0);
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        assert!(!cmsg.is_null());
        // SAFETY: exact first control header, verified declared length and
        // bounded descriptor byte extraction before adopting each new fd.
        let mut received = Vec::new();
        unsafe {
            assert_eq!((*cmsg).cmsg_level, libc::SOL_SOCKET);
            assert_eq!((*cmsg).cmsg_type, libc::SCM_RIGHTS);
            let len: usize = abi_length((*cmsg).cmsg_len).unwrap();
            assert_eq!(len, usize::try_from(libc::CMSG_LEN(7 * 4)).unwrap());
            for i in 0..7 {
                let mut raw = [0u8; 4];
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg).add(i * 4),
                    raw.as_mut_ptr(),
                    4,
                );
                let fd = i32::from_ne_bytes(raw);
                assert!(fd >= 0);
                received.push(<File as std::os::fd::FromRawFd>::from_raw_fd(fd));
            }
            assert!(libc::CMSG_NXTHDR(&msg, cmsg).is_null());
        }
        for (expected, actual) in files.iter().zip(&received) {
            cloexec(actual.as_raw_fd()).unwrap();
            let a = expected.metadata().unwrap();
            let b = actual.metadata().unwrap();
            assert_eq!((a.dev(), a.ino()), (b.dev(), b.ino()));
        }
        let count = usize::try_from(count).unwrap();
        std::io::Read::read_exact(&mut receiver, &mut header[count..]).unwrap();
        assert_eq!(
            usize::try_from(u32::from_be_bytes(header)).unwrap(),
            body.len()
        );
        let mut got = Vec::new();
        std::io::Read::read_to_end(&mut receiver, &mut got).unwrap();
        assert_eq!(got, body);
    }
    #[test]
    fn worker_wait_receipt_cannot_be_a_provider_terminal() {
        let receipt = WorkerWaitReceipt {
            schema: "veltile.dev/private-worker-wait/v1",
            stage: "worker_terminal_observed",
            installation: [1; 16],
            boot_id: "12345678-1234-1234-1234-123456789abc",
            dispatch_id: [2; 32],
            event_sha256: [3; 32],
            root_scope_key: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            pid: 101,
            pidfd_device: 4,
            pidfd_inode: 5,
            verified_birth: None,
            worker_stage: WorkerStage::ExecObserved,
            exec_failure: Some(ExecFailure { stage: 6, errno: 2 }),
            wait: WaitKind::from(WorkerExit::Exited(127)),
        };
        let raw = canonical(&receipt).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(parsed["schema"], "veltile.dev/private-worker-wait/v1");
        assert_eq!(parsed["stage"], "worker_terminal_observed");
        assert_eq!(parsed["wait"]["status"], 127);
        assert!(parsed["verified_birth"].is_null());
        for prohibited in [
            "terminal_v3_sha256",
            "retirement_sha256",
            "growth_authorized",
            "refund",
        ] {
            assert!(parsed.get(prohibited).is_none());
        }
    }
}
