//! Fixed root-installed ARM64 worker executable and native process custody.
use super::{
    chain::{self, Chain, Shape},
    native,
};
use anyhow::{Context as _, Result, bail};
use sha2::{Digest as _, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Read as _,
    mem::MaybeUninit,
    os::{
        fd::{AsRawFd as _, FromRawFd as _},
        unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _},
    },
    path::Path,
};

pub(crate) const WORKER_PATH: &str = "/usr/libexec/veltile/vmicro";
const MAX_IMAGE: u64 = 128 * 1024 * 1024;
const BROKER_PATH: &str = "/usr/libexec/veltile/veltile-host-effectd";
#[derive(Clone, Copy)]
enum ImageRole {
    Worker,
    Broker,
}
impl ImageRole {
    fn leaf(self) -> &'static std::ffi::CStr {
        match self {
            Self::Worker => c"vmicro",
            Self::Broker => c"veltile-host-effectd",
        }
    }
    fn path(self) -> &'static str {
        match self {
            Self::Worker => WORKER_PATH,
            Self::Broker => BROKER_PATH,
        }
    }
}

pub(crate) fn require_root_namespace() -> Result<()> {
    if native::uid()? != 0 {
        bail!("worker broker must be real root");
    }
    let mut fs_info = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fixed procfs path and writable output.
    if unsafe { libc::statfs(c"/proc".as_ptr(), fs_info.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: success initialized fs_info.
    if i128::from(unsafe { fs_info.assume_init() }.f_type) != i128::from(libc::PROC_SUPER_MAGIC) {
        bail!("native procfs required");
    }
    let uid_map = proc_text("/proc/self/uid_map")?;
    if !uid_map.split_whitespace().eq(["0", "0", "4294967295"]) {
        bail!("initial user namespace required");
    }
    for ns in ["pid", "user", "mnt", "cgroup"] {
        if fs::read_link(format!("/proc/self/ns/{ns}"))?
            != fs::read_link(format!("/proc/1/ns/{ns}"))?
        {
            bail!("initial root namespace required");
        }
    }
    Ok(())
}

fn proc_text(path: &str) -> Result<String> {
    let mut raw = String::new();
    File::open(path)?
        .take(32 * 1024 + 1)
        .read_to_string(&mut raw)?;
    if raw.is_empty() || raw.len() > 32 * 1024 {
        bail!("unqualified native proc record");
    }
    Ok(raw)
}

fn unique_field<'a>(text: &'a str, name: &str) -> Result<&'a str> {
    let mut rows = text.lines().filter_map(|row| row.strip_prefix(name));
    let row = rows.next().context("missing native proc field")?.trim();
    if row.is_empty() || rows.next().is_some() {
        bail!("ambiguous native proc field");
    }
    Ok(row)
}

pub(crate) fn process_birth(pid: u32, expected_parent: Option<u32>) -> Result<u64> {
    require_root_namespace()?;
    if pid < 2 {
        bail!("invalid worker process identity");
    }
    let text = proc_text(&format!("/proc/{pid}/stat"))?;
    let (prefix, fields) = text.rsplit_once(") ").context("invalid native stat")?;
    if prefix
        .split_once(" (")
        .context("invalid native pid")?
        .0
        .parse::<u32>()?
        != pid
    {
        bail!("native PID changed");
    }
    let mut fields = fields.split_whitespace();
    if !matches!(
        fields.next(),
        Some("R" | "S" | "D" | "T" | "t" | "I" | "W" | "P")
    ) {
        bail!("worker not live");
    }
    let parent = fields
        .next()
        .context("native parent missing")?
        .parse::<u32>()?;
    let birth = fields
        .nth(17)
        .context("native birth missing")?
        .parse::<u64>()?;
    if parent == 0 || birth == 0 || expected_parent.is_some_and(|expected| expected != parent) {
        bail!("native child parent or birth mismatch");
    }
    let status = proc_text(&format!("/proc/{pid}/status"))?;
    for field in ["Uid:", "Gid:"] {
        if !unique_field(&status, field)?
            .split_whitespace()
            .eq(["0", "0", "0", "0"])
        {
            bail!("root worker full credentials changed");
        }
    }
    for field in ["NSpid:", "NStgid:"] {
        if unique_field(&status, field)?.parse::<u32>()? != pid {
            bail!("worker nested PID namespace refused");
        }
    }
    require_root_namespace()?;
    Ok(birth)
}

pub(crate) fn pidfd_identity(file: &File, pid: u32, live: bool) -> Result<(u64, u64)> {
    require_root_namespace()?;
    let mut raw = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: held descriptor and writable output.
    if unsafe { libc::fstatfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: success initialized raw.
    if i128::from(unsafe { raw.assume_init() }.f_type) != 0x5049_4446 {
        bail!("worker PIDFD is not a PIDFS descriptor");
    }
    // SAFETY: held descriptor, no mutation.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
        bail!("worker PIDFD is not CLOEXEC");
    }
    if live {
        let info = proc_text(&format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
        if unique_field(&info, "Pid:")?.parse::<u32>()? != pid
            || unique_field(&info, "NSpid:")?.parse::<u32>()? != pid
        {
            bail!("PIDFS projection does not name the exact child");
        }
        let mut poll = libc::pollfd {
            fd: file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: held single pollfd, nonblocking observation.
        if unsafe { libc::poll(&raw mut poll, 1, 0) } != 0 || poll.revents != 0 {
            bail!("worker child not live");
        }
    }
    let meta = file.metadata()?;
    if meta.dev() == 0 || meta.ino() == 0 {
        bail!("missing PIDFS identity");
    }
    Ok((meta.dev(), meta.ino()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ImageStamp {
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    size: u64,
    ctime: (i64, i64),
    mtime: (i64, i64),
}
fn stamp(file: &File) -> Result<ImageStamp> {
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != 0
        || m.nlink() != 1
        || m.mode() & 0o7022 != 0
        || m.mode() & 0o100 == 0
        || m.ino() == 0
        || !(64..=MAX_IMAGE).contains(&m.len())
    {
        bail!("root worker executable custody refused");
    }
    native::acl(file, false)?;
    Ok(ImageStamp {
        device: m.dev(),
        inode: m.ino(),
        uid: m.uid(),
        gid: m.gid(),
        mode: m.mode(),
        links: m.nlink(),
        size: m.len(),
        ctime: (m.ctime(), m.ctime_nsec()),
        mtime: (m.mtime(), m.mtime_nsec()),
    })
}

fn static_elf(file: &File, size: u64) -> Result<()> {
    let mut header = [0u8; 64];
    file.read_exact_at(&mut header, 0)?;
    let word = |i: usize| u16::from_le_bytes([header[i], header[i + 1]]);
    if header[..7] != [0x7f, b'E', b'L', b'F', 2, 1, 1]
        || word(16) != 2
        || word(18) != 183
        || word(52) != 64
        || word(54) != 56
    {
        bail!("worker must be static ARM64 ET_EXEC");
    }
    let offset = u64::from_le_bytes(header[32..40].try_into()?);
    let count = u64::from(word(56));
    if !(1..=128).contains(&count)
        || offset < 64
        || offset.checked_add(count * 56).is_none_or(|end| end > size)
    {
        bail!("worker ELF program headers unqualified");
    }
    let mut load = false;
    for i in 0..count {
        let mut ph = [0u8; 56];
        file.read_exact_at(&mut ph, offset + i * 56)?;
        let kind = u32::from_le_bytes(ph[..4].try_into()?);
        if matches!(kind, 2 | 3) {
            bail!("dynamic worker executable refused");
        }
        load |= kind == 1;
    }
    if !load {
        bail!("worker lacks loadable segment");
    }
    Ok(())
}
fn image_hash(file: &File, prior: ImageStamp) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut offset = 0;
    while offset < prior.size {
        let len = usize::try_from((prior.size - offset).min(buffer.len() as u64))?;
        file.read_exact_at(&mut buffer[..len], offset)?;
        hasher.update(&buffer[..len]);
        offset += len as u64;
    }
    if stamp(file)? != prior {
        bail!("worker image changed while measured");
    }
    Ok(hasher.finalize().into())
}

/// No path comes from a caller or session. The original descriptor is retained
/// through clone/exec and compared to the running image before HELLO.
struct PinnedImage {
    chain: Chain,
    file: File,
    stamp: ImageStamp,
    digest: [u8; 32],
    role: ImageRole,
}
impl PinnedImage {
    fn open(role: ImageRole, expected: [u8; 32]) -> Result<Self> {
        require_root_namespace()?;
        if expected == [0; 32] {
            bail!("worker image pin absent");
        }
        let mut chain = Chain::root()?;
        for leaf in [c"usr", c"libexec", c"veltile"] {
            if !chain.step(leaf, Shape::admin_dir())? {
                bail!("worker install ancestor absent");
            }
        }
        let file = chain::open(chain.last(), role.leaf(), Shape::admin_file())?
            .context("worker installed file absent")?;
        let stamp = stamp(&file)?;
        static_elf(&file, stamp.size)?;
        if image_hash(&file, stamp)? != expected {
            bail!("worker image pin mismatch");
        }
        let held = Self {
            chain,
            file,
            stamp,
            digest: expected,
            role,
        };
        held.revalidate()?;
        Ok(held)
    }
    fn file(&self) -> &File {
        &self.file
    }
    fn revalidate(&self) -> Result<()> {
        require_root_namespace()?;
        self.chain.revalidate()?;
        let named = chain::open(self.chain.last(), self.role.leaf(), Shape::admin_file())?
            .context("worker installed name absent")?;
        chain::same_inode(&self.file, &named)?;
        native::same_mount(&self.file, &named)?;
        if stamp(&self.file)? != self.stamp
            || stamp(&named)? != self.stamp
            || image_hash(&named, self.stamp)? != self.digest
        {
            bail!("worker installed image changed");
        }
        static_elf(&named, self.stamp.size)?;
        self.chain.revalidate()
    }
    fn require_running(&self, pid: u32) -> Result<()> {
        self.revalidate()?;
        let proc_path = format!("/proc/{pid}/exe");
        if fs::read_link(&proc_path)? != Path::new(self.role.path()) {
            bail!("direct child has not exec'd the installed worker");
        }
        let running = File::open(&proc_path)?;
        chain::same_inode(&self.file, &running)?;
        native::same_mount(&self.file, &running)?;
        if stamp(&running)? != self.stamp || image_hash(&running, self.stamp)? != self.digest {
            bail!("running child worker image differs");
        }
        self.revalidate()
    }
}

pub(crate) struct PinnedWorkerImage(PinnedImage);
impl PinnedWorkerImage {
    pub(crate) fn open(expected: [u8; 32]) -> Result<Self> {
        Ok(Self(PinnedImage::open(ImageRole::Worker, expected)?))
    }
    pub(crate) fn file(&self) -> &File {
        self.0.file()
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        self.0.revalidate()
    }
    pub(crate) fn require_running(&self, pid: u32) -> Result<()> {
        self.0.require_running(pid)
    }
}

const CGROUP2: i128 = 0x6367_7270;
const SYSFS: i128 = 0x6265_6572;
const MANAGEMENT_MEMBERSHIP: &str = "0::/veltile/management";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ManagementSeal {
    pub(crate) device: u64,
    pub(crate) inode: u64,
    pub(crate) mount: u64,
}
fn directory(file: &File) -> Result<ManagementSeal> {
    let m = file.metadata()?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o7022 != 0 || m.ino() == 0 {
        bail!("management cgroup ancestor custody refused");
    }
    Ok(ManagementSeal {
        device: m.dev(),
        inode: m.ino(),
        mount: native::mount_id(file)?,
    })
}
fn fs_type(file: &File) -> Result<i128> {
    let mut value = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: held descriptor, writable result.
    if unsafe { libc::fstatfs(file.as_raw_fd(), value.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: success initialized output.
    Ok(i128::from(unsafe { value.assume_init() }.f_type))
}

fn open_dir(parent: &File, leaf: &std::ffi::CStr) -> Result<File> {
    // SAFETY: fixed single component, held parent, read-only nofollow/CLOEXEC.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful openat supplied unique ownership.
    let file = unsafe { File::from_raw_fd(fd) };
    directory(&file)?;
    Ok(file)
}
fn mount_record(expected: u64) -> Result<()> {
    let mut text = String::new();
    File::open("/proc/self/mountinfo")?
        .take(1024 * 1024 + 1)
        .read_to_string(&mut text)?;
    if text.is_empty() || text.len() > 1024 * 1024 {
        bail!("management mountinfo extent");
    }
    let mut count = 0;
    for row in text.lines() {
        let (left, right) = row.split_once(" - ").context("invalid mountinfo")?;
        let left = left.split_ascii_whitespace().collect::<Vec<_>>();
        let right = right.split_ascii_whitespace().collect::<Vec<_>>();
        if left.len() < 6 || right.len() < 3 {
            bail!("invalid management mountinfo row");
        }
        let id = left[0].parse::<u64>()?;
        if id == expected || left[4] == "/sys/fs/cgroup" {
            if id != expected
                || left[3] != "/"
                || left[4] != "/sys/fs/cgroup"
                || right[0] != "cgroup2"
            {
                bail!("management cgroup root mount differs");
            }
            count += 1;
        }
    }
    if count != 1 {
        bail!("ambiguous management cgroup root mount");
    }
    Ok(())
}
fn read_cgroup_file(parent: &File, leaf: &std::ffi::CStr) -> Result<String> {
    // SAFETY: fixed relative kernel pseudo-file, read only, no alias following.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful openat returned unique FD.
    let file = unsafe { File::from_raw_fd(fd) };
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || fs_type(&file)? != CGROUP2 {
        bail!("management cgroup control file custody refused");
    }
    native::same_mount(parent, &file)?;
    let mut raw = String::new();
    (&file).take(4097).read_to_string(&mut raw)?;
    if raw.len() > 4096 {
        bail!("management control file extent");
    }
    Ok(raw)
}

/// Fixed, administrator-provisioned management cgroup. No caller path,
/// creation, migration via cgroup.procs, or provider-generation allocation.
pub(crate) struct ManagementCgroup {
    chain: [File; 6],
    seals: [ManagementSeal; 6],
}
fn management_chain() -> Result<[File; 6]> {
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")?;
    directory(&root)?;
    let sys = open_dir(&root, c"sys")?;
    let fs = open_dir(&sys, c"fs")?;
    let cgroup = open_dir(&fs, c"cgroup")?;
    if fs_type(&sys)? != SYSFS || fs_type(&fs)? != SYSFS || fs_type(&cgroup)? != CGROUP2 {
        bail!("canonical management cgroup mount unavailable");
    }
    let veltile = open_dir(&cgroup, c"veltile")?;
    let management = open_dir(&veltile, c"management")?;
    for dir in [&veltile, &management] {
        if fs_type(dir)? != CGROUP2 {
            bail!("management directory not cgroup2");
        }
        native::same_mount(&cgroup, dir)?;
    }
    mount_record(directory(&cgroup)?.mount)?;
    if read_cgroup_file(&management, c"cgroup.type")?.trim() != "domain"
        || !read_cgroup_file(&management, c"cgroup.subtree_control")?
            .trim()
            .is_empty()
    {
        bail!("management must be a process-bearing domain leaf");
    }
    Ok([root, sys, fs, cgroup, veltile, management])
}
fn chain_seals(chain: &[File; 6]) -> Result<[ManagementSeal; 6]> {
    Ok([
        directory(&chain[0])?,
        directory(&chain[1])?,
        directory(&chain[2])?,
        directory(&chain[3])?,
        directory(&chain[4])?,
        directory(&chain[5])?,
    ])
}
impl ManagementCgroup {
    fn open(expected: ManagementSeal) -> Result<Self> {
        require_root_namespace()?;
        let chain = management_chain()?;
        let seals = chain_seals(&chain)?;
        if seals[5] != expected {
            bail!("management cgroup differs from enrolled seal");
        }
        let held = Self { chain, seals };
        held.revalidate()?;
        // SAFETY: current process PID getter.
        held.require_member(u32::try_from(unsafe { libc::getpid() })?)?;
        Ok(held)
    }
    pub(crate) fn file(&self) -> &File {
        &self.chain[5]
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        require_root_namespace()?;
        let now = management_chain()?;
        if chain_seals(&now)? != self.seals || chain_seals(&self.chain)? != self.seals {
            bail!("management cgroup named identity changed");
        }
        Ok(())
    }
    pub(crate) fn require_member(&self, pid: u32) -> Result<()> {
        self.revalidate()?;
        if fs::read_link(format!("/proc/{pid}/ns/cgroup"))?
            != fs::read_link("/proc/self/ns/cgroup")?
            || proc_text(&format!("/proc/{pid}/cgroup"))?.trim() != MANAGEMENT_MEMBERSHIP
        {
            bail!("process outside enrolled management cgroup");
        }
        self.revalidate()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BrokerProcessSeal {
    pub(crate) pid: u32,
    pub(crate) birth: u64,
    pub(crate) pidfd_device: u64,
    pub(crate) pidfd_inode: u64,
}
/// Native own-process proof. The root enrollment owner must retain this
/// object for the ticket lifetime; a copied PID or digest is insufficient.
pub(crate) struct VerifiedBrokerProcess {
    seal: BrokerProcessSeal,
    pidfd: File,
    image: PinnedImage,
    management: ManagementCgroup,
}
impl VerifiedBrokerProcess {
    pub(crate) fn open(
        expected_image: [u8; 32],
        expected_management: ManagementSeal,
    ) -> Result<Self> {
        require_root_namespace()?;
        // SAFETY: own process identity getter; pidfd_open below is only for self.
        let pid = u32::try_from(unsafe { libc::getpid() })?;
        let image = PinnedImage::open(ImageRole::Broker, expected_image)?;
        let management = ManagementCgroup::open(expected_management)?;
        // SAFETY: fixed current process PID and zero flags, original PIDFD.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let fd = i32::try_from(raw)?;
        // SAFETY: successful syscall returned unique descriptor.
        let pidfd = unsafe { File::from_raw_fd(fd) };
        let (pidfd_device, pidfd_inode) = pidfd_identity(&pidfd, pid, true)?;
        let birth = process_birth(pid, None)?;
        let proof = Self {
            seal: BrokerProcessSeal {
                pid,
                birth,
                pidfd_device,
                pidfd_inode,
            },
            pidfd,
            image,
            management,
        };
        proof.require()?;
        Ok(proof)
    }
    pub(crate) fn require(&self) -> Result<()> {
        require_root_namespace()?;
        // SAFETY: current process identity getter.
        let pid = u32::try_from(unsafe { libc::getpid() })?;
        if pid != self.seal.pid
            || process_birth(pid, None)? != self.seal.birth
            || pidfd_identity(&self.pidfd, pid, true)?
                != (self.seal.pidfd_device, self.seal.pidfd_inode)
        {
            bail!("enrolled broker process changed");
        }
        self.management.require_member(pid)?;
        self.image.require_running(pid)?;
        if process_birth(pid, None)? != self.seal.birth
            || pidfd_identity(&self.pidfd, pid, true)?
                != (self.seal.pidfd_device, self.seal.pidfd_inode)
        {
            bail!("enrolled broker process changed after image verification");
        }
        self.management.require_member(pid)
    }
    pub(crate) fn identity(&self) -> Result<BrokerProcessSeal> {
        self.require()?;
        Ok(self.seal)
    }
    pub(crate) fn pidfd_clone(&self) -> Result<File> {
        self.require()?;
        let file = self.pidfd.try_clone()?;
        if pidfd_identity(&file, self.seal.pid, true)?
            != (self.seal.pidfd_device, self.seal.pidfd_inode)
        {
            bail!("broker PIDFD clone differed");
        }
        Ok(file)
    }
    pub(crate) fn sha256(&self) -> [u8; 32] {
        self.image.digest
    }
    pub(crate) fn management_seal(&self) -> Result<ManagementSeal> {
        self.require()?;
        Ok(self.management.seals[5])
    }
    pub(crate) fn worker_management(&self) -> Result<ManagementCgroup> {
        self.require()?;
        let held = ManagementCgroup::open(self.management.seals[5])?;
        self.require()?;
        Ok(held)
    }
}
