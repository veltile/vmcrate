//! Real same-stream PIDFS custody and exact executable/parent observation.
use super::super::super::{
    chain::{self, Chain, Shape},
    native,
};
use super::super::{
    ExeSnapshot, Executable, credentials, executable_digest, live, native_executable,
    proc_identity, snapshot,
};
use anyhow::{Context as _, Result, bail};
use std::{
    ffi::CString,
    fs::{self, File},
    io::Read as _,
    os::fd::AsRawFd as _,
    os::unix::{fs::FileExt as _, net::UnixStream},
    path::{Component, Path},
};

fn read_proc(path: &str) -> Result<String> {
    let mut text = String::new();
    File::open(path)?
        .take(32 * 1024 + 1)
        .read_to_string(&mut text)?;
    if text.is_empty() || text.len() > 32 * 1024 {
        bail!("unqualified bounded proc record");
    }
    Ok(text)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Birth {
    parent: i32,
    ticks: u64,
}

fn birth(pid: i32, uid: u32, gid: u32, unprivileged: bool) -> Result<Birth> {
    proc_identity()?;
    let text = read_proc(&format!("/proc/{pid}/stat"))?;
    let (prefix, rest) = text.rsplit_once(") ").context("malformed proc stat")?;
    if prefix
        .split_once(" (")
        .context("malformed proc pid")?
        .0
        .parse::<i32>()?
        != pid
    {
        bail!("proc pid changed");
    }
    let mut parts = rest.split_whitespace();
    let state = parts.next().context("missing process state")?;
    if !matches!(state, "R" | "S" | "D" | "T" | "t" | "I" | "W" | "P") {
        bail!("process state not live");
    }
    let parent = parts.next().context("missing parent PID")?.parse::<i32>()?;
    // ppid is field 4; next remaining field is 5, starttime is 22.
    let ticks = parts
        .nth(17)
        .context("missing process birth")?
        .parse::<u64>()?;
    if parent <= 0 || ticks == 0 {
        bail!("invalid process parent or birth");
    }
    let status = read_proc(&format!("/proc/{pid}/status"))?;
    for (key, expected) in [("Uid:", uid), ("Gid:", gid)] {
        let mut rows = status.lines().filter_map(|line| line.strip_prefix(key));
        let row = rows.next().context("missing native process credentials")?;
        let ids = row
            .split_whitespace()
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()?;
        if ids != [expected; 4] || rows.next().is_some() {
            bail!("native process credential change");
        }
    }
    if unprivileged {
        for key in ["CapEff:", "CapPrm:", "CapInh:", "CapAmb:"] {
            let mut rows = status.lines().filter_map(|line| line.strip_prefix(key));
            if u64::from_str_radix(rows.next().context("missing capability mask")?.trim(), 16)? != 0
                || rows.next().is_some()
            {
                bail!("unqualified privileged effect peer");
            }
        }
    }
    Ok(Birth { parent, ticks })
}

// Require the actual ELF header and bounded program header inventory, not
// the executable's basename or a caller-provided claimed architecture.
fn static_elf(file: &File) -> Result<()> {
    let mut header = [0; 64];
    file.read_exact_at(&mut header, 0)?;
    let u16_at = |offset| u16::from_le_bytes([header[offset], header[offset + 1]]);
    let expected_machine = match std::env::consts::ARCH {
        "aarch64" => 183,
        "x86_64" => 62,
        _ => bail!("unqualified host effect CPU architecture"),
    };
    if header[..7] != [0x7f, b'E', b'L', b'F', 2, 1, 1]
        || u16_at(16) != 2
        || u16_at(18) != expected_machine
        || u16_at(52) != 64
        || u16_at(54) != 56
    {
        bail!("effect peer requires native static ELF64 executable");
    }
    let phoff = u64::from_le_bytes(header[32..40].try_into()?);
    let count = u64::from(u16_at(56));
    let len = file.metadata()?.len();
    if !(1..=128).contains(&count)
        || phoff < 64
        || phoff.checked_add(count * 56).is_none_or(|end| end > len)
    {
        bail!("invalid ELF program header extent");
    }
    let mut load = false;
    for i in 0..count {
        let mut ph = [0; 56];
        file.read_exact_at(&mut ph, phoff + i * 56)?;
        let kind = u32::from_le_bytes(ph[..4].try_into()?);
        if matches!(kind, 2 | 3) {
            bail!("dynamic interpreter or dynamic segment refused");
        }
        load |= kind == 1;
    }
    if !load {
        bail!("no ELF load segment");
    }
    Ok(())
}

/// Compare a measured running image with the independently opened and held
/// root-owned named executable and protected ancestor chain. An executable
/// measured through proc alone does not establish installed custody.
#[derive(Debug)]
struct InstalledExecutable {
    installed: Chain,
    name: CString,
    file: File,
    snapshot: ExeSnapshot,
    digest: [u8; 32],
}

impl InstalledExecutable {
    fn open(path: &Path, running: &File, expected: [u8; 32]) -> Result<Self> {
        let mut components = path.components();
        if components.next() != Some(Component::RootDir) {
            bail!("installed executable path is not absolute");
        }
        let parts = components.collect::<Vec<_>>();
        let (name, ancestors) = parts
            .split_last()
            .context("installed executable path absent")?;
        let mut installed = Chain::root()?;
        for part in ancestors {
            let Component::Normal(part) = part else {
                bail!("installed executable path component refused");
            };
            if !installed.step(&CString::new(part.as_encoded_bytes())?, Shape::admin_dir())? {
                bail!("installed executable ancestor absent");
            }
        }
        let Component::Normal(name) = name else {
            bail!("installed executable name refused");
        };
        let name = CString::new(name.as_encoded_bytes())?;
        let file = chain::open(installed.last(), &name, Shape::admin_file())?
            .context("installed executable absent")?;
        chain::same_inode(&file, running)?;
        native::same_mount(&file, running)?;
        // The independently named ordinary file has a fresh cursor. The
        // process's held descriptor may already have been measured above.
        let (snapshot, digest) = executable_digest(&file)?;
        static_elf(running)?;
        if digest != expected {
            bail!("installed executable hash differs from enrolled pin");
        }
        let held = Self {
            installed,
            name,
            file,
            snapshot,
            digest,
        };
        held.revalidate(running)?;
        Ok(held)
    }

    fn revalidate(&self, running: &File) -> Result<()> {
        self.installed.revalidate()?;
        let current = chain::open(self.installed.last(), &self.name, Shape::admin_file())?
            .context("installed executable disappeared")?;
        for other in [&current, running] {
            chain::same_inode(&self.file, other)?;
            native::same_mount(&self.file, other)?;
        }
        let (current_snapshot, digest) = executable_digest(&current)?;
        static_elf(running)?;
        if digest != self.digest
            || current_snapshot != self.snapshot
            || snapshot(running)? != self.snapshot
            || snapshot(&self.file)? != self.snapshot
        {
            bail!("installed executable custody or bytes changed");
        }
        self.installed.revalidate()
    }
}

#[derive(Debug)]
pub(super) struct BrokerExecutable(InstalledExecutable);

impl BrokerExecutable {
    pub(super) fn open(expected: [u8; 32]) -> Result<Self> {
        proc_identity()?;
        let running = File::open("/proc/self/exe")?;
        let path = fs::read_link("/proc/self/exe")?;
        let broker = Self(InstalledExecutable::open(&path, &running, expected)?);
        broker.revalidate()?;
        Ok(broker)
    }

    pub(super) fn revalidate(&self) -> Result<()> {
        proc_identity()?;
        self.0.revalidate(&File::open("/proc/self/exe")?)
    }
}

/// Cheap same-stream native UID filtering, not a role or session proof.
pub(in crate::custody::inspection) fn require_enrolled_uid(
    stream: &UnixStream,
    allowed: &[u32],
) -> Result<()> {
    let cred = credentials(stream)?;
    if cred.pid <= 0 || cred.uid == 0 || allowed.binary_search(&cred.uid).is_err() {
        bail!("effect peer UID not enrolled");
    }
    Ok(())
}

#[derive(Debug)]
pub(in crate::custody::inspection) struct NativePeer {
    pub stream: UnixStream,
    exe: Executable,
    installed: InstalledExecutable,
    birth: Birth,
}

impl NativePeer {
    pub(in crate::custody::inspection) fn authenticate(
        stream: UnixStream,
        digest: [u8; 32],
    ) -> Result<Self> {
        let credentials = credentials(&stream)?;
        if credentials.uid == 0 || credentials.pid <= 0 {
            bail!("effect peer must be a native authenticated nonroot process");
        }
        let exe = native_executable(&stream, credentials.uid)?;
        static_elf(&exe.executable)?;
        if exe.sha256 != digest {
            bail!("effect peer executable pin mismatch");
        }
        exe.revalidate(&stream)?;
        let installed_path = fs::read_link(format!("/proc/{}/exe", exe.pid))?;
        let installed = InstalledExecutable::open(&installed_path, &exe.executable, digest)?;
        exe.revalidate(&stream)?;
        let start = birth(exe.pid, exe.uid, exe.gid, true)?;
        let peer = Self {
            stream,
            exe,
            installed,
            birth: start,
        };
        peer.revalidate()?;
        Ok(peer)
    }

    pub(in crate::custody::inspection) const fn uid(&self) -> u32 {
        self.exe.uid
    }

    pub(in crate::custody::inspection) fn revalidate(&self) -> Result<()> {
        self.exe.revalidate(&self.stream)?;
        if birth(self.exe.pid, self.exe.uid, self.exe.gid, true)? != self.birth {
            bail!("effect process birth/parent changed");
        }
        self.installed.revalidate(&self.exe.executable)?;
        self.live_peer()?;
        self.exe.revalidate(&self.stream)
    }

    /// Cheap live-PIDFD session eviction only. Full identity/executable/parent
    /// revalidation is mandatory before any Prepare response.
    pub(super) fn live_peer(&self) -> Result<()> {
        live(&self.exe.peer_pidfd)?;
        // Both protocol directions half-close after one exact frame. HUP is
        // therefore not a proof that the app exited or dropped its descriptor.
        // The held same-stream PIDFD is the process-liveness witness; no
        // positive provider permit depends on a claimed connection state.
        let mut fd = libc::pollfd {
            fd: self.stream.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        // SAFETY: one held initialized pollfd, nonblocking.
        if unsafe { libc::poll(&raw mut fd, 1, 0) } < 0
            || fd.revents & (libc::POLLERR | libc::POLLNVAL) != 0
        {
            bail!("effect peer socket observation failed");
        }
        Ok(())
    }

    pub(super) fn require_direct_child(&self, app: &Self) -> Result<()> {
        app.revalidate()?;
        self.revalidate()?;
        if self.exe.uid != app.exe.uid
            || self.exe.gid != app.exe.gid
            || self.exe.pid == app.exe.pid
            || self.birth.parent != app.exe.pid
        {
            bail!("engine is not the exact direct application child");
        }
        app.revalidate()?;
        self.revalidate()
    }
}

/// Worker-side proof of its actual direct root broker parent. Socketpair
/// peer credentials must originate in the broker before the child inherits
/// the other endpoint. The reciprocal worker identity is NOT inferred from
/// that socketpair; the future broker must independently retain the spawned
/// child's pidfd and wait receipt.
#[derive(Debug)]
#[cfg(target_arch = "aarch64")]
#[cfg(all(test, target_arch = "aarch64"))]
pub(super) struct RootParent {
    stream: UnixStream,
    exe: Executable,
    installed: InstalledExecutable,
    birth: Birth,
}

#[cfg(target_arch = "aarch64")]
#[cfg(all(test, target_arch = "aarch64"))]
impl RootParent {
    pub(super) fn authenticate(stream: UnixStream, independently_pinned: [u8; 32]) -> Result<Self> {
        if !stream.local_addr()?.is_unnamed() || !stream.peer_addr()?.is_unnamed() {
            bail!("worker must have an unnamed inherited socketpair");
        }
        let cred = credentials(&stream)?;
        // SAFETY: credential and parent observation, no signal or effect.
        if unsafe { libc::getuid() } != 0
            || unsafe { libc::geteuid() } != 0
            || cred.uid != 0
            || cred.pid <= 0
            || cred.pid != unsafe { libc::getppid() }
            || independently_pinned == [0; 32]
        {
            bail!("worker requires actual independently enrolled root broker parent");
        }
        let exe = native_executable(&stream, 0)?;
        let path = fs::read_link(format!("/proc/{}/exe", exe.pid))?;
        let installed = InstalledExecutable::open(&path, &exe.executable, independently_pinned)?;
        let born = birth(exe.pid, exe.uid, exe.gid, false)?;
        let result = Self {
            stream,
            exe,
            installed,
            birth: born,
        };
        result.revalidate()?;
        Ok(result)
    }

    pub(super) const fn stream(&self) -> &UnixStream {
        &self.stream
    }

    pub(super) fn revalidate(&self) -> Result<()> {
        // SAFETY: observe only parent and credentials. PID is a projection
        // of a still-held exact same-stream PIDFS descriptor, not authority.
        if unsafe { libc::getuid() } != 0
            || unsafe { libc::geteuid() } != 0
            || unsafe { libc::getppid() } != self.exe.pid
            || self.exe.uid != 0
        {
            bail!("worker broker parent changed");
        }
        self.exe.revalidate(&self.stream)?;
        if birth(self.exe.pid, self.exe.uid, self.exe.gid, false)? != self.birth {
            bail!("worker broker birth changed");
        }
        self.installed.revalidate(&self.exe.executable)?;
        self.exe.revalidate(&self.stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_frame_uid_filter_checks_native_peer_without_reading() {
        let (app, broker) = UnixStream::pair().unwrap();
        let uid = credentials(&broker).unwrap().uid;
        assert_eq!(uid, credentials(&app).unwrap().uid);
        let foreign = if uid == 1 { 2 } else { 1 };
        // No frame is sent and no IO wait: the initial filter uses only the
        // kernel's credentials on the accepted stream.
        assert!(require_enrolled_uid(&broker, &[foreign]).is_err());
        if uid == 0 {
            assert!(require_enrolled_uid(&broker, &[0]).is_err());
        } else {
            require_enrolled_uid(&broker, &[uid]).unwrap();
        }
    }

    #[test]
    fn installed_image_path_refuses_non_root_or_relative_ancestor() {
        let running = File::open("/proc/self/exe").unwrap();
        assert!(
            InstalledExecutable::open(Path::new("relative-executable"), &running, [1; 32]).is_err()
        );
        assert!(
            InstalledExecutable::open(Path::new("/tmp/untrusted-executable"), &running, [1; 32])
                .is_err()
        );
    }
    #[test]
    fn untrusted_dynamic_or_invalid_elf_cannot_be_the_enrolled_binary() {
        let ordinary = File::open("/dev/null").unwrap();
        assert!(static_elf(&ordinary).is_err());
    }
    #[cfg(target_arch = "aarch64")]
    #[test]
    fn ordinary_self_socketpair_is_not_direct_root_broker_parent() {
        let (_sender, receiver) = UnixStream::pair().unwrap();
        assert!(RootParent::authenticate(receiver, [1; 32]).is_err());
    }
}
