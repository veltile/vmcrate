//! Actual app guard/custody seam for a future private engine transaction.
//! No production factory, child launch, route admission or provider effect.
mod direct_child;
use super::storage::{self, Inode};
use crate::commands::project::HeldRouteProjectTicket;
use anyhow::{Result, anyhow, bail};
use sha2::{Digest as _, Sha256};
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::Read as _,
    os::{
        fd::AsRawFd as _,
        unix::{
            fs::{FileExt as _, FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _},
            net::UnixListener,
        },
    },
    path::{Path, PathBuf},
};

fn checked<T>(result: super::Decision<T>) -> Result<T> {
    result.map_err(|reason| anyhow!("HOLD: route coordination storage {reason:?}"))
}
fn open_real(path: &Path, directory: bool) -> Result<File> {
    let flags = libc::O_NOFOLLOW
        | if directory {
            libc::O_DIRECTORY
        } else {
            libc::O_NONBLOCK
        };
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)?)
}

/// Engine pin comes from the actual opaque project ticket, which itself
/// has no production factory until the root coordinator supplies authority.
struct PinnedEngineImage {
    path: PathBuf,
    held: File,
    expected: [u8; 32],
    identity: Inode,
}
fn image_hash(file: &File) -> Result<[u8; 32]> {
    let before = file.metadata()?;
    let uid = checked(storage::uid())?;
    if !before.is_file()
        || before.nlink() == 0
        || before.mode() & 0o6022 != 0
        || before.mode() & 0o111 == 0
        || before.len() == 0
        || before.len() > 128 * 1024 * 1024
        || ![0, uid].contains(&before.uid())
    {
        bail!("HOLD: engine executable unqualified");
    }
    // SAFETY: live descriptor, static attribute name and zero-size query.
    if unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            c"system.posix_acl_access".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    } >= 0
        || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENODATA)
    {
        bail!("HOLD: engine executable ACL absence unverified");
    }
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    let mut offset = 0_u64;
    while offset < before.len() {
        let len = usize::try_from((before.len() - offset).min(16 * 1024))?;
        let count = file.read_at(&mut buffer[..len], offset)?;
        if count == 0 {
            bail!("HOLD: engine executable truncated");
        }
        hash.update(&buffer[..count]);
        offset += u64::try_from(count)?;
    }
    let after = file.metadata()?;
    if (
        before.dev(),
        before.ino(),
        before.len(),
        before.ctime(),
        before.ctime_nsec(),
        before.mtime(),
        before.mtime_nsec(),
    ) != (
        after.dev(),
        after.ino(),
        after.len(),
        after.ctime(),
        after.ctime_nsec(),
        after.mtime(),
        after.mtime_nsec(),
    ) {
        bail!("HOLD: engine executable changed during hash");
    }
    Ok(hash.finalize().into())
}
impl PinnedEngineImage {
    fn prepare(cfg: &crate::config::Config, ticket: &HeldRouteProjectTicket<'_>) -> Result<Self> {
        ticket.verify()?;
        let pin = ticket.engine_sha256();
        if pin == [0; 32] {
            bail!("HOLD: engine approval pin absent");
        }
        let command = crate::backends::micro::vmicro_command(cfg)?;
        let path = PathBuf::from(command.get_program());
        let held = open_real(&path, false)?;
        let identity = checked(Inode::of(&held))?;
        let image = Self {
            path,
            held,
            expected: pin,
            identity,
        };
        image.verify()?;
        Ok(image)
    }
    fn verify(&self) -> Result<()> {
        if self.path.canonicalize()? != self.path
            || checked(Inode::of(&self.held))? != self.identity
            || checked(Inode::of(&open_real(&self.path, false)?))? != self.identity
            || image_hash(&self.held)? != self.expected
        {
            bail!("HOLD: engine executable pin changed");
        }
        Ok(())
    }
}

/// Fresh listener bound through the exact retained protected directory fd.
/// No accept/spawn method before real bidirectional authentication and
/// independent outer authority are available. A socket alone is not a permit.
struct FreshControlListener<'a> {
    ticket: &'a HeldRouteProjectTicket<'a>,
    image: &'a PinnedEngineImage,
    root_pin: Inode,
    directory: File,
    leaf: CString,
    directory_pin: Inode,
    socket: File,
    socket_pin: Inode,
    listener: UnixListener,
    bind_alias: PathBuf,
    nonce: [u8; 32],
}
struct FreshControlDirectory {
    directory: File,
    pin: Inode,
    leaf: CString,
    nonce: [u8; 32],
}
fn create_control_directory(root: &File, root_pin: Inode) -> Result<FreshControlDirectory> {
    let mut nonce = [0_u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    if nonce == [0; 32] {
        bail!("HOLD: route control nonce unavailable");
    }
    let leaf = CString::new(format!(".route-control-v2-{}", hex(&nonce)))?;
    // SAFETY: exact held private root and fresh fixed mode/relative name.
    if unsafe { libc::mkdirat(root.as_raw_fd(), leaf.as_ptr(), 0o700) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let directory = checked(storage::open_at(
        root,
        &leaf,
        libc::O_RDONLY | libc::O_DIRECTORY,
    ))?;
    checked(storage::verify(
        &directory,
        checked(storage::uid())?,
        true,
        root_pin,
    ))?;
    let directory_pin = checked(Inode::of(&directory))?;
    directory.sync_all()?;
    root.sync_all()?;
    Ok(FreshControlDirectory {
        directory,
        pin: directory_pin,
        leaf,
        nonce,
    })
}
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
fn restrict_control_socket_mode(socket: &File) -> Result<()> {
    // Linux v6.6 UAPI: arm64 includes asm-generic/unistd.h (__NR_fchmodat2
    // 452). libc's aarch64-musl table currently lacks this constant.
    #[cfg(target_arch = "aarch64")]
    const SYS_FCHMODAT2: libc::c_long = 452;
    #[cfg(target_arch = "x86_64")]
    const SYS_FCHMODAT2: libc::c_long = libc::SYS_fchmodat2;

    // SAFETY: owner-only normalization of the exact O_PATH descriptor
    // created by the fresh bind; never chmod by an untrusted pathname.
    if unsafe {
        libc::syscall(
            SYS_FCHMODAT2,
            socket.as_raw_fd(),
            c"".as_ptr(),
            0o600_u32,
            libc::AT_EMPTY_PATH,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
fn restrict_control_socket_mode(_socket: &File) -> Result<()> {
    bail!("HOLD: route control descriptor chmod ABI not qualified")
}

impl<'a> FreshControlListener<'a> {
    fn create(
        ticket: &'a HeldRouteProjectTicket<'a>,
        image: &'a PinnedEngineImage,
    ) -> Result<Self> {
        if !cfg!(any(target_arch = "aarch64", target_arch = "x86_64")) {
            bail!("HOLD: route control descriptor chmod ABI not qualified");
        }
        ticket.verify()?;
        image.verify()?;
        if image.expected != ticket.engine_sha256() {
            bail!("HOLD: route listener engine pin differs");
        }
        let root = ticket.root();
        let root_pin = checked(Inode::of(root))?;
        checked(storage::verify(
            root,
            checked(storage::uid())?,
            true,
            root_pin,
        ))?;
        let FreshControlDirectory {
            directory,
            pin: directory_pin,
            leaf,
            nonce,
        } = create_control_directory(root, root_pin)?;
        let alias = PathBuf::from(format!(
            "/proc/self/fd/{}/control.sock",
            directory.as_raw_fd()
        ));
        let listener = UnixListener::bind(&alias)?;
        let socket = checked(storage::open_at(&directory, c"control.sock", libc::O_PATH))?;
        let socket_pin = checked(Inode::of(&socket))?;
        let metadata = socket.metadata()?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != checked(storage::uid())?
            || metadata.nlink() != 1
            || !socket_pin.same_mount(directory_pin)
        {
            bail!("HOLD: newly bound route control socket unqualified");
        }
        restrict_control_socket_mode(&socket)?;
        directory.sync_all()?;
        let held = Self {
            ticket,
            image,
            root_pin,
            directory,
            leaf,
            directory_pin,
            socket,
            socket_pin,
            listener,
            bind_alias: alias,
            nonce,
        };
        held.verify()?;
        Ok(held)
    }
    /// A future authenticated direct child inherits this read-only directory
    /// descriptor and connects to its *own* /proc/self/fd/<fd>/control.sock.
    /// No lock, socket listener or mutable file descriptor is transferred.
    fn child_directory(&self) -> Result<File> {
        self.verify()?;
        let held = self.directory.try_clone()?;
        // SAFETY: held fd; fcntl getters take no third argument.
        let (status, flags) = unsafe {
            (
                libc::fcntl(held.as_raw_fd(), libc::F_GETFL),
                libc::fcntl(held.as_raw_fd(), libc::F_GETFD),
            )
        };
        if status < 0
            || flags < 0
            || status & (libc::O_ACCMODE | libc::O_PATH) != libc::O_RDONLY
            || flags & libc::FD_CLOEXEC == 0
            || checked(Inode::of(&held))? != self.directory_pin
        {
            bail!("HOLD: child route directory not exact read-only descriptor");
        }
        Ok(held)
    }
    fn verify(&self) -> Result<()> {
        self.ticket.verify()?;
        self.image.verify()?;
        let uid = checked(storage::uid())?;
        checked(storage::verify(&self.directory, uid, true, self.root_pin))?;
        let named_dir = checked(storage::open_at(
            self.ticket.root(),
            &self.leaf,
            libc::O_RDONLY | libc::O_DIRECTORY,
        ))?;
        if checked(Inode::of(&self.directory))? != self.directory_pin
            || checked(Inode::of(&named_dir))? != self.directory_pin
        {
            bail!("HOLD: listener directory rebound");
        }
        let named = checked(storage::open_at(
            &self.directory,
            c"control.sock",
            libc::O_PATH,
        ))?;
        let meta = self.socket.metadata()?;
        if !meta.file_type().is_socket()
            || meta.uid() != uid
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o600
            || !self.socket_pin.same_mount(self.directory_pin)
            || !named.metadata()?.file_type().is_socket()
            || checked(Inode::of(&self.socket))? != self.socket_pin
            || checked(Inode::of(&named))? != self.socket_pin
            || self.listener.local_addr()?.as_pathname() != Some(self.bind_alias.as_path())
            || self.nonce == [0; 32]
        {
            bail!("HOLD: listener named socket or identity changed");
        }
        Ok(())
    }
}
fn hex(value: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    value
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}
