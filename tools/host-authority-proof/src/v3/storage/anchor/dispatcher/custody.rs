//! Descriptor-held root namespace and immutable one-shot record. Actual root
//! construction and short runtime path enrollment are intentionally absent.
use super::{hash, hex};
use crate::ledger::Digest;
use crate::{Decision, Refusal};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Write as _;
use std::mem::MaybeUninit;
use std::os::{
    fd::{AsRawFd as _, FromRawFd as _},
    unix::fs::{FileExt as _, MetadataExt as _},
};
use std::time::Instant;

const RECORD_MAX: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Seal {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) mount: u64,
    birth_seconds: i64,
    birth_nanos: u32,
}
impl Seal {
    pub(super) fn operation_seal(self) -> super::op_wire::FileSeal {
        super::op_wire::FileSeal {
            device: self.device,
            inode: self.inode,
            mount: self.mount,
            birth_seconds: self.birth_seconds,
            birth_nanos: self.birth_nanos,
        }
    }
    pub(super) fn valid(self) -> bool {
        self.device > 0
            && self.inode > 0
            && self.mount > 0
            && self.birth_seconds > 0
            && self.birth_nanos < 1_000_000_000
    }
    #[cfg(test)]
    pub(super) fn fixture(inode: u64) -> Self {
        Self {
            device: 1,
            inode,
            mount: 3,
            birth_seconds: 10,
            birth_nanos: 0,
        }
    }
    pub(super) fn observe(file: &File) -> Decision<Self> {
        let meta = file.metadata()?;
        let mut raw = MaybeUninit::<libc::statx>::uninit();
        const MASK: u32 = libc::STATX_BTIME | libc::STATX_MNT_ID | libc::STATX_INO;
        // SAFETY: held descriptor, empty relative path, writable output.
        if unsafe {
            libc::statx(
                file.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH,
                MASK,
                raw.as_mut_ptr(),
            )
        } != 0
        {
            return Err(Refusal::Identity);
        }
        // SAFETY: successful statx initialized the output.
        let stat = unsafe { raw.assume_init() };
        if stat.stx_mask & MASK != MASK
            || stat.stx_ino != meta.ino()
            || stat.stx_mnt_id == 0
            || stat.stx_btime.tv_sec <= 0
            || stat.stx_btime.tv_nsec >= 1_000_000_000
            || meta.dev() == 0
            || meta.ino() == 0
        {
            return Err(Refusal::Identity);
        }
        Ok(Self {
            device: meta.dev(),
            inode: meta.ino(),
            mount: stat.stx_mnt_id,
            birth_seconds: stat.stx_btime.tv_sec,
            birth_nanos: stat.stx_btime.tv_nsec,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stamp {
    len: u64,
    ctime: (i64, i64),
    mtime: (i64, i64),
}
impl Stamp {
    fn read(file: &File) -> Decision<Self> {
        let m = file.metadata()?;
        Ok(Self {
            len: m.len(),
            ctime: (m.ctime(), m.ctime_nsec()),
            mtime: (m.mtime(), m.mtime_nsec()),
        })
    }
}

pub(super) struct Held {
    pub(super) file: File,
    pub(super) seal: Seal,
    uid: u32,
    mode: u32,
    directory: bool,
    stamp: Option<Stamp>,
}
impl Held {
    // Not an enrollment constructor. Only private verified-root adapter or
    // synthetic fixture can supply the named held descriptor and expected UID.
    pub(super) fn inspect(file: File, uid: u32, mode: u32, directory: bool) -> Decision<Self> {
        let seal = Seal::observe(&file)?;
        let stamp = if !directory && mode == 0o400 {
            Some(Stamp::read(&file)?)
        } else {
            None
        };
        let held = Self {
            file,
            seal,
            uid,
            mode,
            directory,
            stamp,
        };
        held.require()?;
        Ok(held)
    }
    // Root staged 0600 inputs are frozen by a held metadata stamp; mutable
    // journal/anchor descriptors deliberately never use this asset method.
    pub(super) fn freeze_asset(mut self) -> Decision<Self> {
        if self.directory || self.mode != 0o600 {
            return Err(Refusal::Identity);
        }
        self.stamp = Some(Stamp::read(&self.file)?);
        self.require()?;
        Ok(self)
    }
    pub(super) fn freeze_tool(mut self) -> Decision<Self> {
        if self.directory || !matches!(self.mode, 0o500 | 0o555 | 0o755) {
            return Err(Refusal::Identity);
        }
        self.stamp = Some(Stamp::read(&self.file)?);
        self.require()?;
        Ok(self)
    }
    pub(super) fn require(&self) -> Decision<()> {
        let m = self.file.metadata()?;
        let shape = if self.directory {
            m.is_dir()
        } else {
            m.is_file() && m.nlink() == 1
        };
        if !shape
            || m.uid() != self.uid
            || m.mode() & 0o7777 != self.mode
            || Seal::observe(&self.file)? != self.seal
            || self
                .stamp
                .is_some_and(|before| Stamp::read(&self.file).ok() != Some(before))
        {
            return Err(Refusal::Identity);
        }
        // SAFETY: descriptor retained; getters only.
        let flags = unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GETFL) };
        // SAFETY: descriptor retained; getters only.
        let descriptor = unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GETFD) };
        if flags < 0
            || descriptor < 0
            || flags & libc::O_ACCMODE != libc::O_RDONLY
            || descriptor & libc::FD_CLOEXEC == 0
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    pub(super) fn same(&self, file: &File) -> Decision<()> {
        self.require()?;
        if self.seal != Seal::observe(file)? {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    pub(super) fn child(&self, leaf: &CStr, held: &Self) -> Decision<()> {
        let flags = if held.directory { libc::O_DIRECTORY } else { 0 };
        let observed = open_child(&self.file, leaf, libc::O_RDONLY | flags, 0)?;
        held.same(&observed)?;
        if held.seal.mount != self.seal.mount || held.uid != self.uid {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
}
pub(super) fn open_child(
    parent: &File,
    leaf: &CStr,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> Decision<File> {
    // SAFETY: fixed or derived single-component NUL-terminated leaf and held
    // parent; no symlink follow and CLOEXEC; file descriptor uniquely owned.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: openat returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

// Production adapter allocates a fresh random 80-bit ID via O_EXCL under
// independently verified fixed /var/lib/veltile/r, never truncating scope.
pub(super) fn runtime_path(id: &str) -> Decision<String> {
    if id.len() != 20
        || id.bytes().all(|b| b == b'0')
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Refusal::Identity);
    }
    let path = format!("/var/lib/veltile/r/{id}");
    // Exact 16-byte engine jail leaf, worst-case fixed suffix and Linux
    // sockaddr_un sun_path payload bound (NUL requires one remaining byte).
    if format!("{path}/firecracker/{}/root/run/vsock.sock", "f".repeat(16)).len() > 107 {
        return Err(Refusal::Identity);
    }
    Ok(path)
}

pub(super) enum ScopeCustody {
    Native(crate::custody::CatalogPaths),
    #[cfg(test)]
    Synthetic,
}

pub(super) struct HeldRootScope {
    pub(super) custody: ScopeCustody,
    pub(super) scope: Held,
    pub(super) engine: Held,
    pub(super) runtime_parent: Held,
    pub(super) runtime_id: String,
    pub(super) dispatch: Held,
    pub(super) key: String,
    pub(super) path_sha256: Digest,
}
impl HeldRootScope {
    pub(super) fn require(&self) -> Decision<()> {
        match &self.custody {
            ScopeCustody::Native(paths) => paths.revalidate().map_err(|_| Refusal::Identity)?,
            #[cfg(test)]
            ScopeCustody::Synthetic => {}
        }
        self.scope.require()?;
        self.runtime_parent.require()?;
        self.scope.child(c"dispatch", &self.dispatch)?;
        let runtime = runtime_path(&self.runtime_id)?;
        let leaf = CString::new(self.runtime_id.as_str()).map_err(|_| Refusal::Identity)?;
        self.runtime_parent.child(&leaf, &self.engine)?;
        if self.engine.seal.mount != self.scope.seal.mount
            || self.engine.uid != self.scope.uid
            || self.engine.seal == self.scope.seal
            || self.path_sha256 != hash(runtime.as_bytes())
        {
            return Err(Refusal::Identity);
        }
        if self.engine.seal == self.dispatch.seal
            || self.key.len() != 64
            || !self
                .key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || self.key.bytes().all(|b| b == b'0')
            || self.path_sha256 == [0; 32]
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    pub(super) fn seal_record(&self, id: Digest, bytes: &[u8]) -> Decision<SealedRecord> {
        self.seal_named_record(id, bytes, false)
    }
    pub(super) fn seal_ready_record(&self, id: Digest, bytes: &[u8]) -> Decision<SealedRecord> {
        self.seal_named_record(id, bytes, true)
    }
    fn seal_named_record(&self, id: Digest, bytes: &[u8], ready: bool) -> Decision<SealedRecord> {
        self.require()?;
        if id == [0; 32] || bytes.is_empty() || bytes.len() as u64 > RECORD_MAX {
            return Err(Refusal::Invalid);
        }
        let suffix = if ready { ".ready.json" } else { ".json" };
        let leaf = CString::new(format!("{}{suffix}", hex(id))).map_err(|_| Refusal::Invalid)?;
        let mut file = open_child(
            &self.dispatch.file,
            &leaf,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        let seal = Seal::observe(&file)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        // SAFETY: exact newly created held file; remove owner write before
        // disposing of the only writable descriptor. No deletion on failure.
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o400) } != 0 {
            return Err(Refusal::Uncertain);
        }
        file.sync_all()?;
        let read = open_child(
            &self.dispatch.file,
            &leaf,
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
        )?;
        let held = Held::inspect(read, self.dispatch.uid, 0o400, false)?;
        if held.seal != seal {
            return Err(Refusal::Uncertain);
        }
        held.same(&file)?;
        let parent = Held::inspect(
            self.dispatch.file.try_clone()?,
            self.dispatch.uid,
            0o700,
            true,
        )?;
        let record = SealedRecord {
            held,
            parent,
            leaf,
            digest: hash(bytes),
        };
        record.require()?;
        self.dispatch.file.sync_all()?;
        self.require()?;
        drop(file);
        Ok(record)
    }
}

/// Native adapter must inspect all named assets and compute verified hashes
/// before this value exists. Held stamps and root trust bind those hashes;
/// caller-writable files and legacy application state cannot be staged here.
pub(super) struct HeldAssets {
    pub(super) manifest: Held,
    pub(super) kernel: Held,
    pub(super) image: Held,
    pub(super) manifest_sha256: Digest,
    pub(super) image_sha256: Digest,
    pub(super) kernel_sha256: Digest,
    pub(super) rootfs_sha256: Digest,
}
impl HeldAssets {
    pub(super) fn require(&self) -> Decision<()> {
        for held in [&self.manifest, &self.kernel, &self.image] {
            held.require()?;
            if held.mode != 0o600 || held.stamp.is_none() {
                return Err(Refusal::Identity);
            }
        }
        if hash(&read_bytes(&self.manifest.file, 1024 * 1024)?) != self.manifest_sha256 {
            return Err(Refusal::Identity);
        }
        if self.manifest.seal == self.kernel.seal
            || self.manifest.seal == self.image.seal
            || self.kernel.seal == self.image.seal
            || [
                self.manifest_sha256,
                self.image_sha256,
                self.kernel_sha256,
                self.rootfs_sha256,
            ]
            .contains(&[0; 32])
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    /// Independently hash immutable staged bytes both individually and with
    /// the exact engine bundle framing. Held stamps are rechecked before and
    /// after streaming, and the deadline is checked between bounded reads.
    pub(super) fn verify_native_bundle(&self, deadline: Instant) -> Decision<()> {
        use crate::v3::schema::{MAX_KERNEL_BYTES, MAX_ROOTFS_BYTES};
        self.require()?;
        let mut aggregate = Sha256::new();
        aggregate.update(b"vmicro-image-v1");
        let kernel = stream_asset(&self.kernel, MAX_KERNEL_BYTES, deadline, &mut aggregate)?;
        let rootfs = stream_asset(&self.image, MAX_ROOTFS_BYTES, deadline, &mut aggregate)?;
        if kernel != self.kernel_sha256
            || rootfs != self.rootfs_sha256
            || <Digest>::from(aggregate.finalize()) != self.image_sha256
        {
            return Err(Refusal::Identity);
        }
        self.require()
    }
    pub(super) fn require_named(&self, scope: &Held) -> Decision<()> {
        scope.child(c"manifest", &self.manifest)?;
        scope.child(c"vmlinux", &self.kernel)?;
        scope.child(c"rootfs.ext4", &self.image)
    }
}

fn stream_asset(
    held: &Held,
    maximum: u64,
    deadline: Instant,
    aggregate: &mut Sha256,
) -> Decision<Digest> {
    held.require()?;
    let length = held.file.metadata()?.len();
    if length == 0 || length > maximum {
        return Err(Refusal::Capacity);
    }
    aggregate.update(length.to_le_bytes());
    let mut individual = Sha256::new();
    let mut cursor = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    while cursor < length {
        if Instant::now() >= deadline {
            return Err(Refusal::Stale);
        }
        let count = usize::try_from((length - cursor).min(buffer.len() as u64))
            .map_err(|_| Refusal::Capacity)?;
        held.file.read_exact_at(&mut buffer[..count], cursor)?;
        aggregate.update(&buffer[..count]);
        individual.update(&buffer[..count]);
        cursor = cursor.checked_add(count as u64).ok_or(Refusal::Capacity)?;
    }
    if Instant::now() >= deadline {
        return Err(Refusal::Stale);
    }
    held.require()?;
    Ok(individual.finalize().into())
}

// Ordered root-enrolled absolute tools are fixed by the adapter; no PATH,
// environment or caller-selected executable enters this record.
pub(super) const TOOL_PATHS: [&str; 3] = [
    "/usr/libexec/veltile/firecracker",
    "/usr/libexec/veltile/jailer",
    "/usr/libexec/veltile/mkfs.ext4",
];
pub(super) struct HeldTools {
    pub(super) parent: Held,
    pub(super) files: [Held; 3],
    pub(super) digests: [Digest; 3],
}
impl HeldTools {
    pub(super) fn require(&self) -> Decision<()> {
        self.parent.require()?;
        for (index, leaf) in [c"firecracker", c"jailer", c"mkfs.ext4"]
            .into_iter()
            .enumerate()
        {
            let held = &self.files[index];
            self.parent.child(leaf, held)?;
            if held.stamp.is_none()
                || !matches!(held.mode, 0o500 | 0o555 | 0o755)
                || self.digests[index] == [0; 32]
            {
                return Err(Refusal::Identity);
            }
        }
        if self.files[0].seal == self.files[1].seal
            || self.files[0].seal == self.files[2].seal
            || self.files[1].seal == self.files[2].seal
        {
            return Err(Refusal::Identity);
        }
        Ok(())
    }
    pub(super) fn verify_native_pins(&self, deadline: Instant) -> Decision<()> {
        self.require()?;
        // Individual digest of each fixed held tool; aggregate framing is
        // discarded here, unlike the image bundle. No executable runs.
        for (held, expected) in self.files.iter().zip(self.digests) {
            if stream_asset(
                held,
                crate::v3::schema::MAX_FIRECRACKER_BYTES,
                deadline,
                &mut Sha256::new(),
            )? != expected
            {
                return Err(Refusal::Identity);
            }
        }
        self.require()
    }
    pub(super) fn seals(&self) -> [Seal; 3] {
        self.files.each_ref().map(|held| held.seal)
    }
}

pub(super) struct SealedRecord {
    held: Held,
    parent: Held,
    leaf: CString,
    pub(super) digest: Digest,
}
impl SealedRecord {
    pub(super) fn bytes(&self) -> Decision<Vec<u8>> {
        self.require()?;
        read_bytes(&self.held.file, RECORD_MAX)
    }
    pub(super) fn require(&self) -> Decision<()> {
        self.parent.require()?;
        self.parent.child(&self.leaf, &self.held)?;
        let bytes = read_bytes(&self.held.file, RECORD_MAX)?;
        if hash(&bytes) != self.digest {
            return Err(Refusal::Uncertain);
        }
        Ok(())
    }
}

/// Bounded independent offset reads, never using the sender's shared cursor.
pub(super) fn read_bytes(file: &File, maximum: u64) -> Decision<Vec<u8>> {
    let before = file.metadata()?;
    let size = before.len();
    if size == 0 || size > maximum {
        return Err(Refusal::Corrupt);
    }
    let mut data = vec![0; usize::try_from(size).map_err(|_| Refusal::Capacity)?];
    file.read_exact_at(&mut data, 0)?;
    let after = file.metadata()?;
    if after.len() != size
        || after.ctime() != before.ctime()
        || after.ctime_nsec() != before.ctime_nsec()
        || after.mtime() != before.mtime()
        || after.mtime_nsec() != before.mtime_nsec()
    {
        return Err(Refusal::Uncertain);
    }
    Ok(data)
}
