//! Independently held Create inputs. These attest the bytes submitted by the
//! pinned clients; they are not a physical capacity or provider lease proof.
use super::super::super::{
    chain::{self, Chain, Shape},
    native,
};
use super::wire::{self, Proposal};
use crate::{Binding, Budget, LeaseKey, Policy, Scope, Target};
use anyhow::{Context as _, Result, bail};
use sha2::{Digest as _, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::{self, File},
    io::Read as _,
    os::fd::{AsRawFd as _, FromRawFd as _},
    os::unix::fs::MetadataExt as _,
    path::{Component, Path, PathBuf},
    time::Instant,
};

pub(in crate::custody::inspection) fn passwd_home(uid: u32) -> Result<PathBuf> {
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    // SAFETY: bounded writable buffers, native uid lookup; returned strings
    // remain valid in buffer until copied below.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &raw mut result,
        )
    };
    if rc != 0 || result.is_null() {
        bail!("native peer passwd home unavailable");
    }
    // SAFETY: successful getpwuid_r initialized pwd and its nonnull pw_dir.
    let pwd = unsafe { pwd.assume_init() };
    if pwd.pw_uid != uid || pwd.pw_dir.is_null() {
        bail!("native peer passwd identity mismatch");
    }
    // SAFETY: pw_dir is a NUL-terminated string in the retained buffer.
    let path = unsafe { CStr::from_ptr(pwd.pw_dir) }.to_str()?;
    let home = PathBuf::from(path);
    if !home.is_absolute()
        || home.components().count() < 3
        || !home
            .components()
            .skip(1)
            .all(|part| matches!(part, Component::Normal(_)))
        || path
            .split('/')
            .skip(1)
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        bail!("native home path is not canonical");
    }
    Ok(home)
}

fn user_dir(uid: u32) -> Shape {
    Shape::Directory {
        uid,
        exact_private: false,
    }
}
fn component(value: &str) -> Result<CString> {
    Ok(CString::new(value)?)
}

pub(in crate::custody::inspection) fn home_chain(home: &Path, uid: u32) -> Result<Chain> {
    let mut chain = Chain::root()?;
    let components = home.components().skip(1).collect::<Vec<_>>();
    for (index, value) in components.iter().enumerate() {
        let Component::Normal(value) = value else {
            bail!("noncanonical home");
        };
        let name = CString::new(value.as_encoded_bytes())?;
        let shape = if index + 1 == components.len() {
            user_dir(uid)
        } else {
            Shape::admin_dir()
        };
        if !chain.step(&name, shape)? {
            bail!("native home component absent");
        }
    }
    chain.revalidate()?;
    native::verify_fs(chain.last())?;
    Ok(chain)
}

fn relative_dir(home: &Path, uid: u32, rel: &str, private: bool) -> Result<Chain> {
    let mut chain = home_chain(home, uid)?;
    let home_mount = native::mount_id(chain.last())?;
    if !rel.is_empty() {
        let parts = rel.split('/').collect::<Vec<_>>();
        for (i, part) in parts.iter().enumerate() {
            let shape = if private && i + 1 == parts.len() {
                Shape::private_dir(uid)
            } else {
                user_dir(uid)
            };
            if !chain.step(&component(part)?, shape)? {
                bail!("exact held project path absent");
            }
            native::verify_fs(chain.last())?;
            if native::mount_id(chain.last())? != home_mount {
                bail!("project evidence path crosses the approved home mount");
            }
        }
    }
    chain.revalidate()?;
    Ok(chain)
}

#[derive(Debug, Eq, PartialEq)]
struct Stamp {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u64,
    len: u64,
    ctime: i64,
    ctime_ns: i64,
    mtime: i64,
    mtime_ns: i64,
}
fn stamp(file: &File) -> Result<Stamp> {
    let info = file.metadata()?;
    Ok(Stamp {
        dev: info.dev(),
        ino: info.ino(),
        mode: info.mode(),
        uid: info.uid(),
        gid: info.gid(),
        nlink: info.nlink(),
        len: info.len(),
        ctime: info.ctime(),
        ctime_ns: info.ctime_nsec(),
        mtime: info.mtime(),
        mtime_ns: info.mtime_nsec(),
    })
}

fn matches_fd(expected: &File, actual: &File) -> Result<()> {
    chain::same_inode(expected, actual)?;
    native::same_mount(expected, actual)?;
    if stamp(expected)? != stamp(actual)? {
        bail!("held descriptor metadata differs from independently named object");
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum InputKind {
    Manifest,
    ImageAsset,
}

fn require_input_shape(meta: &fs::Metadata, uid: u32, kind: InputKind) -> Result<()> {
    // Official image assets may be installed read-only (0400). The manifest
    // retains its original owner-RW contract. All other custody checks are
    // unchanged; no broad permission or special-node exception is granted.
    let required = match kind {
        InputKind::Manifest => 0o600,
        InputKind::ImageAsset => 0o400,
    };
    if !meta.is_file()
        || meta.uid() != uid
        || meta.nlink() != 1
        || meta.mode() & 0o7022 != 0
        || meta.mode() & required != required
    {
        bail!("unqualified user evidence file shape");
    }
    Ok(())
}

/// Hold a path-only descriptor before opening a regular file for reading.
/// A caller-controlled special node, FIFO or symlink must never be opened
/// by the root broker as a data source.
fn open_user_file(parent: &File, name: &CStr, uid: u32, kind: InputKind) -> Result<File> {
    let bytes = name.to_bytes();
    if bytes.is_empty()
        || bytes.len() > 255
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&b'/')
    {
        bail!("invalid relative evidence file component");
    }
    // SAFETY: held parent and single name, O_PATH obtains metadata custody
    // without opening a device node, FIFO or symlink target.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful openat returned a fresh descriptor.
    let path_only = unsafe { File::from_raw_fd(fd) };
    require_input_shape(&path_only.metadata()?, uid, kind)?;
    native::verify_fs(&path_only)?;
    native::same_mount(parent, &path_only)?;
    super::super::proc_identity()?;
    // The proc magic link is intentionally tied to our held regular inode,
    // not to a user-supplied pathname. This cannot open a replaced name.
    let file = File::open(format!("/proc/self/fd/{}", path_only.as_raw_fd()))?;
    matches_fd(&file, &path_only)?;
    require_input_shape(&file.metadata()?, uid, kind)?;
    native::acl(&file, false)?;
    Ok(file)
}

fn still_time(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        bail!("host effect evidence validation deadline");
    }
    Ok(())
}

fn stream_hash(file: &File, max: u64, deadline: Instant, digest: &mut Sha256) -> Result<u64> {
    let before = stamp(file)?;
    if before.len == 0 || before.len > max || !file.metadata()?.is_file() {
        bail!("invalid held evidence file extent");
    }
    let mut reader = file;
    let mut remaining = before.len;
    let mut buffer = [0; 64 * 1024];
    while remaining > 0 {
        still_time(deadline)?;
        let limit = usize::try_from(remaining.min(buffer.len() as u64))?;
        let count = reader.read(&mut buffer[..limit])?;
        if count == 0 {
            bail!("truncated held input");
        }
        digest.update(&buffer[..count]);
        remaining -= count as u64;
    }
    if reader.read(&mut [0; 1])? != 0 || stamp(file)? != before {
        bail!("held input content extent/metadata changed");
    }
    still_time(deadline)?;
    Ok(before.len)
}

fn asset_names(bundle: &File) -> Result<()> {
    let mut names = Vec::new();
    // /proc/self/fd is the already held native directory, not a caller path.
    for entry in fs::read_dir(format!("/proc/self/fd/{}", bundle.as_raw_fd()))? {
        names.push(entry?.file_name());
        if names.len() > 2 {
            bail!("unexpected bundle assets");
        }
    }
    names.sort();
    if names != ["rootfs.ext4", "vmlinux"].map(std::ffi::OsString::from) {
        bail!("image bundle requires exact kernel and rootfs inventory");
    }
    Ok(())
}

fn scope_birth(scope: &File) -> Result<[u8; 32]> {
    let mut out = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: held fd, empty relative path and exact bounded output.
    let code = unsafe {
        libc::statx(
            scope.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_BTIME | libc::STATX_MNT_ID,
            out.as_mut_ptr(),
        )
    };
    if code != 0 {
        bail!("native scope birth witness unavailable");
    }
    // SAFETY: statx succeeded with initialized output.
    let info = unsafe { out.assume_init() };
    if info.stx_mask & (libc::STATX_BTIME | libc::STATX_MNT_ID)
        != (libc::STATX_BTIME | libc::STATX_MNT_ID)
        || info.stx_btime.tv_sec <= 0
        || info.stx_btime.tv_nsec >= 1_000_000_000
        || info.stx_mnt_id == 0
    {
        bail!("scope birth/mount witness incomplete");
    }
    let meta = scope.metadata()?;
    let mut hash = Sha256::new();
    hash.update(b"veltile-scope-birth-v2");
    hash.update(meta.dev().to_le_bytes());
    hash.update(meta.ino().to_le_bytes());
    hash.update(info.stx_mnt_id.to_le_bytes());
    hash.update(info.stx_btime.tv_sec.to_le_bytes());
    hash.update(info.stx_btime.tv_nsec.to_le_bytes());
    Ok(hash.finalize().into())
}

#[derive(Debug)]
pub(in crate::custody::inspection) struct Manifest {
    parent: Chain,
    name: CString,
    file: File,
    stamp: Stamp,
}
impl Manifest {
    pub(in crate::custody::inspection) fn file(&self) -> &File {
        &self.file
    }
    pub(in crate::custody::inspection) fn open(
        home: &Path,
        uid: u32,
        rel: &str,
        passed: &File,
    ) -> Result<Self> {
        let (directory, name) = rel.rsplit_once('/').unwrap_or(("", rel));
        let parent = relative_dir(home, uid, directory, false)?;
        Self::open_parent(parent, name, uid, passed)
    }
    pub(in crate::custody::inspection) fn open_parent(
        parent: Chain,
        name: &str,
        uid: u32,
        passed: &File,
    ) -> Result<Self> {
        let name = component(name)?;
        let file = open_user_file(parent.last(), &name, uid, InputKind::Manifest)?;
        matches_fd(&file, passed)?;
        let stamp = stamp(&file)?;
        Ok(Self {
            parent,
            name,
            file,
            stamp,
        })
    }
    pub(in crate::custody::inspection) fn verify(&self, uid: u32, passed: &File) -> Result<()> {
        self.parent.revalidate()?;
        let current = open_user_file(self.parent.last(), &self.name, uid, InputKind::Manifest)?;
        matches_fd(&self.file, &current)?;
        matches_fd(&self.file, passed)?;
        if stamp(&current)? != self.stamp {
            bail!("manifest changed");
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Asset {
    name: &'static CStr,
    file: File,
    stamp: Stamp,
}

fn bundle_assets(
    bundle: &File,
    uid: u32,
    deadline: Instant,
) -> Result<(Vec<Asset>, [u8; 32], u64)> {
    asset_names(bundle)?;
    let mut digest = Sha256::new();
    digest.update(b"vmicro-image-v1");
    let mut assets = Vec::new();
    let mut total = 0_u64;
    for (name, max) in [
        (c"vmlinux", 128_u64 * 1024 * 1024),
        (c"rootfs.ext4", 4_u64 * 1024 * 1024 * 1024),
    ] {
        let file = open_user_file(bundle, name, uid, InputKind::ImageAsset)?;
        native::same_mount(bundle, &file)?;
        let before = stamp(&file)?;
        digest.update(before.len.to_le_bytes());
        let size = stream_hash(&file, max, deadline, &mut digest)?;
        total = total.checked_add(size).context("bundle size overflow")?;
        assets.push(Asset {
            name,
            file,
            stamp: before,
        });
    }
    asset_names(bundle)?;
    Ok((assets, digest.finalize().into(), total))
}

/// Keeps independent named custody and all three received descriptors until
/// the final HOLD response. No writable file or provider endpoint is opened.
#[derive(Debug)]
pub(super) struct HeldTarget {
    pub target: Target,
    descriptors: Vec<File>,
    scope: Chain,
    image: Chain,
    manifest: Manifest,
    assets: Vec<Asset>,
}
pub(super) struct DeriveTarget<'a> {
    pub uid: u32,
    pub proposal: &'a Proposal,
    pub spawn: &'a str,
    pub descriptors: Vec<File>,
    pub policy: &'a Policy,
    pub deadline: Instant,
}

impl HeldTarget {
    pub(super) fn derive(request: DeriveTarget<'_>) -> Result<Self> {
        let DeriveTarget {
            uid,
            proposal,
            spawn,
            descriptors,
            policy,
            deadline,
        } = request;
        if descriptors.len() != 3 {
            bail!("exact held scope/manifest/image descriptor tuple required");
        }
        proposal.validate()?;
        let home = passwd_home(uid)?;
        let manifest_path = home.join(&proposal.manifest_rel);
        let expected_owner = format!(
            "p{}",
            wire::hash(manifest_path.as_os_str().as_encoded_bytes())
        );
        if proposal.owner != expected_owner {
            bail!("owner is not canonical manifest path digest");
        }
        let scope_path = home.join(&proposal.scope_rel);
        let image_path = home.join(&proposal.image_rel);
        let spec_sha256 = wire::exact_spawn(spawn, proposal, &scope_path, &image_path)?;
        let scope = relative_dir(&home, uid, &proposal.scope_rel, true)?;
        let image = relative_dir(&home, uid, &proposal.image_rel, false)?;
        matches_fd(scope.last(), &descriptors[0])?;
        matches_fd(image.last(), &descriptors[2])?;
        native::verify_fs(scope.last())?;
        let manifest = Manifest::open(&home, uid, &proposal.manifest_rel, &descriptors[1])?;
        let mut digest = Sha256::new();
        stream_hash(&manifest.file, 1024 * 1024, deadline, &mut digest)?;
        let manifest_sha256: [u8; 32] = digest.finalize().into();
        let (assets, image_sha256, image_size) = bundle_assets(image.last(), uid, deadline)?;
        if manifest_sha256 != wire::decode_hex(&proposal.manifest_sha256)?
            || image_sha256 != wire::decode_hex(&proposal.image_sha256)?
        {
            bail!("held manifest or image byte digest differs from proposal");
        }
        // The pinned fresh Firecracker contract uses a 2 GiB workspace.
        // This is only a bounded logical estimate, never physical headroom.
        let disk_bytes = (2_u64 << 30)
            .checked_add(image_size.checked_mul(2).context("image size overflow")?)
            .and_then(|n| n.checked_add(64 << 20))
            .context("logical estimate overflow")?;
        let meta = scope.last().metadata()?;
        let binding = Binding {
            key: LeaseKey {
                uid,
                owner: proposal.owner.clone(),
                machine: proposal.machine.clone(),
                generation: proposal.generation.clone(),
            },
            scope: Scope {
                installation: policy.installation,
                uid,
                coordinator_sha256: policy.coordinator_sha256,
                engine_sha256: policy.engine_sha256,
                provider: policy.provider,
                canonical_state_path_sha256: Sha256::digest(
                    scope_path.as_os_str().as_encoded_bytes(),
                )
                .into(),
                state_device: meta.dev(),
                state_inode: meta.ino(),
                state_mount_id: native::mount_id(scope.last())?,
                state_birth_identity: scope_birth(scope.last())?,
            },
            disk_id: proposal.attempt.clone(),
            manifest_sha256,
            image_sha256,
            compute: Budget {
                vcpu: proposal.cpu,
                memory_mib: proposal.memory_mib,
                disk_bytes,
            },
        };
        let result = Self {
            target: Target {
                binding,
                attempt: proposal.attempt.clone(),
                spec_sha256: Some(spec_sha256),
            },
            descriptors,
            scope,
            image,
            manifest,
            assets,
        };
        result.revalidate()?;
        still_time(deadline)?;
        Ok(result)
    }

    pub(super) fn revalidate(&self) -> Result<()> {
        let uid = self.target.binding.key.uid;
        self.scope.revalidate()?;
        self.image.revalidate()?;
        matches_fd(self.scope.last(), &self.descriptors[0])?;
        matches_fd(self.image.last(), &self.descriptors[2])?;
        if scope_birth(self.scope.last())? != self.target.binding.scope.state_birth_identity {
            bail!("scope birth changed");
        }
        self.manifest.verify(uid, &self.descriptors[1])?;
        for asset in &self.assets {
            let file = open_user_file(self.image.last(), asset.name, uid, InputKind::ImageAsset)?;
            matches_fd(&asset.file, &file)?;
            if stamp(&file)? != asset.stamp {
                bail!("held asset changed");
            }
        }
        asset_names(self.image.last())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{
        DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _, symlink,
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn special_nodes_and_symlinks_are_not_opened_as_data() {
        let path = std::env::temp_dir().join(format!(
            "veltile-host-effect-target-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let parent = File::open(&path).unwrap();
        let uid = parent.metadata().unwrap().uid();
        symlink("/dev/null", path.join("alias")).unwrap();
        assert!(open_user_file(&parent, c"alias", uid, InputKind::ImageAsset).is_err());
        let fifo = CString::new(path.join("pipe").as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: fresh private fixture name, no real data or other process.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(open_user_file(&parent, c"pipe", uid, InputKind::ImageAsset).is_err());
        assert!(open_user_file(&parent, c"../bad", uid, InputKind::ImageAsset).is_err());
        assert!(open_user_file(&parent, c".", uid, InputKind::ImageAsset).is_err());
        fs::remove_file(path.join("alias")).unwrap();
        fs::remove_file(path.join("pipe")).unwrap();
        fs::remove_dir(&path).unwrap();
    }

    #[test]
    fn actual_mode_0400_image_asset_is_readable_but_not_a_manifest() {
        let path = std::env::temp_dir().join(format!(
            "veltile-host-effect-image-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let parent = File::open(&path).unwrap();
        let uid = parent.metadata().unwrap().uid();
        drop(
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path.join("vmlinux"))
                .unwrap(),
        );
        fs::write(path.join("vmlinux"), b"fixture-only image asset").unwrap();
        fs::set_permissions(path.join("vmlinux"), fs::Permissions::from_mode(0o400)).unwrap();
        let held = File::open(path.join("vmlinux")).unwrap();
        let meta = held.metadata().unwrap();
        assert_eq!(meta.mode() & 0o777, 0o400);
        require_input_shape(&meta, uid, InputKind::ImageAsset).unwrap();
        assert!(require_input_shape(&meta, uid, InputKind::Manifest).is_err());
        // Only native ext-family is admitted by production. Other hosted
        // filesystems still execute the actual mode/inode regression above.
        if native::verify_fs(&parent).is_ok() {
            let mut image =
                open_user_file(&parent, c"vmlinux", uid, InputKind::ImageAsset).unwrap();
            let mut bytes = Vec::new();
            image.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, b"fixture-only image asset");
        } else {
            assert!(open_user_file(&parent, c"vmlinux", uid, InputKind::ImageAsset).is_err());
            println!("P2_IMAGE_EXT_MOUNT=NOT_RUN: actual fixture filesystem is not ext-family");
        }
        fs::set_permissions(path.join("vmlinux"), fs::Permissions::from_mode(0o420)).unwrap();
        assert!(
            require_input_shape(&held.metadata().unwrap(), uid, InputKind::ImageAsset).is_err()
        );
        fs::set_permissions(path.join("vmlinux"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(path.join("vmlinux")).unwrap();
        fs::remove_dir(&path).unwrap();
    }

    #[test]
    fn different_inode_may_not_replace_same_mode_descriptor() {
        let path = std::env::temp_dir().join(format!(
            "veltile-host-effect-fd-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        for name in ["exact", "replacement"] {
            drop(
                fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(path.join(name))
                    .unwrap(),
            );
            fs::write(path.join(name), b"same bytes").unwrap();
        }
        let exact = File::open(path.join("exact")).unwrap();
        let replacement = File::open(path.join("replacement")).unwrap();
        matches_fd(&exact, &exact).unwrap();
        assert!(matches_fd(&exact, &replacement).is_err());
        fs::remove_file(path.join("exact")).unwrap();
        fs::remove_file(path.join("replacement")).unwrap();
        fs::remove_dir(&path).unwrap();
    }
}
