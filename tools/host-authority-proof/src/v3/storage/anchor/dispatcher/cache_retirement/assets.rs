//! Exact descriptor-held single-catalog cache inventory and streamed digests.
use super::super::{
    custody::{HeldRootScope, Seal, open_child},
    hex,
};
use crate::{Decision, Refusal, custody::require_no_acl, ledger::Digest, v3::schema::Target};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::File,
    os::{
        fd::AsRawFd as _,
        unix::fs::{FileExt as _, MetadataExt as _},
    },
};
const CHUNK: usize = 128 * 1024;
pub(super) const NAMES: [&CStr; 2] = [c"vmlinux", c"rootfs.ext4"];
fn refuse() -> Refusal {
    Refusal::Identity
}
fn cstr(name: &str) -> Decision<CString> {
    CString::new(name).map_err(|_| refuse())
}
fn uid_mode(file: &File, mode: u32, directory: bool, links: u64) -> Decision<()> {
    let m = file.metadata()?;
    let shape = if directory {
        m.is_dir()
    } else {
        m.is_file() && m.nlink() == links
    };
    if m.uid() != 0 || m.mode() & 0o7777 != mode || !shape {
        return Err(refuse());
    }
    require_no_acl(file, directory).map_err(|_| refuse())
}
pub(super) fn inventory(dir: &File, expected: &[&str]) -> Decision<()> {
    let path = format!("/proc/self/fd/{}", dir.as_raw_fd());
    let seal = Seal::observe(dir)?;
    if Seal::observe(&File::open(&path)?)? != seal {
        return Err(refuse());
    }
    let mut names = BTreeSet::new();
    for entry in std::fs::read_dir(path)?.take(expected.len() + 1) {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| refuse())?;
        if !names.insert(name) {
            return Err(refuse());
        }
    }
    if names != expected.iter().map(|s| (*s).to_owned()).collect() || Seal::observe(dir)? != seal {
        return Err(refuse());
    }
    Ok(())
}
pub(super) fn absent(parent: &File, name: &CStr) -> Decision<()> {
    let mut raw = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: retained parent, exact single leaf, no-follow metadata query.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            raw.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        return Err(refuse());
    }
    if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
        return Err(Refusal::Uncertain);
    }
    Ok(())
}
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct AssetSeal {
    pub(in super::super) seal: Seal,
    pub(in super::super) bytes: u64,
    pub(in super::super) sha256: Digest,
    mtime: (i64, i64),
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp {
    changed: (i64, i64),
    modified: (i64, i64),
}
struct Asset {
    file: File,
    witness: AssetSeal,
    stamp: Stamp,
    links: u64,
}
struct AssetExpected {
    bytes: u64,
    digest: Digest,
    links: u64,
}
impl Asset {
    fn open(
        parent: &File,
        name: &CStr,
        expected: AssetExpected,
        bundle: &mut Sha256,
    ) -> Decision<Self> {
        let file = open_child(parent, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
        uid_mode(&file, 0o644, false, expected.links)?;
        let seal = Seal::observe(&file)?;
        let (digest, stamp) = stream(&file, expected.bytes, bundle)?;
        if digest != expected.digest || Seal::observe(&file)? != seal {
            return Err(refuse());
        }
        let asset = Self {
            file,
            witness: AssetSeal {
                seal,
                bytes: expected.bytes,
                sha256: digest,
                mtime: stamp.modified,
            },
            stamp,
            links: expected.links,
        };
        asset.require(parent, name)?;
        Ok(asset)
    }
    fn require(&self, parent: &File, name: &CStr) -> Decision<()> {
        uid_mode(&self.file, 0o644, false, self.links)?;
        let named = open_child(parent, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
        uid_mode(&named, 0o644, false, self.links)?;
        if Seal::observe(&self.file)? != self.witness.seal
            || Seal::observe(&named)? != self.witness.seal
            || named.metadata()?.len() != self.witness.bytes
            || stamp(&self.file)? != self.stamp
            || stamp(&named)? != self.stamp
        {
            return Err(refuse());
        }
        Ok(())
    }
    fn remove(&self, parent: &File, name: &CStr) -> Decision<()> {
        self.require(parent, name)?;
        // SAFETY: only exact immutable asset name beneath the scoped staged root;
        // the original descriptor remains held and caller owns the root journal lock.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(Refusal::Uncertain);
        }
        parent.sync_all()?;
        self.require_unlinked()?;
        absent(parent, name)
    }
    fn require_unlinked(&self) -> Decision<()> {
        let m = self.file.metadata()?;
        if m.nlink() != 0
            || Seal::observe(&self.file)? != self.witness.seal
            || m.len() != self.witness.bytes
        {
            return Err(Refusal::Uncertain);
        }
        Ok(())
    }
}
fn stamp(file: &File) -> Decision<Stamp> {
    let m = file.metadata()?;
    Ok(Stamp {
        changed: (m.ctime(), m.ctime_nsec()),
        modified: (m.mtime(), m.mtime_nsec()),
    })
}
fn stream(file: &File, bytes: u64, bundle: &mut Sha256) -> Decision<(Digest, Stamp)> {
    let before = file.metadata()?;
    if bytes == 0 || before.len() != bytes {
        return Err(refuse());
    }
    let mut hash = Sha256::new();
    bundle.update(bytes.to_le_bytes());
    let mut offset = 0_u64;
    let mut buffer = vec![0; CHUNK];
    while offset < bytes {
        let count =
            usize::try_from((bytes - offset).min(CHUNK as u64)).map_err(|_| Refusal::Capacity)?;
        file.read_exact_at(&mut buffer[..count], offset)?;
        hash.update(&buffer[..count]);
        bundle.update(&buffer[..count]);
        offset = offset.checked_add(count as u64).ok_or(Refusal::Capacity)?;
    }
    let after = file.metadata()?;
    if before.len() != after.len()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
    {
        return Err(refuse());
    }
    Ok((
        hash.finalize().into(),
        Stamp {
            changed: (after.ctime(), after.ctime_nsec()),
            modified: (after.mtime(), after.mtime_nsec()),
        },
    ))
}
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct CacheSeal {
    pub(super) images: Seal,
    pub(super) objects: Seal,
    pub(super) object: Seal,
    pub(in super::super) assets: [AssetSeal; 2],
}
pub(super) struct Cache {
    images: File,
    objects: File,
    object: File,
    digest_name: String,
    stage_name: String,
    assets: [Asset; 2],
    seal: CacheSeal,
}
fn open_dir(parent: &File, leaf: &CStr) -> Decision<File> {
    let f = open_child(parent, leaf, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    uid_mode(&f, 0o700, true, 0)?;
    Ok(f)
}
fn recheck_dir(parent: &File, leaf: &CStr, held: &File, expected: Seal) -> Decision<()> {
    let now = open_dir(parent, leaf)?;
    uid_mode(held, 0o700, true, 0)?;
    if Seal::observe(held)? != expected || Seal::observe(&now)? != expected {
        return Err(refuse());
    }
    Ok(())
}
impl Cache {
    pub(super) fn open(
        scope: &HeldRootScope,
        target: &Target,
        dispatch_id: Digest,
        inputs: [Digest; 2],
        links: u64,
    ) -> Decision<Self> {
        scope.require()?;
        if dispatch_id == [0; 32] || inputs.contains(&[0; 32]) {
            return Err(refuse());
        }
        let digest_name = hex(target.binding.image_sha256);
        let stage_name = format!("cache-retiring-{}", hex(dispatch_id));
        let images = open_dir(&scope.engine.file, c"images")?;
        let objects = open_dir(&images, c"objects")?;
        inventory(&images, &["objects"])?;
        inventory(&objects, &[&digest_name])?;
        let object = open_dir(&objects, &cstr(&digest_name)?)?;
        inventory(&object, &["vmlinux", "rootfs.ext4"])?;
        let mut bundle = Sha256::new();
        bundle.update(b"vmicro-image-v1");
        let assets = [
            Asset::open(
                &object,
                NAMES[0],
                AssetExpected {
                    bytes: target.kernel_bytes,
                    digest: inputs[0],
                    links,
                },
                &mut bundle,
            )?,
            Asset::open(
                &object,
                NAMES[1],
                AssetExpected {
                    bytes: target.rootfs_bytes,
                    digest: inputs[1],
                    links,
                },
                &mut bundle,
            )?,
        ];
        if <[u8; 32]>::from(bundle.finalize()) != target.binding.image_sha256 {
            return Err(refuse());
        }
        let seal = CacheSeal {
            images: Seal::observe(&images)?,
            objects: Seal::observe(&objects)?,
            object: Seal::observe(&object)?,
            assets: [assets[0].witness.clone(), assets[1].witness.clone()],
        };
        let root = scope.engine.seal;
        let all = [
            seal.images,
            seal.objects,
            seal.object,
            seal.assets[0].seal,
            seal.assets[1].seal,
        ];
        if all
            .iter()
            .any(|s| s.device != root.device || s.mount != root.mount || s.inode == root.inode)
            || all
                .iter()
                .enumerate()
                .any(|(i, s)| all[..i].iter().any(|old| old.inode == s.inode))
        {
            return Err(refuse());
        }
        let cache = Self {
            images,
            objects,
            object,
            digest_name,
            stage_name,
            assets,
            seal,
        };
        cache.require_initial(scope)?;
        Ok(cache)
    }
    pub(super) const fn seal(&self) -> &CacheSeal {
        &self.seal
    }
    fn require_parents(&self, scope: &HeldRootScope) -> Decision<()> {
        scope.require()?;
        recheck_dir(
            &scope.engine.file,
            c"images",
            &self.images,
            self.seal.images,
        )?;
        recheck_dir(&self.images, c"objects", &self.objects, self.seal.objects)?;
        inventory(&self.images, &["objects"])
    }
    /// Ready observes exact original hardlinks, not two unrelated equal files.
    pub(super) fn require_jail_links(&self, scope: &HeldRootScope, attempt: &str) -> Decision<()> {
        use super::super::hash;
        let short = hex(hash(attempt.as_bytes()));
        let id = &short[..16];
        let exec = open_child(
            &scope.engine.file,
            c"firecracker",
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
        )?;
        let jail = open_child(&exec, &cstr(id)?, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let root = open_child(&jail, c"root", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        for (asset, name) in self.assets.iter().zip(NAMES) {
            if asset.links != 2 {
                return Err(refuse());
            }
            asset.require(&root, name)?;
        }
        self.require_initial(scope)
    }
    pub(super) fn require_initial(&self, scope: &HeldRootScope) -> Decision<()> {
        self.require_parents(scope)?;
        inventory(&self.objects, &[&self.digest_name])?;
        recheck_dir(
            &self.objects,
            &cstr(&self.digest_name)?,
            &self.object,
            self.seal.object,
        )?;
        inventory(&self.object, &["vmlinux", "rootfs.ext4"])?;
        for (asset, name) in self.assets.iter().zip(NAMES) {
            asset.require(&self.object, name)?;
        }
        absent(&self.objects, &cstr(&self.stage_name)?)
    }
    fn require_stage(&self, scope: &HeldRootScope, remaining: &[&str]) -> Decision<()> {
        self.require_parents(scope)?;
        absent(&self.objects, &cstr(&self.digest_name)?)?;
        inventory(&self.objects, &[&self.stage_name])?;
        recheck_dir(
            &self.objects,
            &cstr(&self.stage_name)?,
            &self.object,
            self.seal.object,
        )?;
        inventory(&self.object, remaining)
    }
    pub(super) fn move_to_stage(&self, scope: &HeldRootScope) -> Decision<()> {
        self.require_initial(scope)?;
        let old = cstr(&self.digest_name)?;
        let stage = cstr(&self.stage_name)?;
        // SAFETY: both fixed exact leaves under the same verified root-owned objects directory;
        // NOREPLACE prevents adoption or overwrite of any preexisting staged object.
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                self.objects.as_raw_fd(),
                old.as_ptr(),
                self.objects.as_raw_fd(),
                stage.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(Refusal::Uncertain);
        }
        self.objects.sync_all()?;
        self.require_stage(scope, &["vmlinux", "rootfs.ext4"])
    }
    pub(super) fn remove_kernel(&self, scope: &HeldRootScope) -> Decision<()> {
        self.require_stage(scope, &["vmlinux", "rootfs.ext4"])?;
        self.assets[0].remove(&self.object, NAMES[0])?;
        self.require_stage(scope, &["rootfs.ext4"])
    }
    pub(super) fn remove_rootfs(&self, scope: &HeldRootScope) -> Decision<()> {
        self.require_stage(scope, &["rootfs.ext4"])?;
        self.assets[1].remove(&self.object, NAMES[1])?;
        self.require_stage(scope, &[])
    }
    pub(super) fn remove_stage(&self, scope: &HeldRootScope) -> Decision<()> {
        self.require_stage(scope, &[])?;
        let stage = cstr(&self.stage_name)?;
        // SAFETY: exact independently verified empty scoped staged directory and parent; no recursion.
        if unsafe { libc::unlinkat(self.objects.as_raw_fd(), stage.as_ptr(), libc::AT_REMOVEDIR) }
            != 0
        {
            return Err(Refusal::Uncertain);
        }
        self.objects.sync_all()?;
        self.require_absent(scope)
    }
    pub(super) fn require_absent(&self, scope: &HeldRootScope) -> Decision<()> {
        self.require_parents(scope)?;
        inventory(&self.objects, &[])?;
        absent(&self.objects, &cstr(&self.digest_name)?)?;
        absent(&self.objects, &cstr(&self.stage_name)?)?;
        if self.object.metadata()?.nlink() != 0 || Seal::observe(&self.object)? != self.seal.object
        {
            return Err(Refusal::Uncertain);
        }
        for asset in &self.assets {
            asset.require_unlinked()?;
        }
        scope.require()
    }
}

/// Retain only parent directories. Unlinked handles are dropped before any
/// completed cache receipt, so this broker does not hold charged data alive.
pub(super) struct RetiredCache {
    images: File,
    objects: File,
    digest_name: String,
    stage_name: String,
    seal: CacheSeal,
}
impl Cache {
    pub(super) fn finish(self, scope: &HeldRootScope) -> Decision<RetiredCache> {
        self.require_absent(scope)?;
        let Self {
            images,
            objects,
            object,
            digest_name,
            stage_name,
            assets,
            seal,
        } = self;
        drop(assets);
        drop(object);
        let retired = RetiredCache {
            images,
            objects,
            digest_name,
            stage_name,
            seal,
        };
        retired.require(scope)?;
        Ok(retired)
    }
}
impl RetiredCache {
    pub(super) fn require(&self, scope: &HeldRootScope) -> Decision<()> {
        scope.require()?;
        recheck_dir(
            &scope.engine.file,
            c"images",
            &self.images,
            self.seal.images,
        )?;
        recheck_dir(&self.images, c"objects", &self.objects, self.seal.objects)?;
        inventory(&self.images, &["objects"])?;
        inventory(&self.objects, &[])?;
        absent(&self.objects, &cstr(&self.digest_name)?)?;
        absent(&self.objects, &cstr(&self.stage_name)?)?;
        scope.require()
    }
}

pub(super) fn require_origin(
    scope: &HeldRootScope,
    target: &Target,
    origin: &CacheSeal,
) -> Decision<()> {
    scope.require()?;
    let name = hex(target.binding.image_sha256);
    let images = open_dir(&scope.engine.file, c"images")?;
    let objects = open_dir(&images, c"objects")?;
    let object = open_dir(&objects, &cstr(&name)?)?;
    if Seal::observe(&images)? != origin.images
        || Seal::observe(&objects)? != origin.objects
        || Seal::observe(&object)? != origin.object
    {
        return Err(refuse());
    }
    inventory(&images, &["objects"])?;
    inventory(&objects, &[&name])?;
    inventory(&object, &["vmlinux", "rootfs.ext4"])?;
    use super::super::hash;
    let short = hex(hash(target.attempt.as_bytes()));
    let jail = open_child(
        &scope.engine.file,
        c"firecracker",
        libc::O_RDONLY | libc::O_DIRECTORY,
        0,
    )?;
    let jail = open_child(
        &jail,
        &cstr(&short[..16])?,
        libc::O_RDONLY | libc::O_DIRECTORY,
        0,
    )?;
    let jail = open_child(&jail, c"root", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    for (name, asset) in NAMES.into_iter().zip(&origin.assets) {
        for parent in [&object, &jail] {
            let file = open_child(parent, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
            uid_mode(&file, 0o644, false, 2)?;
            if Seal::observe(&file)? != asset.seal
                || file.metadata()?.len() != asset.bytes
                || stamp(&file)?.modified != asset.mtime
            {
                return Err(refuse());
            }
        }
    }
    scope.require()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "veltile-cache-fixture-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn cache_inventory_rejects_foreign_staging_and_symlink() {
        let f = Fixture::new();
        let dir = File::open(&f.0).unwrap();
        assert!(inventory(&dir, &[]).is_ok());
        std::fs::write(f.0.join("vmlinux"), b"kernel").unwrap();
        std::fs::write(f.0.join("rootfs.ext4"), b"rootfs").unwrap();
        assert!(inventory(&dir, &["vmlinux", "rootfs.ext4"]).is_ok());
        std::os::unix::fs::symlink("missing", f.0.join("staging-foreign")).unwrap();
        assert!(inventory(&dir, &["vmlinux", "rootfs.ext4"]).is_err());
        assert!(absent(&dir, c"staging-foreign").is_err());
        assert!(absent(&dir, c"missing").is_ok());
    }
    #[test]
    fn cache_stream_binds_ordered_exact_lengths_and_individual_digests() {
        let f = Fixture::new();
        let mut kernel = File::create(f.0.join("vmlinux")).unwrap();
        kernel.write_all(b"kernel").unwrap();
        drop(kernel);
        let mut rootfs = File::create(f.0.join("rootfs.ext4")).unwrap();
        rootfs.write_all(b"rootfs").unwrap();
        drop(rootfs);
        let kernel = File::open(f.0.join("vmlinux")).unwrap();
        let rootfs = File::open(f.0.join("rootfs.ext4")).unwrap();
        let mut bundle = Sha256::new();
        bundle.update(b"vmicro-image-v1");
        assert_eq!(
            stream(&kernel, 6, &mut bundle).unwrap().0,
            <Digest>::from(Sha256::digest(b"kernel"))
        );
        assert_eq!(
            stream(&rootfs, 6, &mut bundle).unwrap().0,
            <Digest>::from(Sha256::digest(b"rootfs"))
        );
        let mut expected = Sha256::new();
        expected.update(b"vmicro-image-v1");
        expected.update(6_u64.to_le_bytes());
        expected.update(b"kernel");
        expected.update(6_u64.to_le_bytes());
        expected.update(b"rootfs");
        assert_eq!(bundle.finalize(), expected.finalize());
        assert!(stream(&kernel, 5, &mut Sha256::new()).is_err());
        assert!(stream(&rootfs, 7, &mut Sha256::new()).is_err());
    }
}
