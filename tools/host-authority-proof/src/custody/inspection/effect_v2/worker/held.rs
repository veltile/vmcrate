//! Held root-owned inputs under independently named fixed worker directories.
use super::wire::{Envelope, FILES, FileSeal};
use crate::custody::{
    chain::{self, Chain, Shape},
    native,
};
use anyhow::{Context as _, Result, bail};
use sha2::{Digest as _, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::File,
    os::{fd::AsRawFd as _, unix::fs::MetadataExt as _},
    time::Instant,
};

fn observe(file: &File) -> Result<FileSeal> {
    let meta = file.metadata()?;
    let mut raw = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: descriptor retained, empty relative path and exact output.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_BTIME | libc::STATX_MNT_ID,
            raw.as_mut_ptr(),
        )
    } != 0
    {
        bail!("worker descriptor birth or mount unavailable");
    }
    // SAFETY: successful statx initialized the output.
    let stat = unsafe { raw.assume_init() };
    if stat.stx_mask & (libc::STATX_BTIME | libc::STATX_MNT_ID)
        != (libc::STATX_BTIME | libc::STATX_MNT_ID)
        || stat.stx_mnt_id == 0
        || stat.stx_btime.tv_sec <= 0
    {
        bail!("incomplete worker descriptor incarnation");
    }
    Ok(FileSeal {
        device: meta.dev(),
        inode: meta.ino(),
        mount: stat.stx_mnt_id,
        birth_seconds: stat.stx_btime.tv_sec,
        birth_nanos: stat.stx_btime.tv_nsec,
    })
}

fn same(expected: &File, actual: &File, seal: FileSeal) -> Result<()> {
    chain::same_inode(expected, actual)?;
    native::same_mount(expected, actual)?;
    if observe(expected)? != seal || observe(actual)? != seal {
        bail!("worker held inode changed");
    }
    Ok(())
}

fn stamp(file: &File) -> Result<(u64, i64, i64, i64, i64)> {
    let m = file.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != 0 || m.mode() & 0o7777 != 0o600 {
        bail!("private worker asset not exact root-owned regular file");
    }
    Ok((
        m.len(),
        m.ctime(),
        m.ctime_nsec(),
        m.mtime(),
        m.mtime_nsec(),
    ))
}

fn feed(file: &File, max: u64, digest: &mut Sha256, deadline: Instant) -> Result<()> {
    let before = stamp(file)?;
    if before.0 == 0 || before.0 > max {
        bail!("worker file extent refused");
    }
    use std::os::unix::fs::FileExt as _;
    // pread avoids accepting or moving a sender-controlled shared fd cursor.
    let mut n = 0_u64;
    let mut buf = [0_u8; 16 * 1024];
    while n < before.0 {
        if Instant::now() >= deadline {
            bail!("worker input hash deadline");
        }
        let want = usize::try_from((before.0 - n).min(buf.len() as u64))?;
        let size = file.read_at(&mut buf[..want], n)?;
        if size == 0 || size > want {
            bail!("worker file was truncated");
        }
        digest.update(&buf[..size]);
        n += u64::try_from(size)?;
    }
    if stamp(file)? != before || Instant::now() >= deadline {
        bail!("worker file changed");
    }
    Ok(())
}

fn file_digest(file: &File, max: u64, deadline: Instant) -> Result<[u8; 32]> {
    let mut digest = Sha256::new();
    feed(file, max, &mut digest, deadline)?;
    Ok(digest.finalize().into())
}

fn fixed_root() -> Result<Chain> {
    let mut chain = Chain::root()?;
    for part in [c"var", c"lib"] {
        if !chain.step(part, Shape::admin_dir())? {
            bail!("worker fixed parent missing");
        }
    }
    if !chain.step(c"veltile", Shape::private_dir(0))? {
        bail!("worker root missing");
    }
    chain.revalidate()?;
    native::verify_fs(chain.last())?;
    Ok(chain)
}

fn scope(key: &str) -> Result<Chain> {
    let mut root = fixed_root()?;
    if !root.step(c"scopes", Shape::private_dir(0))?
        || !root.step(&CString::new(key)?, Shape::private_dir(0))?
    {
        bail!("independently named scope missing");
    }
    root.revalidate()?;
    native::verify_fs(root.last())?;
    Ok(root)
}

fn store() -> Result<Chain> {
    let mut root = fixed_root()?;
    if !root.step(c"host-v3", Shape::private_dir(0))? {
        bail!("worker v3 store missing");
    }
    root.revalidate()?;
    native::verify_fs(root.last())?;
    Ok(root)
}

const ASSETS: [&CStr; 3] = [c"manifest", c"vmlinux", c"rootfs.ext4"];
const LEDGER: [&CStr; 2] = [c"journal", c"ledger-tip"];

fn compare_child(parent: &File, name: &CStr, held: &File, seal: FileSeal) -> Result<()> {
    let expected = chain::open(parent, name, Shape::private_file(0))?
        .context("worker exact named asset disappeared")?;
    native::same_mount(parent, &expected)?;
    same(&expected, held, seal)
}

/// Exact tuple: root scope directory, manifest, kernel, rootfs, v3 store
/// directory, journal and anchor. All arrived as ordinary RO CLOEXEC.
#[derive(Debug)]
pub(super) struct Held {
    files: [File; FILES],
    scope: Chain,
    store: Chain,
}

impl Held {
    pub(super) fn open(envelope: &Envelope, fds: Vec<File>) -> Result<Self> {
        let files: [File; FILES] = fds
            .try_into()
            .map_err(|_| anyhow::anyhow!("wrong worker fd count"))?;
        let scope = scope(&envelope.target.scope_key)?;
        let store = store()?;
        let held = Self {
            files,
            scope,
            store,
        };
        held.revalidate(envelope)?;
        Ok(held)
    }

    pub(super) fn revalidate(&self, envelope: &Envelope) -> Result<()> {
        self.scope.revalidate()?;
        self.store.revalidate()?;
        same(self.scope.last(), &self.files[0], envelope.seals[0])?;
        same(self.store.last(), &self.files[4], envelope.seals[4])?;
        for (i, leaf) in ASSETS.iter().enumerate() {
            compare_child(
                self.scope.last(),
                leaf,
                &self.files[i + 1],
                envelope.seals[i + 1],
            )?;
        }
        for (i, leaf) in LEDGER.iter().enumerate() {
            compare_child(
                self.store.last(),
                leaf,
                &self.files[i + 5],
                envelope.seals[i + 5],
            )?;
        }
        Ok(())
    }

    pub(super) fn verify_bytes(&self, envelope: &Envelope, deadline: Instant) -> Result<()> {
        self.revalidate(envelope)?;
        let before: Vec<_> = [1, 2, 3, 5, 6]
            .iter()
            .map(|i| stamp(&self.files[*i]))
            .collect::<Result<_>>()?;
        if file_digest(&self.files[1], 1024 * 1024, deadline)? != envelope.manifest_sha256
            || file_digest(&self.files[5], 64 * 1024 * 1024, deadline)? != envelope.journal_sha256
            || file_digest(&self.files[6], 64 * 1024, deadline)? != envelope.anchor_sha256
        {
            bail!("worker held metadata digest differs");
        }
        let mut image = Sha256::new();
        image.update(b"vmicro-image-v1");
        for (i, max) in [(2, 128 * 1024 * 1024), (3, 4_u64 * 1024 * 1024 * 1024)] {
            image.update(stamp(&self.files[i])?.0.to_le_bytes());
            feed(&self.files[i], max, &mut image, deadline)?;
        }
        if <[u8; 32]>::from(image.finalize()) != envelope.target.image_sha256 {
            bail!("worker image bundle differs");
        }
        let after: Vec<_> = [1, 2, 3, 5, 6]
            .iter()
            .map(|i| stamp(&self.files[*i]))
            .collect::<Result<_>>()?;
        if before != after {
            bail!("worker input changed after hashing");
        }
        self.revalidate(envelope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn non_file_or_partial_tuple_cannot_mint_named_root_asset() -> Result<()> {
        let file = File::open("/dev/null")?;
        assert!(stamp(&file).is_err());
        assert!(Held::open(&super::super::wire::fixture(), vec![file]).is_err());
        Ok(())
    }
    #[test]
    fn same_bytes_replacement_is_not_the_held_named_inode() -> Result<()> {
        use std::fs::{self, OpenOptions};
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let dir = std::env::temp_dir().join(format!(
            "veltile-worker-fd-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::DirBuilder::new().create(&dir)?;
        for name in ["exact", "replacement"] {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join(name))?
                .write_all(b"same bytes")?;
        }
        let one = File::open(dir.join("exact"))?;
        let other = File::open(dir.join("replacement"))?;
        let seal = FileSeal {
            device: 1,
            inode: 1,
            mount: 1,
            birth_seconds: 1,
            birth_nanos: 0,
        };
        // Failure must occur independently of whether the fixture mount
        // supports statx birth (the held inode comparison is first).
        assert!(same(&one, &other, seal).is_err());
        fs::remove_file(dir.join("exact"))?;
        fs::remove_file(dir.join("replacement"))?;
        fs::remove_dir(dir)?;
        Ok(())
    }
}
