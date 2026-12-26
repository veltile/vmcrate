//! Native named root custody for a separately enrolled v3 store. Source is
//! quarantined with the v3 dispatcher until actual root qualification. No
//! initialization, repair, pathname adoption, provider or mutation occurs.
use super::{
    chain::{self, Chain, Shape},
    native,
};
mod provision;
use anyhow::{Context as _, Result, bail};
pub(crate) use provision::{PendingProvision, ProvisionCustody};
use std::{
    ffi::CStr,
    fs::File,
    io,
    os::fd::{AsRawFd as _, FromRawFd as _},
    os::unix::fs::{FileExt as _, MetadataExt as _},
};

const POLICY: &CStr = c"host-v3.json";
const CATALOG: &CStr = c"host-v3-catalog.json";
const STORE: &CStr = c"host-v3";
const LOCK: &CStr = c"enrollment.lock";
const JOURNAL: &CStr = c"journal";
const TIP: &CStr = c"ledger-tip";
const MAX_POLICY: u64 = 64 * 1024;

fn root_chain(parts: &[&CStr]) -> Result<Chain> {
    let mut chain = Chain::root()?;
    for part in parts {
        if !chain.step(part, Shape::admin_dir())? {
            bail!("root enrollment ancestor absent");
        }
    }
    chain.revalidate()?;
    Ok(chain)
}

fn same(parent: &File, leaf: &CStr, shape: Shape, expected: &File) -> Result<()> {
    let actual = chain::open(parent, leaf, shape)?.context("named enrollment disappeared")?;
    chain::same_inode(expected, &actual)?;
    native::same_mount(expected, &actual)
}

// Check absence without opening a possibly foreign FIFO/socket/device.
fn absent(parent: &File, leaf: &CStr) -> Result<()> {
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: known single-component leaf, held directory, writable output.
    let status = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            metadata.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if status == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
        bail!("incompatible or ambiguous enrollment retained");
    }
    Ok(())
}

fn contents(file: &File) -> Result<Vec<u8>> {
    let before = file.metadata()?;
    if before.len() == 0 || before.len() > MAX_POLICY {
        bail!("invalid enrollment extent");
    }
    let mut bytes = vec![0; usize::try_from(before.len())?];
    file.read_exact_at(&mut bytes, 0)?;
    let after = file.metadata()?;
    if before.len() != after.len()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
    {
        bail!("enrollment bytes changed while held");
    }
    Ok(bytes)
}

/// Holds the global enrollment lock and exact named policy/store throughout
/// any future operation. Read-only views can be independently replayed while
/// the same broker holds the distinct exclusive journal/anchor locks.
pub(crate) struct EnrollmentCustody {
    policy_dir: Chain,
    store_parent: Chain,
    socket_dir: Chain,
    lock: File,
    policy_file: File,
    catalog_file: File,
    store: File,
    journal: File,
    anchor: File,
    raw: Vec<u8>,
    catalog_raw: Vec<u8>,
}
impl EnrollmentCustody {
    pub(crate) fn open() -> Result<Self> {
        if native::uid()? != 0 {
            bail!("explicit real root enrollment required");
        }
        let policy_dir = root_chain(&[c"etc", c"veltile-compute"])?;
        let mut store_parent = root_chain(&[c"var", c"lib"])?;
        if !store_parent.step(c"veltile", Shape::private_dir(0))? {
            bail!("explicit private root store required");
        }
        let socket_dir = root_chain(&[c"run", c"veltile"])?;
        let lock = chain::open(policy_dir.last(), LOCK, Shape::private_file(0))?
            .context("root enrollment lock absent")?;
        lock.try_lock_shared()?;
        let policy_file = chain::open(policy_dir.last(), POLICY, Shape::admin_file())?
            .context("v3 enrollment absent")?;
        if policy_file.metadata()?.mode() & 0o7777 != 0o644 {
            bail!("public root enrollment must be exact mode 0644");
        }
        let raw = contents(&policy_file)?;
        let catalog_file = chain::open(policy_dir.last(), CATALOG, Shape::private_file(0))?
            .context("private v3 catalog absent")?;
        let catalog_raw = contents(&catalog_file)?;
        let store = chain::open(store_parent.last(), STORE, Shape::private_dir(0))?
            .context("v3 store absent")?;
        let journal =
            chain::open(&store, JOURNAL, Shape::private_file(0))?.context("v3 journal absent")?;
        let anchor =
            chain::open(&store, TIP, Shape::private_file(0))?.context("v3 anchor absent")?;
        let held = Self {
            policy_dir,
            store_parent,
            socket_dir,
            lock,
            policy_file,
            catalog_file,
            store,
            journal,
            anchor,
            raw,
            catalog_raw,
        };
        held.revalidate()?;
        Ok(held)
    }

    fn no_legacy(&self) -> Result<()> {
        for leaf in [c"host-v1.json", c"host-v2.json"] {
            absent(self.policy_dir.last(), leaf)?;
        }
        for leaf in [
            c"host-v1",
            c"host-v1.pending",
            c"host-v2",
            c"host-v2.pending",
            c"host-v3.pending",
        ] {
            absent(self.store_parent.last(), leaf)?;
        }
        for leaf in [
            c"host-authority-v1.sock",
            c"host-authority-v2.sock",
            c"host-effect-v2.sock",
        ] {
            absent(self.socket_dir.last(), leaf)?;
        }
        Ok(())
    }

    pub(crate) fn revalidate(&self) -> Result<()> {
        if native::uid()? != 0 {
            bail!("root enrollment credentials changed");
        }
        for chain in [&self.policy_dir, &self.store_parent, &self.socket_dir] {
            chain.revalidate()?;
        }
        self.no_legacy()?;
        provision::verify_initialized(self.store_parent.last(), &self.raw, &self.catalog_raw)?;
        same(
            self.policy_dir.last(),
            LOCK,
            Shape::private_file(0),
            &self.lock,
        )?;
        same(
            self.policy_dir.last(),
            POLICY,
            Shape::admin_file(),
            &self.policy_file,
        )?;
        same(
            self.policy_dir.last(),
            CATALOG,
            Shape::private_file(0),
            &self.catalog_file,
        )?;
        same(
            self.store_parent.last(),
            STORE,
            Shape::private_dir(0),
            &self.store,
        )?;
        native::same_mount(self.store_parent.last(), &self.store)?;
        for (leaf, file) in [(JOURNAL, &self.journal), (TIP, &self.anchor)] {
            same(&self.store, leaf, Shape::private_file(0), file)?;
            native::same_mount(&self.store, file)?;
            native::verify_fs(file)?;
        }
        native::verify_fs(&self.store)?;
        let journal = self.journal.metadata()?;
        let anchor = self.anchor.metadata()?;
        if journal.dev() == anchor.dev() && journal.ino() == anchor.ino()
            || self.policy_file.metadata()?.mode() & 0o7777 != 0o644
            || contents(&self.policy_file)? != self.raw
            || contents(&self.catalog_file)? != self.catalog_raw
        {
            bail!("ambiguous enrollment or changed policy");
        }
        Ok(())
    }

    pub(crate) fn policy_bytes(&self) -> Result<&[u8]> {
        self.revalidate()?;
        Ok(&self.raw)
    }

    pub(crate) fn catalog_bytes(&self) -> Result<&[u8]> {
        self.revalidate()?;
        Ok(&self.catalog_raw)
    }

    pub(crate) fn read_only(&self) -> Result<[File; 3]> {
        self.revalidate()?;
        Ok([
            self.store.try_clone()?,
            self.journal.try_clone()?,
            self.anchor.try_clone()?,
        ])
    }

    /// Open only existing exact native files, never create/truncate. Must
    /// remain paired with this guard across Journal::open and dispatch.
    pub(crate) fn writable_pair(&self) -> Result<[File; 2]> {
        self.revalidate()?;
        let journal = self.open_writable(JOURNAL, &self.journal)?;
        let anchor = self.open_writable(TIP, &self.anchor)?;
        self.revalidate()?;
        Ok([journal, anchor])
    }

    fn open_writable(&self, leaf: &CStr, expected: &File) -> Result<File> {
        // SAFETY: fixed existing leaf, held directory; no create or truncate.
        let fd = unsafe {
            libc::openat(
                self.store.as_raw_fd(),
                leaf.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: successful openat returned a fresh owned fd.
        let file = unsafe { File::from_raw_fd(fd) };
        chain::same_inode(expected, &file)?;
        native::same_mount(expected, &file)?;
        native::acl(&file, false)?;
        Ok(file)
    }
}

/// Native fixed root paths, held throughout a future operation. The root
/// administrator must create the scope/short runtime/dispatch beforehand;
/// the broker never creates, adopts or chooses existing slots by a caller.
pub(crate) struct CatalogPaths {
    scope: Chain,
    runtime_parent: Chain,
    runtime: Chain,
    tools: Chain,
    dispatch: File,
}
fn private_chain(parts: &[&CStr]) -> Result<Chain> {
    let mut chain = root_chain(&[c"var", c"lib"])?;
    for part in parts {
        if !chain.step(part, Shape::private_dir(0))? {
            bail!("pre-enrolled catalog path absent");
        }
    }
    chain.revalidate()?;
    Ok(chain)
}
fn canonical_leaf(value: &str, length: usize) -> Result<std::ffi::CString> {
    if value.len() != length
        || value.bytes().all(|byte| byte == b'0')
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("invalid exact root catalog leaf");
    }
    Ok(std::ffi::CString::new(value)?)
}
impl CatalogPaths {
    pub(crate) fn open(scope: &str, runtime: &str) -> Result<Self> {
        if native::uid()? != 0 {
            bail!("root catalog custody requires native root");
        }
        let scope = canonical_leaf(scope, 64)?;
        let runtime = canonical_leaf(runtime, 20)?;
        let scope = private_chain(&[c"veltile", c"scopes", &scope])?;
        let runtime_parent = private_chain(&[c"veltile", c"r"])?;
        let runtime = private_chain(&[c"veltile", c"r", &runtime])?;
        let tools = root_chain(&[c"usr", c"libexec", c"veltile"])?;
        let dispatch = chain::open(scope.last(), c"dispatch", Shape::private_dir(0))?
            .context("pre-enrolled dispatch missing")?;
        let paths = Self {
            scope,
            runtime_parent,
            runtime,
            tools,
            dispatch,
        };
        paths.revalidate()?;
        Ok(paths)
    }
    pub(crate) fn revalidate(&self) -> Result<()> {
        if native::uid()? != 0 {
            bail!("catalog root credentials changed");
        }
        for chain in [
            &self.scope,
            &self.runtime_parent,
            &self.runtime,
            &self.tools,
        ] {
            chain.revalidate()?;
        }
        native::verify_fs(self.scope.last())?;
        same(
            self.scope.last(),
            c"dispatch",
            Shape::private_dir(0),
            &self.dispatch,
        )?;
        for file in [
            self.runtime_parent.last(),
            self.runtime.last(),
            &self.dispatch,
        ] {
            native::same_mount(self.scope.last(), file)?;
            native::verify_fs(file)?;
        }
        Ok(())
    }
    pub(crate) fn roots(&self) -> Result<[File; 4]> {
        self.revalidate()?;
        Ok([
            self.scope.last().try_clone()?,
            self.runtime_parent.last().try_clone()?,
            self.runtime.last().try_clone()?,
            self.dispatch.try_clone()?,
        ])
    }
    pub(crate) fn assets(&self) -> Result<[File; 3]> {
        self.revalidate()?;
        let open = |leaf: &CStr| -> Result<File> {
            let file = chain::open(self.scope.last(), leaf, Shape::private_file(0))?
                .context("pre-enrolled catalog asset absent")?;
            native::same_mount(self.scope.last(), &file)?;
            Ok(file)
        };
        Ok([open(c"manifest")?, open(c"vmlinux")?, open(c"rootfs.ext4")?])
    }
    pub(crate) fn tools(&self) -> Result<[File; 4]> {
        self.revalidate()?;
        let open = |leaf: &CStr| -> Result<File> {
            let file = chain::open(self.tools.last(), leaf, Shape::admin_file())?
                .context("enrolled root executable absent")?;
            if file.metadata()?.mode() & 0o7777 != 0o755 {
                bail!("enrolled tool must be exact mode 0755");
            }
            native::same_mount(self.tools.last(), &file)?;
            Ok(file)
        };
        Ok([
            self.tools.last().try_clone()?,
            open(c"firecracker")?,
            open(c"jailer")?,
            open(c"mkfs.ext4")?,
        ])
    }
}
