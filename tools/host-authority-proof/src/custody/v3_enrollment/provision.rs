//! Explicit root-only provisioning of a single already-staged catalog. No
//! caller paths, asset download/copy, upgrade, cleanup or partial recovery.
use super::{
    CATALOG, LOCK, POLICY, STORE, absent,
    chain::{self, Chain, Shape},
    contents, native, root_chain, same,
};
use anyhow::{Context as _, Result, bail};
use sha2::{Digest as _, Sha256};
use std::{
    ffi::{CStr, CString},
    fs::{self, File},
    io::{Seek as _, SeekFrom, Write as _},
    os::{
        fd::{AsRawFd as _, FromRawFd as _},
        unix::fs::MetadataExt as _,
    },
};

const PLAN: &CStr = c"host-v3.plan.json";
const PENDING: &CStr = c"host-v3.pending";
const DONE: &CStr = c"host-v3.initialized";
const INCOMING: &CStr = c"incoming";

pub(super) fn initialization_receipt(policy: &[u8], catalog: &[u8]) -> Vec<u8> {
    [
        b"veltile-v3-catalog-initialized\0".as_slice(),
        &Sha256::digest(policy)[..],
        &Sha256::digest(catalog)[..],
    ]
    .concat()
}
fn exact_entries(dir: &File, expected: &[&str]) -> Result<()> {
    let mut actual = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?
        .take(expected.len() + 1)
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    actual.sort();
    if actual
        != expected
            .iter()
            .map(|name| std::ffi::OsString::from(*name))
            .collect::<Vec<_>>()
    {
        bail!("foreign or partial root provision inventory");
    }
    Ok(())
}
fn create(parent: &File, leaf: &CStr, mode: libc::mode_t) -> Result<File> {
    // SAFETY: fixed or verified single component, existing held parent; no replace.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            mode,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful openat owns one new fd.
    let file = unsafe { File::from_raw_fd(fd) };
    // SAFETY: exact fresh held inode, set required mode independent of umask.
    if unsafe { libc::fchmod(file.as_raw_fd(), mode) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    native::same_mount(parent, &file)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.nlink() != 1 || meta.mode() & 0o7777 != mode {
        bail!("fresh root file shape mismatch");
    }
    native::acl(&file, false)?;
    Ok(file)
}
fn mkdir(parent: &File, leaf: &CStr) -> Result<File> {
    // SAFETY: fixed or verified leaf and held parent, mkdir refuses existing.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), leaf.as_ptr(), 0o700) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let dir =
        chain::open(parent, leaf, Shape::private_dir(0))?.context("fresh directory absent")?;
    native::same_mount(parent, &dir)?;
    native::verify_fs(&dir)?;
    parent.sync_all()?;
    Ok(dir)
}
fn publish(from: &File, old: &CStr, to: &File, new: &CStr) -> Result<()> {
    // SAFETY: both named leaves and held directories; atomic no replacement.
    let status = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from.as_raw_fd(),
            old.as_ptr(),
            to.as_raw_fd(),
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    from.sync_all()?;
    to.sync_all()?;
    Ok(())
}
fn raw_marker(parent: &File, leaf: &CStr) -> Result<File> {
    // SAFETY: fixed leaf only. Nonblocking and nofollow; actual ordinary inode checked next.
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
    // SAFETY: fresh owned fd.
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o400 {
        bail!("initialization marker unqualified");
    }
    native::acl(&file, false)?;
    native::same_mount(parent, &file)?;
    Ok(file)
}
pub(super) fn verify_initialized(parent: &File, policy: &[u8], catalog: &[u8]) -> Result<()> {
    absent(parent, PENDING)?;
    let file = raw_marker(parent, DONE)?;
    if contents(&file)? != initialization_receipt(policy, catalog) {
        bail!("initialization receipt differs");
    }
    let current = raw_marker(parent, DONE)?;
    chain::same_inode(&file, &current)?;
    native::same_mount(&file, &current)
}

pub(crate) struct ProvisionCustody {
    policy_dir: Chain,
    store_parent: Chain,
    socket_dir: Chain,
    lock: File,
    plan: File,
    raw: Vec<u8>,
    scopes: File,
    runtime_parent: File,
    incoming: File,
}
impl ProvisionCustody {
    pub(crate) fn open() -> Result<Self> {
        if native::uid()? != 0 {
            bail!("explicit real root provisioning required");
        }
        let policy_dir = root_chain(&[c"etc", c"veltile-compute"])?;
        let mut store_parent = root_chain(&[c"var", c"lib"])?;
        if !store_parent.step(c"veltile", Shape::private_dir(0))? {
            bail!("root provision parent absent");
        }
        let socket_dir = root_chain(&[c"run", c"veltile"])?;
        let lock = chain::open(policy_dir.last(), LOCK, Shape::private_file(0))?
            .context("permanent enrollment lock absent")?;
        lock.try_lock()?;
        let plan = chain::open(policy_dir.last(), PLAN, Shape::private_file(0))?
            .context("fixed root provision plan absent")?;
        let raw = contents(&plan)?;
        let open = |leaf: &CStr| -> Result<File> {
            chain::open(store_parent.last(), leaf, Shape::private_dir(0))?
                .context("root pre-staging directory absent")
        };
        let scopes = open(c"scopes")?;
        let runtime_parent = open(c"r")?;
        let incoming = open(INCOMING)?;
        let held = Self {
            policy_dir,
            store_parent,
            socket_dir,
            lock,
            plan,
            raw,
            scopes,
            runtime_parent,
            incoming,
        };
        held.require_fresh()?;
        Ok(held)
    }
    fn revalidate(&self) -> Result<()> {
        if native::uid()? != 0 {
            bail!("root provision credentials changed");
        }
        for chain in [&self.policy_dir, &self.store_parent, &self.socket_dir] {
            chain.revalidate()?;
        }
        same(
            self.policy_dir.last(),
            LOCK,
            Shape::private_file(0),
            &self.lock,
        )?;
        same(
            self.policy_dir.last(),
            PLAN,
            Shape::private_file(0),
            &self.plan,
        )?;
        if contents(&self.plan)? != self.raw {
            bail!("root provision plan changed");
        }
        same(
            self.store_parent.last(),
            c"scopes",
            Shape::private_dir(0),
            &self.scopes,
        )?;
        same(
            self.store_parent.last(),
            c"r",
            Shape::private_dir(0),
            &self.runtime_parent,
        )?;
        for dir in [&self.scopes, &self.runtime_parent] {
            native::same_mount(self.store_parent.last(), dir)?;
            native::verify_fs(dir)?;
        }
        Ok(())
    }
    fn require_fresh(&self) -> Result<()> {
        self.revalidate()?;
        for leaf in [c"host-v1.json", c"host-v2.json", POLICY, CATALOG] {
            absent(self.policy_dir.last(), leaf)?;
        }
        for leaf in [
            c"host-v1",
            c"host-v1.pending",
            c"host-v2",
            c"host-v2.pending",
            STORE,
            PENDING,
            DONE,
        ] {
            absent(self.store_parent.last(), leaf)?;
        }
        for leaf in [
            c"host-authority-v1.sock",
            c"host-authority-v2.sock",
            c"host-effect-v2.sock",
            c"host-effect-v3.sock",
        ] {
            absent(self.socket_dir.last(), leaf)?;
        }
        same(
            self.store_parent.last(),
            INCOMING,
            Shape::private_dir(0),
            &self.incoming,
        )?;
        native::same_mount(self.store_parent.last(), &self.incoming)?;
        native::verify_fs(&self.incoming)?;
        exact_entries(&self.scopes, &[])?;
        exact_entries(&self.runtime_parent, &[])?;
        exact_entries(&self.incoming, &["manifest", "rootfs.ext4", "vmlinux"])?;
        Ok(())
    }
    pub(crate) fn plan_bytes(&self) -> Result<&[u8]> {
        self.require_fresh()?;
        Ok(&self.raw)
    }
    pub(crate) fn incoming_assets(&self) -> Result<[File; 3]> {
        self.require_fresh()?;
        let open = |leaf: &CStr| -> Result<File> {
            let f = chain::open(&self.incoming, leaf, Shape::private_file(0))?
                .context("root staged asset absent")?;
            native::same_mount(&self.incoming, &f)?;
            Ok(f)
        };
        Ok([open(c"manifest")?, open(c"vmlinux")?, open(c"rootfs.ext4")?])
    }
    pub(crate) fn installed_tools(&self) -> Result<[File; 4]> {
        self.require_fresh()?;
        let tools = root_chain(&[c"usr", c"libexec", c"veltile"])?;
        let open = |leaf: &CStr| -> Result<File> {
            let f = chain::open(tools.last(), leaf, Shape::admin_file())?
                .context("fixed enrolled tool absent")?;
            if f.metadata()?.mode() & 0o7777 != 0o755 {
                bail!("tool mode differs");
            }
            native::same_mount(tools.last(), &f)?;
            Ok(f)
        };
        Ok([
            tools.last().try_clone()?,
            open(c"firecracker")?,
            open(c"jailer")?,
            open(c"mkfs.ext4")?,
        ])
    }
    pub(crate) fn reserve(self, scope_key: &str, runtime_id: &str) -> Result<PendingProvision> {
        self.require_fresh()?;
        let scope_leaf = super::canonical_leaf(scope_key, 64)?;
        let runtime_leaf = super::canonical_leaf(runtime_id, 20)?;
        let mut marker = create(self.store_parent.last(), PENDING, 0o600)?;
        marker.write_all(&Sha256::digest(&self.raw))?;
        marker.sync_all()?;
        self.store_parent.last().sync_all()?;
        // Move the already staged root-owned bytes without copying or accepting a caller path.
        publish(
            self.store_parent.last(),
            INCOMING,
            &self.scopes,
            &scope_leaf,
        )?;
        let scope = chain::open(&self.scopes, &scope_leaf, Shape::private_dir(0))?
            .context("published catalog scope absent")?;
        chain::same_inode(&self.incoming, &scope)?;
        let dispatch = mkdir(&scope, c"dispatch")?;
        let engine = mkdir(&self.runtime_parent, &runtime_leaf)?;
        let store = mkdir(self.store_parent.last(), STORE)?;
        let journal = create(&store, c"journal", 0o600)?;
        let anchor = create(&store, c"ledger-tip", 0o600)?;
        store.sync_all()?;
        Ok(PendingProvision {
            guard: self,
            marker,
            scope_leaf,
            runtime_leaf,
            scope,
            dispatch,
            engine,
            store,
            journal,
            anchor,
        })
    }
}

/// Any error leaves the named marker and partial exact held objects. No Drop
/// cleanup, retry, rename replacement, or implicit migration is allowed.
pub(crate) struct PendingProvision {
    guard: ProvisionCustody,
    marker: File,
    scope_leaf: CString,
    runtime_leaf: CString,
    scope: File,
    dispatch: File,
    engine: File,
    store: File,
    journal: File,
    anchor: File,
}
impl PendingProvision {
    pub(crate) fn roots(&self) -> Result<[File; 5]> {
        self.require()?;
        Ok([
            self.scope.try_clone()?,
            self.guard.runtime_parent.try_clone()?,
            self.engine.try_clone()?,
            self.dispatch.try_clone()?,
            self.store.try_clone()?,
        ])
    }
    pub(crate) fn writable_pair(&self) -> Result<[File; 2]> {
        self.require()?;
        Ok([self.journal.try_clone()?, self.anchor.try_clone()?])
    }
    fn require(&self) -> Result<()> {
        self.guard.revalidate()?;
        same(
            &self.guard.scopes,
            &self.scope_leaf,
            Shape::private_dir(0),
            &self.scope,
        )?;
        same(
            &self.guard.runtime_parent,
            &self.runtime_leaf,
            Shape::private_dir(0),
            &self.engine,
        )?;
        same(
            &self.scope,
            c"dispatch",
            Shape::private_dir(0),
            &self.dispatch,
        )?;
        same(
            self.guard.store_parent.last(),
            STORE,
            Shape::private_dir(0),
            &self.store,
        )?;
        same(
            &self.store,
            c"journal",
            Shape::private_file(0),
            &self.journal,
        )?;
        same(
            &self.store,
            c"ledger-tip",
            Shape::private_file(0),
            &self.anchor,
        )?;
        same(
            self.guard.store_parent.last(),
            PENDING,
            Shape::private_file(0),
            &self.marker,
        )?;
        Ok(())
    }
    pub(crate) fn finish(mut self, policy: &[u8], catalog: &[u8]) -> Result<()> {
        self.require()?;
        let mut private = create(self.guard.policy_dir.last(), CATALOG, 0o600)?;
        private.write_all(catalog)?;
        private.sync_all()?;
        let mut public = create(self.guard.policy_dir.last(), POLICY, 0o644)?;
        public.write_all(policy)?;
        public.sync_all()?;
        self.guard.policy_dir.last().sync_all()?;
        self.journal.sync_all()?;
        self.anchor.sync_all()?;
        self.store.sync_all()?;
        self.require()?;
        same(
            self.guard.policy_dir.last(),
            CATALOG,
            Shape::private_file(0),
            &private,
        )?;
        same(
            self.guard.policy_dir.last(),
            POLICY,
            Shape::admin_file(),
            &public,
        )?;
        if contents(&private)? != catalog || contents(&public)? != policy {
            bail!("published enrollment bytes differ");
        }
        let receipt = initialization_receipt(policy, catalog);
        self.marker.seek(SeekFrom::Start(0))?;
        self.marker.write_all(&receipt)?;
        self.marker.set_len(receipt.len() as u64)?;
        self.marker.sync_all()?;
        // SAFETY: exact original held pending inode, mode-only finalization.
        if unsafe { libc::fchmod(self.marker.as_raw_fd(), 0o400) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        self.marker.sync_all()?;
        publish(
            self.guard.store_parent.last(),
            PENDING,
            self.guard.store_parent.last(),
            DONE,
        )?;
        let read = raw_marker(self.guard.store_parent.last(), DONE)?;
        chain::same_inode(&self.marker, &read)?;
        native::same_mount(&self.marker, &read)?;
        verify_initialized(self.guard.store_parent.last(), policy, catalog)
    }
}
