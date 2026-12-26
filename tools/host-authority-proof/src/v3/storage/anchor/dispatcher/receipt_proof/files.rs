//! Descriptor-held bounded root records. Each name and each ancestor is
//! re-opened beneath the original root and compared to its held identity.
use super::super::custody::{HeldRootScope, Seal, open_child, read_bytes};
use crate::{Decision, Refusal, custody::require_no_acl, v3::schema::StorageIdentity};
use std::{ffi::CString, fs::File, os::unix::fs::MetadataExt as _};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Root {
    Engine,
    Dispatch,
}
impl Root {
    fn file(self, scope: &HeldRootScope) -> &File {
        match self {
            Self::Engine => &scope.engine.file,
            Self::Dispatch => &scope.dispatch.file,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Shape {
    Directory,
    Record,
    Disk,
}
#[derive(Clone, Copy)]
struct PathOptions {
    shape: Shape,
    jail_uid: u32,
    limit: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct PathSeal {
    root: Root,
    names: Vec<String>,
    chain: Vec<Seal>,
    shape: Shape,
    bytes_sha256: Option<crate::ledger::Digest>,
    disk_meta: Option<(u64, u64)>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(in super::super) struct EvidenceSnapshot(Vec<PathSeal>);
struct HeldPath {
    root: Root,
    names: Vec<String>,
    chain: Vec<Seal>,
    leaf: File,
    shape: Shape,
    bytes: Option<Vec<u8>>,
    limit: u64,
    disk_meta: Option<(u64, u64)>,
}
pub(super) struct Evidence {
    files: Vec<HeldPath>,
    jail_uid: u32,
}
impl Evidence {
    pub(super) fn new(scope: &HeldRootScope, jail_uid: u32) -> Decision<Self> {
        scope.require()?;
        if jail_uid == 0 {
            return Err(Refusal::Identity);
        }
        Ok(Self {
            files: Vec::new(),
            jail_uid,
        })
    }
    pub(super) fn record(
        &mut self,
        scope: &HeldRootScope,
        root: Root,
        names: &[&str],
        limit: u64,
    ) -> Decision<Vec<u8>> {
        let mut held = HeldPath::open(
            scope,
            root,
            names,
            PathOptions {
                shape: Shape::Record,
                jail_uid: self.jail_uid,
                limit,
            },
        )?;
        let raw = read_bytes(&held.leaf, limit)?;
        held.bytes = Some(raw.clone());
        held.require(scope, self.jail_uid)?;
        self.files.push(held);
        Ok(raw)
    }
    pub(super) fn disk(
        &mut self,
        scope: &HeldRootScope,
        names: &[&str],
        links: u64,
        bytes: u64,
    ) -> Decision<StorageIdentity> {
        let held = HeldPath::open(
            scope,
            Root::Engine,
            names,
            PathOptions {
                shape: Shape::Disk,
                jail_uid: self.jail_uid,
                limit: 0,
            },
        )?;
        let meta = held.leaf.metadata()?;
        if meta.nlink() != links || meta.len() != bytes {
            return Err(Refusal::Identity);
        }
        let id = identity(&held.leaf)?;
        self.files.push(held);
        Ok(id)
    }
    pub(super) fn directory(
        &mut self,
        scope: &HeldRootScope,
        names: &[&str],
    ) -> Decision<StorageIdentity> {
        let held = HeldPath::open(
            scope,
            Root::Engine,
            names,
            PathOptions {
                shape: Shape::Directory,
                jail_uid: self.jail_uid,
                limit: 0,
            },
        )?;
        let id = identity(&held.leaf)?;
        self.files.push(held);
        Ok(id)
    }
    pub(super) fn directory_file(
        &mut self,
        scope: &HeldRootScope,
        names: &[&str],
    ) -> Decision<File> {
        let held = HeldPath::open(
            scope,
            Root::Engine,
            names,
            PathOptions {
                shape: Shape::Directory,
                jail_uid: self.jail_uid,
                limit: 0,
            },
        )?;
        let file = held.leaf.try_clone()?;
        self.files.push(held);
        Ok(file)
    }
    pub(super) fn last_identity(&self) -> Decision<(u64, u64)> {
        let file = &self.files.last().ok_or(Refusal::Identity)?.leaf;
        let m = file.metadata()?;
        Ok((m.dev(), m.ino()))
    }
    pub(super) fn snapshot(&self) -> EvidenceSnapshot {
        EvidenceSnapshot(
            self.files
                .iter()
                .map(|p| PathSeal {
                    root: p.root,
                    names: p.names.clone(),
                    chain: p.chain.clone(),
                    shape: p.shape,
                    bytes_sha256: p.bytes.as_deref().map(super::hash),
                    disk_meta: p.disk_meta,
                })
                .collect(),
        )
    }
    pub(super) fn require(&self, scope: &HeldRootScope) -> Decision<()> {
        scope.require()?;
        for file in &self.files {
            file.require(scope, self.jail_uid)?;
        }
        scope.require()
    }
}
fn component(name: &str) -> Decision<CString> {
    if name.is_empty()
        || name.len() > 255
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(Refusal::Identity);
    }
    CString::new(name).map_err(|_| Refusal::Identity)
}
fn identity(file: &File) -> Decision<StorageIdentity> {
    let seal = Seal::observe(file)?;
    Ok(StorageIdentity {
        device: seal.device,
        inode: seal.inode,
        mount: seal.mount,
    })
}
fn require_shape(file: &File, shape: Shape, jail_uid: u32) -> Decision<()> {
    let m = file.metadata()?;
    let owned = m.uid() == 0 || (!matches!(shape, Shape::Record) && m.uid() == jail_uid);
    let valid = match shape {
        Shape::Directory => m.is_dir(),
        Shape::Record => m.is_file() && m.nlink() == 1,
        Shape::Disk => m.is_file() && m.nlink() >= 1,
    };
    if !owned || !valid || m.mode() & 0o7022 != 0 {
        return Err(Refusal::Identity);
    }
    if !matches!(shape, Shape::Disk) {
        require_no_acl(file, m.is_dir()).map_err(|_| Refusal::Identity)?;
    }
    Ok(())
}
impl HeldPath {
    fn open(
        scope: &HeldRootScope,
        root: Root,
        names: &[&str],
        options: PathOptions,
    ) -> Decision<Self> {
        let PathOptions {
            shape,
            jail_uid,
            limit,
        } = options;
        if names.is_empty() || names.len() > 8 {
            return Err(Refusal::Identity);
        }
        let mut chain = Vec::with_capacity(names.len());
        let mut parent = root.file(scope).try_clone()?;
        let root_seal = Seal::observe(&parent)?;
        for (i, name) in names.iter().enumerate() {
            let leaf_shape = if i + 1 == names.len() {
                shape
            } else {
                Shape::Directory
            };
            let flags = match leaf_shape {
                Shape::Directory => libc::O_RDONLY | libc::O_DIRECTORY,
                Shape::Record => libc::O_RDONLY | libc::O_NONBLOCK,
                Shape::Disk => libc::O_PATH,
            };
            let child = open_child(&parent, &component(name)?, flags, 0)?;
            let owner = if matches!(root, Root::Engine)
                && (names[0] == "firecracker" || matches!(leaf_shape, Shape::Disk))
            {
                jail_uid
            } else {
                0
            };
            // Only the physical jail and its workspace may be owned by the enrolled jail identity.
            require_shape(&child, leaf_shape, owner)?;
            if matches!(root, Root::Dispatch)
                && matches!(leaf_shape, Shape::Record)
                && child.metadata()?.mode() & 0o7777 != 0o400
            {
                return Err(Refusal::Identity);
            }
            let seal = Seal::observe(&child)?;
            if seal.mount != root_seal.mount || seal.device != root_seal.device {
                return Err(Refusal::Identity);
            }
            chain.push(seal);
            parent = child;
        }
        let disk_meta = if matches!(shape, Shape::Disk) {
            let m = parent.metadata()?;
            Some((m.len(), m.nlink()))
        } else {
            None
        };
        Ok(Self {
            root,
            names: names.iter().map(|s| (*s).to_owned()).collect(),
            chain,
            leaf: parent,
            shape,
            bytes: None,
            limit,
            disk_meta,
        })
    }
    fn require(&self, scope: &HeldRootScope, jail_uid: u32) -> Decision<()> {
        let names: Vec<_> = self.names.iter().map(String::as_str).collect();
        let now = Self::open(
            scope,
            self.root,
            &names,
            PathOptions {
                shape: self.shape,
                jail_uid,
                limit: self.limit,
            },
        )?;
        if self.chain != now.chain || Seal::observe(&self.leaf)? != Seal::observe(&now.leaf)? {
            return Err(Refusal::Identity);
        }
        if let Some(raw) = &self.bytes
            && (read_bytes(&now.leaf, self.limit)? != *raw
                || read_bytes(&self.leaf, self.limit)? != *raw)
        {
            return Err(Refusal::Identity);
        }
        if let Some(expected) = self.disk_meta {
            let before = self.leaf.metadata()?;
            if now.disk_meta != Some(expected) || (before.len(), before.nlink()) != expected {
                return Err(Refusal::Identity);
            }
        }
        Ok(())
    }
}
pub(super) fn absent(scope: &HeldRootScope, root: Root, names: &[&str]) -> Decision<()> {
    let (last, parents) = names.split_last().ok_or(Refusal::Identity)?;
    // This helper is used only for fixed engine lock records, with the held
    // root and existing root-owned parent. Missing parent is not proof.
    let parent = if parents.is_empty() {
        root.file(scope).try_clone()?
    } else {
        HeldPath::open(
            scope,
            root,
            parents,
            PathOptions {
                shape: Shape::Directory,
                jail_uid: 0,
                limit: 0,
            },
        )?
        .leaf
    };
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    use std::os::fd::AsRawFd as _;
    // SAFETY: retained parent, exact single component, no follow; no mutation.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            component(last)?.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        return Err(Refusal::Identity);
    }
    if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
        return Err(Refusal::Uncertain);
    }
    Ok(())
}

pub(super) fn open_output(
    scope: &HeldRootScope,
    names: &[&str],
    jail_uid: u32,
) -> Decision<(File, Seal)> {
    let held = HeldPath::open(
        scope,
        Root::Engine,
        names,
        PathOptions {
            shape: Shape::Record,
            jail_uid,
            limit: 0,
        },
    )?;
    held.require(scope, jail_uid)?;
    let seal = Seal::observe(&held.leaf)?;
    Ok((held.leaf, seal))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stopped_snapshot_rejects_same_bytes_replaced_inode() {
        let a = PathSeal {
            root: Root::Engine,
            names: vec!["locks".into(), "terminal.json".into()],
            chain: vec![Seal::fixture(11), Seal::fixture(12)],
            shape: Shape::Record,
            bytes_sha256: Some([7; 32]),
            disk_meta: None,
        };
        let mut b = a.clone();
        b.chain[1] = Seal::fixture(13);
        assert_ne!(EvidenceSnapshot(vec![a.clone()]), EvidenceSnapshot(vec![b]));
        let mut c = a.clone();
        c.chain[0] = Seal::fixture(14);
        assert_ne!(EvidenceSnapshot(vec![a]), EvidenceSnapshot(vec![c]));
    }
}
