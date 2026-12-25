//! Descriptor-relative evidence reads under the existing engine lifecycle lock.
use super::wire::{Context, ControlScope, Identity, Key};
use anyhow::{Context as _, Result, ensure};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

const MAX_RECORD: u64 = 65_536;

#[derive(Clone, Copy)]
enum Kind {
    Directory,
    Locks,
    File,
}

fn identity(file: &File, kind: Kind) -> Result<Identity> {
    let m = file.metadata()?;
    // SAFETY: geteuid has no pointer arguments or side effects on state.
    ensure!(
        m.uid() == unsafe { libc::geteuid() } && m.ino() != 0,
        "VZ evidence object is not owned"
    );
    let qualified = match kind {
        Kind::Directory => m.is_dir() && m.mode() & 0o777 == 0o700,
        Kind::Locks => m.is_dir() && m.mode() & 0o022 == 0,
        Kind::File => m.is_file() && m.mode() & 0o777 == 0o600 && m.nlink() == 1,
    };
    ensure!(qualified, "VZ evidence object is not private");
    Ok(Identity {
        device: m.dev(),
        inode: m.ino(),
    })
}

fn leaf(name: &str) -> Result<CString> {
    ensure!(
        !name.is_empty() && !name.contains('/') && name != "." && name != "..",
        "invalid evidence leaf"
    );
    CString::new(name).context("invalid evidence leaf")
}

fn open_at(parent: &File, name: &str, flags: i32) -> Result<File> {
    let name = leaf(name)?;
    // SAFETY: the parent is held, name is an initialized single C leaf; no creation.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful openat transferred a new owned descriptor.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn open_root(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?)
}

fn directory(parent: &File, name: &str, dev: u64, kind: Kind) -> Result<File> {
    let file = open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
    ensure!(
        identity(&file, kind)?.device == dev,
        "VZ evidence directory crossed a device"
    );
    Ok(file)
}

fn same(left: &File, right: &File, kind: Kind) -> Result<()> {
    ensure!(
        identity(left, kind)? == identity(right, kind)?,
        "VZ held evidence identity changed"
    );
    Ok(())
}

fn absent(parent: &File, name: &str) -> Result<bool> {
    let name = leaf(name)?;
    let mut m = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: held parent, valid C leaf and initialized output storage; never follows links.
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            m.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        return Ok(false);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        Ok(true)
    } else {
        Err(error.into())
    }
}

fn bytes(file: &File) -> Result<Vec<u8>> {
    let m = file.metadata()?;
    let mut out = Vec::new();
    file.take(MAX_RECORD + 1).read_to_end(&mut out)?;
    ensure!(
        out.len() as u64 == m.len() && out.len() as u64 <= MAX_RECORD,
        "VZ evidence size mismatch"
    );
    Ok(out)
}

pub(super) struct Record {
    parent: File,
    name: String,
    file: File,
    pub(super) raw: Vec<u8>,
}

impl Record {
    fn new(parent: &File, name: &str, dev: u64) -> Result<Self> {
        let file = open_at(parent, name, libc::O_RDONLY)?;
        let id = identity(&file, Kind::File)?;
        ensure!(id.device == dev, "VZ evidence crossed a device");
        let raw = bytes(&file)?;
        let result = Self {
            parent: parent.try_clone()?,
            name: name.into(),
            file,
            raw,
        };
        result.recheck()?;
        Ok(result)
    }

    pub(super) fn file_identity(&self) -> Result<Identity> {
        identity(&self.file, Kind::File)
    }

    pub(super) fn recheck(&self) -> Result<()> {
        let current = open_at(&self.parent, &self.name, libc::O_RDONLY)?;
        same(&self.file, &current, Kind::File)?;
        ensure!(bytes(&current)? == self.raw, "VZ evidence bytes changed");
        Ok(())
    }
}

pub(super) struct Scope {
    root_path: PathBuf,
    name: String,
    root: File,
    locks: File,
    guard: File,
    receipts: File,
    receipt_dir: File,
    terminals: File,
    terminal_dir: File,
    witnesses: File,
    witness_dir: File,
    pub(super) context: Context,
}

impl Scope {
    pub(super) fn open(root_path: &Path, key: &Key) -> Result<Self> {
        let root = open_root(root_path)?;
        let root_id = identity(&root, Kind::Directory)?;
        let dev = root_id.device;
        let locks = directory(&root, "locks", dev, Kind::Locks)?;
        let guard = open_at(&locks, &format!("{}.lifecycle", key.name), libc::O_RDONLY)?;
        let guard_id = identity(&guard, Kind::File)?;
        ensure!(guard_id.device == dev, "VZ lifecycle lock crossed device");
        // SAFETY: an existing held lock descriptor; no lock inode may be created here.
        if unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error()).context("VZ lifecycle lock not available");
        }
        let receipts = directory(&root, "receipts", dev, Kind::Directory)?;
        let receipt_dir = directory(&receipts, &key.name, dev, Kind::Directory)?;
        let terminals = directory(&root, "terminals", dev, Kind::Directory)?;
        let terminal_dir = directory(&terminals, &key.name, dev, Kind::Directory)?;
        let witnesses = directory(&root, "vz-stop", dev, Kind::Directory)?;
        let witness_dir = directory(&witnesses, &key.name, dev, Kind::Directory)?;
        let context = Context {
            root: root_id,
            locks: identity(&locks, Kind::Locks)?,
            guard: guard_id,
            receipts: identity(&receipts, Kind::Directory)?,
            machine: identity(&receipt_dir, Kind::Directory)?,
        };
        let scope = Self {
            root_path: root_path.to_owned(),
            name: key.name.clone(),
            root,
            locks,
            guard,
            receipts,
            receipt_dir,
            terminals,
            terminal_dir,
            witnesses,
            witness_dir,
            context,
        };
        scope.recheck()?;
        Ok(scope)
    }

    pub(super) fn recheck(&self) -> Result<()> {
        same(&self.root, &open_root(&self.root_path)?, Kind::Directory)?;
        same(
            &self.locks,
            &open_at(&self.root, "locks", libc::O_RDONLY | libc::O_DIRECTORY)?,
            Kind::Locks,
        )?;
        same(
            &self.guard,
            &open_at(
                &self.locks,
                &format!("{}.lifecycle", self.name),
                libc::O_RDONLY,
            )?,
            Kind::File,
        )?;
        for (name, parent, child) in [
            ("receipts", &self.receipts, &self.receipt_dir),
            ("terminals", &self.terminals, &self.terminal_dir),
            ("vz-stop", &self.witnesses, &self.witness_dir),
        ] {
            same(
                parent,
                &open_at(&self.root, name, libc::O_DIRECTORY | libc::O_RDONLY)?,
                Kind::Directory,
            )?;
            same(
                child,
                &open_at(parent, &self.name, libc::O_DIRECTORY | libc::O_RDONLY)?,
                Kind::Directory,
            )?;
        }
        Ok(())
    }

    pub(super) fn receipt(&self, name: &str) -> Result<Record> {
        Record::new(&self.receipt_dir, name, self.context.root.device)
    }
    pub(super) fn terminal(&self, name: &str) -> Result<Record> {
        Record::new(&self.terminal_dir, name, self.context.root.device)
    }
    pub(super) fn witness(&self, name: &str) -> Result<Record> {
        Record::new(&self.witness_dir, name, self.context.root.device)
    }

    pub(super) fn optional_receipt(&self, name: &str) -> Result<Option<Record>> {
        if absent(&self.receipt_dir, name)? {
            return Ok(None);
        }
        self.receipt(name).map(Some)
    }

    pub(super) fn pending(&self) -> Result<Option<Record>> {
        let name = format!("{}.purge-pending", self.name);
        if absent(&self.locks, &name)? {
            return Ok(None);
        }
        Record::new(&self.locks, &name, self.context.root.device).map(Some)
    }

    pub(super) fn auxiliary_ids(&self) -> Result<[Identity; 4]> {
        Ok([
            identity(&self.terminals, Kind::Directory)?,
            identity(&self.terminal_dir, Kind::Directory)?,
            identity(&self.witnesses, Kind::Directory)?,
            identity(&self.witness_dir, Kind::Directory)?,
        ])
    }

    fn no_reservation(&self) -> Result<()> {
        if absent(&self.root, "reservations")? {
            return Ok(());
        }
        let reservations = directory(
            &self.root,
            "reservations",
            self.context.root.device,
            Kind::Locks,
        )?;
        ensure!(
            absent(&reservations, &format!("{}.json", self.name))?,
            "VZ reservation remains"
        );
        same(
            &reservations,
            &open_at(
                &self.root,
                "reservations",
                libc::O_DIRECTORY | libc::O_RDONLY,
            )?,
            Kind::Locks,
        )
    }

    fn no_singleton(&self) -> Result<()> {
        ensure!(
            absent(&self.receipt_dir, "purge.prepared.json")?
                && absent(&self.receipt_dir, "purge.completed.json")?,
            "legacy VZ purge singleton history"
        );
        Ok(())
    }

    pub(super) fn source_slot(&self, control: ControlScope) -> Result<bool> {
        self.no_reservation()?;
        self.no_singleton()?;

        ensure!(
            control.instance.device == self.context.root.device
                && ![
                    self.context.root,
                    self.context.locks,
                    self.context.guard,
                    self.context.receipts,
                    self.context.machine
                ]
                .contains(&control.instance),
            "VZ control scope is not separate"
        );
        if absent(&self.root, &self.name)? {
            return Ok(false);
        }
        let slot = directory(
            &self.root,
            &self.name,
            self.context.root.device,
            Kind::Directory,
        )?;
        ensure!(
            identity(&slot, Kind::Directory)? == control.instance
                && absent(&slot, "ctl")?
                && absent(&slot, "instance.json")?,
            "VZ stopped slot or retired control scope unconfirmed"
        );
        same(
            &slot,
            &open_at(&self.root, &self.name, libc::O_RDONLY | libc::O_DIRECTORY)?,
            Kind::Directory,
        )?;
        Ok(true)
    }

    pub(super) fn complete_absence(&self) -> Result<()> {
        self.no_reservation()?;
        self.no_singleton()?;
        ensure!(
            absent(&self.root, &self.name)?
                && absent(&self.locks, &format!("{}.purge-pending", self.name))?,
            "VZ Purge slot or pending marker remains"
        );
        Ok(())
    }
}
