//! Compose root-admin policy, OS account home and one private held journal.

mod custody;
mod native;

use super::AccountAuthority;
use super::Enrollment;
use super::Journal;
use super::Policy;
use crate::application::exit;
use crate::application::exit::Failure;
use anyhow::Context as _;
use anyhow::Result;
use anyhow::bail;
use custody::Chain;
use custody::Shape;
use custody::same_inode;
use std::ffi::CStr;
use std::ffi::CString;
use std::fs::File;
use std::io::Read as _;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;

const PARENT: &CStr = c".veltile";
const STORE: &CStr = c"compute-authority-v1";
const PENDING: &CStr = c"compute-authority-v1.pending";
const JOURNAL: &CStr = c"journal";

#[derive(Debug)]
struct EnrollmentSource {
    authority: Chain,
    name: CString,
    file: File,
    policy: Policy,
}

impl EnrollmentSource {
    fn discover() -> Result<Option<Self>> {
        let uid = native::uid()?;
        #[cfg(target_os = "macos")]
        let directories = [c"private", c"etc", c"veltile-compute"];
        #[cfg(not(target_os = "macos"))]
        let directories = [c"etc", c"veltile-compute"];
        let name = CString::new(format!("{uid}.json"))?;
        if !custody::policy_candidate(&directories, &name)? {
            return Ok(None);
        }
        let mut authority = Chain::root()?;
        for directory in directories {
            if !authority.step(directory, Shape::admin_dir())? {
                bail!("account authority policy disappeared after discovery");
            }
        }
        let file = custody::open(authority.last(), &name, Shape::admin_file(), false)?
            .context("account enrollment disappeared after discovery")?;
        let mut bytes = Vec::new();
        (&file).take(8_193).read_to_end(&mut bytes)?;
        if bytes.len() > 8_192 {
            bail!("account enrollment document is oversized");
        }
        let policy = Policy::decode(&bytes, uid)?;
        let source = Self {
            authority,
            name,
            file,
            policy,
        };
        source.revalidate()?;
        Ok(Some(source))
    }

    fn revalidate(&self) -> Result<()> {
        self.authority.revalidate()?;
        if native::uid()? != self.policy.uid {
            bail!("account credentials changed");
        }
        let expected = custody::open(
            self.authority.last(),
            &self.name,
            Shape::admin_file(),
            false,
        )?
        .context("account enrollment no longer exists")?;
        same_inode(&self.file, &expected)?;
        let mut bytes = Vec::new();
        (&expected).take(8_193).read_to_end(&mut bytes)?;
        if bytes.len() > 8_192 || Policy::decode(&bytes, self.policy.uid)? != self.policy {
            bail!("account enrollment changed during this operation");
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct Custody {
    source: EnrollmentSource,
    home: CString,
    store: Chain,
}

impl Custody {
    pub(super) fn revalidate(&self, held: &File) -> Result<()> {
        self.source.revalidate()?;
        if native::user_home(self.source.policy.uid)? != self.home {
            bail!("OS account's home changed");
        }
        self.store.revalidate()?;
        if open_pending(
            self.store
                .parent()
                .context("missing account store parent")?,
            self.source.policy.uid,
        )? {
            bail!("account installation is incomplete; no reservation authority");
        }
        let journal = custody::open(
            self.store.last(),
            JOURNAL,
            Shape::private_file(self.source.policy.uid),
            false,
        )?
        .context("account journal disappeared")?;
        same_inode(held, &journal)?;
        native::verify_fs(held)
    }
}

pub(super) fn discover() -> Result<Option<AccountAuthority>> {
    let Some(source) = EnrollmentSource::discover()? else {
        return Ok(None);
    };
    if source.policy.enrollment != Enrollment::Enabled {
        return exit::fail(
            Failure::Denied,
            "account installation is not enabled by its administrator",
        );
    }
    let uid = source.policy.uid;
    let home = native::user_home(uid)?;
    let mut store = parent(&home, uid)?;
    if open_pending(store.last(), uid)? {
        bail!("pending account installation; no automatic recovery");
    }
    if !store.step(STORE, Shape::private_dir(uid))? {
        bail!("enrolled account journal is missing; it will not be recreated");
    }
    let file = custody::open(store.last(), JOURNAL, Shape::private_file(uid), true)?
        .context("enrolled account journal does not exist")?;
    native::verify_fs(&file)?;
    let journal = Journal::open(file, &source.policy.genesis()).map_err(|error| {
        let failure = if error == crate::application::admission::journal::Refusal::Busy {
            Failure::Busy
        } else {
            Failure::Denied
        };
        exit::error(failure, format!("account journal refused: {error:?}"))
    })?;
    let custody = Custody {
        source,
        home,
        store,
    };
    custody.revalidate(journal.held())?;
    Ok(Some(AccountAuthority { journal, custody }))
}

pub(super) fn initialize() -> Result<()> {
    let source =
        EnrollmentSource::discover()?.context("no explicit administrator Installing policy")?;
    if source.policy.enrollment != Enrollment::Installing {
        bail!("initialization is not permitted for an enabled account; no replacement attempted");
    }
    let uid = source.policy.uid;
    let home = native::user_home(uid)?;
    let mut parents = user_home(&home, uid)?;
    if !parents.step(PARENT, Shape::private_dir(uid))? {
        custody::make_dir(parents.last(), PARENT)?;
        if !parents.step(PARENT, Shape::private_dir(uid))? {
            bail!("app account folder could not be reopened");
        }
    }
    native::verify_fs(parents.last())?;
    if open_pending(parents.last(), uid)? {
        bail!("unfinished account installation; preserving pending store");
    }
    if custody::open(parents.last(), STORE, Shape::private_dir(uid), false)?.is_some() {
        bail!("account store already exists; no reset or adoption attempted");
    }
    publish(&source, &parents, uid)
}

fn publish(source: &EnrollmentSource, parents: &Chain, uid: u32) -> Result<()> {
    source.revalidate()?;
    parents.revalidate()?;
    custody::make_dir(parents.last(), PENDING)?;
    let pending = custody::open(parents.last(), PENDING, Shape::private_dir(uid), false)?
        .context("pending account installation disappeared")?;
    let mut file = custody::create_file(&pending, JOURNAL, uid)?;
    serde_json::to_writer(&mut file, &source.policy.genesis())?;
    file.write_all(b"\n")?;
    native::sync_file(&file)?;
    pending.sync_all()?;
    source.revalidate()?;
    parents.revalidate()?;
    let reopened = custody::open(parents.last(), PENDING, Shape::private_dir(uid), false)?
        .context("pending account installation disappeared")?;
    same_inode(&pending, &reopened)?;
    native::publish_directory(parents.last().as_raw_fd(), PENDING, STORE)?;
    parents.last().sync_all()?;
    let installed = custody::open(parents.last(), STORE, Shape::private_dir(uid), false)?
        .context("published account installation disappeared")?;
    same_inode(&pending, &installed)?;
    let readback = custody::open(&installed, JOURNAL, Shape::private_file(uid), true)?
        .context("published account journal disappeared")?;
    same_inode(&file, &readback)?;
    native::verify_fs(&readback)?;
    let verified = Journal::open(readback, &source.policy.genesis()).map_err(|error| {
        anyhow::anyhow!("new account journal could not be validated: {error:?}")
    })?;
    same_inode(&file, verified.held())?;
    source.revalidate()
}

fn user_home(home: &CStr, uid: u32) -> Result<Chain> {
    let mut chain = Chain::root()?;
    #[cfg(target_os = "macos")]
    let folder = c"Users";
    #[cfg(not(target_os = "macos"))]
    let folder = c"home";
    if !chain.step(folder, Shape::admin_dir())? || !chain.step(home, Shape::home(uid))? {
        bail!("OS-resolved account home has no qualified custody");
    }
    Ok(chain)
}

fn parent(home: &CStr, uid: u32) -> Result<Chain> {
    let mut chain = user_home(home, uid)?;
    if !chain.step(PARENT, Shape::private_dir(uid))? {
        bail!("enrolled account store is not initialized or is missing");
    }
    Ok(chain)
}

fn open_pending(parent: &File, uid: u32) -> Result<bool> {
    Ok(custody::open(parent, PENDING, Shape::private_dir(uid), false)?.is_some())
}
