//! Independent administrator-provisioned v2 policy and shared enrollment
//! lock. No v1 adoption, repair, migration, or implicit initialization.
use super::super::super::{
    chain::{self, Chain, Shape},
    native, read_policy,
};
use super::peer;
use crate::{Policy, Provider, Safety, Target, ledger::SCHEMA_V2, storage::Journal};
use anyhow::{Context as _, Result, bail};
use std::{
    fs::{self, File},
    io,
};

const POLICY: &std::ffi::CStr = c"host-v2.json";
const STORE: &std::ffi::CStr = c"host-v2";
const PENDING: &std::ffi::CStr = c"host-v2.pending";
const LOCK: &std::ffi::CStr = c"enrollment.lock";
const JOURNAL: &std::ffi::CStr = c"journal";
const TIP: &std::ffi::CStr = c"ledger-tip";

fn chain_to(parts: &[&std::ffi::CStr]) -> Result<Chain> {
    let mut chain = Chain::root()?;
    for part in parts {
        if !chain.step(part, Shape::admin_dir())? {
            bail!("explicit root enrollment directory absent");
        }
    }
    chain.revalidate()?;
    Ok(chain)
}

fn require_absent(parent: &File, name: &std::ffi::CStr, shape: Shape) -> Result<()> {
    if chain::open(parent, name, shape)?.is_some() {
        bail!("incompatible or pending root enrollment retained");
    }
    Ok(())
}

#[derive(Debug)]
struct Guard {
    policy_dir: Chain,
    store_parent: Chain,
    lock: File,
    policy_file: File,
    raw: Vec<u8>,
    policy: Policy,
}

impl Guard {
    fn open() -> Result<Self> {
        if native::uid()? != 0 {
            bail!("native root administrator or broker required");
        }
        let policy_dir = chain_to(&[c"etc", c"veltile-compute"])?;
        let mut store_parent = chain_to(&[c"var", c"lib"])?;
        if !store_parent.step(c"veltile", Shape::private_dir(0))? {
            bail!("explicit private root store parent required");
        }
        let lock = chain::open(policy_dir.last(), LOCK, Shape::private_file(0))?
            .context("permanent root enrollment lock missing")?;
        lock.try_lock_shared()?;
        let policy_file = chain::open(policy_dir.last(), POLICY, Shape::admin_file())?
            .context("explicit v2 policy missing")?;
        let raw = read_policy(&policy_file)?;
        let policy: Policy = serde_json::from_slice(&raw)?;
        let mut enabled = policy.clone();
        enabled.enabled = true;
        if enabled.schema != SCHEMA_V2
            || !enabled.valid()
            || enabled.provider != Provider::LinuxFirecracker
            || !policy.enabled
        {
            bail!("v2 policy not in the required explicit enrollment state");
        }
        let guard = Self {
            policy_dir,
            store_parent,
            lock,
            policy_file,
            raw,
            policy,
        };
        guard.revalidate()?;
        Ok(guard)
    }

    fn revalidate(&self) -> Result<()> {
        if native::uid()? != 0 {
            bail!("root broker credentials changed");
        }
        self.policy_dir.revalidate()?;
        self.store_parent.revalidate()?;
        native::verify_fs(self.store_parent.last())?;
        require_absent(self.policy_dir.last(), c"host-v1.json", Shape::admin_file())?;
        require_absent(self.store_parent.last(), c"host-v1", Shape::private_dir(0))?;
        require_absent(
            self.store_parent.last(),
            c"host-v1.pending",
            Shape::private_dir(0),
        )?;
        match fs::symlink_metadata("/run/veltile/host-authority-v1.sock") {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => bail!("v1 listener present or unknown; v2 coexistence refused"),
        }
        let current = chain::open(self.policy_dir.last(), LOCK, Shape::private_file(0))?
            .context("permanent enrollment lock disappeared")?;
        chain::same_inode(&self.lock, &current)?;
        native::same_mount(&self.lock, &current)?;
        let policy = chain::open(self.policy_dir.last(), POLICY, Shape::admin_file())?
            .context("enrolled policy disappeared")?;
        chain::same_inode(&self.policy_file, &policy)?;
        native::same_mount(&self.policy_file, &policy)?;
        if read_policy(&policy)? != self.raw {
            bail!("enrollment policy bytes changed");
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(super) struct Enrollment {
    guard: Guard,
    store: File,
    broker: peer::BrokerExecutable,
}

impl Enrollment {
    pub(super) fn open() -> Result<Self> {
        let guard = Guard::open()?;
        require_absent(guard.store_parent.last(), PENDING, Shape::private_dir(0))?;
        let store = chain::open(guard.store_parent.last(), STORE, Shape::private_dir(0))?
            .context("explicit fresh v2 store missing")?;
        native::same_mount(guard.store_parent.last(), &store)?;
        let broker = peer::BrokerExecutable::open(
            guard
                .policy
                .broker_sha256
                .context("root broker pin missing")?,
        )?;
        let enrolled = Self {
            guard,
            store,
            broker,
        };
        enrolled.verify_fresh()?;
        Ok(enrolled)
    }

    pub(super) const fn policy(&self) -> &Policy {
        &self.guard.policy
    }

    fn journal(&self) -> Result<Journal> {
        self.guard.revalidate()?;
        require_absent(
            self.guard.store_parent.last(),
            PENDING,
            Shape::private_dir(0),
        )?;
        let current = chain::open(self.guard.store_parent.last(), STORE, Shape::private_dir(0))?
            .context("v2 store disappeared")?;
        chain::same_inode(&self.store, &current)?;
        native::same_mount(&self.store, &current)?;
        let file = chain::open(&self.store, JOURNAL, Shape::private_file(0))?
            .context("v2 journal missing")?;
        let tip =
            chain::open(&self.store, TIP, Shape::private_file(0))?.context("v2 anchor missing")?;
        native::verify_fs(&file)?;
        native::verify_fs(&tip)?;
        native::same_mount(&self.store, &file)?;
        native::same_mount(&self.store, &tip)?;
        Ok(Journal::open(file, tip, &self.guard.policy)?)
    }

    pub(super) fn verify_fresh(&self) -> Result<()> {
        self.broker.revalidate()?;
        let mut journal = self.journal()?;
        journal.require_fresh()?;
        let summary = journal.summary()?;
        if summary.active_leases != 0
            || summary.stopped_leases != 0
            || summary.charged != crate::Budget::default()
        {
            bail!("v2 store is not a fresh zero-charge installation");
        }
        self.guard.revalidate()?;
        let file = chain::open(&self.store, JOURNAL, Shape::private_file(0))?
            .context("v2 journal changed")?;
        let tip =
            chain::open(&self.store, TIP, Shape::private_file(0))?.context("v2 anchor changed")?;
        chain::same_inode(journal.held(), &file)?;
        chain::same_inode(journal.held_anchor(), &tip)?;
        native::same_mount(journal.held(), &file)?;
        native::same_mount(journal.held_anchor(), &tip)?;
        let current = chain::open(self.guard.store_parent.last(), STORE, Shape::private_dir(0))?
            .context("v2 store name changed")?;
        chain::same_inode(&self.store, &current)?;
        native::same_mount(&self.store, &current)?;
        journal.require_fresh()?;
        self.broker.revalidate()
    }

    /// No mutable ledger descriptor is opened on this Linux slice. The
    /// actual physical witness is unavailable; logical quota cannot grant.
    /// This endpoint cannot reserve resources or issue an execution permit.
    pub(super) fn prepare(&self, target: &Target) -> Result<()> {
        self.verify_fresh()?;
        if !target.valid(self.policy()) {
            bail!("invalid verified v2 target");
        }
        // Even an excessive conservative logical disk estimate is not
        // physical free headroom or authorization.
        if Safety::sample().require_normal().is_err() {
            return Ok(());
        }
        bail!("native v2 provider permit and dispatch are not implemented")
    }
}
