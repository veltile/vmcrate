//! Fixed OS-global root-owned authority namespace, never caller HOME.
mod chain;
#[cfg(target_os = "linux")]
mod inspection;
#[cfg(target_os = "linux")]
pub(crate) use inspection::serve as serve_inspection;
#[cfg(any(target_os = "macos", test))]
mod darwin_acl;
mod native;

use crate::ledger::{Event, Policy, Provider, Summary};
use crate::storage::{Journal, Recorded, sync};
use crate::{
    PeerIdentity, Safety, VerifiedCancel, VerifiedCommit, VerifiedResume, VerifiedRetirement,
    VerifiedStop, VerifiedTarget,
};
use anyhow::{Context, Result, bail};
use chain::{Chain, Shape, same_inode};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

const POLICY: &std::ffi::CStr = c"host-v1.json";
const STORE: &std::ffi::CStr = c"host-v1";
const PENDING: &std::ffi::CStr = c"host-v1.pending";
const JOURNAL: &std::ffi::CStr = c"journal";
const TIP: &std::ffi::CStr = c"ledger-tip";

#[derive(Debug)]
struct Source {
    path: Chain,
    file: File,
    raw: Vec<u8>,
    policy: Policy,
}
impl Source {
    fn open() -> Result<Self> {
        if native::uid()? != 0 {
            bail!("root broker credentials required");
        }
        #[cfg(target_os = "macos")]
        let names = [c"private", c"etc", c"veltile-compute"];
        #[cfg(not(target_os = "macos"))]
        let names = [c"etc", c"veltile-compute"];
        let mut path = Chain::root()?;
        for name in names {
            if !path.step(name, Shape::admin_dir())? {
                bail!("fixed host policy directory absent");
            }
        }
        let file = chain::open(path.last(), POLICY, Shape::admin_file(), false)?
            .context("explicit host policy required")?;
        let raw = read_policy(&file)?;
        let policy: Policy = serde_json::from_slice(&raw)?;
        let mut enabled = policy.clone();
        enabled.enabled = true;
        if !enabled.valid()
            || !matches!(
                (std::env::consts::OS, enabled.provider),
                ("macos", Provider::MacVz) | ("linux", Provider::LinuxFirecracker)
            )
        {
            bail!("invalid host enrollment identity, authorized UIDs or budget");
        }
        let source = Self {
            path,
            file,
            raw,
            policy,
        };
        source.revalidate()?;
        Ok(source)
    }
    fn revalidate(&self) -> Result<()> {
        if native::uid()? != 0 {
            bail!("host authority credentials changed");
        }
        self.path.revalidate()?;
        let file = chain::open(self.path.last(), POLICY, Shape::admin_file(), false)?
            .context("host policy disappeared")?;
        same_inode(&self.file, &file)?;
        native::same_mount(&self.file, &file)?;
        if read_policy(&file)? != self.raw {
            bail!("host policy bytes changed");
        }
        Ok(())
    }
}
fn read_policy(file: &File) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    file.take(8193).read_to_end(&mut raw)?;
    if raw.is_empty() || raw.len() > 8192 {
        bail!("host policy size invalid");
    }
    Ok(raw)
}
fn store_parent() -> Result<Chain> {
    #[cfg(target_os = "macos")]
    let names = [c"private", c"var", c"db"];
    #[cfg(not(target_os = "macos"))]
    let names = [c"var", c"lib"];
    let mut path = Chain::root()?;
    for name in names {
        if !path.step(name, Shape::admin_dir())? {
            bail!("host store anchor absent");
        }
    }
    let parent = path.last().try_clone()?;
    if !path.step(c"veltile", Shape::private_dir(0))? {
        bail!("explicit administrator host store parent required");
    }
    native::same_mount(&parent, path.last())?;
    native::verify_fs(path.last())?;
    path.revalidate()?;
    Ok(path)
}
fn no_pending(parent: &File) -> Result<()> {
    if chain::open(parent, PENDING, Shape::private_dir(0), false)?.is_some() {
        bail!("pending host installation retained; no automatic recovery");
    }
    Ok(())
}

/// Single root-owned host ledger held exclusively across a transaction.
/// This private proof library has no listener or provider effect.
#[derive(Debug)]
pub struct HostAuthority {
    source: Source,
    store: Chain,
    journal: Journal,
}
impl HostAuthority {
    /// Explicit administrator provisioning only; never creates on discovery.
    /// Policy must be Installing (enabled false); admin must change
    /// only enabled to true after exact genesis publication.
    pub fn initialize() -> Result<()> {
        let source = Source::open()?;
        if source.policy.enabled {
            bail!("host initialization requires disabled Installing policy");
        }
        let parent = store_parent()?;
        no_pending(parent.last())?;
        if chain::open(parent.last(), STORE, Shape::private_dir(0), false)?.is_some() {
            bail!("host store already exists; no migration or reset");
        }
        source.revalidate()?;
        parent.revalidate()?;
        chain::make_dir(parent.last(), PENDING)?;
        let pending = chain::open(parent.last(), PENDING, Shape::private_dir(0), false)?
            .context("pending host store absent")?;
        native::same_mount(parent.last(), &pending)?;
        let mut file = chain::create_file(&pending, JOURNAL, 0)?;
        native::same_mount(&pending, &file)?;
        let mut genesis = source.policy.clone();
        genesis.enabled = true;
        serde_json::to_writer(&mut file, &genesis)?;
        file.write_all(b"\n")?;
        sync(&file)?;
        let mut anchor = chain::create_file(&pending, TIP, 0)?;
        native::same_mount(&pending, &anchor)?;
        Journal::initialize_anchor(&mut file, &mut anchor, &genesis)?;
        pending.sync_all()?;
        source.revalidate()?;
        parent.revalidate()?;
        let now = chain::open(parent.last(), PENDING, Shape::private_dir(0), false)?
            .context("pending host store lost")?;
        same_inode(&pending, &now)?;
        native::same_mount(&pending, &now)?;
        native::publish_directory(parent.last().as_raw_fd(), PENDING, STORE)?;
        parent.last().sync_all()?;
        let installed = chain::open(parent.last(), STORE, Shape::private_dir(0), false)?
            .context("published host store missing")?;
        same_inode(&pending, &installed)?;
        native::same_mount(&pending, &installed)?;
        let readback = chain::open(&installed, JOURNAL, Shape::private_file(0), true)?
            .context("published host journal missing")?;
        same_inode(&file, &readback)?;
        native::same_mount(&file, &readback)?;
        let tip_readback = chain::open(&installed, TIP, Shape::private_file(0), true)?
            .context("published host tip missing")?;
        same_inode(&anchor, &tip_readback)?;
        native::same_mount(&anchor, &tip_readback)?;
        let verified = Journal::open(readback, tip_readback, &genesis)?;
        same_inode(&file, verified.held())?;
        source.revalidate()
    }
    /// Existing explicit Enabled host scope only; no bootstrap on missing.
    pub fn open() -> Result<Self> {
        let source = Source::open()?;
        if !source.policy.enabled {
            bail!("host policy not Enabled");
        }
        let mut store = store_parent()?;
        no_pending(store.last())?;
        let parent = store.last().try_clone()?;
        if !store.step(STORE, Shape::private_dir(0))? {
            bail!("enrolled host journal absent; no reset");
        }
        native::same_mount(&parent, store.last())?;
        let file = chain::open(store.last(), JOURNAL, Shape::private_file(0), true)?
            .context("existing host journal absent")?;
        native::verify_fs(&file)?;
        native::same_mount(store.last(), &file)?;
        let anchor = chain::open(store.last(), TIP, Shape::private_file(0), true)?
            .context("existing host tip absent; no reset")?;
        native::verify_fs(&anchor)?;
        native::same_mount(store.last(), &anchor)?;
        let journal = Journal::open(file, anchor, &source.policy)?;
        let value = Self {
            source,
            store,
            journal,
        };
        value.revalidate()?;
        Ok(value)
    }
    fn revalidate(&self) -> Result<()> {
        self.source.revalidate()?;
        self.store.revalidate()?;
        no_pending(self.store.parent().context("host store parent missing")?)?;
        let current = chain::open(self.store.last(), JOURNAL, Shape::private_file(0), false)?
            .context("host journal disappeared")?;
        same_inode(self.journal.held(), &current)?;
        native::same_mount(self.journal.held(), &current)?;
        native::verify_fs(&current)?;
        let anchor = chain::open(self.store.last(), TIP, Shape::private_file(0), false)?
            .context("host tip disappeared")?;
        same_inode(self.journal.held_anchor(), &anchor)?;
        native::same_mount(self.journal.held_anchor(), &anchor)?;
        native::verify_fs(&anchor)
    }
    pub fn summary(&mut self) -> Result<Summary> {
        self.revalidate()?;
        Ok(self.journal.summary()?)
    }
    fn check_peer(&self, peer: &PeerIdentity, target: &crate::Target) -> Result<()> {
        crate::peer::authorize_target(peer, target, &self.source.policy)?;
        let exact_scope = &target.binding.scope;
        if exact_scope.state_device != self.journal.held().metadata()?.dev()
            || exact_scope.state_mount_id != native::mount_id(self.journal.held())?
        {
            bail!("authenticated peer or exact host lease binding refused");
        }
        Ok(())
    }
    fn record(&mut self, event: Event, growth: bool) -> Result<Recorded> {
        self.revalidate()?;
        let safety = if growth {
            native::host_ceiling(self.source.policy.limit)?;
            let mut charged = self.journal.summary()?.charged;
            if let Event::Reserve(targets) = &event {
                charged = targets
                    .iter()
                    .try_fold(charged, |sum, target| sum.add(target.binding.compute))?;
            }
            native::disk_guard(
                self.journal.held(),
                self.source.policy.limit.disk_bytes,
                charged.disk_bytes,
            )?;
            Some(Safety::sample())
        } else {
            None
        };
        let result = self.journal.record(event, safety)?;
        self.revalidate()?;
        Ok(result)
    }
    pub fn reserve(&mut self, peer: PeerIdentity, targets: &[VerifiedTarget]) -> Result<Recorded> {
        for t in targets {
            peer.verify_binding(&t.1)?;
            self.check_peer(&peer, &t.0)?;
        }
        self.record(
            Event::Reserve(targets.iter().map(|t| t.0.clone()).collect()),
            true,
        )
    }
    /// Records uncertainty before a future verified native provider call.
    /// No provider-effect permit is returned.
    pub fn mark_may_dispatch(
        &mut self,
        peer: PeerIdentity,
        target: &VerifiedTarget,
    ) -> Result<Recorded> {
        peer.verify_binding(&target.1)?;
        self.check_peer(&peer, &target.0)?;
        self.record(Event::Dispatch(target.0.clone()), true)
    }
    pub fn commit(&mut self, peer: PeerIdentity, proof: &VerifiedCommit) -> Result<Recorded> {
        peer.verify_binding(&proof.request)?;
        self.check_peer(&peer, &proof.target)?;
        self.record(
            Event::Commit {
                target: proof.target.clone(),
                start_sha256: proof.start_sha256,
            },
            false,
        )
    }
    pub fn stop(&mut self, peer: PeerIdentity, proof: &VerifiedStop) -> Result<Recorded> {
        peer.verify_binding(&proof.request)?;
        self.check_peer(&peer, &proof.target)?;
        self.record(
            Event::Stop {
                target: proof.target.clone(),
                proof: proof.proof,
            },
            false,
        )
    }
    pub fn resume(&mut self, peer: PeerIdentity, proof: &VerifiedResume) -> Result<Recorded> {
        peer.verify_binding(&proof.request)?;
        self.check_peer(&peer, &proof.previous)?;
        self.record(
            Event::Resume {
                previous: proof.previous.clone(),
                previous_terminal_sha256: proof.previous_terminal_sha256,
                next_attempt: proof.next_attempt.clone(),
            },
            true,
        )
    }
    pub fn cancel(&mut self, peer: PeerIdentity, proof: &VerifiedCancel) -> Result<Recorded> {
        peer.verify_binding(&proof.request)?;
        self.check_peer(&peer, &proof.target)?;
        self.record(
            Event::Cancel {
                target: proof.target.clone(),
                never_dispatched_sha256: proof.never_dispatched_sha256,
            },
            false,
        )
    }
    pub fn retire(&mut self, peer: PeerIdentity, proof: &VerifiedRetirement) -> Result<Recorded> {
        peer.verify_binding(&proof.request)?;
        self.check_peer(&peer, &proof.target)?;
        self.record(
            Event::Purge {
                target: proof.target.clone(),
                retired: proof.retired.clone(),
                proof: proof.proof.clone(),
            },
            false,
        )
    }
}
