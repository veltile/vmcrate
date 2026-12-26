//! Native owner and Create manifest custody. No caller path is followed as
//! a root source: exact user home, named regular inode and received RO FD
//! must agree; A2 compares these immutable bytes with the root catalog.
use super::super::effect_v2::target::{Manifest, home_chain, passwd_home};
use crate::custody::chain::Chain;
use anyhow::{Result, bail};
use host_command::{MAX_MANIFEST, TargetKey, hex};
use sha2::{Digest as _, Sha256};
use std::{
    fs::File,
    os::{fd::AsRawFd as _, unix::fs::FileExt as _},
    path::PathBuf,
};

pub(super) struct OwnerBinding {
    uid: u32,
    home: PathBuf,
    chain: Chain,
    path: String,
}
impl OwnerBinding {
    pub(super) fn open(uid: u32, target: &TargetKey) -> Result<Self> {
        if uid == 0 {
            bail!("root caller has no app manifest owner");
        }
        target.validate()?;
        let home = passwd_home(uid)?;
        let chain = home_chain(&home, uid)?;
        let path = home
            .join(&target.manifest_rel)
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF8 canonical manifest path"))?
            .to_owned();
        let digest: [u8; 32] = Sha256::digest(path.as_bytes()).into();
        if target.owner != format!("p{}", hex(&digest)) {
            bail!("declared owner differs from native home-relative path");
        }
        let owner = Self {
            uid,
            home,
            chain,
            path,
        };
        owner.verify(target)?;
        Ok(owner)
    }
    pub(super) fn verify(&self, target: &TargetKey) -> Result<()> {
        self.chain.revalidate()?;
        if passwd_home(self.uid)? != self.home
            || self.home.join(&target.manifest_rel).to_str() != Some(self.path.as_str())
        {
            bail!("native manifest owner path changed");
        }
        let digest: [u8; 32] = Sha256::digest(self.path.as_bytes()).into();
        if target.owner != format!("p{}", hex(&digest)) {
            bail!("native owner digest changed");
        }
        Ok(())
    }
    pub(super) fn path(&self) -> &str {
        &self.path
    }
}

fn require_passed(file: &File) -> Result<()> {
    // SAFETY: received owned descriptor, flag observations only.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    let status = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || status < 0
        || flags & libc::FD_CLOEXEC == 0
        || status & libc::O_ACCMODE != libc::O_RDONLY
        || status & libc::O_PATH != 0
        || !file.metadata()?.is_file()
    {
        bail!("Create requires one exact ordinary RO CLOEXEC manifest descriptor");
    }
    Ok(())
}

/// Holds exact named manifest and received descriptor across root admission.
pub(crate) struct V3Manifest {
    uid: u32,
    path: String,
    named: Manifest,
    passed: File,
    bytes: Vec<u8>,
    digest: [u8; 32],
}
impl V3Manifest {
    pub(super) fn open(owner: &OwnerBinding, target: &TargetKey, passed: File) -> Result<Self> {
        owner.verify(target)?;
        require_passed(&passed)?;
        let named = Manifest::open(&owner.home, owner.uid, &target.manifest_rel, &passed)?;
        let len = named.file().metadata()?.len();
        if len == 0 || len > MAX_MANIFEST as u64 {
            bail!("manifest extent refused");
        }
        let mut bytes = vec![0; usize::try_from(len)?];
        // Read the independently named held file, not the caller's shared cursor.
        named.file().read_exact_at(&mut bytes, 0)?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if target.manifest_sha256 != hex(&digest) {
            bail!("native manifest digest mismatch");
        }
        let held = Self {
            uid: owner.uid,
            path: owner.path.clone(),
            named,
            passed,
            bytes,
            digest,
        };
        held.verify()?;
        owner.verify(target)?;
        Ok(held)
    }
    pub(crate) fn verify(&self) -> Result<()> {
        require_passed(&self.passed)?;
        self.named.verify(self.uid, &self.passed)?;
        if self.named.file().metadata()?.len() != self.bytes.len() as u64 {
            bail!("manifest extent changed");
        }
        let mut current = vec![0; self.bytes.len()];
        self.named.file().read_exact_at(&mut current, 0)?;
        if current != self.bytes || <[u8; 32]>::from(Sha256::digest(&current)) != self.digest {
            bail!("manifest bytes changed");
        }
        self.named.verify(self.uid, &self.passed)
    }
    pub(crate) fn path(&self) -> &str {
        &self.path
    }
    pub(crate) const fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn v3_manifest_rejects_writable_or_special_descriptor() {
        use std::fs::OpenOptions;
        let writable = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap();
        let special = File::open("/dev/null").unwrap();
        assert!(require_passed(&writable).is_err());
        assert!(require_passed(&special).is_err());
    }
    #[test]
    fn v3_native_manifest_owner_bytes_and_inode_are_exact() {
        use std::{
            fs::{self, DirBuilder, OpenOptions},
            io::Write as _,
            os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
        };
        // Ordinary nonroot hosted native test only; no shared user fixture.
        let uid = unsafe { libc::geteuid() };
        assert_ne!(uid, 0);
        let home = passwd_home(uid).unwrap();
        let leaf = format!(
            ".veltile-v3-manifest-{}-{}",
            std::process::id(),
            super::super::frame::boot_ms().unwrap()
        );
        let root = home.join(&leaf);
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _fixture = Fixture(root.clone());
        let manifest = root.join("project.yaml");
        let alias = root.join("alias.yaml");
        for path in [&manifest, &alias] {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(b"native manifest fixture").unwrap();
        }
        let target = TargetKey {
            owner: format!(
                "p{}",
                hex(&<[u8; 32]>::from(Sha256::digest(
                    manifest.to_str().unwrap().as_bytes()
                )))
            ),
            machine: "alpha".into(),
            generation: "1".repeat(32),
            attempt: "2".repeat(32),
            disk_id: "2".repeat(32),
            manifest_rel: format!("{leaf}/project.yaml"),
            manifest_sha256: hex(&<[u8; 32]>::from(Sha256::digest(
                b"native manifest fixture",
            ))),
        };
        let owner = OwnerBinding::open(uid, &target).unwrap();
        assert!(V3Manifest::open(&owner, &target, File::open(&alias).unwrap()).is_err());
        let held = V3Manifest::open(&owner, &target, File::open(&manifest).unwrap()).unwrap();
        assert_eq!(held.bytes(), b"native manifest fixture");
        assert_eq!(held.path(), manifest.to_str().unwrap());
        held.verify().unwrap();
        fs::write(&manifest, b"different manifest bytes").unwrap();
        assert!(held.verify().is_err());
    }
}
