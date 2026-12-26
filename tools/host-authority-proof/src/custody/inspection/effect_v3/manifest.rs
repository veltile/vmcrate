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
        let held = Self::from_named(owner.uid, owner.path.clone(), target, named, passed)?;
        owner.verify(target)?;
        Ok(held)
    }
    fn from_named(
        uid: u32,
        path: String,
        target: &TargetKey,
        named: Manifest,
        passed: File,
    ) -> Result<Self> {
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
            uid,
            path,
            named,
            passed,
            bytes,
            digest,
        };
        held.verify()?;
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
    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn fixture() -> Fixture {
        use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt as _};
        let leaf = format!(
            "veltile-v3-manifest-{}-{}",
            std::process::id(),
            super::super::frame::boot_ms().unwrap()
        );
        let root = std::env::temp_dir().join(leaf);
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        Fixture(root)
    }
    fn target(path: &std::path::Path, relative: &str) -> TargetKey {
        let owner: [u8; 32] = Sha256::digest(path.to_str().unwrap().as_bytes()).into();
        let manifest: [u8; 32] = Sha256::digest(b"native manifest fixture").into();
        TargetKey {
            owner: format!("p{}", hex(&owner)),
            machine: "alpha".into(),
            generation: "1".repeat(32),
            attempt: "2".repeat(32),
            disk_id: "2".repeat(32),
            manifest_rel: relative.into(),
            manifest_sha256: hex(&manifest),
        }
    }
    fn set_test_acl(file: &File, uid: u32) {
        // Linux POSIX ACL xattr version 2, owner RW, one additional user
        // with zero permissions, group/mask/other zero. An extended ACL
        // must be refused even though ordinary permission bits stay 0600.
        let mut bytes = 2_u32.to_le_bytes().to_vec();
        for (tag, mode, id) in [
            (1_u16, 6_u16, u32::MAX),
            (2, 0, uid.checked_add(1).unwrap()),
            (4, 0, u32::MAX),
            (16, 0, u32::MAX),
            (32, 0, u32::MAX),
        ] {
            bytes.extend_from_slice(&tag.to_le_bytes());
            bytes.extend_from_slice(&mode.to_le_bytes());
            bytes.extend_from_slice(&id.to_le_bytes());
        }
        // SAFETY: exact newly created test-owned regular file and valid
        // bounded ACL xattr bytes; no user or root authority file touched.
        let result = unsafe {
            libc::fsetxattr(
                file.as_raw_fd(),
                c"system.posix_acl_access".as_ptr(),
                bytes.as_ptr().cast(),
                bytes.len(),
                0,
            )
        };
        assert_eq!(result, 0, "native ext-family ACL fixture must be supported");
    }
    fn open_fixture(
        root: &std::path::Path,
        uid: u32,
        target: &TargetKey,
        passed: File,
    ) -> Result<V3Manifest> {
        target.validate()?;
        require_passed(&passed)?;
        let parent = Chain::fixture_private(root, uid)?;
        let named = Manifest::open_parent(parent, "project.yaml", uid, &passed)?;
        let path = root.join("project.yaml").to_str().unwrap().to_owned();
        V3Manifest::from_named(uid, path, target, named, passed)
    }
    #[test]
    fn v3_native_manifest_owner_bytes_and_inode_are_exact() {
        use std::{
            fs::{self, OpenOptions},
            io::Write as _,
            os::unix::fs::OpenOptionsExt as _,
        };
        // Same-user actual descriptor fixture, always exercises the real
        // file shape/ACL/readback checks without trusting a CI image's home.
        let uid = unsafe { libc::geteuid() };
        assert_ne!(uid, 0);
        let fixture = fixture();
        let root = &fixture.0;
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
        let expected = target(&manifest, "project.yaml");
        assert!(open_fixture(root, uid, &expected, File::open(&alias).unwrap()).is_err());
        let held = open_fixture(root, uid, &expected, File::open(&manifest).unwrap()).unwrap();
        assert_eq!(held.bytes(), b"native manifest fixture");
        assert_eq!(held.path(), manifest.to_str().unwrap());
        held.verify().unwrap();
        let mut wrong_digest = expected.clone();
        wrong_digest.manifest_sha256 = "f".repeat(64);
        assert!(open_fixture(root, uid, &wrong_digest, File::open(&manifest).unwrap()).is_err());
        // Native ACL refusal on the exact fixture inode, not an unrelated
        // shape error. The positive descriptor above already succeeded.
        set_test_acl(&File::open(&manifest).unwrap(), uid);
        assert!(
            held.verify()
                .is_err_and(|error| error.to_string().contains("ACL"))
        );
        assert!(
            open_fixture(root, uid, &expected, File::open(&manifest).unwrap())
                .is_err_and(|error| error.to_string().contains("ACL"))
        );
        // Independently prove changed bytes without an ACL guard masking it.
        let other = target(&alias, "alias.yaml");
        let parent = Chain::fixture_private(root, uid).unwrap();
        let passed = File::open(&alias).unwrap();
        let named = Manifest::open_parent(parent, "alias.yaml", uid, &passed).unwrap();
        let other_held =
            V3Manifest::from_named(uid, alias.to_str().unwrap().into(), &other, named, passed)
                .unwrap();
        fs::write(&alias, b"different manifest bytes").unwrap();
        assert!(other_held.verify().is_err());
        // The actual production passwd-home guard is still exercised; if
        // the runner admin configured an ACL, the correct result is refusal.
        let home = passwd_home(uid).unwrap();
        let native_target = target(&home.join("project.yaml"), "project.yaml");
        assert_eq!(
            OwnerBinding::open(uid, &native_target).is_ok(),
            home_chain(&home, uid).is_ok()
        );
        let mut wrong_owner = native_target;
        wrong_owner.owner = format!("p{}", "f".repeat(64));
        assert!(OwnerBinding::open(uid, &wrong_owner).is_err());
    }
}
