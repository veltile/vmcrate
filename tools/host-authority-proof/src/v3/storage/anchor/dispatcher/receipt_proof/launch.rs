//! Exact first-attempt launch commitment, provider identity and storage.
use super::super::custody::HeldRootScope;
use super::{Evidence, LIMIT, Root, hash, hex};
use crate::{
    Decision, Refusal,
    v3::schema::{CommitProof, StorageIdentity, Target},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::Read as _,
    os::{
        fd::{AsRawFd as _, FromRawFd as _},
        unix::fs::MetadataExt as _,
    },
};

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Provider {
    pub(super) pid: u32,
    pub(super) birth: u64,
    pub(super) pidfs_device: u64,
    pub(super) pidfs_inode: u64,
}
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Binding {
    name: String,
    generation: String,
    attempt: String,
    owner: String,
    disk: String,
    image_digest: String,
    spec_sha256: String,
}
impl Binding {
    fn expected(target: &Target) -> Self {
        let key = &target.binding.key;
        Self {
            name: key.machine.clone(),
            generation: key.generation.clone(),
            attempt: target.attempt.clone(),
            owner: key.owner.clone(),
            disk: target.binding.disk_id.clone(),
            image_digest: format!("sha256:{}", hex(target.binding.image_sha256)),
            spec_sha256: hex(target.spec_sha256),
        }
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: String,
    binding: Binding,
    cid: u32,
    boot: String,
    ordinal: u32,
    shutdown_nonce: String,
    previous: Option<Value>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    schema: String,
    binding: Binding,
    boot: String,
    cid: u32,
    provider: Provider,
    intent_sha256: String,
    marker_sha256: String,
    manifest_sha256: String,
    backing: StorageIdentity,
    jail: StorageIdentity,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    provider: String,
    jails: Vec<String>,
    workspace: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Disk {
    disk_id: String,
    digest: String,
}
pub(super) struct Launch {
    pub(super) proof: CommitProof,
    commit: Commit,
    pub(super) shutdown_nonce: String,
}
impl Launch {
    pub(super) fn slot_hashes(&self) -> (&str, &str) {
        (&self.commit.marker_sha256, &self.commit.manifest_sha256)
    }
    pub(super) fn binding(&self) -> Value {
        json!(self.commit.binding)
    }
    pub(super) fn provider(&self) -> Value {
        json!(self.commit.provider)
    }
    pub(super) fn ready(&self) -> Value {
        let b = &self.commit.binding;
        json!({"name":b.name,"generation":b.generation,"owner":b.owner,"attempt":b.attempt,"spec_sha256":b.spec_sha256,"commit_sha256":hex(self.proof.launch_commit_sha256),"provider":self.commit.provider})
    }
    pub(super) fn read(
        evidence: &mut Evidence,
        scope: &HeldRootScope,
        target: &Target,
    ) -> Decision<Self> {
        let launch = Self::historical(evidence, scope, target)?;
        verify_storage(evidence, scope, target, &launch.commit)?;
        Ok(launch)
    }
    pub(super) fn historical(
        evidence: &mut Evidence,
        scope: &HeldRootScope,
        target: &Target,
    ) -> Decision<Self> {
        let i = record(evidence, scope, target, "firecracker-intent.json")?;
        let c = record(evidence, scope, target, "firecracker-commit.json")?;
        let intent: Intent = decode(&i)?;
        let commit: Commit = decode(&c)?;
        if intent.schema != "veltile.dev/firecracker-launch-intent/v1"
            || commit.schema != "veltile.dev/firecracker-launch-commit/v1"
            || intent.binding != Binding::expected(target)
            || intent.binding != commit.binding
            || intent.ordinal != 0
            || intent.previous.is_some()
            || target.attempt != target.binding.disk_id
            || intent.boot != target.boot_id
            || commit.boot != target.boot_id
            || intent.cid != commit.cid
            || commit.intent_sha256 != hex(hash(&i))
            || !valid_hex(&intent.shutdown_nonce, 32)
        {
            return Err(Refusal::Identity);
        }
        let proof = CommitProof {
            launch_intent_sha256: hash(&i),
            launch_commit_sha256: hash(&c),
            spec_sha256: target.spec_sha256,
            boot_id: commit.boot.clone(),
            backing: commit.backing,
            jail: commit.jail,
            pid: commit.provider.pid,
            process_birth: commit.provider.birth,
            pidfs_device: commit.provider.pidfs_device,
            pidfs_inode: commit.provider.pidfs_inode,
            cid: commit.cid,
        };
        if !proof.valid(target) {
            return Err(Refusal::Identity);
        }
        Ok(Self {
            proof,
            commit,
            shutdown_nonce: intent.shutdown_nonce,
        })
    }
}
pub(super) fn decode<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Decision<T> {
    serde_json::from_slice(raw).map_err(|_| Refusal::Corrupt)
}
pub(super) fn valid_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes().any(|b| b != b'0')
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(super) fn record(
    e: &mut Evidence,
    scope: &HeldRootScope,
    target: &Target,
    suffix: &str,
) -> Decision<Vec<u8>> {
    e.record(
        scope,
        Root::Engine,
        &[
            "locks",
            &format!(
                "{}.{}.{}",
                target.binding.key.machine, target.attempt, suffix
            ),
        ],
        LIMIT,
    )
}
fn verify_storage(
    e: &mut Evidence,
    scope: &HeldRootScope,
    target: &Target,
    commit: &Commit,
) -> Decision<()> {
    let name = &target.binding.key.machine;
    let attempt = &target.attempt;
    let marker = e.record(
        scope,
        Root::Engine,
        &[name, "attempts", attempt, "instance.json"],
        LIMIT,
    )?;
    let manifest = e.record(
        scope,
        Root::Engine,
        &[name, "attempts", attempt, "provider.json"],
        LIMIT,
    )?;
    let disk: Disk = decode(&e.record(scope, Root::Engine, &[name, "disk.json"], 4096)?)?;
    if commit.marker_sha256 != hex(hash(&marker))
        || commit.manifest_sha256 != hex(hash(&manifest))
        || disk.disk_id != target.binding.disk_id
        || disk.digest != commit.binding.image_digest
    {
        return Err(Refusal::Identity);
    }
    check_marker(&marker, commit)?;
    let m: Manifest = decode(&manifest)?;
    let workspace = format!("workspace-{name}-{}.ext4", target.binding.key.generation);
    let jail_hash = hex(hash(attempt.as_bytes()));
    let jail_id = &jail_hash[..16];
    if m.provider != "firecracker"
        || m.workspace != workspace
        || m.jails != [format!("firecracker/{jail_id}")]
    {
        return Err(Refusal::Identity);
    }
    if e.disk(scope, &[&workspace], 2, target.workspace_bytes)? != commit.backing
        || e.directory(scope, &["firecracker", jail_id])? != commit.jail
        || e.disk(
            scope,
            &["firecracker", jail_id, "root", "workspace.img"],
            2,
            target.workspace_bytes,
        )? != commit.backing
    {
        return Err(Refusal::Identity);
    }
    Ok(())
}
fn check_marker(raw: &[u8], commit: &Commit) -> Decision<()> {
    let marker: Value = decode(raw)?;
    if marker["pid"] != commit.provider.pid
        || marker["proc_start"] != commit.provider.birth
        || marker["generation"] != commit.binding.generation
        || marker["attempt_id"] != commit.binding.attempt
        || marker["owner_run_id"] != commit.binding.owner
        || marker["disk_id"] != commit.binding.disk
        || marker["vsock_cid"] != commit.cid
        || marker["transport"] != "vsock"
        || marker["forwards"] != json!([])
    {
        return Err(Refusal::Identity);
    }
    Ok(())
}
pub(super) fn require_no_stop(scope: &HeldRootScope, target: &Target) -> Decision<()> {
    for s in [
        "firecracker-stop-intent.json",
        "firecracker-terminal.json",
        "firecracker-child-wait.json",
        "firecracker-qualified-terminal.json",
    ] {
        super::files::absent(
            scope,
            Root::Engine,
            &[
                "locks",
                &format!("{}.{}.{}", target.binding.key.machine, target.attempt, s),
            ],
        )?;
    }
    super::files::absent(
        scope,
        Root::Engine,
        &[
            "locks",
            &format!(
                "{}.{}.firecracker-purge",
                target.binding.key.machine, target.binding.key.generation
            ),
        ],
    )?;
    super::files::absent(
        scope,
        Root::Engine,
        &[
            "locks",
            &format!("{}.purge-pending", target.binding.key.machine),
        ],
    )
}
fn proc_text(path: &str) -> Decision<String> {
    let mut text = String::new();
    File::open(path)?.take(16385).read_to_string(&mut text)?;
    if text.len() > 16384 {
        return Err(Refusal::Identity);
    }
    Ok(text)
}
fn birth(pid: u32) -> Decision<(u64, u32)> {
    let stat = proc_text(&format!("/proc/{pid}/stat"))?;
    let (prefix, rest) = stat.rsplit_once(") ").ok_or(Refusal::Identity)?;
    if prefix.split_once(" (").map(|(p, _)| p.parse::<u32>().ok()) != Some(Some(pid)) {
        return Err(Refusal::Identity);
    }
    let fields: Vec<_> = rest.split_whitespace().collect();
    if !matches!(
        fields.first().copied(),
        Some("R" | "S" | "D" | "T" | "t" | "I" | "W" | "P")
    ) {
        return Err(Refusal::Uncertain);
    }
    Ok((
        fields
            .get(19)
            .and_then(|x| x.parse().ok())
            .ok_or(Refusal::Identity)?,
        fields
            .get(1)
            .and_then(|x| x.parse().ok())
            .ok_or(Refusal::Identity)?,
    ))
}
pub(super) fn require_live(pidfd: &File, proof: &CommitProof) -> Decision<()> {
    let id =
        crate::custody::pidfd_identity(pidfd, proof.pid, true).map_err(|_| Refusal::Identity)?;
    if id != (proof.pidfs_device, proof.pidfs_inode) || birth(proof.pid)?.0 != proof.process_birth {
        return Err(Refusal::Identity);
    }
    if crate::custody::pidfd_identity(pidfd, proof.pid, true).map_err(|_| Refusal::Identity)? != id
    {
        return Err(Refusal::Identity);
    }
    Ok(())
}
pub(super) struct ProviderContext {
    parent: u32,
    cgroup: String,
    cgroup_seal: StorageIdentity,
    cgroup_fd: File,
}
impl ProviderContext {
    pub(super) fn new(dispatch: &Value) -> Decision<Self> {
        let parent = u32::try_from(
            dispatch["worker"]["pid"]
                .as_u64()
                .ok_or(Refusal::Identity)?,
        )
        .map_err(|_| Refusal::Identity)?;
        let cgroup = dispatch["provider_cgroup_rel"]
            .as_str()
            .ok_or(Refusal::Identity)?
            .to_owned();
        if parent < 2 || cgroup != "veltile/provider/catalog" {
            return Err(Refusal::Identity);
        }
        let cgroup_seal: StorageIdentity =
            serde_json::from_value(dispatch["provider_cgroup_seal"].clone())
                .map_err(|_| Refusal::Corrupt)?;
        let cgroup_fd = open_provider_cgroup()?;
        if cgroup_identity(&cgroup_fd)? != cgroup_seal {
            return Err(Refusal::Identity);
        }
        Ok(Self {
            parent,
            cgroup,
            cgroup_seal,
            cgroup_fd,
        })
    }
    pub(super) fn require(&self, pidfd: &File, proof: &CommitProof) -> Decision<()> {
        require_live(pidfd, proof)?;
        if cgroup_identity(&self.cgroup_fd)? != self.cgroup_seal
            || cgroup_identity(&open_provider_cgroup()?)? != self.cgroup_seal
        {
            return Err(Refusal::Identity);
        }
        if birth(proof.pid)?.1 != self.parent
            || proc_text(&format!("/proc/{}/cgroup", proof.pid))?
                != format!("0::/{}\n", self.cgroup)
        {
            return Err(Refusal::Identity);
        }
        require_live(pidfd, proof)
    }
    pub(super) fn hold(&self, proof: &CommitProof) -> Decision<File> {
        // SAFETY: read-only pidfd acquisition, no signal or other process effect.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, proof.pid, 0) };
        let fd = i32::try_from(raw).map_err(|_| Refusal::Identity)?;
        if fd < 0 {
            return Err(Refusal::Uncertain);
        }
        // SAFETY: successful pidfd_open returned one fresh owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        self.require(&file, proof)?;
        Ok(file)
    }
}

fn cgroup_identity(file: &File) -> Decision<StorageIdentity> {
    let meta = file.metadata()?;
    let mut raw = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: retained file descriptor and writable result storage.
    if unsafe { libc::fstatfs(file.as_raw_fd(), raw.as_mut_ptr()) } != 0 {
        return Err(Refusal::Identity);
    }
    // SAFETY: successful fstatfs initialized the result.
    if i128::from(unsafe { raw.assume_init() }.f_type) != 0x6367_7270
        || !meta.is_dir()
        || meta.uid() != 0
        || meta.mode() & 0o7022 != 0
    {
        return Err(Refusal::Identity);
    }
    let info = proc_text(&format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    let mut mounts = info.lines().filter_map(|x| x.strip_prefix("mnt_id:"));
    let mount = mounts
        .next()
        .and_then(|m| m.trim().parse::<u64>().ok())
        .filter(|m| *m != 0)
        .ok_or(Refusal::Identity)?;
    if mounts.next().is_some() || meta.dev() == 0 || meta.ino() == 0 {
        return Err(Refusal::Identity);
    }
    Ok(StorageIdentity {
        device: meta.dev(),
        inode: meta.ino(),
        mount,
    })
}
fn open_provider_cgroup() -> Decision<File> {
    use super::super::custody::open_child;
    let mut directory = File::open("/")?;
    for name in [c"sys", c"fs", c"cgroup"] {
        directory = open_child(&directory, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
    }
    let id = cgroup_identity(&directory)?;
    for name in [c"veltile", c"provider", c"catalog"] {
        directory = open_child(&directory, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let current = cgroup_identity(&directory)?;
        if current.device != id.device || current.mount != id.mount {
            return Err(Refusal::Identity);
        }
    }
    Ok(directory)
}
