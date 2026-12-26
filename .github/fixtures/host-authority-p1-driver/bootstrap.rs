//! Unshipped test-only bootstrap for the dedicated diskless Linux guest.
//! Calls the actual authority library; never supplies an effect permit.
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use veltile_host_authority_proof::{Budget, HostAuthority, Policy, Provider};
mod cases;
const ROOT: &str = "/run/veltile-host-proof";
const APP: &str = "/opt/p1-fixture/vmcrate";
const ENGINE: &str = "/opt/p1-fixture/vmicro";
const SERVICE: &str = "/opt/p1-fixture/veltile-host-authorityd";
const POLICY_DIR: &str = "/etc/veltile-compute";
const STORE_DIR: &str = "/var/lib/veltile";
const RUN_DIR: &str = "/run/veltile";
const POLICY: &str = "/etc/veltile-compute/host-v1.json";
fn digest(path: &str) -> Result<[u8; 32]> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let before = f.metadata()?;
    ensure!(
        before.is_file()
            && before.uid() == 0
            && before.nlink() == 1
            && before.mode() & 0o7022 == 0
            && before.len() > 0
            && before.len() <= 128 * 1024 * 1024,
        "fixture executable custody"
    );
    let mut h = Sha256::new();
    let mut buf = [0u8; 16384];
    let mut length = 0u64;
    let mut bounded = (&mut f).take(before.len() + 1);
    loop {
        let n = bounded.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        length += u64::try_from(n)?;
    }
    let after = f.metadata()?;
    let named = fs::symlink_metadata(path)?;
    let identity = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.uid(),
            m.gid(),
            m.mode(),
            m.nlink(),
            m.len(),
            m.ctime(),
            m.ctime_nsec(),
            m.mtime(),
            m.mtime_nsec(),
        )
    };
    ensure!(
        identity(&before) == identity(&after) && identity(&before) == identity(&named),
        "complete executable custody changed"
    );
    ensure!(
        (
            before.dev(),
            before.ino(),
            before.len(),
            before.ctime(),
            before.ctime_nsec(),
            before.mtime(),
            before.mtime_nsec()
        ) == (
            after.dev(),
            after.ino(),
            after.len(),
            after.ctime(),
            after.ctime_nsec(),
            after.mtime(),
            after.mtime_nsec()
        ) && length == before.len()
            && (named.dev(), named.ino()) == (before.dev(), before.ino()),
        "fixture executable changed"
    );
    Ok(h.finalize().into())
}
fn hex32(s: &str) -> Result<[u8; 32]> {
    ensure!(
        s.len() == 64
            && s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "digest encoding"
    );
    let mut v = [0u8; 32];
    for (i, b) in v.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    ensure!(v != [0; 32], "zero digest");
    Ok(v)
}
fn installation(s: &str) -> Result<[u8; 16]> {
    ensure!(
        s.len() == 32
            && s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "nonce encoding"
    );
    let mut v = [0u8; 16];
    for (i, b) in v.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    ensure!(v != [0; 16], "zero nonce");
    Ok(v)
}
fn dir(path: &str, mode: Option<u32>) -> Result<fs::Metadata> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir()
            && m.uid() == 0
            && m.mode() & 0o7022 == 0
            && mode.is_none_or(|x| m.mode() & 0o777 == x),
        "unqualified fixture directory: {path}"
    );
    Ok(m)
}
fn absent(path: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => bail!("fixture path already present or inaccessible: {path}"),
    }
}
fn mount_at(path: &str) -> Result<(String, String, String)> {
    let raw = fs::read_to_string("/proc/self/mountinfo")?;
    let mut hits = Vec::new();
    for row in raw.lines() {
        let (left, right) = row.split_once(" - ").context("mountinfo separator")?;
        let l: Vec<_> = left.split_whitespace().collect();
        let r: Vec<_> = right.split_whitespace().collect();
        ensure!(l.len() >= 6 && r.len() >= 3, "mountinfo shape");
        if l[4] == path {
            ensure!(l[3] == "/", "fixture mount root");
            hits.push((l[0].to_owned(), r[0].to_owned(), r[1].to_owned()));
        }
    }
    ensure!(hits.len() == 1, "fixture mount count: {path}");
    Ok(hits.remove(0))
}
fn guard_environment(nonce: &str) -> Result<(String, String, String)> {
    // Read-only guest scope, also used by the nonroot raw-wire child.
    ensure!(
        std::env::consts::ARCH == "aarch64" && std::env::consts::OS == "linux",
        "exact Linux ARM64 fixture only"
    );
    let _ = installation(nonce)?;
    let wanted = format!("veltile_p1_fixture={nonce}");
    let cmdline = fs::read_to_string("/proc/cmdline")?;
    let markers: Vec<_> = cmdline
        .split_whitespace()
        .filter(|v| v.starts_with("veltile_p1_fixture="))
        .collect();
    ensure!(markers == [wanted.as_str()], "fixture boot nonce mismatch");
    let raw_mounts = fs::read_to_string("/proc/self/mountinfo")?;
    let mut observed = Vec::new();
    for row in raw_mounts.lines() {
        let (left, right) = row.split_once(" - ").context("mountinfo separator")?;
        let l: Vec<_> = left.split_whitespace().collect();
        let r: Vec<_> = right.split_whitespace().collect();
        ensure!(
            l.len() >= 6 && r.len() >= 3 && l[3] == "/",
            "unexpected fixture mount root"
        );
        observed.push((l[4].to_owned(), r[0].to_owned()));
    }
    observed.sort();
    let expected = [
        ("/", "ext4"),
        ("/dev", "devtmpfs"),
        ("/proc", "proc"),
        ("/run", "tmpfs"),
        ("/sys", "sysfs"),
    ]
    .into_iter()
    .map(|(a, b)| (a.to_owned(), b.to_owned()))
    .collect::<Vec<_>>();
    ensure!(
        observed == expected,
        "unexpected additional/bind mount: {observed:?}"
    );
    let root = mount_at("/")?;
    let run = mount_at("/run")?;
    ensure!(
        root.1 == "ext4" && run.1 == "tmpfs" && root.0 != run.0,
        "dedicated RAM ext4 fixture root required"
    );
    let loop_name = root
        .2
        .strip_prefix("/dev/loop")
        .context("fixture root block")?;
    ensure!(
        !loop_name.is_empty() && loop_name.bytes().all(|c| c.is_ascii_digit()),
        "fixture loop identity"
    );
    let mut names = Vec::new();
    for ent in fs::read_dir("/sys/class/block")? {
        let n = ent?
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("block name"))?;
        ensure!(
            n.strip_prefix("loop")
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())),
            "unexpected physical block {n}"
        );
        names.push(n);
    }
    let exact = format!("loop{loop_name}");
    ensure!(names.contains(&exact), "fixture loop missing");
    ensure!(
        fs::read_to_string(format!("/sys/class/block/{exact}/loop/backing_file"))?.trim_end()
            == format!("{ROOT}/root.ext4"),
        "RAM loop backing path mismatch"
    );
    let mut nets = Vec::new();
    for ent in fs::read_dir("/sys/class/net")? {
        nets.push(ent?.file_name());
    }
    ensure!(
        nets.len() == 1 && nets[0] == "lo",
        "external network device"
    );
    Ok(run)
}
fn guard(nonce: &str) -> Result<()> {
    // First root write only after external paused QMP scope and these actual
    // held RAM-root checks. This is not a host enrollment tool.
    ensure!(
        unsafe { libc::getuid() } == 0 && unsafe { libc::geteuid() } == 0,
        "native root only"
    );
    let run = guard_environment(nonce)?;
    let root_dir = dir(ROOT, Some(0o700))?;
    let backing_path = format!("{ROOT}/root.ext4");
    let backing = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&backing_path)?;
    let m = backing.metadata()?;
    let named = fs::symlink_metadata(&backing_path)?;
    ensure!(
        m.is_file()
            && m.uid() == 0
            && m.nlink() == 1
            && m.mode() & 0o777 == 0o600
            && m.len() == 1536 * 1024 * 1024
            && m.dev() == root_dir.dev()
            && m.dev() == dir("/run", None)?.dev()
            && (m.dev(), m.ino()) == (named.dev(), named.ino()),
        "held RAM backing mismatch"
    );
    use std::os::fd::AsRawFd;
    let fdinfo = fs::read_to_string(format!("/proc/self/fdinfo/{}", backing.as_raw_fd()))?;
    let mut ids = fdinfo.lines().filter_map(|l| l.strip_prefix("mnt_id:"));
    ensure!(
        ids.next().map(str::trim) == Some(run.0.as_str()) && ids.next().is_none(),
        "held RAM backing mount ID mismatch"
    );
    let approved = fs::symlink_metadata(format!("{ROOT}/p1-approval"))?;
    ensure!(
        approved.is_file()
            && approved.uid() == 0
            && approved.nlink() == 1
            && approved.mode() & 0o777 == 0o600
            && approved.dev() == root_dir.dev()
            && approved.len() == 33,
        "fixture approval custody"
    );
    let approval = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(format!("{ROOT}/p1-approval"))?;
    let held = approval.metadata()?;
    let mut value = String::new();
    approval.take(34).read_to_string(&mut value)?;
    ensure!(
        (held.dev(), held.ino()) == (approved.dev(), approved.ino())
            && held.len() == 33
            && value == format!("{nonce}\n"),
        "held fixture approval mismatch"
    );
    for path in [
        "/",
        "/etc",
        "/var",
        "/var/lib",
        "/run",
        "/opt",
        "/opt/p1-fixture",
    ] {
        dir(path, None)?;
    }
    for path in [POLICY_DIR, STORE_DIR, RUN_DIR] {
        absent(path)?;
    }
    Ok(())
}
fn sync_dir(path: &str) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    ensure!(fs::read(path)? == bytes, "policy readback");
    Ok(())
}
fn create_dir(path: &str, mode: u32) -> Result<()> {
    fs::DirBuilder::new().mode(mode).create(path)?;
    dir(path, Some(mode))?;
    sync_dir(
        Path::new(path)
            .parent()
            .context("parent")?
            .to_str()
            .context("parent path")?,
    )?;
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() == 4 && args[1] == "--wire-probe" {
        guard_environment(&args[3])?;
        return cases::wire_probe(&args[2]);
    }
    ensure!(
        args.len() == 5,
        "usage: p1-bootstrap NONCE APP_SHA ENGINE_SHA SERVICE_SHA"
    );
    let nonce = &args[1];
    guard(nonce)?;
    let app = hex32(&args[2])?;
    let engine = hex32(&args[3])?;
    let service = hex32(&args[4])?;
    ensure!(
        digest(APP)? == app && digest(ENGINE)? == engine && digest(SERVICE)? == service,
        "exact actual binary digests refused"
    );
    // All writes below are in the exact fresh isolated fixture root only.
    // SAFETY: process-local fixture umask, after independent root-scope checks.
    unsafe { libc::umask(0o022) };
    cases::prepare()?;
    cases::validate_before_enrollment(&args[3])?;
    create_dir(POLICY_DIR, 0o755)?;
    create_dir(STORE_DIR, 0o700)?;
    create_dir(RUN_DIR, 0o755)?;
    let mut policy = Policy {
        schema: "veltile.dev/host-generation-lease/v1".into(),
        installation: installation(nonce)?,
        authorized_uids: vec![1001, 1002],
        certified_fresh: true,
        enabled: false,
        coordinator_sha256: app,
        engine_sha256: engine,
        provider: Provider::LinuxFirecracker,
        limit: Budget {
            vcpu: 4,
            memory_mib: 2048,
            disk_bytes: 1024 * 1024 * 1024,
        },
    };
    let disabled = serde_json::to_vec(&policy)?;
    write_new(Path::new(POLICY), &disabled)?;
    sync_dir(POLICY_DIR)?;
    HostAuthority::initialize()?;
    let previous = fs::symlink_metadata(POLICY)?;
    ensure!(
        previous.is_file()
            && previous.uid() == 0
            && previous.nlink() == 1
            && fs::read(POLICY)? == disabled,
        "original Installing policy changed"
    );
    policy.enabled = true;
    let enabled = serde_json::to_vec(&policy)?;
    let next = PathBuf::from(POLICY_DIR).join("host-v1.enabled.pending");
    write_new(&next, &enabled)?;
    let reread = fs::symlink_metadata(POLICY)?;
    ensure!(
        (reread.dev(), reread.ino()) == (previous.dev(), previous.ino())
            && fs::read(POLICY)? == disabled,
        "original Installing policy changed before enable"
    );
    // Same fixture-owned directory and revalidated exact original, no other store replacement.
    fs::rename(&next, POLICY)?;
    sync_dir(POLICY_DIR)?;
    ensure!(fs::read(POLICY)? == enabled, "Enabled policy readback");
    let mut authority = HostAuthority::open()?;
    let summary = authority.summary()?;
    ensure!(
        summary.charged == Budget::default()
            && summary.active_leases == 0
            && summary.stopped_leases == 0
            && summary.remaining_quota == policy.limit,
        "unexpected fresh authority charge"
    );
    drop(authority);
    println!(
        "HOST_AUTHORITY_P1_BOOTSTRAP nonce={nonce} actual_root_store=1 fresh=1 provider_effects=0 app_sha256={} engine_sha256={} authorityd_sha256={}",
        args[2], args[3], args[4]
    );
    cases::run_service(&args[3], nonce)
}
