//! Actual P1 executable integration scenarios inside the prequalified guest.
use super::{APP, ENGINE, ROOT, SERVICE};
use anyhow::{Result, bail, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};
const SOCKET: &str = "/run/veltile/host-authority-v1.sock";
const PROJECTS: &str = "/p1-projects";
const LEDGER: &str = "/var/lib/veltile/host-v1/journal";
const TIP: &str = "/var/lib/veltile/host-v1/ledger-tip";
const POLICY: &str = "/etc/veltile-compute/host-v1.json";
const LIMIT: u64 = 128 * 1024;
fn owned_dir(path: &Path, uid: u32, mode: u32) -> Result<()> {
    fs::DirBuilder::new().mode(mode).create(path)?;
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: exact newly created fixture path and numeric test-only UID/GID.
    if unsafe { libc::chown(c.as_ptr(), uid, uid) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && m.uid() == uid && m.gid() == uid && m.mode() & 0o777 == mode,
        "private fixture directory"
    );
    Ok(())
}
fn root_evidence(name: &str) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(format!("{ROOT}/{name}"))
        .map_err(Into::into)
}
fn await_child(child: &mut Child, seconds: u64, captures: &[&Path]) -> Result<ExitStatus> {
    let d = Instant::now() + Duration::from_secs(seconds);
    loop {
        for path in captures {
            capture_bound(path)?;
        }
        if let Some(s) = child.try_wait()? {
            return Ok(s);
        }
        if Instant::now() >= d {
            bail!("fixture owned child wait timeout; no generic signal");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
fn snapshot(path: &str) -> Result<(u64, u64, u32, Vec<u8>)> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.len() <= LIMIT,
        "authority evidence custody"
    );
    Ok((m.dev(), m.ino(), m.mode(), fs::read(path)?))
}
fn capture_bound(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.len() <= LIMIT,
        "bounded root evidence"
    );
    Ok(())
}
fn read_capture(path: &Path) -> Result<Vec<u8>> {
    capture_bound(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let held = file.metadata()?;
    let mut raw = Vec::new();
    (&mut file).take(LIMIT + 1).read_to_end(&mut raw)?;
    let named = fs::symlink_metadata(path)?;
    ensure!(
        held.is_file()
            && held.uid() == 0
            && held.nlink() == 1
            && (held.dev(), held.ino()) == (named.dev(), named.ino())
            && u64::try_from(raw.len())? <= LIMIT
            && named.len() <= LIMIT,
        "root capture changed or exceeded bound"
    );
    Ok(raw)
}
fn emit(label: &str, status: ExitStatus, out: &[u8], err: &[u8]) {
    let hex = |s: &[u8]| s.iter().map(|b| format!("{b:02x}")).collect::<String>();
    println!(
        "P1_CASE {label} exit={:?} stdout_hex={} stderr_hex={}",
        status.code(),
        hex(out),
        hex(err)
    );
}
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}
fn drop_uid(command: &mut Command, uid: u32, last_cap: u32) {
    // SAFETY: async-signal-safe native calls only in forked child, no allocation
    // or external shell. The child must actually become the requested UID.
    unsafe {
        command.pre_exec(move || {
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(uid) != 0
                || libc::setuid(uid) != 0
                || libc::getuid() != uid
                || libc::geteuid() != uid
                || libc::getgid() != uid
                || libc::getegid() != uid
                || libc::getgroups(0, std::ptr::null_mut()) != 0
                || libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) != 0
                || libc::prctl(
                    libc::PR_GET_NO_NEW_PRIVS,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) != 1
            {
                return Err(std::io::Error::last_os_error());
            }
            let mut header = CapHeader {
                version: 0x2008_0522,
                pid: 0,
            };
            let mut caps = [CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            }; 2];
            if libc::syscall(libc::SYS_capget, &raw mut header, caps.as_mut_ptr()) != 0
                || caps
                    .iter()
                    .any(|c| c.effective != 0 || c.permitted != 0 || c.inheritable != 0)
            {
                return Err(std::io::Error::from_raw_os_error(libc::EPERM));
            }
            for cap in 0..=last_cap {
                if libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_IS_SET as libc::c_ulong,
                    libc::c_ulong::from(cap),
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                ) != 0
                {
                    return Err(std::io::Error::from_raw_os_error(libc::EPERM));
                }
            }
            Ok(())
        });
    }
}
fn run(
    uid: u32,
    label: &str,
    exe: &Path,
    args: &[&str],
    engine_sha: &str,
    open_stdin: bool,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let dir = PathBuf::from(format!("{PROJECTS}/{uid}"));
    let out_path = PathBuf::from(format!("{ROOT}/{label}.stdout"));
    let err_path = PathBuf::from(format!("{ROOT}/{label}.stderr"));
    let out = root_evidence(&format!("{label}.stdout"))?;
    let err = root_evidence(&format!("{label}.stderr"))?;
    let mut c = Command::new(exe);
    c.args(args)
        .env_clear()
        .env("PATH", "/bin:/usr/bin")
        .env("HOME", dir.join("home"))
        .env("VMCRATE_STATE_DIR", dir.join("app-state"))
        .env("VMCRATE_MICRO_BIN", ENGINE)
        .env("VMCRATE_MICRO_SHA256", engine_sha)
        .env("VMICRO_CONFIG", dir.join("vmicro.toml"))
        .env("VMICRO_STATE_DIR", dir.join("engine-state"))
        .env("VMICRO_FC_BIN", "/not-installed/firecracker")
        .env("VMICRO_FC_JAILER", "/not-installed/jailer")
        .current_dir(&dir)
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .stdin(if open_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let last_cap = fs::read_to_string("/proc/sys/kernel/cap_last_cap")?
        .trim()
        .parse::<u32>()?;
    ensure!(last_cap <= 63, "native capability range unsupported");
    drop_uid(&mut c, uid, last_cap);
    let mut child = c.spawn()?;
    // Command::spawn returned only after the exact native credential/NNP/cap
    // pre_exec succeeded and the exec error pipe closed on the approved child.
    println!(
        "P1_UID_EXEC label={label} uid={uid} gid={uid} groups=0 no_new_privs=1 effective_caps=0 permitted_caps=0 inheritable_caps=0 ambient_caps=0"
    );
    let held_input = child.stdin.take();
    let service_out = PathBuf::from(format!("{ROOT}/service.stdout"));
    let service_err = PathBuf::from(format!("{ROOT}/service.stderr"));
    let mut captures = vec![out_path.as_path(), err_path.as_path()];
    if service_out.exists() {
        captures.extend([service_out.as_path(), service_err.as_path()]);
    }
    let status = await_child(&mut child, 15, &captures)?;
    drop(held_input);
    let out = read_capture(&out_path)?;
    let err = read_capture(&err_path)?;
    emit(label, status, &out, &err);
    Ok((status, out, err))
}
fn expect_status(out: &[u8]) -> Result<()> {
    let v: Value = serde_json::from_slice(out)?;
    ensure!(
        v["schema"] == "veltile.dev/host-authority-inspection/v1"
            && v["operation"] == "inspect"
            && v["status"] == "observed"
            && v["growth_authorized"] == false
            && v["pressure"] == "unknown"
            && v["charged"]["vcpu"] == 0
            && v["charged"]["memory_mib"] == 0
            && v["charged"]["disk_bytes"] == 0
            && v["remaining_quota"]["vcpu"] == 4
            && v["remaining_quota"]["memory_mib"] == 2048
            && v["remaining_quota"]["disk_bytes"] == 1024 * 1024 * 1024
            && v["active_leases"] == 0
            && v["stopped_leases"] == 0,
        "actual observed status mismatch"
    );
    Ok(())
}
fn passwd_uid(uid: u32) -> Result<()> {
    let raw = fs::read_to_string("/etc/passwd")?;
    let expected = format!("{PROJECTS}/{uid}/home");
    let matched: Vec<_> = raw
        .lines()
        .filter_map(|l| {
            let p: Vec<_> = l.split(':').collect();
            (p.len() == 7 && p[2].parse::<u32>().ok() == Some(uid)).then_some(p)
        })
        .collect();
    ensure!(
        matched.len() == 1
            && matched[0][3].parse::<u32>().ok() == Some(uid)
            && matched[0][5] == expected,
        "guest passwd identity missing or ambiguous"
    );
    Ok(())
}
fn missing(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => bail!("unexpected runtime/project object: {path:?}"),
    }
}
fn ensure_no_growth(uid: u32) -> Result<()> {
    let dir = PathBuf::from(format!("{PROJECTS}/{uid}"));
    for path in [
        dir.join("engine-state"),
        dir.join("app-state/p"),
        dir.join("app-state/project.json"),
    ] {
        missing(&path)?;
    }
    Ok(())
}
#[derive(Debug, Eq, PartialEq)]
struct Entry {
    path: PathBuf,
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    mtime: i64,
    mtime_nsec: i64,
    contents: Option<[u8; 32]>,
}
fn project_inventory() -> Result<Vec<Entry>> {
    fn walk(path: &Path, depth: usize, all: &mut Vec<Entry>) -> Result<()> {
        ensure!(depth < 10 && all.len() < 256, "fixture inventory bounds");
        let m = fs::symlink_metadata(path)?;
        let contents = if m.is_dir() {
            None
        } else {
            ensure!(
                m.is_file() && m.nlink() == 1 && m.len() <= LIMIT,
                "unexpected project inventory object"
            );
            Some(Sha256::digest(fs::read(path)?).into())
        };
        all.push(Entry {
            path: path.to_owned(),
            dev: m.dev(),
            ino: m.ino(),
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode(),
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            contents,
        });
        if m.is_dir() {
            let mut names = fs::read_dir(path)?
                .map(|e| e.map(|v| v.path()))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            names.sort();
            for n in names {
                walk(&n, depth + 1, all)?;
            }
        }
        Ok(())
    }
    let mut all = Vec::new();
    walk(Path::new(PROJECTS), 0, &mut all)?;
    Ok(all)
}
fn pidfd(child: &Child) -> Result<File> {
    // SAFETY: exact direct child, not reaped, fixed flags. No signal here.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: fresh owned pidfd from successful syscall.
    let fd = unsafe { File::from_raw_fd(i32::try_from(raw)?) };
    let mut st = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: held pidfd and valid native statfs output.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful statfs result.
    ensure!(
        i128::from(unsafe { st.assume_init() }.f_type) == 0x5049_4446,
        "exact service PIDFS"
    );
    let text = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    let mut pids = text.lines().filter_map(|l| l.strip_prefix("Pid:"));
    ensure!(
        pids.next().and_then(|v| v.trim().parse::<u32>().ok()) == Some(child.id())
            && pids.next().is_none(),
        "service exact PIDFS child identity"
    );
    Ok(fd)
}
fn stop_service(child: &mut Child, fd: &File, socket: (u64, u64)) -> Result<ExitStatus> {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: same direct child held pidfd, liveness before signal.
    ensure!(
        unsafe { libc::poll(&raw mut poll, 1, 0) } == 0 && poll.revents == 0,
        "inspection service no longer live"
    );
    // SAFETY: only exact root-owned direct child pidfd, no numeric signal or provider.
    if unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            libc::SIGTERM,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    let stdout = PathBuf::from(format!("{ROOT}/service.stdout"));
    let stderr = PathBuf::from(format!("{ROOT}/service.stderr"));
    let status = await_child(child, 15, &[&stdout, &stderr])?;
    ensure!(
        status.success(),
        "inspection service graceful exit refused: {status}"
    );
    // SAFETY: retained exact child pidfd, now readable after direct child wait.
    ensure!(
        unsafe { libc::poll(&raw mut poll, 1, 0) } == 1 && poll.revents & libc::POLLIN != 0,
        "service child terminal identity unavailable"
    );
    let m = fs::symlink_metadata(SOCKET)?;
    ensure!(
        m.file_type().is_socket()
            && (m.dev(), m.ino()) == socket
            && m.uid() == 0
            && m.mode() & 0o777 == 0o666,
        "socket changed after shutdown"
    );
    println!("P1_SERVICE_EXIT direct_child=1 pidfd_exit=1 status=0 socket_retained=1");
    Ok(status)
}
pub fn wire_probe(mode: &str) -> Result<()> {
    // Wrong-executable peer uses native connection, not a fake service; the
    // authorized coordinator digest deliberately differs from this driver.
    let uid = unsafe { libc::getuid() };
    ensure!(
        uid == 1001 && unsafe { libc::geteuid() } == uid,
        "wire probe native user"
    );
    let mut s = UnixStream::connect(SOCKET)?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.set_write_timeout(Some(Duration::from_secs(3)))?;
    let raw=match mode{"valid"=>br#"{"schema":"veltile.dev/host-authority-inspection/v1","operation":"inspect"}"#.as_slice(),"spoof"=>br#"{"schema":"veltile.dev/host-authority-inspection/v1","operation":"inspect","uid":1002}"#.as_slice(),_=>bail!("fixture probe mode")};
    let header = u32::try_from(raw.len())?.to_be_bytes();
    s.write_all(&header)?;
    s.write_all(raw)?;
    let mut frame = Sha256::new();
    frame.update(header);
    frame.update(raw);
    let started = Instant::now();
    s.shutdown(std::net::Shutdown::Write)?;
    let mut b = [0u8; 4];
    let disposition = match s.read(&mut b) {
        Ok(0) => "eof",
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => "reset",
        _ => bail!("wrong executable or claimed UID unexpectedly received data/unknown denial"),
    };
    ensure!(
        started.elapsed() < Duration::from_secs(2),
        "wrong-peer denial exceeded exact request deadline"
    );
    println!(
        "P1_WIRE_PROBE mode={mode} frame_sha256={:x} half_close=1 disposition={disposition} elapsed_ms={}",
        frame.finalize(),
        started.elapsed().as_millis()
    );
    Ok(())
}
pub fn prepare() -> Result<()> {
    owned_dir(Path::new(PROJECTS), 0, 0o755)?;
    for uid in [1001, 1002, 1003] {
        passwd_uid(uid)?;
        let d = PathBuf::from(format!("{PROJECTS}/{uid}"));
        owned_dir(&d, uid, 0o700)?;
        owned_dir(&d.join("home"), uid, 0o700)?;
        owned_dir(&d.join("app-state"), uid, 0o700)?;
        owned_dir(&d.join("image"), uid, 0o700)?;
        // Nonbootable deterministic bytes, only valid static manifest/digest.
        let mut hash = Sha256::new();
        hash.update(b"vmicro-image-v1");
        for (name, bytes) in [
            ("vmlinux", b"kernel".as_slice()),
            ("rootfs.ext4", b"image".as_slice()),
        ] {
            fs::write(d.join("image").join(name), bytes)?;
            hash.update(u64::try_from(bytes.len())?.to_le_bytes());
            hash.update(bytes);
        }
        let digest = format!("sha256:{:x}", hash.finalize());
        fs::write(
            d.join("veltile.yaml"),
            format!(
                "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: example\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"
            ),
        )?;
        fs::write(d.join("vmicro.toml"), b"not TOML [")?;
    }
    Ok(())
}
fn cases(engine_sha: &str, nonce: &str) -> Result<()> {
    for uid in [1001, 1002] {
        let (status, out, err) = run(
            uid,
            &format!("u{uid}-inspect"),
            Path::new(APP),
            &["project", "admission-status"],
            engine_sha,
            false,
        )?;
        ensure!(
            status.success() && err.is_empty(),
            "authorized inspection refused"
        );
        expect_status(&out)?;
        let (status, _, err) = run(
            uid,
            &format!("u{uid}-apply"),
            Path::new(APP),
            &["project", "apply", "-f", "veltile.yaml"],
            engine_sha,
            false,
        )?;
        ensure!(
            status.code() == Some(4)
                && String::from_utf8_lossy(&err)
                    .contains("host authority configured; checked effect permit unavailable"),
            "configured actual Apply not exact refusal"
        );
        ensure_no_growth(uid)?;
    }
    let (status, out, _) = run(
        1003,
        "u1003-inspect",
        Path::new(APP),
        &["project", "admission-status"],
        engine_sha,
        false,
    )?;
    ensure!(
        status.code() == Some(4) && out.is_empty(),
        "unauthorized actual coordinator disclosure"
    );
    let self_exe = std::env::current_exe()?;
    for mode in ["valid", "spoof"] {
        let (status, out, _) = run(
            1001,
            &format!("wrong-peer-{mode}"),
            &self_exe,
            &["--wire-probe", mode, nonce],
            engine_sha,
            false,
        )?;
        ensure!(
            status.success()
                && String::from_utf8_lossy(&out)
                    .starts_with(&format!("P1_WIRE_PROBE mode={mode} ")),
            "wrong executable or spoofed wire returned data or unknown denial"
        );
    }
    let (status, out, err) = run(
        1001,
        "engine-caps",
        Path::new(ENGINE),
        &["capabilities"],
        engine_sha,
        false,
    )?;
    let v: Value = serde_json::from_slice(&out)?;
    ensure!(
        status.success()
            && err.is_empty()
            && v["managed_firecracker_lifecycle_v2"] == false
            && v["delegated_spawn"] == false
            && v["project_flush"] == false
            && v["managed_firecracker_lifecycle_implementation_v2"] == true
            && out
                .windows(b"host authority configured".len())
                .any(|w| w == b"host authority configured"),
        "actual configured capabilities refused incorrectly"
    );
    for (label, args) in [
        ("native-preflight", vec!["native-preflight"]),
        ("spawn", vec!["spawn"]),
        ("supervisor", vec!["__firecracker-supervisor"]),
        ("image-add", vec!["image", "add", "--path", "./image"]),
    ] {
        let (status, out, err) = run(
            1001,
            &format!("engine-{label}"),
            Path::new(ENGINE),
            &args,
            engine_sha,
            true,
        )?;
        ensure!(
            status.code() == Some(2)
                && out.is_empty()
                && String::from_utf8_lossy(&err).contains("host authority configured"),
            "actual direct engine gate not exact refusal: {label}"
        );
        ensure_no_growth(1001)?;
    }
    Ok(())
}
pub fn validate_before_enrollment(engine_sha: &str) -> Result<()> {
    for uid in [1001, 1002] {
        let (status, _, _) = run(
            uid,
            &format!("u{uid}-validate"),
            Path::new(APP),
            &["project", "validate", "veltile.yaml", "-o", "json"],
            engine_sha,
            false,
        )?;
        ensure!(
            status.success(),
            "static manifest validation failed before enrollment"
        );
        ensure_no_growth(uid)?;
    }
    Ok(())
}
fn as_hex(raw: &[u8]) -> String {
    raw.iter().map(|b| format!("{b:02x}")).collect()
}
fn print_authority_snapshot(stage: &str, snapshots: &[(u64, u64, u32, Vec<u8>); 3]) {
    for (name, (dev, ino, mode, bytes)) in ["policy", "journal", "tip"].iter().zip(snapshots) {
        println!(
            "P1_AUTHORITY_SNAPSHOT {stage} {name} dev={dev} ino={ino} mode={mode} sha256={:x} bytes_hex={}",
            Sha256::digest(bytes),
            as_hex(bytes)
        );
    }
}
fn print_project_snapshot(stage: &str, entries: &[Entry]) {
    let bytes = format!("{entries:?}");
    println!(
        "P1_PROJECT_SNAPSHOT {stage} sha256={:x} bytes_hex={}",
        Sha256::digest(bytes.as_bytes()),
        as_hex(bytes.as_bytes())
    );
}
const AUDIT: [&str; 4] = [
    "HOST_AUTHORITY_INSPECTION uid=1001 operation=inspect status=observed growth_authorized=false",
    "HOST_AUTHORITY_INSPECTION uid=1001 operation=begin_apply status=hold growth_authorized=false",
    "HOST_AUTHORITY_INSPECTION uid=1002 operation=inspect status=observed growth_authorized=false",
    "HOST_AUTHORITY_INSPECTION uid=1002 operation=begin_apply status=hold growth_authorized=false",
];
fn await_authenticated_receipts() -> Result<()> {
    let want = AUDIT.join("\n") + "\n";
    let out = PathBuf::from(format!("{ROOT}/service.stdout"));
    let err = PathBuf::from(format!("{ROOT}/service.stderr"));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let actual = read_capture(&out)?;
        ensure!(read_capture(&err)?.is_empty(), "unexpected service stderr");
        ensure!(
            want.as_bytes().starts_with(&actual),
            "unexpected extra or incorrect actual service receipt"
        );
        if want.as_bytes() == actual {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "missing actual authenticated receipt before shutdown"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
pub fn run_service(engine_sha: &str, nonce: &str) -> Result<()> {
    let before = [snapshot(POLICY)?, snapshot(LEDGER)?, snapshot(TIP)?];
    let inventory = project_inventory()?;
    print_authority_snapshot("before", &before);
    print_project_snapshot("before", &inventory);
    let mut child = Command::new(SERVICE)
        .env_clear()
        .env("PATH", "/bin:/usr/bin")
        .stdout(Stdio::from(root_evidence("service.stdout")?))
        .stderr(Stdio::from(root_evidence("service.stderr")?))
        .stdin(Stdio::null())
        .spawn()?;
    let fd = pidfd(&child)?;
    let deadline = Instant::now() + Duration::from_secs(15);
    let socket = loop {
        capture_bound(&PathBuf::from(format!("{ROOT}/service.stdout")))?;
        capture_bound(&PathBuf::from(format!("{ROOT}/service.stderr")))?;
        if let Ok(m) = fs::symlink_metadata(SOCKET) {
            ensure!(
                m.file_type().is_socket() && m.uid() == 0 && m.nlink() == 1,
                "service socket custody"
            );
            if m.mode() & 0o777 == 0o666 {
                break (m.dev(), m.ino());
            }
        }
        if child.try_wait()?.is_some() || Instant::now() >= deadline {
            bail!("actual service readiness failed; no unknown process cleanup");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // Positive case verdict requires all four exact authenticated observation
    // receipts BEFORE signaling. Direct read-only test process may still be
    // stopped gracefully on a known case failure; never recast FAIL as PASS.
    let result = cases(engine_sha, nonce).and_then(|()| await_authenticated_receipts());
    let status = stop_service(&mut child, &fd, socket)?;
    let audit = read_capture(&PathBuf::from(format!("{ROOT}/service.stdout")))?;
    let err = read_capture(&PathBuf::from(format!("{ROOT}/service.stderr")))?;
    emit("service-audit", status, &audit, &err);
    let after = [snapshot(POLICY)?, snapshot(LEDGER)?, snapshot(TIP)?];
    let after_inventory = project_inventory()?;
    print_authority_snapshot("after", &after);
    print_project_snapshot("after", &after_inventory);
    ensure!(before == after, "authority policy/journal/tip changed");
    ensure!(
        inventory == after_inventory,
        "fixture project/state/inputs inventory changed"
    );
    result?;
    ensure!(
        std::str::from_utf8(&audit)?.lines().eq(AUDIT) && err.is_empty(),
        "unexpected missing/extra actual authenticated operation receipt"
    );
    for uid in [1001, 1002, 1003] {
        ensure_no_growth(uid)?;
    }
    println!(
        "HOST_AUTHORITY_P1_CASES actual_root_service=1 authorized_uids=2 denied_foreign_uid=1 wrong_peer=1 actual_apply_hold=2 direct_engine_growth_refused=4 unchanged_policy_journal_tip=1 unchanged_project_state=1 provider_effects=0"
    );
    Ok(())
}
