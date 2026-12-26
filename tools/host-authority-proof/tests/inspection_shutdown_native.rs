//! Actual direct child test, no libtest thread or root service installation.
#[cfg(target_os = "linux")]
#[path = "../src/custody/inspection/shutdown.rs"]
mod shutdown;
#[cfg(not(target_os = "linux"))]
fn main() {}
#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    use anyhow::{bail, ensure};
    use shutdown::{Ready, Shutdown};
    use std::fs::{self, File};
    use std::io;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() == 3 && args[1] == "--owned-shutdown-child" {
        // Main single thread, just like actual service entry. No libtest
        // worker thread receives an unblocked process-directed SIGTERM.
        let shutdown = Shutdown::install()?;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(Path::new(&args[2]))?
            .sync_all()?;
        ensure!(
            shutdown.wait(None, 15000)? == Ready::Shutdown,
            "owned shutdown not observed"
        );
        return Ok(());
    }
    ensure!(args.len() == 1, "unexpected fixture arguments");
    let root = std::env::temp_dir().join(format!("p1-shutdown-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let ready = root.join("ready");
    let mut process = Command::new(std::env::current_exe()?)
        .arg("--owned-shutdown-child")
        .arg(&ready)
        .stdin(Stdio::null())
        .spawn()?;
    let pid = process.id();
    // SAFETY: fixed pidfd_open flags, direct not-reaped child PID, no signal.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful opening returned fresh owned descriptor.
    let pidfd = unsafe { File::from_raw_fd(i32::try_from(raw)?) };
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: held pidfd and writable native statfs result.
    if unsafe { libc::fstatfs(pidfd.as_raw_fd(), info.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful fstatfs initialized result; PIDFS exact magic.
    ensure!(
        i128::from(unsafe { info.assume_init() }.f_type) == 0x5049_4446,
        "actual child PIDFS required"
    );
    let data = fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    let mut pids = data.lines().filter_map(|l| l.strip_prefix("Pid:"));
    ensure!(
        pids.next().and_then(|v| v.trim().parse::<u32>().ok()) == Some(pid)
            && pids.next().is_none(),
        "actual child fdinfo identity mismatch"
    );
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok(meta) = fs::symlink_metadata(&ready) {
            ensure!(meta.is_file(), "invalid readiness leaf");
            break;
        }
        if process.try_wait()?.is_some() || Instant::now() >= deadline {
            bail!("direct child did not reach readiness; no signal");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut poll = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one initialized pidfd poll descriptor, nonblocking exact liveness.
    ensure!(
        unsafe { libc::poll(&raw mut poll, 1, 0) } == 0 && poll.revents == 0,
        "direct child no longer live"
    );
    // SAFETY: held actual PIDFS descriptor of own unreaped direct child only.
    if unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGTERM,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(status) = process.try_wait()? {
            ensure!(status.success(), "direct child did not exit zero: {status}");
            // SAFETY: held exact pidfd remains readable after wait.
            let result = unsafe { libc::poll(&raw mut poll, 1, 0) };
            ensure!(
                result == 1 && poll.revents & libc::POLLIN != 0,
                "exact child exit readiness unavailable"
            );
            fs::remove_file(ready)?;
            fs::remove_dir(root)?;
            println!("owned PIDFS shutdown child exited zero; no provider or service installation");
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("direct child shutdown unconfirmed; no further signal");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
