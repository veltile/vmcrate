//! Production routing and terminal smoke tests; no VMs are started.

#[cfg(unix)]
mod common;

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        Self::under(&std::env::temp_dir())
    }

    fn under(parent: &Path) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = parent.join(format!(
            "bw-tui-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&path).unwrap();
        let fixture = Self(path.canonicalize().unwrap());
        fs::create_dir(fixture.0.join("home")).unwrap();
        fs::write(
            fixture.0.join("veltile.yaml"),
            "apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: demo\n    mode: micro\n    driver: micro\n",
        )
        .unwrap();
        fixture
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vmcrate"));
        cmd.args(args)
            .current_dir(&self.0)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TERM", "xterm-256color")
            .env("HOME", self.0.join("home"))
            .env("USERPROFILE", self.0.join("home"))
            .env("XDG_CONFIG_HOME", self.0.join("home/.config"))
            .env("VMCRATE_STATE_DIR", self.0.join("state"))
            .env("VMCRATE_BACKEND", "micro")
            .env("VMCRATE_MICRO_BIN", self.0.join("fake-provider"));
        cmd
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn project_routes_refuse_non_terminal_and_create_no_state() {
    let fixture = Fixture::new();
    // The dashboard has exactly one route: `project tui`.
    for args in [
        &["project", "tui", "-f", "veltile.yaml"][..],
        &["project", "tui"][..],
    ] {
        let output = fixture.command(args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("requires a terminal"),
            "{args:?}"
        );
        assert!(!fixture.0.join("state").exists());
    }
    // The removed top-level `tui` command and its inventory flags are usage
    // errors, rejected by the parser before any state exists.
    for args in [
        &["tui", "-f", "veltile.yaml"][..],
        &["project", "tui", "--vm", "test", "-f", "veltile.yaml"][..],
    ] {
        let conflict = fixture.command(args).output().unwrap();
        assert_eq!(conflict.status.code(), Some(2), "{args:?}");
        assert!(!fixture.0.join("state").exists());
    }
}

#[cfg(unix)]
mod pty {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{
        fs::File,
        io::{ErrorKind, Read, Write},
        mem::MaybeUninit,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::PermissionsExt,
        },
        process::{Child, ExitStatus, Stdio},
        ptr, thread,
        time::{Duration, Instant},
    };

    struct Terminal {
        master: File,
        slave: File,
        initial: libc::termios,
        child: Child,
        output: Vec<u8>,
    }

    fn fixture_app_slot(scope: &Path, name: &str) -> PathBuf {
        let app_root = if cfg!(target_os = "linux") {
            scope.join("micro-meta")
        } else {
            scope.join("micro")
        };
        let slot = app_root.join(name);
        fs::create_dir_all(&slot).unwrap();
        if cfg!(target_os = "linux") {
            for dir in [scope, &app_root, &slot] {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        slot
    }

    fn write_fixture_app_marker(slot: &Path, contents: &str) {
        let marker = slot.join("instance.conf");
        fs::write(&marker, contents).unwrap();
        if cfg!(target_os = "linux") {
            fs::set_permissions(marker, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn attributes(slave: &File) -> libc::termios {
        let mut attrs = MaybeUninit::uninit();
        // The kernel writes termios to writable storage on success.
        assert_eq!(
            unsafe { libc::tcgetattr(slave.as_raw_fd(), attrs.as_mut_ptr()) },
            0
        );
        // A successful tcgetattr initialized the structure.
        unsafe { attrs.assume_init() }
    }

    /// Poll the PTY until the output after `offset` contains `expected`,
    /// failing on the five-second budget.
    fn wait_until_output_contains(
        terminal: &mut Terminal,
        expected: &str,
        offset: usize,
        started: &Instant,
    ) {
        loop {
            terminal.read();
            if String::from_utf8_lossy(&terminal.output[offset..]).contains(expected) {
                return;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "missing {expected:?}: {}",
                String::from_utf8_lossy(&terminal.output)
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// Poll the PTY until the dashboard child exits within the five-second
    /// budget.
    fn wait_for_dashboard_exit(terminal: &mut Terminal, started: &Instant) -> ExitStatus {
        loop {
            terminal.read();
            if let Some(status) = terminal.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "dashboard did not exit"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    impl Terminal {
        fn start(mut command: Command, cols: u16, rows: u16) -> Self {
            let (mut master, mut slave) = (-1, -1);
            let mut window = libc::winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // openpty creates a private master/slave pair; all out-pointers below are writable.
            let result = unsafe {
                libc::openpty(
                    &raw mut master,
                    &raw mut slave,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &raw mut window,
                )
            };
            assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
            // The returned pair consists of distinct newly owned descriptors.
            let (master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
            // Set only the test-owned descriptor nonblocking; polling below has a time limit.
            assert_eq!(
                unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
                0
            );
            for file in [&master, &slave] {
                // Keep the original test descriptors out of the child; stdio gets explicit clones.
                assert_eq!(
                    unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) },
                    0
                );
            }
            let initial = attributes(&slave);
            let child = command
                .stdin(Stdio::from(slave.try_clone().unwrap()))
                .stdout(Stdio::from(slave.try_clone().unwrap()))
                .stderr(Stdio::from(slave.try_clone().unwrap()))
                .spawn()
                .unwrap();
            Self {
                master,
                slave,
                initial,
                child,
                output: Vec::new(),
            }
        }

        fn read(&mut self) {
            let mut buffer = [0; 4096];
            #[allow(clippy::panic)] // fixture helper: a failed PTY read is the test failure
            loop {
                match self.master.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => self.output.extend_from_slice(&buffer[..n]),
                    Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                    Err(error) => panic!("PTY read failed: {error}"),
                }
            }
        }

        fn until(&mut self, expected: &str) {
            self.until_after(expected, 0);
        }

        fn until_after(&mut self, expected: &str, offset: usize) {
            let started = Instant::now();
            wait_until_output_contains(self, expected, offset, &started);
        }

        fn send(&mut self, keys: &[u8]) {
            self.master.write_all(keys).unwrap();
        }

        fn finish(mut self) -> (ExitStatus, String) {
            let start = Instant::now();
            let status = wait_for_dashboard_exit(&mut self, &start);
            self.read();
            let after = attributes(&self.slave);
            assert_eq!(after.c_iflag, self.initial.c_iflag);
            assert_eq!(after.c_oflag, self.initial.c_oflag);
            assert_eq!(after.c_lflag, self.initial.c_lflag);
            let output = String::from_utf8_lossy(&self.output).into_owned();
            assert_eq!(output.matches("\x1b[?1049h").count(), 1);
            assert_eq!(output.matches("\x1b[?1049l").count(), 1);
            (status, output)
        }
    }

    impl Drop for Terminal {
        fn drop(&mut self) {
            if self.child.try_wait().ok().flatten().is_none() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }

    #[test]
    fn project_tui_quits_cleanly_and_leaves_no_state() {
        let fixture = Fixture::new();
        for quit in [b"q".as_slice(), b"\x03".as_slice(), b"\x1b".as_slice()] {
            let mut terminal = Terminal::start(
                fixture.command(&["project", "tui", "-f", "veltile.yaml"]),
                80,
                24,
            );
            terminal.until("vmcrate Projects | Project dashboard");
            terminal
                .until("p plan | a apply | s stop | d destroy | e exec | l logs | m stats | r | q");
            terminal.until("No machines applied");
            terminal.send(b"r");
            terminal.send(quit);
            let (exit, output) = terminal.finish();
            assert!(exit.success(), "{output}");
            assert!(!output.contains("Tab Machines") && !output.contains("o open"));
            assert!(!fixture.0.join("state").exists());
        }
    }

    #[test]
    fn project_plan_preview_can_return_to_dashboard_without_writes() {
        // Project plan validates the eventual Unix socket path as well as the
        // manifest; the macOS per-user TMPDIR can be too long for either.
        let fixture = Fixture::under(Path::new("/tmp"));
        let image = fixture.0.join("image");
        fs::create_dir(&image).unwrap();
        fs::write(image.join("vmlinux"), b"kernel").unwrap();
        fs::write(image.join("rootfs.ext4"), b"disk").unwrap();
        let digest = common::canonical_bundle_digest(&image);
        let fake = fixture.0.join("fake-provider");
        fs::write(
            &fake,
            r#"#!/bin/sh
case "$1" in
  --version|-V) printf '%s\n' 'vmicro 0.1.0-fake sha256-fake0123' ;;
  capabilities) printf '%s\n' '{"schema_version":1,"delegated_spawn":true,"project_flush":true,"managed_firecracker_lifecycle_implementation_v2":true,"managed_firecracker_lifecycle_v2":true,"helpers":{"process_identity":true,"disk_id":true,"intent":true}}' ;;
  *) printf '%s\n' "$*" >> unexpected-provider-call; exit 2 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            fixture.0.join("veltile.yaml"),
            format!("apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: demo\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"),
        )
        .unwrap();
        let mut command = fixture.command(&["project", "tui", "-f", "veltile.yaml"]);
        if cfg!(target_os = "linux") {
            command.env(
                "VMCRATE_MICRO_SHA256",
                format!("{:x}", Sha256::digest(fs::read(&fake).unwrap())),
            );
        }
        let mut terminal = Terminal::start(command, 100, 24);
        terminal.until("No machines applied");
        terminal.send(b"p");
        terminal.until("Project plan | Read-only preview");
        terminal.until("demo: create");
        let before_back = terminal.output.len();
        terminal.send(b"\x1b");
        terminal.until_after("No machines applied", before_back);
        terminal.send(b"a");
        terminal.until("Apply project machines");
        terminal.until_after("demo: create", before_back);
        terminal.until("y confirm");
        let before_cancel = terminal.output.len();
        terminal.send(b"\x1b");
        terminal.until_after("No machines applied", before_cancel);
        terminal.send(b"q");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        assert!(!fixture.0.join("state").exists());
        assert!(!fixture.0.join("unexpected-provider-call").exists());
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn linux_growth_capabilities() -> serde_json::Value {
        serde_json::json!({
            "schema_version":1, "delegated_spawn":true, "project_flush":true,
            "managed_firecracker_lifecycle_implementation_v2":true,
            "managed_firecracker_lifecycle_v2":true,
            "helpers":{"process_identity":true,"disk_id":true,"intent":true}
        })
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn linux_growth_fixture() -> (Fixture, String) {
        let fixture = Fixture::under(Path::new("/tmp"));
        let image = fixture.0.join("image");
        fs::create_dir(&image).unwrap();
        fs::write(image.join("vmlinux"), b"test kernel").unwrap();
        fs::write(image.join("rootfs.ext4"), b"test disk").unwrap();
        let digest = common::canonical_bundle_digest(&image);
        fs::write(
            fixture.0.join("veltile.yaml"),
            format!("apiVersion: veltile.dev/v1alpha1\nkind: Project\nmachines:\n  - name: demo\n    mode: micro\n    driver: micro\n    image: ./image\n    imageDigest: {digest}\n"),
        )
        .unwrap();
        let fake = fixture.0.join("fake-provider");
        // This fixture implements only the read-only capability query;
        // any attempted provider dispatch is logged and explicitly fails.
        fs::write(
            &fake,
            r#"#!/bin/sh
printf '%s\n' "$*" >> calls
case "$1" in
  capabilities)
    if [ -f capabilities-recheck.json ] && [ "$(wc -l < calls)" -gt 1 ]; then
      cat capabilities-recheck.json
    else
      cat capabilities.json
    fi ;;
  *) exit 97 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            fixture.0.join("capabilities.json"),
            linux_growth_capabilities().to_string(),
        )
        .unwrap();
        let checksum = format!("{:x}", Sha256::digest(fs::read(fake).unwrap()));
        (fixture, checksum)
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn assert_linux_growth_refused(
        fixture: &Fixture,
        pin: Option<&str>,
        diagnostic: &str,
        capability_called: bool,
    ) {
        let mut command = fixture.command(&["project", "apply", "-f", "veltile.yaml"]);
        if let Some(pin) = pin {
            command.env("VMCRATE_MICRO_SHA256", pin);
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(diagnostic),
            "{output:?}"
        );
        assert!(
            !fixture.0.join("state").exists(),
            "refusal created project state"
        );
        let calls = fixture.0.join("calls");
        if capability_called {
            assert_eq!(fs::read_to_string(&calls).unwrap(), "capabilities\n");
            fs::remove_file(calls).unwrap();
        } else {
            assert!(!calls.exists(), "untrusted binary was invoked");
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn linux_growth_capability_override(
        field: &str,
        value: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let mut capability = linux_growth_capabilities();
        let object = capability.as_object_mut().unwrap();
        if let Some(value) = value {
            object.insert(field.to_owned(), value);
        } else {
            object.remove(field);
        }
        capability
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    #[test]
    fn linux_cli_requires_pinned_engine_and_both_owned_growth_capabilities() {
        let (fixture, checksum) = linux_growth_fixture();
        let plan = fixture
            .command(&["project", "plan", "-f", "veltile.yaml"])
            .output()
            .unwrap();
        assert!(plan.status.success(), "{plan:?}");
        assert!(!fixture.0.join("state").exists());
        assert!(!fixture.0.join("calls").exists());
        assert_linux_growth_refused(&fixture, None, "VMCRATE_MICRO_SHA256 is required", false);
        assert_linux_growth_refused(&fixture, Some(""), "expected SHA-256", false);
        assert_linux_growth_refused(&fixture, Some(&"00".repeat(32)), "SHA-256 mismatch", false);

        for field in [
            "managed_firecracker_lifecycle_implementation_v2",
            "managed_firecracker_lifecycle_v2",
        ] {
            for value in [
                None,
                Some(serde_json::json!(false)),
                Some(serde_json::json!("true")),
            ] {
                let capability = linux_growth_capability_override(field, value);
                fs::write(fixture.0.join("capabilities.json"), capability.to_string()).unwrap();
                assert_linux_growth_refused(&fixture, Some(&checksum), field, true);
            }
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    fn assert_linux_no_growth_intent(fixture: &Fixture) {
        let owner = format!(
            "p{:x}",
            Sha256::digest(
                fixture
                    .0
                    .join("veltile.yaml")
                    .as_os_str()
                    .as_encoded_bytes()
            )
        );
        let scope = fixture.0.join("state/p").join(&owner[..25]);
        assert!(!scope.join("project.json").exists());
        assert!(!scope.join("micro").exists());
        assert!(!scope.join("micro-meta").exists());
        assert_eq!(
            fs::read_to_string(fixture.0.join("calls")).unwrap(),
            "capabilities\ncapabilities\n"
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    #[test]
    fn linux_cli_rechecks_owned_growth_after_acquiring_the_project_lock() {
        let (fixture, checksum) = linux_growth_fixture();
        let mut held = linux_growth_capabilities();
        held["managed_firecracker_lifecycle_v2"] = false.into();
        fs::write(
            fixture.0.join("capabilities-recheck.json"),
            held.to_string(),
        )
        .unwrap();
        let output = fixture
            .command(&["project", "apply", "-f", "veltile.yaml"])
            .env("VMCRATE_MICRO_SHA256", checksum)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("managed_firecracker_lifecycle_v2"),
            "{output:?}"
        );
        assert_linux_no_growth_intent(&fixture);
    }

    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    #[test]
    fn linux_dashboard_refuses_unpinned_preview_and_rechecks_hold_at_confirmation() {
        let (fixture, checksum) = linux_growth_fixture();
        let mut terminal = Terminal::start(
            fixture.command(&["project", "tui", "-f", "veltile.yaml"]),
            100,
            24,
        );
        terminal.until("No machines applied");
        terminal.send(b"a");
        terminal.until("Cannot preview apply:");
        terminal.until("VMCRATE_MICRO_SHA256 is required");
        let before_back = terminal.output.len();
        terminal.send(b"\x1b");
        terminal.until_after("No machines applied", before_back);
        terminal.send(b"q");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        assert!(!fixture.0.join("state").exists());
        assert!(!fixture.0.join("calls").exists());

        let mut command = fixture.command(&["project", "tui", "-f", "veltile.yaml"]);
        command.env("VMCRATE_MICRO_SHA256", checksum);
        let mut terminal = Terminal::start(command, 100, 24);
        terminal.until("No machines applied");
        terminal.send(b"a");
        terminal.until("demo: create");
        terminal.until("y confirm");
        let mut held = linux_growth_capabilities();
        held["managed_firecracker_lifecycle_v2"] = false.into();
        fs::write(fixture.0.join("capabilities.json"), held.to_string()).unwrap();
        terminal.send(b"y");
        terminal.until("Apply failed");
        terminal.until("managed_firecracker_lifecycle_v2");
        let before_back = terminal.output.len();
        terminal.send(b"\x1b");
        terminal.until_after("No machines applied", before_back);
        terminal.send(b"q");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        assert_linux_no_growth_intent(&fixture);
    }

    #[test]
    fn stop_without_an_owned_target_cannot_confirm_or_write() {
        let fixture = Fixture::new();
        let mut terminal = Terminal::start(
            fixture.command(&["project", "tui", "-f", "veltile.yaml"]),
            100,
            24,
        );
        terminal.until("No machines applied");
        terminal.send(b"sy");
        terminal.until("Stop project machines");
        terminal.until("Cannot preview stop:");
        terminal.send(b"y");
        let before_back = terminal.output.len();
        terminal.send(b"\x1b");
        terminal.until_after("No machines applied", before_back);
        terminal.send(b"q");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        assert!(!output.contains("y confirm") && !output.contains("Stop completed"));
        assert!(!fixture.0.join("state").exists());
    }

    #[test]
    fn destroy_without_owned_stopped_targets_refuses_confirmation() {
        let fixture = Fixture::new();
        let mut terminal = Terminal::start(
            fixture.command(&["project", "tui", "-f", "veltile.yaml"]),
            100,
            24,
        );
        terminal.until("No machines applied");
        terminal.send(b"dY");
        terminal.until("Destroy project machines");
        terminal.until("Cannot preview destroy:");
        terminal.send(b"yYq");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        assert!(!output.contains("Y confirm") && !output.contains("Destroy completed"));
        assert!(!fixture.0.join("state").exists());
    }

    #[test]
    #[allow(clippy::too_many_lines)] // Structural debt (r11-s4d inventory): one pinned terminal-interaction sequence
    fn project_reads_provider_once_and_does_not_dial_guest_for_unconfirmed_binding() {
        let fixture = Fixture::new();
        let manifest = fixture.0.join("veltile.yaml");
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let scope = fixture.0.join("state/p").join(&owner[..25]);
        let slot = fixture_app_slot(&scope, "demo");
        let attempt = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
        let generation = "abababababababababababababababab";
        let state = scope.join("project.json");
        let original = serde_json::json!({"owner": owner, "machines": {"demo": {
            "phase":"ready", "generation": generation, "attempt_id": attempt,
            "desired": {"image": "fixture", "digest": "fixture", "cpu": 1, "memory": 384, "exec": false}
        }}}).to_string();
        fs::write(&state, &original).unwrap();
        write_fixture_app_marker(&slot, &format!("ATTEMPT_ID={attempt}\n"));
        let fake = fixture.0.join("fake-provider");
        fs::write(&fake, format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> calls\n[ \"$*\" = 'status --name demo --read-only' ] || exit 2\nprintf '%s\\n' '{}'\n", serde_json::json!({
            "schema_version": 2, "name":"demo", "pid":123, "image":"fixture", "state":"agent_unreachable",
            "generation": generation, "attempt_id": attempt, "owner_run_id": owner
        }))).unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        let log_dir = scope.join("logs");
        fs::create_dir(&log_dir).unwrap();
        let log_path = log_dir.join("demo.log");
        fs::write(&log_path, b"provider marker\x00\n").unwrap();
        let cli = fixture
            .command(&["project", "logs", "-f", "veltile.yaml", "demo"])
            .output()
            .unwrap();
        assert!(cli.status.success(), "{cli:?}");
        let cli_text = String::from_utf8(cli.stdout).unwrap();
        assert!(cli_text.contains("provider marker") && !cli_text.contains('\0'));
        let before = walkdir::WalkDir::new(fixture.0.join("state"))
            .sort_by_file_name()
            .into_iter()
            .map(|entry| entry.unwrap().into_path())
            .collect::<Vec<_>>();
        let mut terminal = Terminal::start(
            fixture.command(&["project", "tui", "-f", "veltile.yaml", "--refresh", "60"]),
            80,
            24,
        );
        terminal.until("unknown  unknown  read");
        terminal.send(b"jm");
        terminal.until("Guest metrics unavailable: exact current run is not verified");
        terminal.send(b"l");
        terminal.until("Project logs | demo");
        for marker in [
            "[provider]",
            "provider marker",
            "[boot] unavailable",
            "[agent] unavailable",
        ] {
            assert!(cli_text.contains(marker));
            terminal.until(marker);
        }
        let before_back = terminal.output.len();
        terminal.send(b"\x1b");
        terminal.until_after(
            "Guest metrics unavailable: exact current run is not verified",
            before_back,
        );
        terminal.send(b"q");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        assert_eq!(
            fs::read_to_string(fixture.0.join("calls")).unwrap(),
            "status --name demo --read-only\n"
        );
        let after = walkdir::WalkDir::new(fixture.0.join("state"))
            .sort_by_file_name()
            .into_iter()
            .map(|entry| entry.unwrap().into_path())
            .collect::<Vec<_>>();
        assert_eq!(after, before);
        assert_eq!(fs::read_to_string(state).unwrap(), original);
    }

    /// With `m` on and the selected machine's run exactly verified, the
    /// bottom line shows the same guest sample `project stats` reads —
    /// fetched on the background lane (navigation stays responsive), not on
    /// the render path. The binding here is Verified: the rows probe
    /// observed `running` for the recorded attempt, and the lane fetches
    /// the sample of exactly that run.
    fn verified_sample_fixture(stats: &str) -> (Fixture, PathBuf, String, &'static str) {
        let fixture = Fixture::new();
        let manifest = fixture.0.join("veltile.yaml");
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let scope = fixture.0.join("state/p").join(&owner[..25]);
        let slot = fixture_app_slot(&scope, "demo");
        let attempt = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
        let generation = "abababababababababababababababab";
        let journal = scope.join("project.json");
        let original = serde_json::json!({"owner": owner, "machines": {"demo": {
            "phase":"ready", "generation": generation, "attempt_id": attempt,
            "desired": {"image": "fixture", "digest": "fixture", "cpu": 1, "memory": 384, "exec": false}
        }}}).to_string();
        fs::write(&journal, &original).unwrap();
        write_fixture_app_marker(&slot, &format!("ATTEMPT_ID={attempt}\n"));
        let fake = fixture.0.join("fake-provider");
        fs::write(&fake, format!(r#"#!/bin/sh
printf '%s\n' "$*" >> calls
case "$1" in
  status)
    printf '{{"schema_version":2,"image":null,"name":"demo","pid":123,"state":"running","generation":"{generation}","attempt_id":"{attempt}","owner_run_id":"{owner}","agent":{{"peer":"v2","exec2":true,"flush":true}}}}\n' ;;
  stats)
    {stats} ;;
  *) exit 2 ;;
esac
"#)).unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        (fixture, journal, original, attempt)
    }

    #[cfg(any(all(target_os = "macos", target_arch = "aarch64"), target_os = "linux"))]
    #[test]
    #[allow(clippy::too_many_lines)] // Structural debt (r11-s4d inventory): one pinned terminal-interaction sequence
    fn exec_reviews_arguments_then_runs_only_the_confirmed_guest() {
        let (fixture, state, original, attempt) = verified_sample_fixture("exit 2");
        let mut registry: serde_json::Value = serde_json::from_str(&original).unwrap();
        registry["machines"]["demo"]["desired"]["exec"] = true.into();
        fs::write(&state, registry.to_string()).unwrap();
        fs::set_permissions(state.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
        let owner = registry["owner"].as_str().unwrap();
        let slot = fixture_app_slot(state.parent().unwrap(), "demo");
        write_fixture_app_marker(
            &slot,
            &format!("ATTEMPT_ID={attempt}\nOWNER_RUN_ID={owner}\n"),
        );
        let image = fixture.0.join("bundle");
        fs::create_dir(&image).unwrap();
        fs::write(image.join("vmlinux"), "kernel").unwrap();
        fs::write(image.join("rootfs.ext4"), "disk").unwrap();
        fs::write(
            fixture.0.join("veltile.yaml"),
            format!(
                "apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: demo
    mode: micro
    driver: micro
    image: ./bundle
    imageDigest: sha256:{}
    policy: {{exec: {{mode: allow}}}}
",
                "a".repeat(64),
            ),
        )
        .unwrap();
        let fake = fixture.0.join("fake-provider");
        let script = fs::read_to_string(&fake).unwrap().replace(
            "  stats)",
            r#"  exec)
    while [ "$1" != "--" ] && [ "$#" -gt 0 ]; do shift; done
    shift
    [ "$#" -eq 3 ] && [ "$1" = printf ] && [ "$2" = "%s" ] && [ "$3" = 'a b; $HOME' ] || exit 126
    printf 'guest-exec-stdout
'
    printf 'guest-exec-stderr
' >&2
    exit 17 ;;
  stats)"#,
        );
        fs::write(&fake, script).unwrap();
        let mut terminal = Terminal::start(
            fixture.command(&["project", "tui", "-f", "veltile.yaml", "--refresh", "60"]),
            100,
            24,
        );
        terminal.until("running  verified");
        terminal.send(b"e");
        terminal.until("Type a JSON array");
        terminal.send(b"\x1b[200~[\"printf\",\n\"%s\",\"a b; $HOME\"]\n\x1b[201~");
        thread::sleep(Duration::from_millis(80));
        terminal.read();
        assert!(!String::from_utf8_lossy(&terminal.output).contains("Enter: run on this guest"));
        terminal.send(b"\r");
        terminal.until("Enter: run on this guest");
        assert!(
            !fs::read_to_string(fixture.0.join("calls"))
                .unwrap()
                .lines()
                .any(|line| line.starts_with("exec "))
        );
        terminal.send(b"\x1b");
        thread::sleep(Duration::from_millis(150));
        terminal.send(b"e");
        terminal.send(br#"["printf","%s","a b; $HOME"]"#);
        terminal.send(b"\r");
        thread::sleep(Duration::from_millis(100));
        terminal.send(b"\r");
        if cfg!(target_os = "linux") {
            terminal.until("Exec did not return a guest exit");
            terminal.until("authenticated V3 host broker");
        } else {
            terminal.until("Guest exited with code 17");
            terminal.until("guest-exec-stdout");
            terminal.until("guest-exec-stderr");
        }
        terminal.send(b"\x1b");
        thread::sleep(Duration::from_millis(150));
        let offset = terminal.output.len();
        terminal.send(b"e");
        terminal.until_after("Type a JSON array", offset);
        terminal.send(br#"["printf","%s","a b; $HOME"]"#);
        terminal.send(b"\r");
        terminal.until_after("Enter: run on this guest", offset);
        registry["machines"]["demo"]["attempt_id"] = "f".repeat(32).into();
        fs::write(&state, registry.to_string()).unwrap();
        terminal.send(b"\r");
        terminal.until_after("guest changed after Exec selection", offset);
        terminal.send(b"\x1b");
        thread::sleep(Duration::from_millis(150));
        terminal.send(b"q");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        assert_eq!(
            fs::read_to_string(fixture.0.join("calls"))
                .unwrap()
                .lines()
                .filter(|line| line.starts_with("exec "))
                .count(),
            usize::from(!cfg!(target_os = "linux"))
        );
        assert_eq!(fs::read_to_string(state).unwrap(), registry.to_string());
    }

    const STATS_SAMPLE: &str = r#"printf '{"schema_version":1,"name":"demo","source":"guest","status":"ok","sample":{"cpu_total_ticks":10,"cpu_busy_ticks":%s,"uptime_ms":1000,"mem_total_bytes":2048,"mem_available_bytes":null}}\n'"#;

    #[test]
    fn metrics_toggle_shows_the_verified_run_sample() {
        let (fixture, state, original, attempt) =
            verified_sample_fixture(&format!("{STATS_SAMPLE} 4"));
        let mut terminal = Terminal::start(
            fixture.command(&["project", "tui", "-f", "veltile.yaml", "--refresh", "60"]),
            80,
            24,
        );
        terminal.until("running  verified");
        terminal.send(b"m");
        terminal.until("Guest metrics: cpu 4/10 ticks");
        terminal.send(b"q");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        let calls_log = fs::read_to_string(fixture.0.join("calls")).unwrap();
        let calls: Vec<&str> = calls_log.lines().collect();
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert_eq!(calls[0], "status --name demo --read-only");
        assert_eq!(calls[1], "status --name demo --read-only");
        assert!(
            calls[2].starts_with("stats --name demo --owner ")
                && calls[2].ends_with(&format!("--attempt {attempt}")),
            "{calls:?}"
        );
        // The lane reads the registry; it never writes.
        assert_eq!(fs::read_to_string(state).unwrap(), original);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // Structural debt (r11-s4d inventory): one pinned terminal-interaction sequence
    fn delayed_metrics_coalesce_to_latest_without_overlapping_provider_calls() {
        let (fixture, state, original, _) = verified_sample_fixture(&format!(
            r#"
    if ! mkdir stats-active; then touch stats-overlap; exit 3; fi
    trap 'rmdir stats-active' EXIT
    if [ ! -f first-started ]; then
        touch first-started
        tries=0
        while [ ! -f release-first ] && [ "$tries" -lt 200 ]; do
            sleep 0.02
            tries=$((tries + 1))
        done
        [ -f release-first ] || exit 4
        busy=4
    else
        busy=7
    fi
    {STATS_SAMPLE} "$busy"
"#
        ));
        let mut terminal = Terminal::start(
            fixture.command(&["project", "tui", "-f", "veltile.yaml", "--refresh", "60"]),
            80,
            24,
        );
        terminal.until("running  verified");
        terminal.send(b"m");
        let started = Instant::now();
        while !fixture.0.join("first-started").exists() {
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "provider did not start"
            );
            thread::sleep(Duration::from_millis(10));
        }
        terminal.read();
        terminal.send(b"rmrmrr");
        terminal.until("Guest metrics: sampling");
        // The first synchronous provider call still owns the lane while we refresh.
        // A writer event loop that drops the handle will hit the overlap sentinel.
        thread::sleep(Duration::from_millis(300));
        terminal.read();
        assert!(!fixture.0.join("stats-overlap").exists());
        assert_eq!(
            fs::read_to_string(fixture.0.join("calls"))
                .unwrap()
                .lines()
                .filter(|line| line.starts_with("stats "))
                .count(),
            1
        );
        fs::write(fixture.0.join("release-first"), []).unwrap();
        terminal.until("Guest metrics: cpu 7/10 ticks");
        terminal.send(b"q");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        assert!(
            !output.contains("Guest metrics: cpu 4/10 ticks"),
            "{output}"
        );
        assert!(!fixture.0.join("stats-overlap").exists());
        assert_eq!(
            fs::read_to_string(fixture.0.join("calls"))
                .unwrap()
                .lines()
                .filter(|line| line.starts_with("stats "))
                .count(),
            2
        );
        assert_eq!(fs::read_to_string(state).unwrap(), original);
    }

    /// The metrics slot is pinned to the verified run it fetched. When the
    /// machine's run is replaced (the registry and the provider's answers
    /// move to a new generation and attempt), the next auto-refresh renders
    /// the new run's row while the slot still holds the old one — the bottom
    /// line must fall back to "sampling", never show the old sample again,
    /// and fetch the replacement without another key press.
    #[test]
    #[allow(clippy::too_many_lines)] // Structural debt (r11-s4d inventory): one pinned terminal-interaction sequence
    fn a_replaced_run_never_inherits_the_previous_sample() {
        let fixture = Fixture::new();
        let manifest = fixture.0.join("veltile.yaml");
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let scope = fixture.0.join("state/p").join(&owner[..25]);
        let slot = fixture_app_slot(&scope, "demo");
        let gen1 = "abababababababababababababababab";
        let att1 = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
        let gen2 = "11111111111111111111111111111111";
        let att2 = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let fake = fixture.0.join("fake-dir");
        fs::create_dir_all(&fake).unwrap();
        fs::write(fake.join("gen.txt"), gen1).unwrap();
        fs::write(fake.join("att.txt"), att1).unwrap();
        let registry = |generation: &str, attempt: &str| {
            serde_json::json!({"owner": owner, "machines": {"demo": {
                "phase":"ready", "generation": generation, "attempt_id": attempt,
                "desired": {"image": "fixture", "digest": "fixture", "cpu": 1, "memory": 384, "exec": false}
            }}})
            .to_string()
        };
        let state = scope.join("project.json");
        fs::write(&state, registry(gen1, att1)).unwrap();
        write_fixture_app_marker(&slot, &format!("ATTEMPT_ID={att1}\n"));
        let fake_dir = fake.display();
        let provider = fixture.0.join("fake-provider");
        fs::write(&provider, format!(r#"#!/bin/sh
FAKE="{fake_dir}"
printf '%s\n' "$*" >> "$FAKE/calls"
case "$1" in
  status)
    printf '{{"schema_version":2,"image":null,"name":"demo","pid":123,"state":"running","generation":"%s","attempt_id":"%s","owner_run_id":"{owner}","agent":{{"peer":"v2","exec2":true,"flush":true}}}}\n' "$(cat "$FAKE/gen.txt")" "$(cat "$FAKE/att.txt")" ;;
  stats)
    gen="$(cat "$FAKE/gen.txt")"; up=1000; [ "$gen" = "{gen2}" ] && up=9000
    printf '{{"schema_version":1,"name":"demo","source":"guest","status":"ok","sample":{{"cpu_total_ticks":10,"cpu_busy_ticks":4,"uptime_ms":%s,"mem_total_bytes":2048,"mem_available_bytes":null}}}}\n' "$up" ;;
  *) exit 2 ;;
esac
"#)).unwrap();
        fs::set_permissions(&provider, fs::Permissions::from_mode(0o700)).unwrap();
        let mut terminal = Terminal::start(
            fixture.command(&["project", "tui", "-f", "veltile.yaml", "--refresh", "1"]),
            80,
            24,
        );
        terminal.until("running  verified");
        terminal.send(b"m");
        terminal.until("Guest metrics: cpu 4/10 ticks");
        // The machine's run is replaced: registry and provider answers move
        // to a new generation and attempt (the rename keeps the registry
        // read atomic).
        let staged = scope.join("project.json.new");
        fs::write(&staged, registry(gen2, att2)).unwrap();
        fs::rename(&staged, &state).unwrap();
        fs::write(fake.join("gen.txt"), gen2).unwrap();
        fs::write(fake.join("att.txt"), att2).unwrap();
        write_fixture_app_marker(&slot, &format!("ATTEMPT_ID={att2}\n"));
        terminal.until("up 9.000s");
        let rendered = String::from_utf8_lossy(&terminal.output);
        let first = rendered.find("up 1.000s").unwrap();
        let refresh = rendered[first..].find("Guest metrics: sampling").unwrap();
        assert!(
            !rendered[first + refresh..].contains("up 1.000s"),
            "{rendered}"
        );
        terminal.send(b"q");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        // The lane never writes the registry it reads.
        assert_eq!(fs::read_to_string(state).unwrap(), registry(gen2, att2));
    }

    #[test]
    #[allow(clippy::too_many_lines)] // Structural debt (r11-s4d inventory): one pinned terminal-interaction sequence
    fn slow_probe_keeps_navigation_responsive_and_next_viewport_starts_with_selected() {
        let fixture = Fixture::new();
        let owner = format!(
            "p{:x}",
            Sha256::digest(
                fixture
                    .0
                    .join("veltile.yaml")
                    .as_os_str()
                    .as_encoded_bytes()
            )
        );
        let scope = fixture.0.join("state/p").join(&owner[..25]);
        let generation = "abababababababababababababababab";
        let attempt = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
        let mut machines = serde_json::Map::new();
        for index in 1..=8 {
            let name = format!("row-{index:02}");
            let slot = fixture_app_slot(&scope, &name);
            write_fixture_app_marker(&slot, &format!("ATTEMPT_ID={attempt}\n"));
            machines.insert(name, serde_json::json!({
                "phase":"ready", "generation": generation, "attempt_id": attempt,
                "desired": {"image": "fixture", "digest": "fixture", "cpu": 1, "memory": 384, "exec": false}
            }));
        }
        fs::write(
            scope.join("project.json"),
            serde_json::json!({"owner": owner, "machines": machines}).to_string(),
        )
        .unwrap();
        let fake = fixture.0.join("fake-provider");
        fs::write(&fake, format!(r#"#!/bin/sh
set -eu
[ "$#" = 4 ] && [ "$1" = status ] && [ "$2" = --name ] && [ "$4" = --read-only ] || exit 2
printf '%s\n' "$3" >> calls
if [ "$3" = row-01 ]; then /bin/sleep 1.2; fi
printf '{{"schema_version":2,"name":"%s","pid":123,"image":"fixture","state":"agent_unreachable","generation":"{generation}","attempt_id":"{attempt}","owner_run_id":"{owner}"}}\n' "$3"
"#)).unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        let mut terminal = Terminal::start(
            fixture.command(&["project", "tui", "-f", "veltile.yaml", "--refresh", "60"]),
            80,
            12,
        );
        terminal.until("Rows 1-4/8 | refreshing");
        terminal.until("unknown  unknown  queued");
        let started = Instant::now();
        while !fixture.0.join("calls").exists() {
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "initial status did not start"
            );
            thread::sleep(Duration::from_millis(10));
        }
        let interactive = Instant::now();
        terminal.send(b"jjjjjm");
        terminal.until("> row-06");
        terminal.until("Rows 3-6/8 | refreshing");
        terminal.until("exact current run is not verified");
        assert!(
            interactive.elapsed() < Duration::from_millis(900),
            "navigation waited for the slow provider"
        );
        terminal.until("Rows 3-6/8 | viewport only");
        terminal.send(b"q");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        assert!(
            output
                .rsplit("Rows 3-6/8 | viewport only")
                .next()
                .unwrap()
                .contains("> row-06")
        );
        assert_eq!(
            fs::read_to_string(fixture.0.join("calls")).unwrap(),
            "row-01\nrow-06\nrow-03\nrow-04\nrow-05\n"
        );
    }

    #[test]
    fn oversized_registry_is_reported_without_contacting_provider() {
        let fixture = Fixture::new();
        let owner = format!(
            "p{:x}",
            Sha256::digest(
                fixture
                    .0
                    .join("veltile.yaml")
                    .as_os_str()
                    .as_encoded_bytes()
            )
        );
        let scope = fixture.0.join("state/p").join(&owner[..25]);
        fs::create_dir_all(&scope).unwrap();
        let registry = scope.join("project.json");
        let size = 2 * 1024 * 1024 + 1;
        File::create(&registry).unwrap().set_len(size).unwrap();
        let mut terminal = Terminal::start(
            fixture.command(&["project", "tui", "-f", "veltile.yaml"]),
            100,
            24,
        );
        terminal.until("registry exceeds the TUI read limit");
        terminal.send(b"q");
        assert!(terminal.finish().0.success());
        assert_eq!(fs::metadata(registry).unwrap().len(), size);
        assert_eq!(fs::read_dir(scope).unwrap().count(), 1);
        assert!(!fixture.0.join("calls").exists());
    }
}
