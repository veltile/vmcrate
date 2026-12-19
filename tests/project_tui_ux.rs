//! Production routing and terminal smoke tests; no VMs are started.

use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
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
            fixture.0.join("bewray.yaml"),
            "apiVersion: bewray.dev/v1alpha1\nkind: Project\nmachines:\n  - name: demo\n    mode: micro\n    driver: micro\n",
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
    for args in [&["tui", "-f", "bewray.yaml"][..], &["project", "tui"][..]] {
        let output = fixture.command(args).output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("requires a terminal"));
        assert!(!fixture.0.join("state").exists());
    }
    let conflict = fixture
        .command(&["tui", "--vm", "test", "-f", "bewray.yaml"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));
    assert!(!fixture.0.join("state").exists());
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
                    &mut master,
                    &mut slave,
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
            let started = Instant::now();
            loop {
                self.read();
                if String::from_utf8_lossy(&self.output).contains(expected) {
                    return;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "missing {expected:?}: {}",
                    String::from_utf8_lossy(&self.output)
                );
                thread::sleep(Duration::from_millis(20));
            }
        }

        fn send(&mut self, keys: &[u8]) {
            self.master.write_all(keys).unwrap();
        }

        fn finish(mut self) -> (ExitStatus, String) {
            let start = Instant::now();
            let status = loop {
                self.read();
                if let Some(status) = self.child.try_wait().unwrap() {
                    break status;
                }
                assert!(
                    start.elapsed() < Duration::from_secs(5),
                    "dashboard did not exit"
                );
                thread::sleep(Duration::from_millis(20));
            };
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

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn off_host_vetu_is_unknown_in_cli_and_tui_without_a_provider_call() {
        let fixture = Fixture::new();
        let state = fixture.0.join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            state.join("foreign-vetu.conf"),
            "BACKEND=vetu\nMODE=full\nOS=linux\nSSH_USER=fixture\n",
        )
        .unwrap();
        let provider = fixture.0.join("fake-vetu");
        fs::write(&provider, "#!/bin/sh\n: > vetu-unexpected\nexit 17\n").unwrap();
        fs::set_permissions(&provider, fs::Permissions::from_mode(0o700)).unwrap();
        let command = |args: &[&str]| {
            let mut cmd = fixture.command(args);
            cmd.env("VMCRATE_VETU_BIN", &provider);
            cmd
        };
        let cli = command(&["ps"]).output().unwrap();
        assert!(cli.status.success(), "{:?}", cli);
        let table = String::from_utf8(cli.stdout).unwrap();
        let row = table
            .lines()
            .find(|line| line.starts_with("foreign-vetu"))
            .unwrap();
        assert_eq!(row.split_whitespace().nth(2), Some("unknown"));
        assert!(String::from_utf8_lossy(&cli.stderr).contains("requires a Linux host"));

        let output = command(&["info", "foreign-vetu", "--json"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output);
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let observation = &json["observed"];
        assert_eq!(json["backend"], "vetu");
        assert_eq!(observation["state"], "unknown");
        assert_eq!(observation["source"], "none");
        assert!(observation["ip"].is_null());
        assert_eq!(observation["error"], "backend 'vetu' requires a Linux host");

        let mut terminal = Terminal::start(command(&["tui"]), 120, 40);
        terminal.until("foreign-vetu");
        terminal.until("UNKNOWN");
        terminal.send(b"q");
        let (status, screen) = terminal.finish();
        assert!(status.success(), "{screen}");
        assert!(!fixture.0.join("vetu-unexpected").exists());
    }

    #[test]
    fn managed_ps_and_tui_share_registered_rows_and_only_query_the_configured_adapter() {
        let fixture = Fixture::new();
        let state = fixture.0.join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            state.join("fixture-vm.conf"),
            "BACKEND=tart\nMODE=full\nOS=linux\n",
        )
        .unwrap();
        fs::write(state.join("broken-meta.conf"), "BACKEND=invalid\n").unwrap();
        for label in ["not-present", "raw-missing"] {
            fs::write(
                state.join(format!("{label}.conf")),
                "BACKEND=tart\nMODE=full\nOS=linux\n",
            )
            .unwrap();
        }
        let provider = fixture.0.join("fake-tart");
        fs::write(
            &provider,
            r#"#!/bin/sh
printf '%s
' "$*" >> calls
case "$*" in
  list) printf 'Source Name Disk State
local fixture-vm 1 running
local raw-missing 1 missing
' ;;
  'ip fixture-vm') printf '192.0.2.4
' ;;
  *) exit 5 ;;
esac
"#,
        )
        .unwrap();
        fs::set_permissions(&provider, fs::Permissions::from_mode(0o700)).unwrap();
        let command = |args: &[&str]| {
            let mut cmd = fixture.command(args);
            cmd.env("VMCRATE_BACKEND", "tart")
                .env("VMCRATE_TART_BIN", &provider);
            cmd
        };
        let cli = command(&["ps"]).output().unwrap();
        assert!(
            cli.status.success(),
            "{}",
            String::from_utf8_lossy(&cli.stderr)
        );
        let table = String::from_utf8(cli.stdout).unwrap();
        let row = table
            .lines()
            .find(|line| line.starts_with("fixture-vm"))
            .unwrap();
        assert_eq!(
            row.split_whitespace().collect::<Vec<_>>(),
            [
                "fixture-vm",
                "linux",
                "RUNNING",
                "tart",
                "full",
                "192.0.2.4",
                "0"
            ]
        );
        assert!(
            table
                .lines()
                .any(|row| row.starts_with("broken-meta") && row.contains("unknown"))
        );
        let diagnostics = String::from_utf8_lossy(&cli.stderr);
        assert!(diagnostics.contains("metadata is unreadable"));
        assert!(
            diagnostics.contains("state of 'raw-missing'")
                && diagnostics.contains("did not confirm a known power state")
        );
        assert!(!diagnostics.contains("state of 'not-present'"));
        for name in ["not-present", "raw-missing"] {
            assert!(
                table.lines().any(|line| line.starts_with(name)
                    && line.split_whitespace().nth(2) == Some("missing")),
                "{table}"
            );
        }
        let calls = fixture.0.join("calls");
        assert_eq!(
            fs::read_to_string(&calls).unwrap(),
            "list\nip fixture-vm\nlist\nlist\n"
        );
        fs::remove_file(&calls).unwrap();

        let mut terminal =
            Terminal::start(command(&["tui", "--no-color", "--refresh", "60"]), 120, 24);
        terminal.until("vmcrate Machines");
        terminal.until("fixture-vm");
        terminal.until("broken-meta");
        terminal.until("not-present");
        terminal.until("raw-missing");
        terminal.until("192.0.2.4");
        terminal.send(b"q");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        assert!(!output.contains("vmcrate UTM"), "{output}");
        assert_eq!(
            fs::read_to_string(&calls).unwrap(),
            "list\nip fixture-vm\nlist\nlist\n"
        );
    }

    #[test]
    fn utm_driver_is_external_only_despite_bad_managed_config_and_state() {
        for quit in [b"q".as_slice(), b"\x1b".as_slice()] {
            let fixture = Fixture::new();
            // This is intentionally not a state directory. Combined with an
            // invalid configured backend it would block any managed context.
            let state = fixture.0.join("state");
            fs::write(&state, b"test-owned state sentinel").unwrap();
            let mut command = fixture.command(&["tui", "--driver", "utm", "--refresh", "1"]);
            command.env("VMCRATE_BACKEND", "invalid-managed-backend");
            let mut terminal = Terminal::start(command, 120, 24);
            terminal.until("vmcrate UTM | external read-only");
            if cfg!(target_os = "macos") {
                terminal.until("Not queried. Press r");
            } else {
                terminal.until("UTM inventory requires a macOS host");
            }
            // Neither toggle nor a command-input prefix may escape to a
            // managed view. Never send 'r', which would contact actual UTM.
            terminal.send(b"u\t:");
            thread::sleep(Duration::from_millis(1_100));
            terminal.send(quit);
            let (exit, output) = terminal.finish();
            assert!(exit.success(), "{output}");
            for forbidden in [
                "vmcrate Machines",
                "vmcrate Projects",
                "Open a project",
                "Querying UTM UUIDs",
                "UTM inventory unavailable",
                "invalid-managed-backend",
            ] {
                assert!(!output.contains(forbidden), "{output}");
            }
            assert_eq!(fs::read(&state).unwrap(), b"test-owned state sentinel");
        }
    }

    #[test]
    fn default_tui_can_toggle_utm_and_return_managed_without_a_query() {
        let fixture = Fixture::new();
        let mut terminal = Terminal::start(fixture.command(&["tui", "--no-color"]), 120, 24);
        terminal.until("vmcrate Machines");
        terminal.send(b"u");
        terminal.until("vmcrate UTM | read-only | u/Tab back");
        terminal.send(b"\t");
        let started = Instant::now();
        loop {
            terminal.read();
            if String::from_utf8_lossy(&terminal.output)
                .rsplit_once("vmcrate UTM | read-only | u/Tab back")
                .is_some_and(|(_, after_utm)| after_utm.contains("vmcrate Machines"))
            {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "did not return to Machines"
            );
            thread::sleep(Duration::from_millis(20));
        }
        terminal.send(b"q");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        assert!(!output.contains("Querying UTM UUIDs"), "{output}");
    }

    #[test]
    fn both_project_aliases_use_one_terminal_and_leave_no_state() {
        let fixture = Fixture::new();
        for (args, quit) in [
            (
                &["tui", "-f", "bewray.yaml", "--no-color"][..],
                b"q".as_slice(),
            ),
            (
                &["project", "tui", "-f", "bewray.yaml"][..],
                b"\x03".as_slice(),
            ),
        ] {
            let mut terminal = Terminal::start(fixture.command(args), 80, 24);
            terminal.until("vmcrate Projects");
            terminal.until("No machines applied");
            terminal.send(b"r");
            terminal.send(quit);
            let (exit, output) = terminal.finish();
            assert!(exit.success(), "{output}");
            assert!(!output.contains("\x1b[38;"));
            assert!(!fixture.0.join("state").exists());
        }
    }

    #[test]
    fn inventory_preserves_flags_and_opens_picker_without_implicit_manifest() {
        let fixture = Fixture::new();
        let mut terminal = Terminal::start(
            fixture.command(&["tui", "--vm", "test", "--refresh", "4", "--no-color"]),
            120,
            30,
        );
        terminal.until("vmcrate Machines");
        terminal.until("LOGS ");
        terminal.send(b"\t");
        terminal.until("Open a project manifest");
        terminal.send(b"missing.yaml\r");
        terminal.until("Cannot read project");
        terminal.send(b"\x1b");
        let (exit, output) = terminal.finish();
        assert!(exit.success(), "{output}");
        assert!(!output.contains("\x1b[38;"));
        assert!(!fixture.0.join("state/p").exists());
    }

    #[test]
    fn project_reads_provider_once_and_does_not_dial_guest_for_unconfirmed_binding() {
        let fixture = Fixture::new();
        let manifest = fixture.0.join("bewray.yaml");
        let owner = format!(
            "p{:x}",
            Sha256::digest(manifest.as_os_str().as_encoded_bytes())
        );
        let scope = fixture.0.join("state/p").join(&owner[..25]);
        let slot = scope.join("micro/demo");
        fs::create_dir_all(&slot).unwrap();
        let attempt = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
        let generation = "abababababababababababababababab";
        let state = scope.join("project.json");
        let original = serde_json::json!({"owner": owner, "machines": {"demo": {
            "phase":"ready", "generation": generation, "attempt_id": attempt,
            "desired": {"image": "fixture", "digest": "fixture", "cpu": 1, "memory": 384, "exec": false}
        }}}).to_string();
        fs::write(&state, &original).unwrap();
        fs::write(
            slot.join("instance.conf"),
            format!("ATTEMPT_ID={attempt}\n"),
        )
        .unwrap();
        let fake = fixture.0.join("fake-provider");
        fs::write(&fake, format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> calls\n[ \"$*\" = 'status --name demo --read-only' ] || exit 2\nprintf '%s\\n' '{}'\n", serde_json::json!({
            "schema_version": 2, "name":"demo", "pid":123, "image":"fixture", "state":"agent_unreachable",
            "generation": generation, "attempt_id": attempt, "owner_run_id": owner
        }))).unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        let before = walkdir::WalkDir::new(fixture.0.join("state"))
            .sort_by_file_name()
            .into_iter()
            .map(|entry| entry.unwrap().into_path())
            .collect::<Vec<_>>();
        let mut terminal = Terminal::start(
            fixture.command(&["tui", "-f", "bewray.yaml", "--refresh", "60"]),
            80,
            24,
        );
        terminal.until("unknown  unknown  read");
        terminal.send(b"jm");
        terminal.until("Guest metrics unavailable: exact current run is not verified");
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

    #[test]
    fn slow_probe_keeps_navigation_responsive_and_next_viewport_starts_with_selected() {
        let fixture = Fixture::new();
        let owner = format!(
            "p{:x}",
            Sha256::digest(fixture.0.join("bewray.yaml").as_os_str().as_encoded_bytes())
        );
        let scope = fixture.0.join("state/p").join(&owner[..25]);
        let generation = "abababababababababababababababab";
        let attempt = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
        let mut machines = serde_json::Map::new();
        for index in 1..=8 {
            let name = format!("row-{index:02}");
            let slot = scope.join("micro").join(&name);
            fs::create_dir_all(&slot).unwrap();
            fs::write(
                slot.join("instance.conf"),
                format!("ATTEMPT_ID={attempt}\n"),
            )
            .unwrap();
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
            fixture.command(&["tui", "-f", "bewray.yaml", "--refresh", "60"]),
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
            Sha256::digest(fixture.0.join("bewray.yaml").as_os_str().as_encoded_bytes())
        );
        let scope = fixture.0.join("state/p").join(&owner[..25]);
        fs::create_dir_all(&scope).unwrap();
        let registry = scope.join("project.json");
        let size = 2 * 1024 * 1024 + 1;
        File::create(&registry).unwrap().set_len(size).unwrap();
        let mut terminal = Terminal::start(fixture.command(&["tui", "-f", "bewray.yaml"]), 100, 24);
        terminal.until("registry exceeds the TUI read limit");
        terminal.send(b"q");
        assert!(terminal.finish().0.success());
        assert_eq!(fs::metadata(registry).unwrap().len(), size);
        assert_eq!(fs::read_dir(scope).unwrap().count(), 1);
        assert!(!fixture.0.join("calls").exists());
    }
}
