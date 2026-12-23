// Guest transport tests create Unix executable shims and inspect file modes.
//! Guest transport behavior tests using a fake Tart executable.
#![cfg(unix)]

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[path = "../src/guest_transport.rs"]
mod guest_transport;
use guest_transport::{
    ExecLimits, GuestStreamFactory, GuestTransport, StreamLimits, TartGuestTransport,
};

// A concurrent fork can inherit another test's writable script descriptor
// until exec, causing Linux to refuse the new executable with ETXTBSY.
// Serialize only this small shim suite, including creation and execution.
static SHIM_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn fake_tart(root: &std::path::Path) -> PathBuf {
    let path = root.join("fake-tart");
    fs::write(&path, "#!/bin/sh\ncat\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[test]
fn exec_and_persistent_stream_preserve_binary_bytes() {
    let _guard = SHIM_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let root = unique_root("binary");
    let transport = TartGuestTransport::new(fake_tart(&root), "test-agent").unwrap();
    let binary: Vec<u8> = (0..=255).cycle().take(64 * 1024).collect();
    let output = transport
        .exec(
            &[OsString::from("ignored"), OsString::from("two words")],
            Some(&binary),
            ExecLimits {
                timeout: Duration::from_secs(5),
                max_stdin_bytes: 128 * 1024,
                max_stdout_bytes: 128 * 1024,
                max_stderr_bytes: 1024,
            },
        )
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, binary);

    let mut stream = transport
        .spawn_stream(
            &[OsString::from("ignored")],
            StreamLimits {
                total_timeout: None,
                // The byte quota covers both directions; this round-trip
                // writes 64 KiB and reads the same 64 KiB back.
                max_total_bytes: 128 * 1024,
            },
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    stream.write_all(&binary, deadline).unwrap();
    stream.close_stdin();
    let mut got = Vec::new();
    let mut chunk = [0u8; 4096];
    #[allow(clippy::panic)] // a stream error here IS the test failure; fail loudly
    loop {
        match stream.read_some(&mut chunk, deadline) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&chunk[..n]),
            Err(error) => panic!("guest stream failed: {error}"),
        }
    }
    assert_eq!(got, binary);
    assert!(stream.wait(deadline).unwrap().success());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn exec_hands_the_guest_argv_to_tart_without_a_separator() {
    let _guard = SHIM_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let root = unique_root("argv-no-separator");
    let shim = root.join("fake-tart");
    fs::write(
        &shim,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$0.argv\"\nexec cat\n",
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
    let transport = TartGuestTransport::new(&shim, "test-agent").unwrap();
    let output = transport
        .exec(
            &[OsString::from("/usr/bin/true"), OsString::from("two words")],
            None,
            ExecLimits {
                timeout: Duration::from_secs(5),
                max_stdin_bytes: 0,
                max_stdout_bytes: 1024,
                max_stderr_bytes: 1024,
            },
        )
        .unwrap();
    assert!(output.status.success());
    let argv = fs::read_to_string(root.join("fake-tart.argv")).unwrap();
    assert_eq!(
        argv, "exec\n-i\ntest-agent\n/usr/bin/true\ntwo words\n",
        "the argv handed to tart is `<tart> exec -i <vm> <guest argv…>`: the \
         guest argv follows the VM name directly, with no `--` — Tart 2.42 \
         passes a `--` through to the guest, which fails with exit 125"
    );
    fs::remove_dir_all(root).unwrap();
}

/// The documented Tart 2.42 limitation: `tart exec` has no end-of-options
/// separator, so a guest argv whose first element starts with `-` is passed
/// through unchanged and tart's own parser decides what it means. The
/// transport neither escapes nor rejects such an argv; wrapping the command
/// in `sh -c '…'` is the documented way to run it (the comment at the exec
/// builders in `src/guest_transport.rs`).
#[test]
fn a_leading_dash_guest_argv_reaches_tart_unchanged() {
    let _guard = SHIM_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let root = unique_root("argv-leading-dash");
    let shim = root.join("fake-tart");
    fs::write(
        &shim,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$0.argv\"\nexec cat\n",
    )
    .unwrap();
    fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
    let transport = TartGuestTransport::new(&shim, "test-agent").unwrap();
    let output = transport
        .exec(
            &[OsString::from("-version"), OsString::from("--flag=value")],
            None,
            ExecLimits {
                timeout: Duration::from_secs(5),
                max_stdin_bytes: 0,
                max_stdout_bytes: 1024,
                max_stderr_bytes: 1024,
            },
        )
        .unwrap();
    assert!(output.status.success());
    let argv = fs::read_to_string(root.join("fake-tart.argv")).unwrap();
    assert_eq!(
        argv, "exec\n-i\ntest-agent\n-version\n--flag=value\n",
        "a leading-dash guest argv travels unchanged; tart's parser decides"
    );
    fs::remove_dir_all(root).unwrap();
}

// ---------------------------------------------------------------------------
// GuestTransport trait (task B2.1)
// ---------------------------------------------------------------------------

fn unique_root(tag: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "vmcrate-gt-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    ));
    fs::create_dir_all(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

#[test]
fn guest_transport_trait_preserves_the_tart_contract_through_dyn_dispatch() {
    let _guard = SHIM_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let root = unique_root("trait-tart");
    // The back-compat alias and the new name are the same implementation.
    let transport: std::sync::Arc<dyn GuestTransport> =
        std::sync::Arc::new(TartGuestTransport::new(fake_tart(&root), "test-agent").unwrap());
    let binary: Vec<u8> = (0..=255).cycle().take(16 * 1024).collect();
    let output = transport
        .exec(
            &[OsString::from("ignored")],
            Some(&binary),
            ExecLimits {
                timeout: Duration::from_secs(5),
                max_stdin_bytes: 32 * 1024,
                max_stdout_bytes: 32 * 1024,
                max_stderr_bytes: 1024,
            },
        )
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, binary);
    transport.probe(Duration::from_secs(5)).unwrap();
    transport.shutdown().unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn tart_probe_fails_closed_when_the_agent_channel_is_broken() {
    let _guard = SHIM_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let root = unique_root("trait-probe");
    let failing = root.join("fake-tart-fails");
    fs::write(&failing, "#!/bin/sh\nexit 3\n").unwrap();
    fs::set_permissions(&failing, fs::Permissions::from_mode(0o700)).unwrap();
    let transport = TartGuestTransport::new(failing, "test-agent").unwrap();
    let error = transport
        .probe(Duration::from_secs(5))
        .unwrap_err()
        .to_string();
    assert!(error.contains("probe command failed"), "{error}");
    fs::remove_dir_all(root).unwrap();
}
