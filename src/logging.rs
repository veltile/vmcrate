//! Operator-plane logging: `tracing` events go to stderr and to a
//! daily-rotated file under the state dir.
//!
//! The stderr level is chosen by the `-v`/`-q` flags or `RUST_LOG`, and a
//! plain-text audit trail records security-relevant decisions.
//!
//! User-facing output stays in `ui` (the `[vmcrate] …` lines); this module is
//! diagnostics only. By default stderr shows warnings and errors, so scripted
//! use and pipes behave exactly as before; `-v` raises to debug, `-vv` to
//! trace, `-q` limits stderr to errors. Every written line passes through the
//! secret redaction filter (`secrets::redact`) before it leaves the process.

use anyhow::Result;
#[cfg(unix)]
use anyhow::anyhow;
#[cfg(unix)]
use jiff::ToSpan;
use std::fs;
#[cfg(any(unix, test))]
use std::io::Write;
use std::path::Path;
#[cfg(any(not(windows), test))]
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing_subscriber::Layer;
use tracing_subscriber::fmt::format::{Format, Writer};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[cfg(unix)]
mod unix {
    //! Unix implementation of the [`crate::logging`] file seam: permission
    //! bits (`0o700` log dir, `0o600` audit/event files) and `O_NOFOLLOW`
    //! append opens. The only place in `logging` where `std::os::unix` and
    //! `libc` are allowed; the platform-neutral parent delegates here via
    //! its `host` alias (the `fsx` unix/windows pattern).
    use std::fs;
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    pub(super) fn open_provider_log(path: &Path) -> io::Result<fs::File> {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
    }

    /// Create `dir` and any missing parents with `mode` permissions.
    pub(super) fn create_dir_all(dir: &Path, mode: u32) -> io::Result<()> {
        fs::DirBuilder::new().recursive(true).mode(mode).create(dir)
    }

    /// Open (or create) `path` for appending; `mode` applies at creation.
    pub(super) fn open_append(path: &Path, mode: u32) -> io::Result<fs::File> {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(mode)
            .open(path)
    }

    /// `open_append` plus `O_NOFOLLOW`: a symlink planted at `path` (the
    /// `events.jsonl` attack) is refused instead of followed.
    pub(super) fn open_append_nofollow(path: &Path, mode: u32) -> io::Result<fs::File> {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }

    /// Full permission bits of `path` (mask with `0o777` for the rwx triple).
    // Test-only today; kept on the seam so both sides expose the same surface
    // and stay unit-testable on every host (the fsx pattern).
    #[allow(dead_code)]
    pub(super) fn file_mode(path: &Path) -> io::Result<u32> {
        Ok(fs::metadata(path)?.permissions().mode())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Write;

        fn tempdir(tag: &str) -> crate::testutil::TempDir {
            crate::testutil::TempDir::new(Path::new(&std::env::temp_dir()), tag)
        }

        #[test]
        fn create_dir_all_sets_private_mode() {
            let base = tempdir("logging-unix-mkdir");
            let dir = base.join("logs/nested");
            create_dir_all(&dir, 0o700).unwrap();
            assert!(dir.is_dir());
            let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "the log dir must be owner-only");
        }

        #[test]
        fn open_append_creates_private_and_appends() {
            let base = tempdir("logging-unix-append");
            let path = base.join("audit.log");
            drop(open_append(&path, 0o600).unwrap());
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "audit files must be private at creation"
            );
            fs::write(&path, b"first").unwrap();
            open_append(&path, 0o600)
                .unwrap()
                .write_all(b"second")
                .unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"firstsecond");
        }

        #[test]
        fn open_append_nofollow_refuses_symlink_and_appends_clean_path() {
            let base = tempdir("logging-unix-nofollow");
            let victim = base.join("victim.txt");
            fs::write(&victim, b"victim").unwrap();

            // A symlink planted where events.jsonl will be opened is refused,
            // not followed (EEXIST from O_EXCL or ELOOP from O_NOFOLLOW).
            let link = base.join("events.jsonl");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            let error = open_append_nofollow(&link, 0o600).unwrap_err();
            assert!(
                matches!(error.raw_os_error(), Some(libc::EEXIST | libc::ELOOP)),
                "unexpected error: {error}"
            );
            assert_eq!(fs::read(&victim).unwrap(), b"victim");

            // A clean path is created privately and appends.
            let path = base.join("logs").join("events.jsonl");
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            drop(open_append_nofollow(&path, 0o600).unwrap());
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            open_append_nofollow(&path, 0o600)
                .unwrap()
                .write_all(b"line\n")
                .unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"line\n");
        }
    }
}

#[cfg(not(unix))]
mod windows {
    //! No pathname operation can open, register, or prune Windows private
    //! logs. Production writes require a qualified held NTFS directory.
    use std::io;

    pub(super) fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "pathname-based private logs are not supported on this host",
        )
    }
}

#[cfg(unix)]
use unix as host;

/// How many daily log files to keep under `<state_dir>/logs/`.
#[cfg(unix)]
const LOG_RETENTION_DAYS: i64 = 14;

/// Where audit lines go; unset until `init` succeeds, `audit` then no-ops.
#[cfg(any(not(windows), test))]
static AUDIT_PATH: OnceLock<PathBuf> = OnceLock::new();

/// Structured guest/egress event stream; unset until `init`/`init_paths`.
#[cfg(any(not(windows), test))]
static EVENTS_PATH: OnceLock<PathBuf> = OnceLock::new();

#[cfg(windows)]
static WINDOWS_LOGS: OnceLock<crate::fsx::ProtectedDirectory> = OnceLock::new();

/// Install the event/audit paths without installing a tracing subscriber.
///
/// The hidden runtime worker deliberately skips CLI logging initialization,
/// but its guest and egress events must still reach the shared log.
#[cfg(unix)]
pub fn init_paths(state_dir: &Path) {
    let log_dir = state_dir.join("logs");
    if fs::create_dir_all(&log_dir).is_err() {
        return;
    }
    let _ = AUDIT_PATH.set(log_dir.join("audit.log"));
    let _ = EVENTS_PATH.set(log_dir.join("events.jsonl"));
}

/// Admit the qualified held state/log directories before registering them.
///
/// # Errors
///
/// Returns an error unless private held Windows state is qualified and available.
#[cfg(windows)]
pub fn init_paths(state_dir: &Path) -> std::io::Result<()> {
    let state = crate::fsx::ProtectedDirectory::open_qualified(state_dir)?;
    let logs = state.open_child(std::ffi::OsStr::new("logs"))?;
    WINDOWS_LOGS.set(logs).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "a held Windows log sink is already installed",
        )
    })
}

/// Refuse unsupported private log paths before creating or registering them.
#[cfg(not(any(unix, windows)))]
pub fn init_paths(_state_dir: &Path) -> std::io::Result<()> {
    Err(windows::unsupported())
}

/// The default event format, but every formatted line passes through the
/// secret redaction filter before reaching the writer.
#[derive(Default)]
struct RedactingFormat {
    inner: Format,
}

impl<S, N> FormatEvent<S, N> for RedactingFormat
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut buf = String::new();
        self.inner.format_event(ctx, Writer::new(&mut buf), event)?;
        writer.write_str(&crate::secrets::redact(&buf))
    }
}

/// Initialise the subscriber and the audit trail.
///
/// stderr level: `-q` → error, default → warn, `-v` → debug, `-vv` → trace;
/// `RUST_LOG` overrides the flags. The file layer always keeps the full debug
/// stream in `<state_dir>/logs/vmcrate.YYYY-MM-DD.log` (14-day retention).
/// A failure here only degrades logging — callers warn and continue.
///
/// # Errors
///
/// Returns an error when the log directory cannot be created, the retained
/// logs cannot be pruned, or the rotating file appender cannot be opened.
#[cfg(unix)]
pub fn init(verbose: u8, quiet: bool, state_dir: &Path) -> Result<()> {
    let log_dir = state_dir.join("logs");
    host::create_dir_all(&log_dir, 0o700)?;
    prune_logs(&log_dir, LOG_RETENTION_DAYS)?;

    // The audit trail matters more than the debug stream: enable it first.
    #[cfg(unix)]
    init_paths(state_dir);

    let stderr_filter = stderr_filter(verbose, quiet);
    let stderr_layer = tracing_subscriber::fmt::layer()
        .event_format(RedactingFormat::default())
        .with_writer(std::io::stderr)
        .with_filter(stderr_filter);

    let appender = tracing_appender::rolling::RollingFileAppender::builder()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("vmcrate")
        .filename_suffix("log")
        .build(&log_dir)
        .map_err(|e| anyhow!("cannot open the rotating log in {}: {e}", log_dir.display()))?;
    let file_layer = tracing_subscriber::fmt::layer()
        .event_format(RedactingFormat::default())
        .with_writer(appender)
        .with_filter(tracing_subscriber::EnvFilter::new("vmcrate=debug"));

    // A second init (tests) is a no-op, not a panic.
    let _ = tracing_subscriber::registry()
        .with(stderr_layer)
        .with(file_layer)
        .try_init();
    Ok(())
}

/// Windows installs only the native held audit/event sink and stderr layer.
/// Never call the pathname rotator, appender, or retention cleanup there.
///
/// # Errors
///
/// Returns an error when no qualified held Windows log sink can be installed.
#[cfg(windows)]
pub fn init(verbose: u8, quiet: bool, state_dir: &Path) -> Result<()> {
    init_paths(state_dir)?;
    let stderr_layer = tracing_subscriber::fmt::layer()
        .event_format(RedactingFormat::default())
        .with_writer(std::io::stderr)
        .with_filter(stderr_filter(verbose, quiet));
    let _ = tracing_subscriber::registry().with(stderr_layer).try_init();
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn init(_verbose: u8, _quiet: bool, state_dir: &Path) -> Result<()> {
    init_paths(state_dir)?;
    Ok(())
}

fn stderr_filter(verbose: u8, quiet: bool) -> tracing_subscriber::EnvFilter {
    match std::env::var("RUST_LOG") {
        Ok(v) if !v.trim().is_empty() => tracing_subscriber::EnvFilter::new(v),
        _ => {
            let level = if quiet {
                "error"
            } else {
                match verbose {
                    0 => "warn",
                    1 => "debug",
                    _ => "trace",
                }
            };
            tracing_subscriber::EnvFilter::new(format!("vmcrate={level}"))
        }
    }
}

/// Append one security-relevant decision to `logs/audit.log`:
/// `timestamp event subject detail` on a single line, redacted.
/// No-op until `init` succeeded (unit tests stay silent).
#[cfg(not(windows))]
pub fn audit(event: &str, subject: &str, detail: &str) {
    static REPORTED: AtomicBool = AtomicBool::new(false);
    let Some(path) = AUDIT_PATH.get() else {
        return;
    };
    report_append_failure(
        "audit",
        &REPORTED,
        append_audit_line(path, event, subject, detail),
    );
}

/// Append a redacted line relative to the held NTFS log root.
#[cfg(windows)]
pub fn audit(event: &str, subject: &str, detail: &str) {
    static REPORTED: AtomicBool = AtomicBool::new(false);
    let Some(logs) = WINDOWS_LOGS.get() else {
        return;
    };
    let line = render_audit_line(event, subject, detail);
    let result = logs
        .append(std::ffi::OsStr::new("audit.log"), line.as_bytes())
        .map_err(anyhow::Error::from);
    report_append_failure("audit", &REPORTED, result);
}

/// Append one redacted audit record with the platform privacy checks.
///
/// # Errors
///
/// Returns an error when the file cannot be opened for a private append or
/// the line cannot be written.
#[cfg(unix)]
pub fn append_audit_line(path: &Path, event: &str, subject: &str, detail: &str) -> Result<()> {
    let mut file = host::open_append(path, 0o600)?;
    file.write_all(render_audit_line(event, subject, detail).as_bytes())?;
    Ok(())
}

/// A caller-supplied pathname never conveys NTFS append authority.
///
/// # Errors
///
/// Always returns an unsupported error without opening the path.
#[cfg(not(unix))]
pub fn append_audit_line(_path: &Path, _event: &str, _subject: &str, _detail: &str) -> Result<()> {
    Err(windows::unsupported().into())
}

fn render_audit_line(event: &str, subject: &str, detail: &str) -> String {
    let now = jiff::Zoned::now();
    let ts = now.strftime("%Y-%m-%dT%H:%M:%S%z");
    let event = one_line(event);
    let subject = one_line(subject);
    let detail = one_line(detail);
    format!("{ts} {event} {subject} {detail}\n")
}

/// Append one structured JSONL event (guest activity, egress decisions).
#[cfg(not(windows))]
pub fn event(kind: &str, subject: &str, fields: &[(&str, &str)]) {
    static REPORTED: AtomicBool = AtomicBool::new(false);
    let Some(path) = EVENTS_PATH.get() else {
        return;
    };
    report_append_failure(
        "events",
        &REPORTED,
        append_event_line(path, kind, subject, fields),
    );
}

/// Append a redacted JSONL event relative to the held NTFS log root.
#[cfg(windows)]
pub fn event(kind: &str, subject: &str, fields: &[(&str, &str)]) {
    static REPORTED: AtomicBool = AtomicBool::new(false);
    let Some(logs) = WINDOWS_LOGS.get() else {
        return;
    };
    let result = render_event_line(kind, subject, fields).and_then(|payload| {
        logs.append(std::ffi::OsStr::new("events.jsonl"), &payload)?;
        Ok(())
    });
    report_append_failure("events", &REPORTED, result);
}

// Suppress floods and omit paths, payloads and OS error strings from the warning.
fn report_append_failure(stream: &'static str, reported: &AtomicBool, result: Result<()>) {
    if let Err(error) = result
        && !reported.swap(true, Ordering::Relaxed)
    {
        let io_kind = error
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind);
        tracing::warn!(target: "vmcrate::logging", stream, ?io_kind, "Private log append failed");
    }
}

#[cfg(unix)]
const EVENTS_MAX_BYTES: u64 = 8 * 1024 * 1024;
#[cfg(unix)]
static EVENTS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Append one redacted event as a JSON line at `path`.
///
/// The record includes a timestamp, event kind, subject, and supplied fields.
///
/// # Errors
///
/// Returns an error when the record cannot be rendered or the file cannot be
/// opened and appended under the size cap.
#[cfg(unix)]
pub fn append_event_line(
    path: &Path,
    kind: &str,
    subject: &str,
    fields: &[(&str, &str)],
) -> Result<()> {
    let payload = render_event_line(kind, subject, fields)?;
    let _guard = EVENTS_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if fs::metadata(path).is_ok_and(|metadata| metadata.len() > EVENTS_MAX_BYTES) {
        let rotated = path.with_extension("jsonl.1");
        let _ = fs::remove_file(&rotated);
        let _ = fs::rename(path, &rotated);
    }
    let mut file = host::open_append_nofollow(path, 0o600)?;
    file.write_all(&payload)?;
    Ok(())
}

#[cfg(any(unix, windows, test))]
fn render_event_line(kind: &str, subject: &str, fields: &[(&str, &str)]) -> Result<Vec<u8>> {
    let mut object = serde_json::Map::new();
    object.insert(
        "ts".into(),
        jiff::Zoned::now()
            .strftime("%Y-%m-%dT%H:%M:%S%z")
            .to_string()
            .into(),
    );
    object.insert("epoch".into(), jiff::Timestamp::now().as_second().into());
    object.insert("kind".into(), crate::secrets::redact(kind).into());
    object.insert("subject".into(), crate::secrets::redact(subject).into());
    for (key, value) in fields {
        if !matches!(*key, "ts" | "epoch" | "kind" | "subject") {
            object.insert(
                crate::secrets::redact(key).into_owned(),
                crate::secrets::redact(value).into(),
            );
        }
    }
    let mut payload = serde_json::to_vec(&object)?;
    payload.push(b'\n');
    Ok(payload)
}

/// Refuse unsupported private event logs before inspecting or mutating paths.
///
/// # Errors
///
/// Always returns an unsupported error without opening the path.
#[cfg(not(unix))]
pub fn append_event_line(
    _path: &Path,
    _kind: &str,
    _subject: &str,
    _fields: &[(&str, &str)],
) -> Result<()> {
    Err(windows::unsupported().into())
}

/// Read at most `max_bytes` from the end of a log, dropping a partial first
/// line. Keeps `events`/`tui` bounded on large streams.
///
/// # Errors
///
/// Returns an error when the file cannot be opened, positioned, or read.
pub fn read_tail(path: &Path, max_bytes: u64) -> Result<String> {
    tail_from_file(fs::File::open(path)?, max_bytes)
}

/// A provider log is a regular file, never a pipe/device or a final symlink.
pub(crate) fn read_provider_tail(path: &Path, max_bytes: u64) -> Result<String> {
    #[cfg(unix)]
    let file = unix::open_provider_log(path)?;
    #[cfg(not(unix))]
    let file = {
        if !fs::symlink_metadata(path)?.is_file() {
            anyhow::bail!("provider log is not a regular file");
        }
        fs::File::open(path)?
    };
    if !file.metadata()?.is_file() {
        anyhow::bail!("provider log is not a regular file");
    }
    tail_from_file(file, max_bytes)
}

fn tail_from_file(mut file: fs::File, max_bytes: u64) -> Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let len = file.metadata()?.len();
    let start = len.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(max_bytes).read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if start == 0 {
        return Ok(text);
    }
    Ok(text
        .find('\n')
        .map_or_else(String::new, |pos| text[pos + 1..].to_string()))
}

/// Redacted, collapsed to a single line — audit lines must be greppable.
fn one_line(s: &str) -> String {
    crate::secrets::redact(s)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Delete rotated `vmcrate.YYYY-MM-DD.log` files older than `keep_days`.
/// Returns how many files were removed.
///
/// # Errors
///
/// Returns an error when the log directory cannot be read or a removal
/// fails.
#[cfg(unix)]
pub fn prune_logs(log_dir: &Path, keep_days: i64) -> Result<usize> {
    let cutoff = jiff::Zoned::now().date() - keep_days.days();
    let mut removed = 0;
    for entry in fs::read_dir(log_dir)? {
        let entry = entry?;
        let Some(date) = parse_log_date(&entry.file_name().to_string_lossy()) else {
            continue;
        };
        if date < cutoff {
            fs::remove_file(entry.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// A pathname never authorizes Windows log retention deletes.
///
/// # Errors
///
/// Always returns an unsupported error without reading or pruning the path.
#[cfg(not(unix))]
pub fn prune_logs(_log_dir: &Path, _keep_days: i64) -> Result<usize> {
    Err(windows::unsupported().into())
}

/// `vmcrate.YYYY-MM-DD.log` → the civil date; anything else → None.
#[cfg(unix)]
fn parse_log_date(name: &str) -> Option<jiff::civil::Date> {
    let rest = name.strip_prefix("vmcrate.")?.strip_suffix(".log")?;
    rest.parse::<jiff::civil::Date>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn tmp_dir(tag: &str) -> TempDir {
        // Never std::env::temp_dir(): on macOS it canonicalizes into a system
        // zone; test dirs live under ~/Dev and vanish on drop.
        let base = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        TempDir::new(&Path::new(&base).join("Dev"), &format!("vmcrate-log-{tag}"))
    }

    #[cfg(unix)]
    #[test]
    fn prune_removes_only_old_daily_files() {
        use jiff::ToSpan;
        let dir = tmp_dir("prune");
        fs::write(dir.join("vmcrate.2020-01-01.log"), "old").unwrap();
        fs::write(dir.join("vmcrate.2099-01-01.log"), "future").unwrap();
        fs::write(dir.join("sandbox-dev.log"), "vm log").unwrap();
        fs::write(dir.join("audit.log"), "audit").unwrap();
        // boundary files: exactly at the retention edge and just inside it
        let today = jiff::Zoned::now().date();
        let boundary = format!("vmcrate.{}.log", today - 14.days());
        let near_future = format!("vmcrate.{}.log", today + 10.days());
        fs::write(dir.join(&boundary), "boundary").unwrap();
        fs::write(dir.join(&near_future), "near future").unwrap();

        let removed = prune_logs(dir.path(), 14).unwrap();
        assert_eq!(removed, 1, "only the stale daily file goes");
        assert!(!dir.join("vmcrate.2020-01-01.log").exists());
        assert!(dir.join("vmcrate.2099-01-01.log").exists());
        assert!(dir.join("sandbox-dev.log").exists());
        assert!(dir.join("audit.log").exists());
        // the retention boundary itself and near-future files stay
        assert!(dir.join(&boundary).exists(), "{boundary}");
        assert!(dir.join(&near_future).exists(), "{near_future}");
    }

    #[test]
    fn append_failure_warns_once_without_raw_error() {
        #[derive(Clone, Default)]
        struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(bytes)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let reported = AtomicBool::new(false);
        tracing::subscriber::with_default(subscriber, || {
            report_append_failure("events", &reported, Ok(()));
            assert!(!reported.load(Ordering::Relaxed));
            for _ in 0..2 {
                report_append_failure(
                    "events",
                    &reported,
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "must-not-leak-path",
                    )
                    .into()),
                );
            }
        });
        let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert_eq!(output.matches("Private log append failed").count(), 1);
        assert!(output.contains("events"));
        assert!(output.contains("PermissionDenied"));
        assert!(!output.contains("must-not-leak-path"));
    }

    #[test]
    fn audit_line_is_redacted_and_single_line() {
        crate::secrets::register("audit-fixture-secret");
        let line = render_audit_line(
            "secret_pushed\naudit-fixture-secret",
            "sandbox-x",
            "value audit-fixture-secret\nwith newline",
        );
        assert!(line.contains("secret_pushed *** sandbox-x value *** with newline"));
        assert_eq!(line.lines().count(), 1);
        assert!(line.ends_with('\n'));
        assert!(!line.contains("audit-fixture-secret"));
    }

    #[test]
    #[allow(clippy::naive_bytecount)] // the bytecount crate is deliberately not a dependency; one fixture line is counted
    fn event_line_is_json_and_redacted() {
        crate::secrets::register("event-fixture-secret");
        let line = render_event_line(
            "egress-event-fixture-secret",
            "sandbox-event-fixture-secret",
            &[
                ("reason-event-fixture-secret", "token event-fixture-secret"),
                ("kind", "override"),
                ("epoch", "override"),
            ],
        )
        .unwrap();
        assert!(line.ends_with(b"\n"));
        assert_eq!(line.iter().filter(|&&byte| byte == b'\n').count(), 1);
        let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(value["kind"], "egress-***");
        assert_eq!(value["subject"], "sandbox-***");
        assert_eq!(value["reason-***"], "token ***");
        assert!(value["epoch"].is_i64());
        assert!(
            !String::from_utf8(line)
                .unwrap()
                .contains("event-fixture-secret")
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_audit_write_is_redacted_single_line_and_private() {
        crate::secrets::register("s3cr3t-value");
        let dir = tmp_dir("audit");
        let path = dir.join("audit.log");
        append_audit_line(
            &path,
            "secret_pushed",
            "sandbox-x",
            "value s3cr3t-value\nwith a newline pushed",
        )
        .unwrap();
        let s = fs::read_to_string(&path).unwrap();
        assert!(s.contains("secret_pushed sandbox-x"), "{s}");
        assert!(s.contains("***"), "{s}");
        assert!(!s.contains("s3cr3t-value"), "{s}");
        assert_eq!(s.lines().count(), 1, "{s}");
        // the first field is the ISO-looking timestamp
        assert!(s.split(' ').next().unwrap().contains('T'), "{s}");
        // the audit trail must be private from the first append on
        assert_eq!(
            host::file_mode(&path).unwrap() & 0o777,
            0o600,
            "audit files must be private"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_event_write_is_json_redacted_and_private() {
        crate::secrets::register("s3cr3t-value");
        let dir = tmp_dir("event");
        let path = dir.join("events.jsonl");
        append_event_line(
            &path,
            "egress",
            "example.com:443",
            &[("decision", "denied"), ("reason", "token s3cr3t-value")],
        )
        .unwrap();
        let line = fs::read_to_string(&path).unwrap();
        let value: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(value["kind"], "egress");
        assert_eq!(value["subject"], "example.com:443");
        assert_eq!(value["decision"], "denied");
        assert!(value["reason"].as_str().unwrap().contains("***"));
        assert!(!line.contains("s3cr3t-value"));
        assert!(value["epoch"].is_i64());
        // events are opened O_NOFOLLOW and private from the first append on
        assert_eq!(
            host::file_mode(&path).unwrap() & 0o777,
            0o600,
            "event files must be private"
        );
    }

    #[cfg(windows)]
    #[test]
    fn unsupported_private_log_operations_leave_paths_untouched() -> Result<()> {
        // Only a freshly and exclusively created disposable directory with
        // small ordinary sentinels. Do not exercise retention/rotation.
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "vmcrate-unsupported-log-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&root)?;
        let state = root.join("missing-state");
        let prior_audit = AUDIT_PATH.get().cloned();
        let prior_events = EVENTS_PATH.get().cloned();
        assert_eq!(
            init_paths(&state).unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
        assert!(!state.try_exists()?);
        assert_eq!(AUDIT_PATH.get(), prior_audit.as_ref());
        assert_eq!(EVENTS_PATH.get(), prior_events.as_ref());
        assert!(WINDOWS_LOGS.get().is_none());

        let event = root.join("events.jsonl");
        let retained = event.with_extension("jsonl.1");
        let missing = root.join("missing.jsonl");
        fs::write(&event, b"current fixture")?;
        fs::write(&retained, b"retained fixture")?;
        for path in [&event, &missing] {
            let error = append_event_line(path, "fixture", "example", &[]).unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<std::io::Error>()
                    .map(std::io::Error::kind),
                Some(std::io::ErrorKind::Unsupported)
            );
        }
        assert_eq!(fs::read(&event)?, b"current fixture");
        assert_eq!(fs::read(&retained)?, b"retained fixture");
        let older = root.join("vmcrate.2020-01-01.log");
        fs::write(&older, b"must retain")?;
        assert!(prune_logs(&root, 14).is_err());
        assert_eq!(fs::read(&older)?, b"must retain");
        assert!(append_audit_line(&event, "fixture", "example", "detail").is_err());
        assert_eq!(fs::read(&event)?, b"current fixture");
        fs::remove_file(older)?;
        assert!(!missing.try_exists()?);
        fs::remove_file(event)?;
        fs::remove_file(retained)?;
        fs::remove_dir(root)?;
        Ok(())
    }

    #[test]
    fn audit_noops_before_init() {
        // no init() happened in this test process — must not panic or write
        let dir = tmp_dir("noop");
        audit("mount_denied", "/etc", "system zone");
        assert!(!dir.join("audit.log").exists());
    }
}
