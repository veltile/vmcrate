//! Exact cross-executable fixture only: pinned vmcrate test caller and
//! compiled vmicro test child, no root approval, provider or route effects.
use super::super::{
    PinnedEngineImage, checked, create_control_directory, hex, image_hash,
    restrict_control_socket_mode, storage,
};
use super::wire::{self, Frame, Stage};
use super::{HeldChildPeer, direct_command, pidfd, wait_owned_child};
use anyhow::{Context as _, Result, bail};
use sha2::{Digest as _, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::AsRawFd as _,
        unix::{
            fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
            net::{UnixListener, UnixStream},
        },
    },
    path::PathBuf,
    process::{Child, Stdio},
    time::{Duration, Instant},
};

fn file_identity(file: &File) -> Result<serde_json::Value> {
    let mut stat = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: held descriptor and initialized writable result on success.
    if unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_INO | libc::STATX_MNT_ID | libc::STATX_BTIME,
            stat.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: successful statx initialized the output.
    let stat = unsafe { stat.assume_init() };
    let required = libc::STATX_INO | libc::STATX_MNT_ID | libc::STATX_BTIME;
    if stat.stx_mask & required != required
        || stat.stx_ino == 0
        || stat.stx_mnt_id == 0
        || stat.stx_btime.tv_sec <= 0
        || stat.stx_btime.tv_nsec >= 1_000_000_000
    {
        bail!("fixture filesystem birth/mount identity unavailable");
    }
    Ok(serde_json::json!({
        "device":libc::makedev(stat.stx_dev_major, stat.stx_dev_minor),
        "inode":stat.stx_ino,
        "mount":stat.stx_mnt_id,
        "birth_seconds":stat.stx_btime.tv_sec,
        "birth_nanos":stat.stx_btime.tv_nsec
    }))
}
fn fixture_record(
    dir: &File,
    name: &std::ffi::CStr,
    held: &File,
    expected: &[u8],
) -> Result<serde_json::Value> {
    let uid = checked(storage::uid())?;
    let pin = checked(storage::Inode::of(dir))?;
    checked(storage::verify(held, uid, false, pin))?;
    let named = checked(storage::open_record(dir, name, uid, pin))?;
    let identity = file_identity(held)?;
    for file in [held, &named] {
        let mut bytes = vec![0; expected.len()];
        if file.metadata()?.len() != u64::try_from(expected.len())?
            || file_identity(file)? != identity
        {
            bail!("fixture held/named record identity differs");
        }
        file.read_exact_at(&mut bytes, 0)?;
        if bytes != expected || file_identity(file)? != identity {
            bail!("fixture held/named record content differs");
        }
    }
    Ok(identity)
}
fn expected_records(dir: &File, source: &File, destination: &File) -> Result<String> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    Ok(serde_json::json!({
        "directory":file_identity(dir)?,
        "source":fixture_record(dir, c"source-intent-v2.json", source, b"source")?,
        "destination":fixture_record(dir, c"destination-intent-v2.json", destination, b"destination")?,
        "source_sha256":hex(&Sha256::digest(b"source").into()),
        "destination_sha256":hex(&Sha256::digest(b"destination").into()),
        "boot":boot.trim_end()
    }).to_string())
}
fn create_owned_record(dir: &File, name: &str, bytes: &[u8]) -> Result<File> {
    use std::io::Write as _;
    let path = PathBuf::from(format!("/proc/self/fd/{}/{name}", dir.as_raw_fd()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    dir.sync_all()?;
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?)
}
fn pinned_engine_fixture() -> Result<PinnedEngineImage> {
    let path = PathBuf::from(
        std::env::var_os("VELTILE_TEST_ENGINE_HARNESS")
            .context("exact compiled engine unit-test harness missing")?,
    );
    let expected = std::env::var("VELTILE_TEST_ENGINE_HARNESS_SHA256")
        .context("independent fixture engine pin missing")?;
    if path.canonicalize()? != path {
        bail!("fixture engine path not canonical");
    }
    let held = File::open(&path)?;
    let digest = image_hash(&held)?;
    if hex(&digest) != expected {
        bail!("fixture engine hash differs from test pin");
    }
    let identity = checked(storage::Inode::of(&held))?;
    Ok(PinnedEngineImage {
        path,
        held,
        expected: digest,
        identity,
    })
}
fn accept(
    listener: &UnixListener,
    peer: &HeldChildPeer<'_>,
    cap: Instant,
) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    loop {
        match listener.accept() {
            Ok((stream, _)) => return Ok(stream),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < cap => {
                super::require_live_pidfs(&peer.descriptor)?;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
}
#[derive(Clone, Copy)]
struct FixtureTransfer<'a> {
    nonce: [u8; 32],
    records: [&'a File; 3],
    expected: &'a str,
}

fn exchange(
    listener: &UnixListener,
    child: &Child,
    image: &PinnedEngineImage,
    transfer: FixtureTransfer<'_>,
    cap: Instant,
) -> Result<()> {
    let FixtureTransfer {
        nonce,
        records,
        expected,
    } = transfer;
    let peer = HeldChildPeer::capture(child, image)?;
    let stream = accept(listener, &peer, cap)?;
    let frame = |stage| Frame {
        stage,
        nonce,
        digest: [7; 32],
    };
    peer.verify_stream(&stream)?;
    wire::receive_no_rights(&stream, frame(Stage::Hello), cap)?;
    peer.verify_stream(&stream)?;
    if expected_records(records[0], records[1], records[2])? != expected {
        bail!("fixture record identities changed");
    }
    wire::send(&stream, frame(Stage::Records), Some(records), cap)?;
    wire::receive_no_rights(&stream, frame(Stage::Receipt), cap)?;
    peer.verify_stream(&stream)?;
    if expected_records(records[0], records[1], records[2])? != expected {
        bail!("fixture record identities changed");
    }
    wire::send(&stream, frame(Stage::Receipt), None, cap)?;
    Ok(())
}

#[test]
fn host_frame_v1_golden_corpus_matches_engine_spec() -> Result<()> {
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/host-frame-v1.json"))?;
    for (name, stage) in [
        ("hello", Stage::Hello),
        ("records", Stage::Records),
        ("receipt", Stage::Receipt),
    ] {
        let bytes = Frame {
            stage,
            nonce: [34; 32],
            digest: [51; 32],
        }
        .bytes()?;
        let rendered = bytes
            .iter()
            .fold(String::with_capacity(144), |mut out, byte| {
                use std::fmt::Write as _;
                let _ = write!(out, "{byte:02x}");
                out
            });
        assert_eq!(corpus[name], rendered);
    }
    Ok(())
}

fn fixture_command<'a>(
    image: &'a PinnedEngineImage,
    directory: &'a File,
    parent: &'a std::os::fd::OwnedFd,
    nonce: [u8; 32],
    expected: &str,
) -> Result<super::PreparedDirectChild<'a>> {
    let parent_executable = File::open(std::env::current_exe()?)?;
    let parent_pin = hex(&image_hash(&parent_executable)?);
    let mut command = direct_command(image, directory, parent)?;
    command
        .fixture_command()
        .args([
            "--exact",
            "firecracker_routes::host_channel::tests::cross_app_fixture_connect_listener",
            "--ignored",
            "--nocapture",
        ])
        .env(
            "VELTILE_TEST_ROUTE_DIRFD",
            directory.as_raw_fd().to_string(),
        )
        .env(
            "VELTILE_TEST_ROUTE_PARENT_PIDFD",
            parent.as_raw_fd().to_string(),
        )
        .env("VELTILE_TEST_ROUTE_PARENT_SHA", parent_pin)
        .env("VELTILE_TEST_ROUTE_NONCE", hex(&nonce))
        .env("VELTILE_TEST_ROUTE_RECORDS", expected)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    Ok(command)
}
fn spawn_with_fixture_sentinel(
    prepared: super::PreparedDirectChild<'_>,
    sentinel: &File,
) -> Result<(Child, bool)> {
    let fd = sentinel.as_raw_fd();
    // SAFETY: the ignored, single-case fixture owns this descriptor. Make
    // only this one intentionally inheritable, then restore its exact flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0
        || flags & libc::FD_CLOEXEC == 0
        || unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } != 0
    {
        bail!("fixture sentinel was not initially close-on-exec");
    }
    let child = prepared.spawn();
    // SAFETY: same still-held fixture descriptor in the parent only.
    let restored = unsafe { libc::fcntl(fd, libc::F_SETFD, flags) } == 0;
    Ok((child?, restored))
}
fn fixture_listener(
    root: &File,
) -> Result<(super::super::FreshControlDirectory, UnixListener, File)> {
    let directory_pin = checked(storage::Inode::of(root))?;
    let uid = checked(storage::uid())?;
    checked(storage::verify(root, uid, true, directory_pin))?;
    let directory = create_control_directory(root, directory_pin)?;
    let socket_alias = format!(
        "/proc/self/fd/{}/control.sock",
        directory.directory.as_raw_fd()
    );
    let listener = UnixListener::bind(&socket_alias)?;
    let socket = checked(storage::open_at(
        &directory.directory,
        c"control.sock",
        libc::O_PATH,
    ))?;
    restrict_control_socket_mode(&socket)?;
    Ok((directory, listener, socket))
}

#[test]
#[ignore = "Requires explicitly pinned vmicro test harness and actual Linux AF_UNIX/PIDFS; no provider"]
fn actual_cross_executable_route_host_fixture() -> Result<()> {
    let image = pinned_engine_fixture()?;
    let fixture = crate::testutil::TempDir::new(&std::env::temp_dir(), "route-cross-exec");
    fs::set_permissions(fixture.path(), fs::Permissions::from_mode(0o700))?;
    let root = File::open(fixture.path())?;
    let (directory, listener, _socket) = fixture_listener(&root)?;
    let source = create_owned_record(&directory.directory, "source-intent-v2.json", b"source")?;
    let destination = create_owned_record(
        &directory.directory,
        "destination-intent-v2.json",
        b"destination",
    )?;
    let expected = expected_records(&directory.directory, &source, &destination)?;
    let parent = pidfd(std::process::id())?;
    let mut prepared = fixture_command(
        &image,
        &directory.directory,
        &parent,
        directory.nonce,
        &expected,
    )?;
    let sentinel = create_owned_record(&directory.directory, "unintended-fd", b"fixture only")?;
    let metadata = sentinel.metadata()?;
    prepared.fixture_command().env(
        "VELTILE_TEST_ROUTE_REFUSED_FD",
        format!("{}:{}", metadata.dev(), metadata.ino()),
    );
    let (mut child, restored) = spawn_with_fixture_sentinel(prepared, &sentinel)?;
    let cap = Instant::now() + Duration::from_secs(120);
    let result = exchange(
        &listener,
        &child,
        &image,
        FixtureTransfer {
            nonce: directory.nonce,
            records: [&directory.directory, &source, &destination],
            expected: &expected,
        },
        cap,
    );
    drop(listener);
    let status = wait_owned_child(&mut child, Instant::now() + Duration::from_secs(125))?;
    if !restored || !status.success() {
        bail!(
            "exact cross-executable fixture child failed or fixture fd flags not restored: {status}"
        );
    }
    result
}
