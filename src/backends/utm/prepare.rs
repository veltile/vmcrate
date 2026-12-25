//! Diskless stopped-import experiment. Never starts a guest or adopts a VM.
use super::{
    ControlProgress, DirectoryIdentity, OwnedImport, canonical_package_spelling, canonical_uuid,
    lower_hex,
};
use anyhow::{Context as _, Result, bail};
use sha2::{Digest, Sha256};
use std::{
    ffi::{CStr, CString, OsStr},
    fs::{self, File, OpenOptions},
    io::Write as _,
    os::fd::{AsRawFd as _, FromRawFd as _},
    os::unix::{
        ffi::OsStrExt as _,
        fs::{DirBuilderExt as _, FileExt as _, MetadataExt as _, OpenOptionsExt as _},
    },
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

const MAX_KERNEL: u64 = 128 * 1024 * 1024;
const MAX_INITRAMFS: u64 = 1024 * 1024 * 1024;
const APP: &str = "/Applications/UTM.app";
const APP_BIN: &str = "/Applications/UTM.app/Contents/MacOS/UTM";

#[derive(Clone, Copy, Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct AppIdentity {
    pid: i32,
    seconds: u64,
    microseconds: u64,
}

impl AppIdentity {
    /// A fixed identity for lifecycle tests outside this module; the
    /// production identity comes only from the process preflight.
    #[cfg(test)]
    pub(crate) const fn for_test(pid: i32, seconds: u64, microseconds: u64) -> Self {
        Self {
            pid,
            seconds,
            microseconds,
        }
    }
}

fn app_process(deadline: Instant) -> Result<AppIdentity> {
    let mut query = Command::new("/usr/bin/pgrep");
    query.env_clear().args(["-x", "UTM"]);
    let response =
        crate::backends::run_bounded(&mut query, remaining(deadline, 2)?, "UTM process preflight")?;
    let id = std::str::from_utf8(&response.stdout)?
        .strip_suffix('\n')
        .and_then(|pid| pid.parse::<i32>().ok())
        .filter(|pid| *pid > 1);
    if !response.status.success() || !response.stderr.is_empty() {
        bail!("open exactly one reviewed UTM installation before prepare");
    }
    let pid = id.context("open exactly one reviewed UTM installation before prepare")?;
    let mut exe = [0u8; 4096];
    // SAFETY: the buffer is valid for the length provided to libproc.
    // The length is a fixed [u8; 4096], so the u32 cast cannot truncate.
    #[allow(clippy::cast_possible_truncation)]
    let written = unsafe { libc::proc_pidpath(pid, exe.as_mut_ptr().cast(), exe.len() as u32) };
    if written <= 0 || CStr::from_bytes_until_nul(&exe)?.to_bytes() != APP_BIN.as_bytes() {
        bail!("running UTM process is not from the reviewed application path");
    }
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    // libproc declares the buffer length as i32 and the struct size is a
    // compile-time constant, so this cast cannot truncate or wrap.
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    let size = size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: a valid zeroed proc_bsdinfo is paired with its exact length.
    let length =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    // `pid` passed the `> 1` filter above; pbi_pid comes back as u32, so
    // compare in that domain instead of casting the pid with a sign risk.
    let pid_recorded = u32::try_from(pid).is_ok_and(|recorded| info.pbi_pid == recorded);
    if length != size
        || !pid_recorded
        || info.pbi_uid != unsafe { libc::geteuid() }
        || info.pbi_status == libc::SZOMB
    {
        bail!("running UTM process is not owned by the current user");
    }
    Ok(AppIdentity {
        pid,
        seconds: info.pbi_start_tvsec,
        microseconds: info.pbi_start_tvusec,
    })
}

pub(super) fn same_app_before(expected: AppIdentity, deadline: Instant) -> Result<()> {
    let current = app_process(deadline)?;
    if current.pid != expected.pid
        || current.seconds != expected.seconds
        || current.microseconds != expected.microseconds
    {
        bail!("UTM process identity changed");
    }
    Ok(())
}

fn remaining(deadline: Instant, seconds: u64) -> Result<Duration> {
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(seconds));
    if remaining.is_zero() {
        bail!("UTM application preflight deadline elapsed");
    }
    Ok(remaining)
}

fn same_app(expected: AppIdentity) -> Result<()> {
    same_app_before(expected, Instant::now() + Duration::from_secs(2))
}

// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn preflight_app() -> Result<ImportAdmission> {
    preflight_custody_before(Instant::now() + Duration::from_secs(7))
}

pub(super) fn preflight_custody_before(deadline: Instant) -> Result<ImportAdmission> {
    let app = preflight_app_before(deadline)?;
    let destination = open_documents_with(app_documents()?, open_documents)?;
    Ok(ImportAdmission { app, destination })
}

pub(super) fn preflight_app_before(deadline: Instant) -> Result<AppIdentity> {
    let identity = app_process(deadline)?;
    let mut signature = Command::new("/usr/bin/codesign");
    signature.env_clear().args([
        "--verify", "--strict", "-R=identifier \"com.utmapp.UTM\" and anchor apple generic and certificate leaf[subject.OU] = \"WDNLXAD4W8\"", APP,
    ]);
    let result = crate::backends::run_bounded(
        &mut signature,
        remaining(deadline, 5)?,
        "UTM installation signature",
    )?;
    if !result.status.success() {
        bail!("the installed UTM application did not pass its signature requirement");
    }
    same_app_before(identity, deadline)?;
    Ok(identity)
}

pub(super) fn owned_directory(path: &Path) -> Result<File> {
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = handle.metadata()?;
    if meta.uid() != unsafe { libc::geteuid() } || !meta.is_dir() || meta.mode() & 0o022 != 0 {
        bail!("UTM package directory is not owner-controlled");
    }
    Ok(handle)
}

pub(super) fn held_child(parent: &File, name: &CStr, flags: i32) -> Result<File> {
    // SAFETY: descriptor is kept open, name is a static C basename, and
    // O_CREAT is never allowed here.
    assert_eq!(flags & libc::O_CREAT, 0);
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: openat returned a fresh owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn content_inventory(bundle: &File, write_to: Option<&Path>) -> Result<String> {
    let dir = held_child(bundle, c"Data", libc::O_RDONLY | libc::O_DIRECTORY)?;
    let dir_metadata = dir.metadata()?;
    if !dir_metadata.is_dir()
        || dir_metadata.uid() != effective_uid()
        || dir_metadata.mode() & 0o022 != 0
    {
        bail!("UTM Data directory is not owner-controlled");
    }
    let kernel = held_child(&dir, c"Image", libc::O_RDONLY | libc::O_NONBLOCK)?;
    let initramfs = held_child(&dir, c"outer.cpio", libc::O_RDONLY | libc::O_NONBLOCK)?;
    held_boot_digest(&kernel, &initramfs, write_to)
}

pub(super) fn held_boot_digest(
    kernel: &File,
    initramfs: &File,
    write_to: Option<&Path>,
) -> Result<String> {
    let mut hash = Sha256::new();
    hash.update(b"veltile-utm-boot-v1\0");
    for (input, name, maximum) in [
        (kernel, "Image", MAX_KERNEL),
        (initramfs, "outer.cpio", MAX_INITRAMFS),
    ] {
        let mut output = write_to
            .map(|path| {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o400)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(path.join(name))
            })
            .transpose()?;
        hash_boot_member(input, name, maximum, &mut hash, output.as_mut())?;
        if let Some(output) = output {
            output.sync_all()?;
        }
    }
    Ok(format!("sha256:{:x}", hash.finalize()))
}

fn hash_boot_member(
    input: &File,
    name: &str,
    maximum: u64,
    hash: &mut Sha256,
    mut output: Option<&mut File>,
) -> Result<()> {
    let meta = input.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.len() == 0
        || meta.len() > maximum
        || meta.mode() & 0o022 != 0
        || meta.uid() != effective_uid()
    {
        bail!("UTM boot member has unsafe size, type, permissions or ownership");
    }
    hash.update(name.as_bytes());
    hash.update(b"\0");
    hash.update(meta.len().to_be_bytes());
    let mut bytes = vec![0u8; 32768];
    let mut count = 0u64;
    loop {
        let n = input.read_at(&mut bytes, count)?;
        if n == 0 {
            break;
        }
        count = count
            .checked_add(n as u64)
            .context("UTM boot input too large")?;
        if count > meta.len() {
            bail!("UTM boot input changed while reading");
        }
        hash.update(&bytes[..n]);
        if let Some(output) = output.as_mut() {
            output.write_all(&bytes[..n])?;
        }
    }
    let now = input.metadata()?;
    if count != meta.len()
        || now.len() != meta.len()
        || now.mtime() != meta.mtime()
        || now.mtime_nsec() != meta.mtime_nsec()
        || now.ctime() != meta.ctime()
        || now.ctime_nsec() != meta.ctime_nsec()
    {
        bail!("UTM boot input changed while reading");
    }
    Ok(())
}

pub(super) fn plain_inventory(bundle: &Path) -> Result<()> {
    let entries = |path: &Path| -> Result<Vec<_>> {
        let mut names: Vec<_> = fs::read_dir(path)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<_>>()?;
        names.sort();
        Ok(names)
    };
    if entries(bundle)? != [OsStr::new("Data"), OsStr::new("config.plist")]
        || entries(&bundle.join("Data"))? != [OsStr::new("Image"), OsStr::new("outer.cpio")]
    {
        bail!("UTM import bundle inventory is not the exact approved diskless shape");
    }
    Ok(())
}

fn app_documents() -> Result<PathBuf> {
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result = std::ptr::null_mut();
    let mut storage = [0u8; 16384];
    // SAFETY: valid passwd and result objects and bounded storage are
    // supplied, and any returned C string is used before storage dies.
    let status = unsafe {
        libc::getpwuid_r(
            libc::geteuid(),
            &raw mut entry,
            storage.as_mut_ptr().cast(),
            storage.len(),
            &raw mut result,
        )
    };
    if status != 0 || result != &mut entry || entry.pw_dir.is_null() {
        bail!("cannot resolve the current account's UTM Documents directory");
    }
    // SAFETY: successful getpwuid_r returned a NUL-terminated pw_dir.
    let home = Path::new(OsStr::from_bytes(
        unsafe { CStr::from_ptr(entry.pw_dir) }.to_bytes(),
    ));
    if !home.is_absolute() {
        bail!("current account home is not absolute");
    }
    let root = home.join("Library/Containers/com.utmapp.UTM/Data/Documents");
    let canonical = root.canonicalize()?;
    if canonical != root {
        bail!("UTM Documents directory is not at its canonical account path");
    }
    Ok(root)
}

/// Restrict the handle to traversal of a known child, not enumeration of
/// UTM's other registry entries. Darwin still evaluates directory search
/// permission and the child's own open permission normally.
pub(super) fn open_documents(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_SEARCH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?)
}

#[allow(clippy::redundant_pub_crate)]
#[derive(Debug)]
pub(crate) struct ImportAdmission {
    pub(super) app: AppIdentity,
    pub(super) destination: DocumentsCustody,
}

#[derive(Debug)]
pub(super) struct DocumentsCustody {
    pub(super) path: PathBuf,
    fd: File,
    device: u64,
    inode: u64,
}

pub(super) fn open_documents_with(
    path: PathBuf,
    open: impl FnOnce(&Path) -> Result<File>,
) -> Result<DocumentsCustody> {
    let fd = open(&path).context(
        "UTM prepare cannot hold the current account's registered Documents directory; no import was sent"
    )?;
    let meta = fd
        .metadata()
        .context("inspect the retained UTM Documents directory")?;
    let custody = DocumentsCustody {
        path,
        fd,
        device: meta.dev(),
        inode: meta.ino(),
    };
    custody.require_current()?;
    Ok(custody)
}

impl DocumentsCustody {
    pub(super) const fn identity(&self) -> DirectoryIdentity {
        DirectoryIdentity {
            device: self.device,
            inode: self.inode,
        }
    }

    pub(super) fn require_receipt(&self, receipt: &OwnedImport) -> Result<()> {
        if receipt.documents != Some(self.identity()) {
            bail!("UTM Documents does not match the directory retained at import");
        }
        self.require_current()
    }

    /// Absence is about this exact basename in the original held parent,
    /// never a failed path canonicalization or a broken provider query.
    pub(super) fn require_package_absence(&self, receipt: &OwnedImport) -> Result<()> {
        self.require_receipt(receipt)?;
        let path = Path::new(&receipt.package);
        if path.parent() != Some(self.path.as_path()) {
            bail!("the recorded UTM package is not in the retained directory");
        }
        let name = CString::new(
            path.file_name()
                .context("UTM registered package has no basename")?
                .as_bytes(),
        )?;
        match held_child(&self.fd, &name, libc::O_RDONLY | libc::O_NONBLOCK) {
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) => {}
            Err(error) => return Err(error).context("inspect exact registered UTM package entry"),
            Ok(_) => bail!("UTM registered package still exists; deletion is unconfirmed"),
        }
        self.require_receipt(receipt)
    }

    pub(super) fn require_current(&self) -> Result<()> {
        if self.path.canonicalize()? != self.path {
            bail!("UTM Documents became non-canonical");
        }
        let held = self.fd.metadata()?;
        let current = fs::symlink_metadata(&self.path)?;
        let uid = unsafe { libc::geteuid() };
        if [current, held].into_iter().any(|m| {
            !m.is_dir()
                || m.uid() != uid
                || m.mode() & 0o022 != 0
                || m.dev() != self.device
                || m.ino() != self.inode
        }) {
            bail!("retained UTM Documents directory changed owner, mode or identity");
        }
        Ok(())
    }

    pub(super) fn package_at(&self, path: &Path) -> Result<File> {
        self.require_current()?;
        if path.parent() != Some(self.path.as_path()) || path.canonicalize()? != path {
            bail!("UTM registered package is outside the held canonical Documents directory");
        }
        let name = CString::new(
            path.file_name()
                .context("UTM registered package has no basename")?
                .as_bytes(),
        )?;
        let member = held_child(&self.fd, &name, libc::O_RDONLY | libc::O_DIRECTORY)
            .context("open returned UTM package relative to held Documents")?;
        let actual = member.metadata()?;
        let absolute = fs::symlink_metadata(path)?;
        if !actual.is_dir()
            || actual.uid() != unsafe { libc::geteuid() }
            || actual.mode() & 0o022 != 0
            || actual.dev() != absolute.dev()
            || actual.ino() != absolute.ino()
            || !absolute.is_dir()
        {
            bail!("returned UTM package changed type, ownership or identity");
        }
        Ok(member)
    }
}

/// Require an explicitly initialized owner-only state root; never rely on
/// recursive creation of an arbitrary path for the pre-effect journal.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn state_root(root: &Path) -> Result<&Path> {
    let base = root
        .parent()
        .and_then(Path::parent)
        .context("UTM state root has no private base")?;
    if base.canonicalize()? != base {
        bail!("UTM requires an existing canonical private VMCRATE_STATE_DIR");
    }
    private_state_directory(base)?;
    Ok(base)
}

pub(super) fn private_state_directory(path: &Path) -> Result<File> {
    let directory = owned_directory(path)?;
    if directory.metadata()?.mode() & 0o077 != 0 {
        bail!("UTM state directories must be owner-only");
    }
    Ok(directory)
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn sync_state_tree(root: &Path) -> Result<()> {
    let base = state_root(root)?;
    let parent = root.parent().context("UTM state directory has no parent")?;
    let base_parent = base.parent().context("UTM private base has no parent")?;
    if root.canonicalize()? != root || parent.canonicalize()? != parent {
        bail!("UTM state directory chain is not canonical");
    }
    for path in [root, parent, base] {
        private_state_directory(path)?.sync_all()?;
    }
    // The base root itself may have just been created by the caller. Its
    // parent can be a pre-existing system scratch directory owned by root.
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(base_parent)?
        .sync_all()?;
    Ok(())
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) struct Staged {
    path: PathBuf,
    uuid: String,
    boot_digest: String,
    config_sha: String,
}

fn config(uuid: &str, cpu: u32, memory: u32) -> Result<String> {
    if !canonical_uuid(uuid) || !(1..=8).contains(&cpu) || !(128..=4096).contains(&memory) {
        bail!("UTM prepare resource limits or generated identity are invalid");
    }
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Backend</key><string>Apple</string>
<key>ConfigurationVersion</key><integer>4</integer>
<key>Display</key><array/><key>Drive</key><array/><key>Network</key><array/><key>SharedDirectory</key><array/>
<key>Serial</key><array><dict><key>Mode</key><string>Ptty</string></dict></array>
<key>Information</key><dict><key>IconCustom</key><false/><key>Name</key><string>Veltile {uuid}</string><key>UUID</key><string>{uuid}</string></dict>
<key>System</key><dict><key>Architecture</key><string>aarch64</string>
<key>CPUCount</key><integer>{cpu}</integer><key>MemorySize</key><integer>{memory}</integer>
<key>Boot</key><dict><key>LinuxCommandLine</key><string>console=hvc0 quiet</string>
<key>LinuxInitialRamdiskPath</key><string>outer.cpio</string><key>LinuxKernelPath</key><string>Image</string>
<key>OperatingSystem</key><string>Linux</string><key>SecureBoot</key><false/><key>UEFIBoot</key><false/></dict></dict>
<key>Virtualization</key><dict><key>Audio</key><false/><key>AudioInput</key><false/>
<key>Balloon</key><false/><key>ClipboardSharing</key><false/><key>Entropy</key><true/>
<key>Keyboard</key><false/><key>Pointer</key><false/><key>Rosetta</key><false/></dict>
</dict></plist>
"#
    ))
}

// Structural debt (r11-s4c inventory): the signature mirrors the pinned CLI/provider call shape; reshaping deferred to a dedicated brief.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn stage(
    root: &Path,
    source: &Path,
    token: &str,
    uuid: &str,
    expected_digest: &str,
    resources: (u32, u32),
) -> Result<Staged> {
    if !lower_hex(token, 32) || !canonical_uuid(uuid) || source.canonicalize()? != source {
        bail!("UTM input or reservation is not canonical");
    }
    let generated = config(uuid, resources.0, resources.1)?;
    let source = owned_directory(source)?;
    // First verify the frozen input through the held directory. The staged
    // byte hash repeats the check without trusting the names or source plist.
    if content_inventory(&source, None)? != expected_digest {
        bail!("UTM boot media digest does not match the manifest");
    }
    let staging_root = root.canonicalize()?;
    let held_stage_parent = owned_directory(&staging_root)?;
    let path = staging_root.join(format!("utm-stage-{token}.utm"));
    let mut mkdir = fs::DirBuilder::new();
    mkdir.mode(0o700).create(&path)?;
    mkdir.create(path.join("Data"))?;
    if content_inventory(&source, Some(&path.join("Data")))? != expected_digest {
        bail!("UTM boot media digest changed during staging");
    }
    crate::fsx::write_atomic(&path.join("config.plist"), &generated, 0o400)?;
    owned_directory(&path.join("Data"))?.sync_all()?;
    owned_directory(&path)?.sync_all()?;
    held_stage_parent.sync_all()?;
    plain_inventory(&path)?;
    Ok(Staged {
        path,
        uuid: uuid.into(),
        boot_digest: expected_digest.into(),
        config_sha: format!("{:x}", Sha256::digest(generated.as_bytes())),
    })
}

#[derive(Clone, Copy)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct RunScope<'a> {
    pub owner: &'a str,
    pub machine: &'a str,
    pub generation: &'a str,
    pub attempt: &'a str,
    pub reservation: &'a str,
}

fn returned_path<'a>(out: &'a [u8], uuid: &str) -> Result<&'a str> {
    if out.len() > 4096 {
        bail!("UTM import reply was oversized");
    }
    let out = std::str::from_utf8(out)?
        .strip_suffix('\n')
        .context("missing UTM import reply terminator")?;
    let mut raw = out.split('\n');
    if raw.next() != Some("VELTILE_UTM_IMPORT_STOPPED_V1") || raw.next() != Some(uuid) {
        bail!("UTM import did not return the reserved UUID");
    }
    let path = raw.next().context("missing UTM registered path")?;
    if raw.next().is_some() || !canonical_package_spelling(path) {
        bail!("UTM import returned an invalid or ambiguous path");
    }
    Ok(path)
}

/// Requires a previously saved, non-replayable reservation from the project.
/// Once this call begins *any* error is uncertain; no retry, adoption or delete.
// Structural debt (r11-s4c inventory): long orchestration function; a behavior-preserving split needs its own reviewed brief.
#[allow(clippy::too_many_lines)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn import_stopped(
    admission: ImportAdmission,
    staged: &Staged,
    scope: RunScope<'_>,
) -> Result<OwnedImport> {
    let ImportAdmission {
        app: identity,
        destination,
    } = admission;
    same_app(identity)?;
    destination.require_current()?;
    let dir = owned_directory(&staged.path)?;
    plain_inventory(&staged.path)?;
    if content_inventory(&dir, None)? != staged.boot_digest {
        bail!("UTM staging changed before import");
    }
    let initial = OwnedImport {
        schema: 2,
        owner: scope.owner.into(),
        machine: scope.machine.into(),
        generation: scope.generation.into(),
        attempt: scope.attempt.into(),
        reservation: scope.reservation.into(),
        uuid: staged.uuid.clone(),
        package: staged
            .path
            .to_str()
            .context("UTM stage path is not UTF-8")?
            .into(),
        package_device: dir.metadata()?.dev(),
        package_inode: dir.metadata()?.ino(),
        config_sha256: staged.config_sha.clone(),
        boot_digest: staged.boot_digest.clone(),
        documents: Some(destination.identity()),
        staging: Some(super::staging::inventory(&dir)?),
        progress: ControlProgress::Idle,
    };
    if !canonical_package_spelling(&initial.package) {
        bail!("UTM staging path is not a safe canonical spelling");
    }
    super::native::verify_package(&initial)?;
    let mut command = Command::new("/usr/bin/osascript");
    command.env_clear().args([
        "-e",
        include_str!("import_stopped.applescript"),
        "--",
        &initial.uuid,
        &initial.package,
    ]);
    same_app(identity)?;
    destination
        .require_current()
        .context("recheck held UTM Documents before import")?;
    let result = crate::backends::run_bounded(
        &mut command,
        Duration::from_secs(45),
        "UTM stopped package import",
    )?;
    if !result.status.success() || !result.stderr.is_empty() {
        bail!("UTM import outcome was not confirmed");
    }
    same_app(identity)?;
    let path = Path::new(returned_path(&result.stdout, &staged.uuid)?);
    if path == staged.path
        || path.canonicalize()? != path
        || path.file_name() != staged.path.file_name()
    {
        bail!("UTM did not return a separate canonical registered bundle");
    }
    let imported = destination
        .package_at(path)
        .context("verify exact returned stopped UTM package custody")?;
    let metadata = imported.metadata()?;
    if metadata.dev() == initial.package_device && metadata.ino() == initial.package_inode {
        bail!("UTM returned the staging object instead of its own imported copy");
    }
    plain_inventory(path)?;
    if content_inventory(&imported, None)? != staged.boot_digest {
        bail!("UTM changed the pinned diskless boot inputs");
    }
    let receipt = OwnedImport {
        package: path.to_str().context("UTM path is not UTF-8")?.into(),
        package_device: metadata.dev(),
        package_inode: metadata.ino(),
        ..initial
    };
    // Separate application readback, not the command reply. Also rechecks the
    // retained canonical object and exact configuration bytes.
    if receipt.observe(Duration::from_secs(5))? != "utm_provider_stopped" {
        bail!("exact imported package was not confirmed stopped");
    }
    same_app(identity)?;
    destination
        .require_current()
        .context("recheck held UTM Documents after readback")?;
    Ok(receipt)
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid requires no arguments.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::panic)] // fixture helper: an admitted denied directory is the test failure
    fn documents_denial_is_explicit_and_never_falls_back_to_path_metadata() {
        let path = PathBuf::from("/never-open-this-documents-path");
        let calls = std::cell::Cell::new(0);
        let result = open_documents_with(path.clone(), |requested| {
            calls.set(calls.get() + 1);
            assert_eq!(requested, path);
            Err(std::io::Error::from_raw_os_error(libc::EPERM).into())
        });
        let Err(error) = result else {
            panic!("denied directory is not admitted");
        };
        assert_eq!(calls.get(), 1);
        assert!(format!("{error:#}").contains("no import was sent"));
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(libc::EPERM)
        );
    }

    #[test]
    fn custody_uses_search_only_exact_child_and_detects_directory_replacement() {
        let tmp = crate::testutil::TempDir::new(Path::new(&std::env::temp_dir()), "utm-custody");
        let root = tmp.path().canonicalize().unwrap();
        let parent = root.join("Documents");
        fs::create_dir(&parent).unwrap();
        let package = parent.join("example.utm");
        fs::create_dir(&package).unwrap();
        let custody = open_documents_with(parent.clone(), open_documents).unwrap();
        // SAFETY: fcntl reads flags on the retained valid descriptor.
        let flags = unsafe { libc::fcntl(custody.fd.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(flags & libc::O_EXEC, libc::O_EXEC);
        assert!(custody.package_at(&package).is_ok());
        assert!(custody.package_at(&root.join("foreign.utm")).is_err());
        fs::rename(&parent, root.join("moved")).unwrap();
        fs::create_dir(&parent).unwrap();
        assert!(custody.require_current().is_err());
    }

    #[test]
    fn stage_recreates_config_and_pins_members_without_accepting_links() {
        use std::os::unix::fs::symlink;
        let tmp = crate::testutil::TempDir::new(Path::new(&std::env::temp_dir()), "utm-prepare");
        let root = tmp.path().canonicalize().unwrap();
        let src = root.join("source.utm");
        fs::create_dir_all(src.join("Data")).unwrap();
        fs::write(
            src.join("config.plist"),
            b"untrusted supplied configuration",
        )
        .unwrap();
        fs::write(src.join("Data/Image"), b"kernel fixture").unwrap();
        fs::write(src.join("Data/outer.cpio"), b"initramfs fixture").unwrap();
        let source = owned_directory(&src).unwrap();
        let pin = content_inventory(&source, None).unwrap();
        let token = "ab".repeat(16);
        let uuid = "16E71E6A-33FE-4EFA-A603-882EC3E3D869";
        assert!(stage(&root, &src, &token, uuid, "wrong", (2, 512)).is_err());
        assert!(!root.join(format!("utm-stage-{token}.utm")).exists());
        let staged = stage(&root, &src, &token, uuid, &pin, (2, 512)).unwrap();
        assert_eq!(
            fs::read(staged.path.join("Data/Image")).unwrap(),
            b"kernel fixture"
        );
        assert_ne!(
            fs::read(staged.path.join("config.plist")).unwrap(),
            b"untrusted supplied configuration"
        );
        assert!(stage(&root, &src, &token, uuid, &pin, (2, 512)).is_err());
        fs::remove_file(src.join("Data/Image")).unwrap();
        symlink(staged.path.join("Data/Image"), src.join("Data/Image")).unwrap();
        assert!(content_inventory(&source, None).is_err());
        fs::remove_file(src.join("Data/Image")).unwrap();
        fs::hard_link(staged.path.join("Data/Image"), src.join("Data/Image")).unwrap();
        assert!(content_inventory(&source, None).is_err());
    }

    #[test]
    fn import_reply_is_bound_to_exact_reservation() {
        let uuid = "16E71E6A-33FE-4EFA-A603-882EC3E3D869";
        let reply = format!("VELTILE_UTM_IMPORT_STOPPED_V1\n{uuid}\n/private/new.utm\n");
        assert_eq!(
            returned_path(reply.as_bytes(), uuid).unwrap(),
            "/private/new.utm"
        );
        for bad in [
            reply.trim_end().into(),
            reply.repeat(2),
            reply.replace(uuid, "wrong"),
            reply.replace("/private/new.utm", "/private/../new.utm"),
            String::new(),
        ] {
            assert!(returned_path(bad.as_bytes(), uuid).is_err());
        }
    }

    #[test]
    fn config_is_host_generated_and_has_no_dangerous_features() {
        let uuid = "16E71E6A-33FE-4EFA-A603-882EC3E3D869";
        let result = config(uuid, 2, 512).unwrap();
        assert!(result.contains("<key>ClipboardSharing</key><false/>"));
        for key in ["Drive", "Network", "SharedDirectory", "Display"] {
            assert!(result.contains(&format!("<key>{key}</key><array/>")));
        }
        assert!(config("malicious<&>", 2, 512).is_err());
        assert!(config(uuid, 9, 512).is_err());
    }
}
