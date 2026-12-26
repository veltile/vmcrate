//! Native Linux ARM64 app client for the typed root-broker command session.
//! Local metadata is a comparison witness, never an effect authorization.
use super::host_session::{CommandFailure, V3RootStream};
use host_command::{
    MAX_MANIFEST, MAX_OPERATION_MS, Operation, Outcome, Reply, Request, SCHEMA, TargetKey,
    check_completed, check_opened, digest, hex,
};
use std::{
    ffi::CStr,
    fs::{File, OpenOptions},
    io,
    mem::MaybeUninit,
    os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Management failure before or after the command can enter root custody.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum ClientFailure {
    /// No command was sent; there is no new authoritative effect.
    Hold,
    /// An effect may have been dispatched. Never resend to resolve it.
    Uncertain,
}
impl std::fmt::Display for ClientFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Hold => "HOLD: V3 host command authority unavailable",
            Self::Uncertain => {
                "UNCONFIRMED: V3 host command outcome unknown; preserve intent and do not retry"
            }
        })
    }
}
impl std::error::Error for ClientFailure {}

/// Local declarative comparison values, not root authority.
#[derive(Debug)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct CreateDeclaration<'a> {
    pub owner: &'a str,
    pub machine: &'a str,
    pub generation: &'a str,
    pub attempt: &'a str,
    pub image_path: &'a Path,
    pub image_digest: &'a str,
    pub cpu: u32,
    pub memory_mib: u32,
    pub exec_allowed: bool,
}

/// A held manifest and its exact declared target. The root independently
/// reopens its enrolled canonical name and compares the supplied bytes.
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct CreateWitness {
    file: File,
    key: TargetKey,
}
impl CreateWitness {
    /// Open a bounded, ordinary same-user manifest and derive the target.
    #[allow(clippy::redundant_pub_crate)]
    pub(crate) fn open(
        path: &Path,
        declaration: &CreateDeclaration<'_>,
    ) -> Result<Self, ClientFailure> {
        let CreateDeclaration {
            owner,
            machine,
            generation,
            attempt,
            image_path,
            image_digest,
            cpu,
            memory_mib,
            exec_allowed,
        } = declaration;
        let home = canonical_owner_home(path, owner)?;
        let relative = path
            .strip_prefix(&home)
            .map_err(|_| ClientFailure::Hold)?
            .to_str()
            .ok_or(ClientFailure::Hold)?;
        let (file, bytes) = held_manifest(path)?;
        let key = TargetKey {
            owner: (*owner).into(),
            machine: (*machine).into(),
            generation: (*generation).into(),
            attempt: (*attempt).into(),
            disk_id: (*attempt).into(),
            manifest_rel: relative.into(),
            manifest_sha256: digest(&bytes),
        };
        key.validate().map_err(|_| ClientFailure::Hold)?;
        let image_rel = image_path
            .strip_prefix(&home)
            .map_err(|_| ClientFailure::Hold)?
            .to_str()
            .ok_or(ClientFailure::Hold)?;
        let image_sha256 = super::host_session::decode_hex::<32>(
            image_digest
                .strip_prefix("sha256:")
                .ok_or(ClientFailure::Hold)?,
        )
        .map_err(|_| ClientFailure::Hold)?;
        let manifest_sha256 = super::host_session::decode_hex::<32>(&key.manifest_sha256)
            .map_err(|_| ClientFailure::Hold)?;
        project_spec::validate_broker_manifest_with_exec(
            &bytes,
            &project_spec::BrokerExpected {
                machine,
                manifest_rel: &key.manifest_rel,
                image_rel,
                manifest_sha256,
                image_sha256,
                cpu: *cpu,
                memory_mib: u64::from(*memory_mib),
            },
            *exec_allowed,
        )
        .map_err(|_| ClientFailure::Hold)?;
        Ok(Self { file, key })
    }
    /// Exact declared target to persist before the one dispatch.
    #[allow(clippy::redundant_pub_crate)]
    pub(crate) const fn key(&self) -> &TargetKey {
        &self.key
    }
    /// Consume the manifest witness and submit one Create command.
    #[allow(clippy::redundant_pub_crate)]
    pub(crate) fn dispatch(self, timeout: Duration) -> Result<Outcome, ClientFailure> {
        execute_with(&self.key, Operation::Create, Some(&self.file), timeout)
    }
}

fn canonical_owner_home(path: &Path, owner: &str) -> Result<PathBuf, ClientFailure> {
    let canonical = path.canonicalize().map_err(|_| ClientFailure::Hold)?;
    if canonical != path
        || owner != format!("p{}", digest(canonical.as_os_str().as_encoded_bytes()))
    {
        return Err(ClientFailure::Hold);
    }
    native_home().map_err(|_| ClientFailure::Hold)
}

fn held_manifest(path: &Path) -> Result<(File, Vec<u8>), ClientFailure> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ClientFailure::Hold)?;
    let metadata = file.metadata().map_err(|_| ClientFailure::Hold)?;
    // SAFETY: native process uid observation only.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.nlink() != 1
        || metadata.mode() & 0o7022 != 0
        || metadata.len() == 0
        || metadata.len() > MAX_MANIFEST as u64
    {
        return Err(ClientFailure::Hold);
    }
    let mut bytes = vec![0; usize::try_from(metadata.len()).map_err(|_| ClientFailure::Hold)?];
    file.read_exact_at(&mut bytes, 0)
        .map_err(|_| ClientFailure::Hold)?;
    Ok((file, bytes))
}
/// The named public enrollment can be checked without opening a session.
/// Availability is not permission to submit an effect.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn available() -> bool {
    availability() == BrokerAvailability::Qualified
}

/// Endpoint state; an unsuccessful native qualification is not absence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) enum BrokerAvailability {
    Absent,
    Qualified,
    Refused,
}
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn availability() -> BrokerAvailability {
    if V3RootStream::available().is_ok() {
        BrokerAvailability::Qualified
    } else if V3RootStream::confirmed_absent().ok() == Some(true) {
        BrokerAvailability::Absent
    } else {
        BrokerAvailability::Refused
    }
}

/// Execute one existing-target operation via the exact authenticated root stream.
/// The supplied target must come from the recorded cache, never by-name lookup.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn execute(
    key: &TargetKey,
    operation: Operation,
    timeout: Duration,
) -> Result<Outcome, ClientFailure> {
    if matches!(operation, Operation::Create) {
        return Err(ClientFailure::Hold);
    }
    execute_with(key, operation, None, timeout)
}

fn execute_with(
    key: &TargetKey,
    operation: Operation,
    manifest: Option<&File>,
    timeout: Duration,
) -> Result<Outcome, ClientFailure> {
    operation.validate(key).map_err(|_| ClientFailure::Hold)?;
    if operation.descriptor_count() != usize::from(manifest.is_some()) || timeout.is_zero() {
        return Err(ClientFailure::Hold);
    }
    let deadline = Instant::now()
        .checked_add(timeout.min(Duration::from_millis(MAX_OPERATION_MS)))
        .ok_or(ClientFailure::Hold)?;
    let mut stream = V3RootStream::open().map_err(|_| ClientFailure::Hold)?;
    let boot = V3RootStream::boot().map_err(|_| ClientFailure::Hold)?;
    let open = Request::Open {
        schema: SCHEMA.into(),
        target: key.clone(),
        request_nonce: nonce()?,
    };
    let raw = stream
        .exchange_open(&open.encode().map_err(|_| ClientFailure::Hold)?, deadline)
        .map_err(|_| ClientFailure::Hold)?;
    let session = check_opened(
        Reply::parse(&raw).map_err(|_| ClientFailure::Hold)?,
        &open,
        &stream.installation(),
        &boot,
        V3RootStream::now_ms().map_err(|_| ClientFailure::Hold)?,
    )
    .map_err(|_| ClientFailure::Hold)?;
    let command = Request::Command {
        schema: SCHEMA.into(),
        session: session.clone(),
        target: key.clone(),
        command: operation,
    };
    let bytes = command.encode().map_err(|_| ClientFailure::Hold)?;
    stream.verify().map_err(|_| ClientFailure::Hold)?;
    if V3RootStream::boot().map_err(|_| ClientFailure::Hold)? != boot
        || stream.installation() != session.installation
        || V3RootStream::now_ms().map_err(|_| ClientFailure::Hold)? >= session.deadline_ms
    {
        return Err(ClientFailure::Hold);
    }
    // Once the single command is passed to the native stream, any transport,
    // deadline, identity or parsing failure is uncertainty. No retry follows.
    let raw = stream
        .exchange_command(
            &bytes,
            manifest.map(|file| (file, key.manifest_sha256.as_str())),
            deadline,
        )
        .map_err(|failure| match failure {
            CommandFailure::Before => ClientFailure::Hold,
            CommandFailure::After => ClientFailure::Uncertain,
        })?;
    check_completed(
        Reply::parse(&raw).map_err(|_| ClientFailure::Uncertain)?,
        &command,
    )
    .map_err(|_| ClientFailure::Uncertain)
}
fn nonce() -> Result<String, ClientFailure> {
    let mut bytes = [0_u8; 32];
    // SAFETY: native random output fills the bounded writable buffer only.
    let n = unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), libc::GRND_NONBLOCK) };
    if n != 32 || bytes == [0; 32] {
        return Err(ClientFailure::Hold);
    }
    Ok(hex(&bytes))
}
fn native_home() -> io::Result<PathBuf> {
    let mut record = MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    let mut buffer = vec![0_u8; 64 * 1024];
    // SAFETY: actual user id and bounded initialized outputs for getpwuid_r.
    let uid = unsafe { libc::geteuid() };
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            record.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &raw mut result,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    if result.is_null() {
        return Err(io::Error::other("native user home unavailable"));
    }
    // SAFETY: getpwuid_r returned the initialized record with live backing buffer.
    let record = unsafe { record.assume_init() };
    if record.pw_dir.is_null() {
        return Err(io::Error::other("native user home unavailable"));
    }
    // SAFETY: passwd strings are NUL-terminated in the returned backing buffer.
    let home = unsafe { CStr::from_ptr(record.pw_dir) }
        .to_str()
        .map_err(io::Error::other)?;
    let home = Path::new(home);
    if !home.is_absolute() {
        return Err(io::Error::other("native user home is not absolute"));
    }
    home.canonicalize()
}
