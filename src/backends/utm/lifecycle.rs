//! Approved launch, checked shutdown and deletion admission for the
//! registered stopped import.
//!
//! Every action is split at its first provider effect. The prepare half
//! re-proves what the dispatch depends on — the registered package
//! identity (device, inode and the byte-pinned diskless configuration)
//! and the reviewed application identity. The commit half repeats that
//! admission, durably marks that dispatch may occur, and sends once. Only
//! independently confirmed provider evidence completes the operation.
//!
//! The pinned configuration bytes are the accessory-isolation proof. UTM
//! cannot grant a scripting no-passthrough USB lease, so the launch never
//! relies on one: the registered package's `config.plist` is re-hashed
//! immediately before the dispatch against the digest retained at import,
//! and that digest is the host-generated diskless configuration with no
//! drives, no network, no directory shares, no display, and no accessory
//! attachment for its Apple backend to realize. Any other configuration
//! is refused before anything is dispatched.
//!
//! The deletion admission is compare-and-delete by identity: the exact
//! registered package is proven against the held UTM Documents directory
//! and this receipt's device/inode, the owned readback must confirm the
//! exact package stopped, and only then is the provider delete dispatched
//! for the exact UUID. A newer attempt's package is never touched.

use super::prepare::{self, AppIdentity, ImportAdmission, plain_inventory};
use super::{OwnedImport, boot_custody::BootMedia, registry::Registration};
use anyhow::{Context as _, Result, bail};
use std::fs;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

/// One provider control dispatch for the exact registered UUID.
// The strict-lint ping-pong pair: clippy's `redundant_pub_crate` rejects this
// `pub(crate)` (the parent chain is not exported) while the `pub` it suggests
// trips rustc's `unreachable_pub`; the item is allowed, one per site.
#[allow(clippy::redundant_pub_crate)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Control {
    Start,
    RequestStop,
    Delete,
}

impl Control {
    const fn argv(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::RequestStop => "stop",
            Self::Delete => "delete",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::RequestStop => "stop",
            Self::Delete => "delete",
        }
    }
}

/// The seams the lifecycle needs from the platform. Production dispatches
/// `utmctl` (the XPC route the labs proved from any process) behind the
/// reviewed application admission; tests drive the same code with a fake.
#[allow(clippy::redundant_pub_crate)]
pub(crate) trait Runtime {
    /// The exact owned provider readback: UUID, package, backend and state.
    /// Never guest readiness.
    fn observe(&mut self, receipt: &OwnedImport, timeout: Duration) -> Result<&'static str>;

    /// A successful query of the exact UUID independent of package access.
    fn registration(&mut self, receipt: &OwnedImport, timeout: Duration) -> Result<Registration>;

    /// Refuse native start if its path consumer cannot preserve the proof.
    fn require_boot_custody(&mut self, media: &BootMedia) -> Result<()>;

    fn recheck_controller(&mut self) -> Result<()>;

    /// One bounded control dispatch for the exact UUID. A success is
    /// evidence, never a state proof.
    fn control(&mut self, action: Control, receipt: &OwnedImport, budget: Duration) -> Result<()>;

    /// The reviewed application admission: one running, signature-verified
    /// UTM process from the pinned path.
    fn admit_app(&mut self, deadline: Instant) -> Result<AppIdentity>;

    /// Re-check that the same application instance is still running.
    fn same_app(&mut self, expected: AppIdentity, deadline: Instant) -> Result<()>;

    /// The reviewed application plus held search-only Documents custody.
    fn admit_custody(&mut self, deadline: Instant) -> Result<ImportAdmission>;
}

const OBSERVE_BUDGET: Duration = Duration::from_secs(5);
const CONTROL_BUDGET: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(250);

/// Launch admission proven before anything is dispatched.
#[allow(clippy::redundant_pub_crate)]
#[derive(Debug)]
pub(crate) struct PreparedLaunch {
    app: AppIdentity,
    deadline: Instant,
    media: BootMedia,
}

/// Checked-stop admission proven before anything is dispatched.
#[allow(clippy::redundant_pub_crate)]
#[derive(Debug)]
pub(crate) struct PreparedStop {
    app: AppIdentity,
    deadline: Instant,
}

/// Deletion admission proven before anything is dispatched; the held
/// Documents custody stays open across the dispatch.
#[allow(clippy::redundant_pub_crate)]
#[derive(Debug)]
pub(crate) struct PreparedDelete {
    admission: ImportAdmission,
    deadline: Instant,
}

fn action_budget(deadline: Instant, maximum: Duration) -> Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        bail!("the UTM action deadline elapsed before its owned readback");
    }
    Ok(remaining.min(maximum))
}

/// Prove the registered package is still the receipt's object: directory
/// identity, byte-pinned configuration and the exact diskless shape.
fn prove_registered(receipt: &OwnedImport) -> Result<()> {
    super::native::verify_package(receipt)?;
    plain_inventory(Path::new(&receipt.package))
        .context("the registered UTM package is not the approved diskless shape")?;
    Ok(())
}

/// Prove the launch admission: the exact registered package confirmed
/// stopped, under the reviewed application, with the pinned configuration.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn prepare_launch(
    receipt: &OwnedImport,
    runtime: &mut impl Runtime,
    deadline: Instant,
) -> Result<PreparedLaunch> {
    let media = BootMedia::read(receipt)?;
    runtime.require_boot_custody(&media)?;
    let app = runtime.admit_app(deadline)?;
    let observed = runtime.observe(receipt, action_budget(deadline, OBSERVE_BUDGET)?)?;
    if observed != "utm_provider_stopped" {
        bail!(
            "UTM launch requires the exact owned package confirmed stopped; the owned readback reported {observed}"
        );
    }
    runtime.same_app(app, deadline)?;
    media.verify(receipt)?;
    Ok(PreparedLaunch {
        app,
        deadline,
        media,
    })
}

/// Dispatch the approved launch and accept it only once the owned readback
/// confirms the exact package started. The dispatch is the first effect;
/// every error here leaves the outcome unknown.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn commit_launch(
    prepared: &PreparedLaunch,
    receipt: &OwnedImport,
    runtime: &mut impl Runtime,
    before_dispatch: impl FnOnce() -> Result<()>,
    sleep: impl FnMut(Duration),
) -> Result<&'static str> {
    let PreparedLaunch {
        app,
        deadline,
        media,
    } = prepared;
    runtime.same_app(*app, *deadline)?;
    media.verify(receipt)?;
    runtime.require_boot_custody(media)?;
    let budget = action_budget(*deadline, CONTROL_BUDGET)?;
    runtime.recheck_controller()?;
    before_dispatch()?;
    runtime.control(
        Control::Start,
        receipt,
        budget.min(action_budget(*deadline, CONTROL_BUDGET)?),
    )?;
    let state = await_state(receipt, runtime, *deadline, sleep, "utm_provider_started")?;
    runtime.same_app(*app, *deadline)?;
    media.verify(receipt)?;
    runtime.require_boot_custody(media)?;
    action_budget(*deadline, OBSERVE_BUDGET)?;
    Ok(state)
}

/// After a possibly dispatched launch never spend a second Start. Only
/// an independently observed exact started VM with the same boot custody
/// can finish the prior operation.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn reconcile_launch(
    receipt: &OwnedImport,
    runtime: &mut impl Runtime,
    deadline: Instant,
) -> Result<()> {
    let media = BootMedia::read(receipt)?;
    runtime.require_boot_custody(&media)?;
    let app = runtime.admit_app(deadline)?;
    if runtime.observe(receipt, action_budget(deadline, OBSERVE_BUDGET)?)? != "utm_provider_started"
    {
        bail!("prior UTM start remains unconfirmed; a second start is not allowed");
    }
    runtime.same_app(app, deadline)?;
    media.verify(receipt)?;
    runtime.require_boot_custody(&media)?;
    action_budget(deadline, OBSERVE_BUDGET)?;
    Ok(())
}

/// Prove the checked-stop admission: the exact registered package confirmed
/// started, under the reviewed application, with the pinned configuration.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn prepare_stop(
    receipt: &OwnedImport,
    runtime: &mut impl Runtime,
    deadline: Instant,
) -> Result<PreparedStop> {
    prove_registered(receipt)?;
    let app = runtime.admit_app(deadline)?;
    let observed = runtime.observe(receipt, action_budget(deadline, OBSERVE_BUDGET)?)?;
    if observed != "utm_provider_started" {
        bail!(
            "the checked UTM stop requires the exact owned package confirmed started; the owned readback reported {observed}"
        );
    }
    runtime.same_app(app, deadline)?;
    prove_registered(receipt)?;
    Ok(PreparedStop { app, deadline })
}

/// Dispatch the requested shutdown and accept it only once the owned
/// readback confirms the exact package stopped. There is no force: an
/// unconfirmed shutdown is an unknown outcome, never a kill.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn commit_stop(
    prepared: &PreparedStop,
    receipt: &OwnedImport,
    runtime: &mut impl Runtime,
    before_dispatch: impl FnOnce() -> Result<()>,
    sleep: impl FnMut(Duration),
) -> Result<&'static str> {
    let PreparedStop { app, deadline } = *prepared;
    runtime.same_app(app, deadline)?;
    prove_registered(receipt)?;
    let budget = action_budget(deadline, CONTROL_BUDGET)?;
    runtime.recheck_controller()?;
    before_dispatch()?;
    runtime.control(
        Control::RequestStop,
        receipt,
        budget.min(action_budget(deadline, CONTROL_BUDGET)?),
    )?;
    let state = await_state(receipt, runtime, deadline, sleep, "utm_provider_stopped")?;
    runtime.same_app(app, deadline)?;
    prove_registered(receipt)?;
    Ok(state)
}

/// Prove the deletion admission: the exact registered child of the held
/// Documents directory, bound to this receipt's device and inode, confirmed
/// stopped under the reviewed application.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn prepare_delete(
    receipt: &OwnedImport,
    runtime: &mut impl Runtime,
    deadline: Instant,
) -> Result<PreparedDelete> {
    prove_registered(receipt)?;
    let admission = runtime.admit_custody(deadline)?;
    admission.destination.require_receipt(receipt)?;
    let held = admission
        .destination
        .package_at(Path::new(&receipt.package))
        .context("verify the registered package against the held UTM Documents directory")?;
    let metadata = held.metadata()?;
    if metadata.dev() != receipt.package_device || metadata.ino() != receipt.package_inode {
        bail!("the registered package is not the object this receipt owns");
    }
    let observed = runtime.observe(receipt, action_budget(deadline, OBSERVE_BUDGET)?)?;
    if observed != "utm_provider_stopped" {
        bail!(
            "UTM deletion requires the exact owned package confirmed stopped; the owned readback reported {observed}"
        );
    }
    runtime.same_app(admission.app, deadline)?;
    prove_registered(receipt)?;
    Ok(PreparedDelete {
        admission,
        deadline,
    })
}

/// Dispatch once, then independently prove both kinds of removal. Success
/// from the control command alone, and filesystem ENOENT alone, are never
/// enough to forget the receipt.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn commit_delete(
    prepared: PreparedDelete,
    receipt: &OwnedImport,
    runtime: &mut impl Runtime,
    before_dispatch: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let PreparedDelete {
        admission,
        deadline,
    } = prepared;
    admission.destination.require_receipt(receipt)?;
    runtime.same_app(admission.app, deadline)?;
    prove_registered(receipt)?;
    admission.destination.require_receipt(receipt)?;
    let budget = action_budget(deadline, CONTROL_BUDGET)?;
    runtime.recheck_controller()?;
    before_dispatch()?;
    runtime.control(
        Control::Delete,
        receipt,
        budget.min(action_budget(deadline, CONTROL_BUDGET)?),
    )?;
    prove_deleted(&admission, receipt, runtime, deadline)
}

/// Reopen the exact retained parent and query the reviewed running
/// provider. This path never dispatches another Delete.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn reconcile_delete(
    receipt: &OwnedImport,
    runtime: &mut impl Runtime,
    deadline: Instant,
) -> Result<()> {
    let admission = runtime.admit_custody(deadline)?;
    prove_deleted(&admission, receipt, runtime, deadline)
}

fn prove_deleted(
    admission: &ImportAdmission,
    receipt: &OwnedImport,
    runtime: &mut impl Runtime,
    deadline: Instant,
) -> Result<()> {
    runtime.same_app(admission.app, deadline)?;
    // Query the registry even when the package has vanished: an ENOENT
    // cannot answer a question about a registered UUID.
    if runtime.registration(receipt, action_budget(deadline, OBSERVE_BUDGET)?)?
        != Registration::Absent
    {
        bail!("UTM still registers this UUID; the deletion outcome is unknown");
    }
    admission.destination.require_package_absence(receipt)?;
    runtime.same_app(admission.app, deadline)?;
    action_budget(deadline, OBSERVE_BUDGET)?;
    Ok(())
}

/// Poll the owned readback within the shared deadline. The dispatch already
/// happened, so a missing confirmation is an unknown outcome, never a
/// refusal of an effect that did not occur.
fn await_state(
    receipt: &OwnedImport,
    runtime: &mut impl Runtime,
    deadline: Instant,
    mut sleep: impl FnMut(Duration),
    wanted: &'static str,
) -> Result<&'static str> {
    loop {
        if Instant::now() >= deadline {
            bail!(
                "UTM was dispatched but the owned readback never confirmed {wanted}; the outcome is unknown"
            );
        }
        let observed = runtime.observe(receipt, action_budget(deadline, OBSERVE_BUDGET)?)?;
        if observed == wanted {
            return Ok(observed);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!(
                "UTM was dispatched but the owned readback never confirmed {wanted}; the outcome is unknown"
            );
        }
        sleep(remaining.min(POLL));
    }
}

/// The reviewed path: `utmctl` inside the signature-verified application,
/// the exact owned observation scripts, and the held Documents custody.
#[allow(clippy::redundant_pub_crate)]
#[derive(Debug)]
pub(crate) struct Native;

const UTMCTL: &str = "/Applications/UTM.app/Contents/MacOS/utmctl";

fn verify_controller() -> Result<()> {
    let handle = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(UTMCTL)?;
    let metadata = handle.metadata()?;
    // SAFETY: geteuid has no arguments or shared state supplied by Rust.
    let uid = unsafe { libc::geteuid() };
    if !metadata.is_file() || metadata.uid() != uid || metadata.mode() & 0o022 != 0 {
        bail!("the UTM controller binary is not an owned regular file");
    }
    Ok(())
}

impl Runtime for Native {
    fn observe(&mut self, receipt: &OwnedImport, timeout: Duration) -> Result<&'static str> {
        receipt.observe(timeout)
    }

    fn registration(&mut self, receipt: &OwnedImport, timeout: Duration) -> Result<Registration> {
        let mut command = Command::new("/usr/bin/osascript");
        command.env_clear().args([
            "-e",
            include_str!("registry.applescript"),
            "--",
            &receipt.uuid,
        ]);
        let output = crate::backends::run_bounded(&mut command, timeout, "UTM UUID registry")?;
        if !output.status.success() || !output.stderr.is_empty() {
            bail!("exact UTM UUID registry query was refused or unavailable");
        }
        super::registry::parse(&output.stdout, &receipt.uuid)
    }

    fn require_boot_custody(&mut self, media: &BootMedia) -> Result<()> {
        media.require_native_custody()
    }

    fn recheck_controller(&mut self) -> Result<()> {
        verify_controller()
    }

    fn control(&mut self, action: Control, receipt: &OwnedImport, budget: Duration) -> Result<()> {
        verify_controller()?;
        let mut command = Command::new(UTMCTL);
        command.env_clear().args([action.argv(), &receipt.uuid]);
        let output = crate::backends::run_bounded(&mut command, budget, "UTM provider control")?;
        if !output.status.success() || !output.stderr.is_empty() {
            bail!("UTM {} was refused or unavailable", action.label());
        }
        if output.stdout.len() > 4096 {
            bail!("UTM {} reply exceeded its size bound", action.label());
        }
        Ok(())
    }

    fn admit_app(&mut self, deadline: Instant) -> Result<AppIdentity> {
        prepare::preflight_app_before(deadline)
    }

    fn same_app(&mut self, expected: AppIdentity, deadline: Instant) -> Result<()> {
        prepare::same_app_before(expected, deadline)
    }

    fn admit_custody(&mut self, deadline: Instant) -> Result<ImportAdmission> {
        prepare::preflight_custody_before(deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::super::prepare::{DocumentsCustody, open_documents_with};
    use super::super::{ControlProgress, StageInventory};
    use super::*;
    use crate::testutil::TempDir;
    use sha2::{Digest, Sha256};
    use std::{
        cell::RefCell,
        fs::{DirBuilder, File},
        io::Write as _,
        os::unix::fs::{DirBuilderExt as _, PermissionsExt as _},
    };

    const UUID_A: &str = "16E71E6A-33FE-4EFA-A603-882EC3E3D869";
    const UUID_B: &str = "2DC60725-DF31-C021-2795-7B9B9EB8FEC2";
    const CONFIG: &[u8] = b"pinned diskless configuration";

    struct Fixture {
        dir: TempDir,
        package: std::path::PathBuf,
    }

    impl Fixture {
        /// The canonical Documents path; a fresh value on every call, so a
        /// second custody can be opened without cloning from the fixture.
        #[allow(clippy::unwrap_used)] // fixture helper
        fn documents(&self) -> std::path::PathBuf {
            self.dir.path().canonicalize().unwrap().join("Documents")
        }
    }

    #[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
    fn fixture() -> Fixture {
        let dir = TempDir::new(&std::env::temp_dir(), "utm-lifecycle");
        let root = dir.path().canonicalize().unwrap();
        let documents = root.join("Documents");
        let package = documents.join("guest.utm");
        let mut make = DirBuilder::new();
        make.recursive(true).mode(0o700).create(&package).unwrap();
        make.mode(0o700).create(package.join("Data")).unwrap();
        fs::write(package.join("config.plist"), CONFIG).unwrap();
        fs::set_permissions(
            package.join("config.plist"),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        File::create(package.join("Data/Image"))
            .unwrap()
            .write_all(b"kernel")
            .unwrap();
        File::create(package.join("Data/outer.cpio"))
            .unwrap()
            .write_all(b"initramfs")
            .unwrap();
        for member in [package.join("Data/Image"), package.join("Data/outer.cpio")] {
            fs::set_permissions(member, fs::Permissions::from_mode(0o400)).unwrap();
        }
        Fixture { dir, package }
    }

    #[allow(clippy::unwrap_used)] // fixture helper: unwrap mirrors the #[test]-body allowance
    fn receipt_of(fixture: &Fixture, uuid: &str) -> OwnedImport {
        let metadata = fs::metadata(&fixture.package).unwrap();
        OwnedImport {
            schema: 2,
            owner: "owner".into(),
            machine: "smoke".into(),
            generation: "a".repeat(32),
            attempt: "b".repeat(32),
            reservation: "ab".repeat(16),
            uuid: uuid.into(),
            package: fixture.package.to_str().unwrap().into(),
            package_device: metadata.dev(),
            package_inode: metadata.ino(),
            config_sha256: format!("{:x}", Sha256::digest(CONFIG)),
            boot_digest: prepare::content_inventory(&File::open(&fixture.package).unwrap(), None)
                .unwrap(),
            documents: Some(
                open_documents_with(fixture.documents(), prepare::open_documents)
                    .unwrap()
                    .identity(),
            ),
            staging: Some(StageInventory::fixture()),
            progress: ControlProgress::Idle,
        }
    }

    /// The fake runtime drives the real lifecycle code. Its observation
    /// queue plays the owned readback; an empty queue is a refused read,
    /// and a removed package reproduces the native missing-object error
    /// with `NotFound` at its root, in native order (identity proof first).
    struct Fake {
        replaced: bool,
        controller_unavailable: bool,
        states: RefCell<std::collections::VecDeque<&'static str>>,
        dispatched: RefCell<Vec<(Control, String)>>,
        removes_package: bool,
        registration: Option<Registration>,
        registry_reads: usize,
        custody: Option<DocumentsCustody>,
    }

    impl Fake {
        fn plays(states: &[&'static str]) -> Self {
            Self {
                replaced: false,
                controller_unavailable: false,
                states: RefCell::new(states.iter().copied().collect()),
                dispatched: RefCell::new(Vec::new()),
                removes_package: true,
                registration: Some(Registration::Absent),
                registry_reads: 0,
                custody: None,
            }
        }

        fn with_custody(mut self, custody: DocumentsCustody) -> Self {
            self.custody = Some(custody);
            self
        }

        fn dispatched(&self) -> Vec<(Control, String)> {
            self.dispatched.borrow().clone()
        }
    }

    impl Runtime for Fake {
        fn observe(&mut self, receipt: &OwnedImport, _timeout: Duration) -> Result<&'static str> {
            if fs::symlink_metadata(&receipt.package).is_err() {
                return Err(
                    anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::NotFound))
                        .context("UTM owned bundle is no longer at its canonical path"),
                );
            }
            self.states
                .borrow_mut()
                .pop_front()
                .context("UTM owned status was refused or unavailable")
        }

        fn registration(
            &mut self,
            _receipt: &OwnedImport,
            _timeout: Duration,
        ) -> Result<Registration> {
            self.registry_reads += 1;
            self.registration.context("UTM UUID registry unavailable")
        }

        fn require_boot_custody(&mut self, _media: &BootMedia) -> Result<()> {
            Ok(())
        }

        fn recheck_controller(&mut self) -> Result<()> {
            if self.controller_unavailable {
                bail!("fake UTM controller unavailable");
            }
            Ok(())
        }

        fn control(
            &mut self,
            action: Control,
            receipt: &OwnedImport,
            _budget: Duration,
        ) -> Result<()> {
            if action == Control::Delete && self.removes_package {
                fs::remove_dir_all(&receipt.package)?;
            }
            self.dispatched
                .borrow_mut()
                .push((action, receipt.uuid.clone()));
            Ok(())
        }

        fn admit_app(&mut self, _deadline: Instant) -> Result<AppIdentity> {
            Ok(AppIdentity::for_test(4242, 7, 9))
        }

        fn same_app(&mut self, _expected: AppIdentity, _deadline: Instant) -> Result<()> {
            if self.replaced {
                bail!("UTM process identity changed");
            }
            Ok(())
        }

        fn admit_custody(&mut self, _deadline: Instant) -> Result<ImportAdmission> {
            let custody = self
                .custody
                .take()
                .context("no held Documents custody was staged for this test")?;
            Ok(ImportAdmission {
                app: AppIdentity::for_test(4242, 7, 9),
                destination: custody,
            })
        }
    }

    fn no_sleep(_pause: Duration) {}

    #[test]
    fn launch_dispatches_only_after_the_exact_stopped_proof_and_confirms_started() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let mut runtime = Fake::plays(&["utm_provider_stopped", "utm_provider_started"]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let prepared = prepare_launch(&receipt, &mut runtime, deadline).unwrap();
        assert_eq!(
            commit_launch(&prepared, &receipt, &mut runtime, || Ok(()), no_sleep).unwrap(),
            "utm_provider_started"
        );
        assert_eq!(runtime.dispatched(), [(Control::Start, UUID_A.into())]);
    }

    #[test]
    fn a_tampered_configuration_is_refused_before_any_dispatch() {
        let fixture = fixture();
        let mut receipt = receipt_of(&fixture, UUID_A);
        receipt.config_sha256 = "cd".repeat(32);
        let mut runtime = Fake::plays(&[]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let error = prepare_launch(&receipt, &mut runtime, deadline).unwrap_err();
        assert!(format!("{error:#}").contains("no longer matches the receipt"));
        assert_eq!(runtime.dispatched(), [], "nothing may be dispatched");
    }

    #[test]
    fn launch_refuses_unless_the_owned_readback_confirms_stopped() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        for (played, needle) in [
            (&[] as &[&'static str], "refused or unavailable"),
            (&["utm_provider_started"], "confirmed stopped"),
            (&["utm_provider_transition"], "confirmed stopped"),
        ] {
            let mut runtime = Fake::plays(played);
            let deadline = Instant::now() + Duration::from_secs(5);
            let error = prepare_launch(&receipt, &mut runtime, deadline).unwrap_err();
            let text = format!("{error:#}");
            assert!(text.contains(needle), "{text}");
            assert_eq!(runtime.dispatched(), [], "nothing may be dispatched");
        }
    }

    #[test]
    fn an_application_replacement_refuses_the_launch_admission() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let mut runtime = Fake::plays(&["utm_provider_stopped"]);
        runtime.replaced = true;
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(prepare_launch(&receipt, &mut runtime, deadline).is_err());
        assert_eq!(runtime.dispatched(), [], "nothing may be dispatched");
    }

    #[test]
    fn an_expired_launch_never_marks_or_dispatches() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let mut runtime = Fake::plays(&["utm_provider_stopped"]);
        let mut prepared = prepare_launch(
            &receipt,
            &mut runtime,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        prepared.deadline = Instant::now();
        let mut marked = false;
        let error = commit_launch(
            &prepared,
            &receipt,
            &mut runtime,
            || {
                marked = true;
                Ok(())
            },
            no_sleep,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("deadline"));
        assert!(!marked);
        assert_eq!(runtime.dispatched(), []);
    }

    #[test]
    fn a_dispatched_launch_with_no_started_readback_stays_unknown() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let mut runtime = Fake::plays(&["utm_provider_stopped"]);
        let prepared = prepare_launch(
            &receipt,
            &mut runtime,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let mut marked = false;
        assert!(
            commit_launch(
                &prepared,
                &receipt,
                &mut runtime,
                || {
                    marked = true;
                    Ok(())
                },
                no_sleep
            )
            .is_err()
        );
        assert!(marked);
        assert_eq!(runtime.dispatched(), [(Control::Start, UUID_A.into())]);
    }

    #[test]
    fn checked_stop_requires_a_confirmed_start_then_confirms_stopped() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let mut runtime = Fake::plays(&["utm_provider_stopped"]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let error = prepare_stop(&receipt, &mut runtime, deadline).unwrap_err();
        assert!(format!("{error:#}").contains("confirmed started"));
        assert_eq!(runtime.dispatched(), [], "nothing may be dispatched");

        let mut runtime = Fake::plays(&["utm_provider_started", "utm_provider_stopped"]);
        let prepared = prepare_stop(&receipt, &mut runtime, deadline).unwrap();
        assert_eq!(
            commit_stop(&prepared, &receipt, &mut runtime, || Ok(()), no_sleep).unwrap(),
            "utm_provider_stopped"
        );
        assert_eq!(
            runtime.dispatched(),
            [(Control::RequestStop, UUID_A.into())]
        );
    }

    #[test]
    fn an_unverified_shutdown_stays_unknown_and_never_records_stopped() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let mut runtime = Fake::plays(&["utm_provider_started"]);
        let prepared = prepare_stop(
            &receipt,
            &mut runtime,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let error =
            commit_stop(&prepared, &receipt, &mut runtime, || Ok(()), no_sleep).unwrap_err();
        assert!(format!("{error:#}").contains("refused or unavailable"));
        assert_eq!(
            runtime.dispatched(),
            [(Control::RequestStop, UUID_A.into())]
        );
    }

    #[test]
    fn deletion_admission_proves_identity_custody_and_stopped_before_dispatch() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let mut runtime = Fake::plays(&["utm_provider_stopped"]).with_custody(
            open_documents_with(fixture.documents(), prepare::open_documents).unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let prepared = prepare_delete(&receipt, &mut runtime, deadline).unwrap();
        commit_delete(prepared, &receipt, &mut runtime, || Ok(())).unwrap();
        assert_eq!(runtime.dispatched(), [(Control::Delete, UUID_A.into())]);
        assert!(fs::symlink_metadata(&fixture.package).is_err());
    }

    #[test]
    fn deletion_refuses_a_package_this_receipt_does_not_own() {
        let fixture = fixture();
        let mut receipt = receipt_of(&fixture, UUID_A);
        receipt.package_inode += 1;
        let mut runtime = Fake::plays(&["utm_provider_stopped"]).with_custody(
            open_documents_with(fixture.documents(), prepare::open_documents).unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let error = prepare_delete(&receipt, &mut runtime, deadline).unwrap_err();
        assert!(format!("{error:#}").contains("no longer matches the retained directory identity"));
        assert_eq!(runtime.dispatched(), [], "nothing may be dispatched");
        assert!(fs::symlink_metadata(&fixture.package).is_ok());
    }

    #[test]
    fn deletion_refuses_unless_the_owned_readback_confirms_stopped() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let mut runtime = Fake::plays(&["utm_provider_started"]).with_custody(
            open_documents_with(fixture.documents(), prepare::open_documents).unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let error = prepare_delete(&receipt, &mut runtime, deadline).unwrap_err();
        assert!(format!("{error:#}").contains("confirmed stopped"));
        assert_eq!(runtime.dispatched(), [], "nothing may be dispatched");
    }

    #[test]
    fn an_unconfirmed_package_removal_stays_unknown() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let mut runtime = Fake::plays(&["utm_provider_stopped"]).with_custody(
            open_documents_with(fixture.documents(), prepare::open_documents).unwrap(),
        );
        runtime.removes_package = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        let prepared = prepare_delete(&receipt, &mut runtime, deadline).unwrap();
        let error = commit_delete(prepared, &receipt, &mut runtime, || Ok(())).unwrap_err();
        assert!(format!("{error:#}").contains("deletion is unconfirmed"));
        assert_eq!(runtime.dispatched(), [(Control::Delete, UUID_A.into())]);
    }

    #[test]
    fn the_delete_dispatch_addresses_only_this_receipts_uuid() {
        let fixture = fixture();
        let owned = receipt_of(&fixture, UUID_A);
        let mut runtime = Fake::plays(&["utm_provider_stopped"]).with_custody(
            open_documents_with(fixture.documents(), prepare::open_documents).unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let prepared = prepare_delete(&owned, &mut runtime, deadline).unwrap();
        commit_delete(prepared, &owned, &mut runtime, || Ok(())).unwrap();
        let dispatched = runtime.dispatched();
        assert_eq!(dispatched, [(Control::Delete, UUID_A.into())]);
        assert!(!dispatched.iter().any(|(_, uuid)| uuid == UUID_B));
    }

    #[test]
    fn a_same_name_changed_boot_member_is_refused_before_dispatch() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let mut runtime = Fake::plays(&["utm_provider_stopped"]);
        let prepared = prepare_launch(
            &receipt,
            &mut runtime,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let kernel = fixture.package.join("Data/Image");
        fs::set_permissions(&kernel, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&kernel, b"mutate").unwrap();
        fs::set_permissions(&kernel, fs::Permissions::from_mode(0o400)).unwrap();
        let mut marked = false;
        let error = commit_launch(
            &prepared,
            &receipt,
            &mut runtime,
            || {
                marked = true;
                Ok(())
            },
            no_sleep,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("content no longer matches"));
        assert!(!marked);
        assert_eq!(runtime.dispatched(), []);
    }

    #[test]
    fn native_custody_rejects_writable_media_without_calling_the_provider() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let kernel = fixture.package.join("Data/Image");
        fs::set_permissions(&kernel, fs::Permissions::from_mode(0o600)).unwrap();
        let error = prepare_launch(
            &receipt,
            &mut Native,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("read-only files"));
    }

    #[test]
    fn a_refused_pre_dispatch_check_never_crosses_the_durable_marker() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let mut runtime = Fake::plays(&["utm_provider_stopped"]);
        let prepared = prepare_launch(
            &receipt,
            &mut runtime,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        runtime.controller_unavailable = true;
        let mut marked = false;
        assert!(
            commit_launch(
                &prepared,
                &receipt,
                &mut runtime,
                || {
                    marked = true;
                    Ok(())
                },
                no_sleep
            )
            .is_err()
        );
        assert!(!marked);
        assert_eq!(runtime.dispatched(), []);
    }

    #[test]
    fn registry_remaining_or_unavailable_after_package_disappearance_is_not_delete_success() {
        for (registration, needle) in [
            (Some(Registration::Registered), "still registers"),
            (None, "registry unavailable"),
        ] {
            let fixture = fixture();
            let receipt = receipt_of(&fixture, UUID_A);
            let mut runtime = Fake::plays(&["utm_provider_stopped"]).with_custody(
                open_documents_with(fixture.documents(), prepare::open_documents).unwrap(),
            );
            runtime.registration = registration;
            let deadline = Instant::now() + Duration::from_secs(5);
            let prepared = prepare_delete(&receipt, &mut runtime, deadline).unwrap();
            let error = commit_delete(prepared, &receipt, &mut runtime, || Ok(())).unwrap_err();
            assert!(format!("{error:#}").contains(needle));
            assert_eq!(runtime.registry_reads, 1);
            assert_eq!(runtime.dispatched(), [(Control::Delete, UUID_A.into())]);
            assert!(!fixture.package.exists());
        }
    }

    #[test]
    fn disappearance_recovery_checks_both_proofs_and_never_sends_a_delete() {
        let fixture = fixture();
        let receipt = receipt_of(&fixture, UUID_A);
        let runtime = || {
            Fake::plays(&[]).with_custody(
                open_documents_with(fixture.documents(), prepare::open_documents).unwrap(),
            )
        };
        let mut pending = runtime();
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(reconcile_delete(&receipt, &mut pending, deadline).is_err());
        assert_eq!(pending.dispatched(), []);
        fs::remove_dir_all(&fixture.package).unwrap();
        let mut pending = runtime();
        pending.registration = Some(Registration::Registered);
        assert!(reconcile_delete(&receipt, &mut pending, deadline).is_err());
        assert_eq!(pending.dispatched(), []);
        let mut confirmed = runtime();
        reconcile_delete(&receipt, &mut confirmed, deadline).unwrap();
        assert_eq!(confirmed.registry_reads, 1);
        assert_eq!(confirmed.dispatched(), []);
    }
}
