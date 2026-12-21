//! Production UTM lifecycle admission. Nothing here can send an Apple Event.
//!
//! UTM 5.0.9's scripting USB list is not a scoped no-passthrough lease.
//! Likewise its GUI can change a registered VM between a status observation
//! and a subsequent scripting command. Do not turn observations into authority.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NativeAction {
    Start,
    RequestedStop,
    ForcedStop,
    Destroy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Blocker {
    ScopedAccessoryFence,
    OwnedLaunchLease,
    ForceNotAllowed,
    AtomicDelete,
}

impl Blocker {
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::ScopedAccessoryFence => {
                "utm_launch_device_fence_unavailable: UTM cannot prove a scoped no-passthrough launch or checked shutdown"
            }
            Self::OwnedLaunchLease => {
                "utm_stop_owned_launch_unavailable: observed status is not an owned launch; there is no checked requested-stop capability"
            }
            Self::ForceNotAllowed => {
                "utm_force_not_supported: UTM project shutdown never uses force, kill, or a default stop method"
            }
            Self::AtomicDelete => {
                "utm_delete_atomic_custody_unavailable: the provider has no conditional identity-safe deletion capability"
            }
        }
    }
}

/// Separate production gates keep each refusal truthful. A fresh operator
/// confirmation and a stopped status cannot satisfy the missing capabilities.
pub(crate) const fn native_blocker(action: NativeAction) -> Blocker {
    match action {
        NativeAction::Start => Blocker::ScopedAccessoryFence,
        NativeAction::RequestedStop => Blocker::OwnedLaunchLease,
        NativeAction::ForcedStop => Blocker::ForceNotAllowed,
        NativeAction::Destroy => Blocker::AtomicDelete,
    }
}

// Future provider contract, intentionally not instantiated by the production
// UTM pipeline. The traits must be backed by held authority, not by a config
// switch or a caller-supplied boolean. Unit tests exercise an in-memory model;
// neither the model nor the native gate references a process or VM API.
#[allow(dead_code)]
mod contract {
    use std::time::Instant;

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Object {
        owner: String,
        machine: String,
        uuid: String,
        path: String,
        device: u64,
        inode: u64,
        config_sha256: String,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct App {
        pid: u32,
        birth_micros: u64,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Launch {
        object: Object,
        app: App,
        generation: String,
        launch_attempt: String,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    enum Transition {
        Start,
        RequestedStop(Launch),
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Intent {
        object: Object,
        generation: String,
        operation_attempt: String,
        transition: Transition,
        deadline: Instant,
    }

    impl Intent {
        fn validate(&self) -> Result<(), &'static str> {
            if self.object.owner.is_empty()
                || self.object.machine.is_empty()
                || !super::super::canonical_uuid(&self.object.uuid)
                || !super::super::canonical_package_spelling(&self.object.path)
                || !super::super::lower_hex(&self.object.config_sha256, 64)
                || self.object.inode == 0
                || !super::super::lower_hex(&self.generation, 32)
                || !super::super::lower_hex(&self.operation_attempt, 32)
            {
                return Err("invalid operation identity");
            }
            if let Transition::RequestedStop(ref lease) = self.transition
                && (lease.object != self.object
                    || lease.generation != self.generation
                    || !super::super::lower_hex(&lease.launch_attempt, 32)
                    || lease.launch_attempt == self.operation_attempt
                    || lease.app.pid < 2
                    || lease.app.birth_micros == 0)
            {
                return Err("requested stop does not match the exact prior owned launch");
            }
            Ok(())
        }

        fn native_observation(&self, receipt: Receipt, app: &App) -> Result<Outcome, &'static str> {
            if receipt.intent != *self || receipt.app != *app || !receipt.independently_confirmed {
                return Err("provider readback does not match the reserved attempt and app");
            }
            match (&self.transition, receipt.terminal) {
                (Transition::Start, ProviderTerminal::Started) => {
                    Ok(Outcome::ProviderStarted(Launch {
                        object: self.object.clone(),
                        app: app.clone(),
                        generation: self.generation.clone(),
                        launch_attempt: self.operation_attempt.clone(),
                    }))
                }
                (Transition::RequestedStop(_), ProviderTerminal::StoppedAfterRequest) => {
                    Ok(Outcome::RequestedStopVerified)
                }
                _ => Err("provider did not prove the requested terminal transition"),
            }
        }
    }

    // Constructed exclusively by a trusted provider while retaining both
    // the exact app/VM identity and the action fence. Not a reusable token.
    #[derive(Debug)]
    struct Proof {
        intent: Intent,
        app: App,
        fence: Fence,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Fence {
        /// Host accessory exclusion remains enforced throughout the launch,
        /// not a snapshot showing no devices at one instant.
        ScopedNoPassthrough,
        /// Broker retains the precise launch and can issue request-only stop.
        ScopedRequestedStop,
        /// Snapshot from 'usb devices'; never sufficient by itself.
        UnscopedUsbObservation,
    }

    impl Proof {
        fn matches(&self, intent: &Intent) -> bool {
            self.intent == *intent
                && self.app.pid > 1
                && self.app.birth_micros > 0
                && match intent.transition {
                    Transition::Start => self.fence == Fence::ScopedNoPassthrough,
                    Transition::RequestedStop(ref lease) => {
                        self.fence == Fence::ScopedRequestedStop && self.app == lease.app
                    }
                }
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ProviderTerminal {
        Started,
        StoppedAfterRequest,
        StoppedUnattributed,
    }

    #[derive(Debug)]
    struct Receipt {
        intent: Intent,
        app: App,
        terminal: ProviderTerminal,
        independently_confirmed: bool,
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Outcome {
        // There is intentionally no GuestReady variant.
        ProviderStarted(Launch),
        RequestedStopVerified,
    }

    #[derive(Debug, Eq, PartialEq)]
    enum Failure {
        Refused(&'static str),
        /// An intent may already be durable. Never dispatch automatically
        /// from this status or interpret it as permission for another attempt.
        Hold(&'static str),
    }

    trait Journal {
        /// Must fsync the whole protected new intent and ensure no pending
        /// intent exists for this exact object. Must not replace or replay.
        fn reserve_once(&mut self, intent: &Intent) -> Result<(), &'static str>;
        /// Compare-and-swap the same intent, with terminal proof; fsync.
        fn settle(&mut self, intent: &Intent, outcome: &Outcome) -> Result<(), &'static str>;
    }

    trait Provider {
        type Guard;

        /// Must have no provider effect. A status/USB snapshot alone is not
        /// proof. The real UTM 5.0.9 adapter cannot supply this authority.
        fn acquire(&mut self, intent: &Intent) -> Result<(Proof, Self::Guard), &'static str>;
        /// Consume the exact action lease once; never uses name fallback or
        /// force. All commands + independent terminal observation share
        /// the intent deadline and must reject expiry before each dispatch.
        fn checked_transition(
            &mut self,
            proof: Proof,
            guard: &mut Self::Guard,
        ) -> Result<Receipt, &'static str>;
    }

    fn perform<P: Provider, J: Journal>(
        intent: &Intent,
        provider: &mut P,
        journal: &mut J,
        mut now: impl FnMut() -> Instant,
    ) -> Result<Outcome, Failure> {
        intent.validate().map_err(Failure::Refused)?;
        if now() >= intent.deadline {
            return Err(Failure::Refused("deadline elapsed before admission"));
        }
        let (proof, mut guard) = provider.acquire(intent).map_err(Failure::Refused)?;
        if !proof.matches(intent) || now() >= intent.deadline {
            return Err(Failure::Refused(
                "missing exact current action fence or elapsed deadline",
            ));
        }
        journal.reserve_once(intent).map_err(Failure::Hold)?;
        // Once reserved, even a timeout before dispatch is not retried.
        if now() >= intent.deadline {
            return Err(Failure::Hold("deadline elapsed after reservation"));
        }
        let expected_app = proof.app.clone();
        let receipt = provider
            .checked_transition(proof, &mut guard)
            .map_err(Failure::Hold)?;
        if now() >= intent.deadline {
            return Err(Failure::Hold(
                "provider returned after the operation deadline",
            ));
        }
        let outcome = intent
            .native_observation(receipt, &expected_app)
            .map_err(Failure::Hold)?;
        journal.settle(intent, &outcome).map_err(Failure::Hold)?;
        // Keep custody alive through the durable CAS, even if the provider's
        // single transition response no longer needs it.
        drop(guard);
        Ok(outcome)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{cell::RefCell, rc::Rc, time::Duration};

        type Trace = Rc<RefCell<Vec<&'static str>>>;

        struct Memory {
            trace: Trace,
            pending: Option<Intent>,
            reserve_error: bool,
            settle_error: bool,
            spent: std::collections::BTreeSet<String>,
        }
        impl Journal for Memory {
            fn reserve_once(&mut self, intent: &Intent) -> Result<(), &'static str> {
                self.trace.borrow_mut().push("persist intent");
                if self.reserve_error
                    || self.pending.is_some()
                    || !self.spent.insert(intent.operation_attempt.clone())
                {
                    return Err("reservation refused");
                }
                self.pending = Some(intent.clone());
                Ok(())
            }
            fn settle(&mut self, intent: &Intent, _outcome: &Outcome) -> Result<(), &'static str> {
                self.trace.borrow_mut().push("persist terminal");
                if self.settle_error || self.pending.as_ref() != Some(intent) {
                    return Err("terminal write refused");
                }
                self.pending = None;
                Ok(())
            }
        }

        struct Fake {
            trace: Trace,
            app: App,
            fence: Fence,
            fail_dispatch: bool,
            skew_receipt: bool,
            terminal: ProviderTerminal,
            independent: bool,
        }
        struct Held(Trace);
        impl Drop for Held {
            fn drop(&mut self) {
                self.0.borrow_mut().push("release guard");
            }
        }
        impl Provider for Fake {
            type Guard = Held;
            fn acquire(&mut self, intent: &Intent) -> Result<(Proof, Held), &'static str> {
                self.trace.borrow_mut().push("acquire fence");
                Ok((
                    Proof {
                        intent: intent.clone(),
                        app: self.app.clone(),
                        fence: self.fence,
                    },
                    Held(self.trace.clone()),
                ))
            }
            fn checked_transition(
                &mut self,
                proof: Proof,
                _guard: &mut Held,
            ) -> Result<Receipt, &'static str> {
                self.trace.borrow_mut().push("one dispatch");
                if self.fail_dispatch {
                    return Err("dispatch uncertain");
                }
                let mut intent = proof.intent;
                if self.skew_receipt {
                    intent.object.inode += 1;
                }
                Ok(Receipt {
                    intent,
                    app: proof.app,
                    terminal: self.terminal,
                    independently_confirmed: self.independent,
                })
            }
        }

        fn fixture() -> (Intent, Fake, Memory) {
            let trace = Rc::new(RefCell::new(vec![]));
            let intent = Intent {
                object: Object {
                    owner: "owner".into(),
                    machine: "demo".into(),
                    uuid: "DFEB2B30-0416-42BC-A155-A85DD9FBCB3F".into(),
                    path: "/private/demo.utm".into(),
                    device: 4,
                    inode: 9,
                    config_sha256: "ac".repeat(32),
                },
                generation: "ab".repeat(16),
                operation_attempt: "ad".repeat(16),
                transition: Transition::Start,
                deadline: Instant::now() + Duration::from_secs(2),
            };
            let runner = Fake {
                trace: trace.clone(),
                app: App {
                    pid: 42,
                    birth_micros: 123,
                },
                fence: Fence::ScopedNoPassthrough,
                fail_dispatch: false,
                skew_receipt: false,
                terminal: ProviderTerminal::Started,
                independent: true,
            };
            let journal = Memory {
                trace,
                pending: None,
                reserve_error: false,
                settle_error: false,
                spent: Default::default(),
            };
            (intent, runner, journal)
        }

        #[test]
        fn failed_reservation_or_late_provider_receipt_cannot_advance() {
            let (start, mut provider, mut journal) = fixture();
            journal.reserve_error = true;
            assert!(matches!(
                perform(&start, &mut provider, &mut journal, Instant::now),
                Err(Failure::Hold(_))
            ));
            assert_eq!(
                *journal.trace.borrow(),
                ["acquire fence", "persist intent", "release guard"]
            );
            let (start, mut provider, mut journal) = fixture();
            let calls = std::cell::Cell::new(0);
            assert!(matches!(
                perform(&start, &mut provider, &mut journal, || {
                    let previous = calls.get();
                    calls.set(previous + 1);
                    if previous < 3 {
                        start.deadline - Duration::from_secs(1)
                    } else {
                        start.deadline
                    }
                }),
                Err(Failure::Hold(_))
            ));
            assert_eq!(journal.pending.as_ref(), Some(&start));
            assert_eq!(
                *journal.trace.borrow(),
                [
                    "acquire fence",
                    "persist intent",
                    "one dispatch",
                    "release guard"
                ]
            );
        }

        #[test]
        fn duplicate_completed_attempt_is_never_dispatched_again() {
            let (start, mut provider, mut journal) = fixture();
            assert!(perform(&start, &mut provider, &mut journal, Instant::now).is_ok());
            assert!(matches!(
                perform(&start, &mut provider, &mut journal, Instant::now),
                Err(Failure::Hold(_))
            ));
            assert_eq!(
                journal
                    .trace
                    .borrow()
                    .iter()
                    .filter(|&&event| event == "one dispatch")
                    .count(),
                1
            );
        }

        #[test]
        fn provider_running_and_requested_stop_advance_only_after_durable_journal() {
            let (start, mut provider, mut journal) = fixture();
            let first = perform(&start, &mut provider, &mut journal, Instant::now).unwrap();
            let Outcome::ProviderStarted(lease) = first else {
                panic!("started provider only")
            };
            assert_eq!(
                *journal.trace.borrow(),
                [
                    "acquire fence",
                    "persist intent",
                    "one dispatch",
                    "persist terminal",
                    "release guard"
                ]
            );
            journal.trace.borrow_mut().clear();
            provider.fence = Fence::ScopedRequestedStop;
            provider.terminal = ProviderTerminal::StoppedAfterRequest;
            let stop = Intent {
                transition: Transition::RequestedStop(lease),
                operation_attempt: "ae".repeat(16),
                ..start
            };
            assert_eq!(
                perform(&stop, &mut provider, &mut journal, Instant::now),
                Ok(Outcome::RequestedStopVerified)
            );
            assert_eq!(
                *journal.trace.borrow(),
                [
                    "acquire fence",
                    "persist intent",
                    "one dispatch",
                    "persist terminal",
                    "release guard"
                ]
            );
        }

        #[test]
        fn usb_snapshot_or_unmatched_lease_never_reaches_the_journal() {
            let (start, mut provider, mut journal) = fixture();
            provider.fence = Fence::UnscopedUsbObservation;
            assert!(matches!(
                perform(&start, &mut provider, &mut journal, Instant::now),
                Err(Failure::Refused(_))
            ));
            assert_eq!(*journal.trace.borrow(), ["acquire fence", "release guard"]);
            journal.trace.borrow_mut().clear();
            let mut foreign = start.object.clone();
            foreign.inode += 1;
            let stop = Intent {
                operation_attempt: "ae".repeat(16),
                transition: Transition::RequestedStop(Launch {
                    object: foreign,
                    app: provider.app.clone(),
                    generation: start.generation.clone(),
                    launch_attempt: start.operation_attempt.clone(),
                }),
                ..start
            };
            assert!(matches!(
                perform(&stop, &mut provider, &mut journal, Instant::now),
                Err(Failure::Refused(_))
            ));
            assert!(journal.trace.borrow().is_empty());
        }

        #[test]
        fn uncertain_or_wrong_receipt_never_commits_and_next_dispatch_refuses() {
            for mode in 0..4 {
                let (start, mut provider, mut journal) = fixture();
                match mode {
                    0 => provider.fail_dispatch = true,
                    1 => provider.skew_receipt = true,
                    2 => provider.independent = false,
                    _ => journal.settle_error = true,
                }
                assert!(matches!(
                    perform(&start, &mut provider, &mut journal, Instant::now),
                    Err(Failure::Hold(_))
                ));
                assert_eq!(journal.pending.as_ref(), Some(&start));
                assert!(matches!(
                    perform(&start, &mut provider, &mut journal, Instant::now),
                    Err(Failure::Hold(_))
                ));
                assert_eq!(
                    journal
                        .trace
                        .borrow()
                        .iter()
                        .filter(|&&e| e == "one dispatch")
                        .count(),
                    1
                );
            }
        }

        #[test]
        fn deadline_after_reservation_holds_before_any_provider_effect() {
            let (start, mut provider, mut journal) = fixture();
            let calls = std::cell::Cell::new(0);
            assert!(matches!(
                perform(&start, &mut provider, &mut journal, || {
                    let previous = calls.get();
                    calls.set(previous + 1);
                    if previous < 2 {
                        start.deadline - Duration::from_secs(1)
                    } else {
                        start.deadline
                    }
                }),
                Err(Failure::Hold(_))
            ));
            assert_eq!(journal.pending.as_ref(), Some(&start));
            assert_eq!(
                *journal.trace.borrow(),
                ["acquire fence", "persist intent", "release guard"]
            );
        }

        #[test]
        fn a_generic_stopped_status_never_proves_requested_stop() {
            let (start, mut provider, mut journal) = fixture();
            let Outcome::ProviderStarted(lease) =
                perform(&start, &mut provider, &mut journal, Instant::now).unwrap()
            else {
                panic!("starting produced wrong outcome");
            };
            provider.fence = Fence::ScopedRequestedStop;
            provider.terminal = ProviderTerminal::StoppedUnattributed;
            let stop = Intent {
                transition: Transition::RequestedStop(lease),
                operation_attempt: "ae".repeat(16),
                ..start
            };
            assert!(matches!(
                perform(&stop, &mut provider, &mut journal, Instant::now),
                Err(Failure::Hold(_))
            ));
            assert_eq!(journal.pending.as_ref(), Some(&stop));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_operations_cannot_acquire_native_authority() {
        for (action, blocker) in [
            (NativeAction::Start, Blocker::ScopedAccessoryFence),
            (NativeAction::RequestedStop, Blocker::OwnedLaunchLease),
            (NativeAction::ForcedStop, Blocker::ForceNotAllowed),
            (NativeAction::Destroy, Blocker::AtomicDelete),
        ] {
            assert_eq!(native_blocker(action), blocker);
        }
    }
}
