//! Draft stopped-create transport. No reachable production caller. The test
//! request is not a media/ownership capability: keep this module private until
//! exact staged media and durable one-attempt receipts are reviewed.
#![allow(dead_code)]

use super::{VmId, parse_list};
use anyhow::{Result, bail};

const CREATE_SCRIPT: &str = include_str!("create_stopped.applescript");
const OBSERVE_SCRIPT: &str = include_str!("create_observe.applescript");
const MAX_REPLY: usize = 512;
const NIL_UUID: &str = "00000000-0000-0000-0000-000000000000";

struct StoppedCreateDraft {
    args: [String; 6],
}

impl StoppedCreateDraft {
    fn new(
        name: &str,
        nonce: &str,
        cpu: u16,
        memory_mib: u32,
        disk_mib: u32,
        draft_iso: &str,
    ) -> Result<Self> {
        if !(1..=48).contains(&name.len())
            || !name.as_bytes()[0].is_ascii_alphanumeric()
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            bail!("invalid UTM VM label");
        }
        if nonce.len() != 32
            || !nonce
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || nonce.bytes().all(|c| c == b'0')
        {
            bail!("invalid UTM create nonce");
        }
        if !(2..=8).contains(&cpu)
            || !(4096..=16384).contains(&memory_mib)
            || !memory_mib.is_multiple_of(1024)
            || !(65536..=262144).contains(&disk_mib)
            || !disk_mib.is_multiple_of(1024)
        {
            bail!("UTM create resources are out of range");
        }
        // Lexical check only. Future admission must bind a fresh, application-
        // readable private pathname to the exact authorized bytes for UTM's
        // later path open. This package never certifies or stages that media.
        if draft_iso.len() > 1024
            || !draft_iso.ends_with("/install.iso")
            || !draft_iso.strip_prefix('/').is_some_and(|suffix| {
                suffix.split('/').all(|segment| {
                    !matches!(segment, "" | "." | "..")
                        && segment.bytes().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, b' ' | b'.' | b'-' | b'_')
                        })
                })
            })
        {
            bail!("expected an absolute staged install.iso path");
        }
        Ok(Self {
            args: [
                name.into(),
                format!("bewray-stopped-create-v1:{nonce}"),
                cpu.to_string(),
                memory_mib.to_string(),
                disk_mib.to_string(),
                draft_iso.into(),
            ],
        })
    }
}

enum Exchange<'a> {
    Inventory,
    Submit(&'a StoppedCreateDraft),
    ReadBack(&'a VmId, &'a StoppedCreateDraft),
}

impl Exchange<'_> {
    fn script_and_arguments(&self) -> (&'static str, Vec<&str>) {
        match self {
            Self::Inventory => (OBSERVE_SCRIPT, vec!["inventory"]),
            Self::Submit(request) => (
                CREATE_SCRIPT,
                request.args.iter().map(String::as_str).collect(),
            ),
            Self::ReadBack(id, request) => (
                OBSERVE_SCRIPT,
                std::iter::once(id.as_str())
                    .chain(request.args.iter().map(String::as_str))
                    .collect(),
            ),
        }
    }
}

enum TransportFailure {
    BeforeDispatch,
    NotAffirmed,
}

trait UtmTransport {
    fn exchange(
        &mut self,
        exchange: Exchange<'_>,
    ) -> std::result::Result<Vec<u8>, TransportFailure>;
}

#[derive(Debug, Eq, PartialEq)]
enum Outcome {
    NotSent,
    SubmittalUnresolved {
        candidate: Option<VmId>,
    },
    /// A snapshot of the provider's stopped result. Not boot readiness, durable
    /// ownership, independent virtual disk capacity, or consent to make a
    /// later command against this UUID.
    CreatedInactive {
        id: VmId,
    },
}

fn parse_reply(reply: &[u8], header: &str) -> Option<VmId> {
    if reply.len() > MAX_REPLY {
        return None;
    }
    let body = std::str::from_utf8(reply).ok()?.strip_suffix('\n')?;
    let mut fields = body.split('\n');
    if fields.next()? != header {
        return None;
    }
    let id = VmId::parse(fields.next()?).ok()?;
    if id.as_str() == NIL_UUID || fields.next()? != "stopped" || fields.next().is_some() {
        return None;
    }
    Some(id)
}

fn create_once(transport: &mut impl UtmTransport, request: &StoppedCreateDraft) -> Outcome {
    let Some(before) = transport
        .exchange(Exchange::Inventory)
        .ok()
        .and_then(|bytes| parse_list(&bytes).ok())
    else {
        return Outcome::NotSent;
    };
    let reply = match transport.exchange(Exchange::Submit(request)) {
        Err(TransportFailure::BeforeDispatch) => return Outcome::NotSent,
        Err(TransportFailure::NotAffirmed) => {
            return Outcome::SubmittalUnresolved { candidate: None };
        }
        Ok(bytes) => bytes,
    };
    if matches!(
        reply.as_slice(),
        b"UTM_CREATE_NOT_RUNNING_V1\n" | b"UTM_CREATE_UNSUPPORTED_VERSION_V1\n"
    ) {
        // Only these exact successful replies are emitted by our fixed
        // script before the one make. Never infer absence from errors.
        return Outcome::NotSent;
    }
    let Some(id) = parse_reply(&reply, "UTM_CREATE_ACCEPTED_V1")
        .filter(|id| before.binary_search(id).is_err())
    else {
        return Outcome::SubmittalUnresolved { candidate: None };
    };
    let checked = transport
        .exchange(Exchange::ReadBack(&id, request))
        .ok()
        .and_then(|bytes| parse_reply(&bytes, "UTM_CREATE_READBACK_V1"));
    if checked.as_ref() == Some(&id) {
        Outcome::CreatedInactive { id }
    } else {
        Outcome::SubmittalUnresolved {
            candidate: Some(id),
        }
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs::OpenOptions;
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::process::Command;
    use std::time::Duration;

    const DICTIONARY: &str = "/Applications/UTM.app/Contents/Resources/UTM.sdef";
    const DICTIONARY_SHA256: &str =
        "c8da6a765242738b87565ac8cdb4e9f430e520e482093c3ddde8861dadf85c86";
    const DICTIONARY_LIMIT: u64 = 256 * 1024;

    pub(super) struct LocalUtm;

    fn verified_dictionary() -> Result<()> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(DICTIONARY)?;
        if !file.metadata()?.is_file() {
            bail!("UTM scripting dictionary is not a regular file");
        }
        let mut bytes = Vec::new();
        file.take(DICTIONARY_LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > DICTIONARY_LIMIT
            || format!("{:x}", Sha256::digest(&bytes)) != DICTIONARY_SHA256
        {
            bail!("UTM scripting dictionary is not the reviewed 5.0.9 dictionary");
        }
        Ok(())
    }

    impl UtmTransport for LocalUtm {
        fn exchange(
            &mut self,
            exchange: Exchange<'_>,
        ) -> std::result::Result<Vec<u8>, TransportFailure> {
            verified_dictionary().map_err(|_| TransportFailure::BeforeDispatch)?;
            let seconds = if matches!(exchange, Exchange::Submit(_)) {
                15
            } else {
                8
            };
            let (script, args) = exchange.script_and_arguments();
            let mut command = Command::new("/usr/bin/osascript");
            command.args(["-l", "AppleScript", "-e", script]).args(args);
            let output = crate::backends::run_bounded(
                &mut command,
                Duration::from_secs(seconds),
                "UTM stopped-create transport",
            )
            .map_err(|_| TransportFailure::NotAffirmed)?;
            if !output.status.success() || !output.stderr.is_empty() {
                return Err(TransportFailure::NotAffirmed);
            }
            Ok(output.stdout)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const NEW: &str = "5D419106-2824-4FED-BFE1-24A7F7E253D8";
    const EXISTING: &str = "5D419106-2824-4FED-BFE1-24A7F7E253D9";
    const NONCE: &str = "70b36bf88d7e4c40a4b52160907097af";
    const ISO: &str = "/private/tmp/owned stage/install.iso";
    const PLAN_NAME: &str = "bewray-lab-plan";
    type Reply = std::result::Result<Vec<u8>, TransportFailure>;

    fn draft() -> StoppedCreateDraft {
        StoppedCreateDraft::new(PLAN_NAME, NONCE, 4, 8192, 65536, ISO).unwrap()
    }

    fn inventory() -> Reply {
        Ok(format!("UTM_UUIDS_V1\n{EXISTING}\n").into_bytes())
    }

    fn record(header: &str, id: &str, state: &str) -> Reply {
        Ok(format!("{header}\n{id}\n{state}\n").into_bytes())
    }

    #[derive(Default)]
    struct Fake {
        exchanges: Vec<(&'static str, Vec<String>)>,
        replies: VecDeque<Reply>,
    }

    impl UtmTransport for Fake {
        fn exchange(&mut self, exchange: Exchange<'_>) -> Reply {
            let (script, args) = exchange.script_and_arguments();
            self.exchanges
                .push((script, args.into_iter().map(str::to_string).collect()));
            self.replies.pop_front().expect("unexpected UTM exchange")
        }
    }

    fn mock(replies: impl IntoIterator<Item = Reply>) -> Fake {
        Fake {
            replies: replies.into_iter().collect(),
            ..Fake::default()
        }
    }

    #[test]
    fn typed_draft_rejects_noncanonical_media_names_and_resources() {
        for iso in [
            "install.iso",
            "//lab/install.iso",
            "/lab/../install.iso",
            "/lab/./install.iso",
            "/lab/install.ISO",
            "/lab\n/install.iso",
        ] {
            assert!(StoppedCreateDraft::new(PLAN_NAME, NONCE, 4, 8192, 65536, iso).is_err());
        }
        assert!(StoppedCreateDraft::new("-test", NONCE, 4, 8192, 65536, ISO).is_err());
        assert!(
            StoppedCreateDraft::new(PLAN_NAME, &NONCE.to_uppercase(), 4, 8192, 65536, ISO).is_err()
        );
        assert!(StoppedCreateDraft::new(PLAN_NAME, NONCE, 0, 8192, 65536, ISO).is_err());
        assert!(StoppedCreateDraft::new(PLAN_NAME, NONCE, 4, 4097, 65536, ISO).is_err());
        assert!(StoppedCreateDraft::new(PLAN_NAME, NONCE, 4, 8192, 65537, ISO).is_err());
    }

    #[test]
    fn one_fixed_create_then_independent_exact_id_readback() {
        let mut fake = mock([
            inventory(),
            record(
                "UTM_CREATE_ACCEPTED_V1",
                &NEW.to_ascii_lowercase(),
                "stopped",
            ),
            record("UTM_CREATE_READBACK_V1", NEW, "stopped"),
        ]);
        assert_eq!(
            create_once(&mut fake, &draft()),
            Outcome::CreatedInactive {
                id: VmId::parse(NEW).unwrap()
            }
        );
        let (script, sent) = &fake.exchanges[1];
        assert_eq!(*script, CREATE_SCRIPT);
        assert!(script.contains("architecture:\"aarch64\""));
        assert!(script.contains("network interfaces:{}"));
        assert!(script.contains("directory share mode:none"));
        assert_eq!(script.matches("make new virtual machine").count(), 1);
        assert!(!script.contains(PLAN_NAME) && !script.contains(ISO));
        assert_eq!(
            sent,
            &[
                PLAN_NAME,
                &format!("bewray-stopped-create-v1:{NONCE}"),
                "4",
                "8192",
                "65536",
                ISO
            ]
        );
        assert_eq!(fake.exchanges[2].0, OBSERVE_SCRIPT);
        assert_eq!(fake.exchanges[2].1[0], NEW);
        assert_eq!(&fake.exchanges[2].1[1..], sent);
        assert!(fake.replies.is_empty());
    }

    #[test]
    fn failed_inventory_or_known_presubmit_refusal_never_sends_or_retries() {
        let mut bad = mock([Ok(b"UTM_NOT_RUNNING_V1\n".to_vec())]);
        assert_eq!(create_once(&mut bad, &draft()), Outcome::NotSent);
        assert_eq!(bad.exchanges.len(), 1);
        for refusal in [
            Err(TransportFailure::BeforeDispatch),
            Ok(b"UTM_CREATE_NOT_RUNNING_V1\n".to_vec()),
            Ok(b"UTM_CREATE_UNSUPPORTED_VERSION_V1\n".to_vec()),
        ] {
            let mut fake = mock([inventory(), refusal]);
            assert_eq!(create_once(&mut fake, &draft()), Outcome::NotSent);
            assert_eq!(fake.exchanges.len(), 2);
        }
    }

    #[test]
    fn submit_timeout_malformed_nonstopped_and_old_id_are_unresolved() {
        for uncertain in [
            Err(TransportFailure::NotAffirmed),
            Ok(b"UTM_CREATE_NOT_RUNNING_V1\nextra\n".to_vec()),
            Ok(vec![0xff; MAX_REPLY + 1]),
            record("UTM_CREATE_ACCEPTED_V1", NEW, "running"),
            record("UTM_CREATE_ACCEPTED_V1", EXISTING, "stopped"),
            record("UTM_CREATE_ACCEPTED_V1", NIL_UUID, "stopped"),
        ] {
            let mut fake = mock([inventory(), uncertain]);
            assert_eq!(
                create_once(&mut fake, &draft()),
                Outcome::SubmittalUnresolved { candidate: None }
            );
            assert_eq!(fake.exchanges.len(), 2);
        }
    }

    #[test]
    fn readback_uncertainty_never_retries_or_upgrades_another_vm() {
        for uncertain in [
            Err(TransportFailure::NotAffirmed),
            Err(TransportFailure::BeforeDispatch),
            record("UTM_CREATE_READBACK_V1", EXISTING, "stopped"),
            record("UTM_CREATE_READBACK_V1", NEW, "paused"),
            Ok(format!("UTM_CREATE_READBACK_V1\n{NEW}\nstopped\nextra\n").into_bytes()),
        ] {
            let mut fake = mock([
                inventory(),
                record("UTM_CREATE_ACCEPTED_V1", NEW, "stopped"),
                uncertain,
            ]);
            assert_eq!(
                create_once(&mut fake, &draft()),
                Outcome::SubmittalUnresolved {
                    candidate: Some(VmId::parse(NEW).unwrap())
                }
            );
            assert_eq!(fake.exchanges.len(), 3);
        }
    }
}
