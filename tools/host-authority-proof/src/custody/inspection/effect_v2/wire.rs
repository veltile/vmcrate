//! Strict, bounded canonical wire for the non-authorizing Linux host session.
use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::path::{Component, Path};

pub(super) const SCHEMA: &str = "veltile.dev/host-effect-session/v2";
pub(super) const MAX_FRAME: usize = 64 * 1024;
pub(super) const MAX_SPAWN: usize = 16 * 1024;

pub(super) fn canonical(value: &impl Serialize) -> Result<Vec<u8>> {
    // serde_json's default map order is lexical, not Rust field declaration order.
    Ok(serde_json::to_vec(&serde_json::to_value(value)?)?)
}

pub(super) fn decode_hex<const N: usize>(text: &str) -> Result<[u8; N]> {
    if text.len() != N * 2 {
        bail!("invalid fixed-width hex");
    }
    let mut out = [0; N];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        let digit = |value| -> Result<u8> {
            match value {
                b'0'..=b'9' => Ok(value - b'0'),
                b'a'..=b'f' => Ok(value - b'a' + 10),
                _ => bail!("noncanonical hex"),
            }
        };
        *slot = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Ok(out)
}

pub(super) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    out
}

pub(super) fn hash(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn canonical_boot_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
        && id != "00000000-0000-0000-0000-000000000000"
}

fn valid_machine(name: &str) -> bool {
    name.len() <= 40
        && name.starts_with(|ch: char| ch.is_ascii_alphanumeric() || ch == '_')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && ![
            "images",
            "locks",
            "logs",
            "receipts",
            "reservations",
            "terminals",
            "firecracker",
            "vmicro.log",
        ]
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
        && !name.to_ascii_lowercase().starts_with("workspace-")
}

fn clean_rel(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && !value.chars().any(char::is_control)
        && value
            .split('/')
            .all(|part| !part.is_empty() && part.len() <= 255 && part != "." && part != "..")
        && Path::new(value)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
}

#[derive(Debug, Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proposal {
    pub owner: String,
    pub machine: String,
    pub generation: String,
    pub attempt: String,
    pub manifest_rel: String,
    pub scope_rel: String,
    pub image_rel: String,
    pub manifest_sha256: String,
    pub image_sha256: String,
    pub spawn_sha256: String,
    pub cpu: u32,
    pub memory_mib: u64,
}

impl Proposal {
    pub(super) fn validate(&self) -> Result<()> {
        let owner = self
            .owner
            .strip_prefix('p')
            .context("owner prefix absent")?;
        if decode_hex::<32>(owner)? == [0; 32]
            || decode_hex::<16>(&self.generation)? == [0; 16]
            || decode_hex::<16>(&self.attempt)? == [0; 16]
            || !valid_machine(&self.machine)
            || !clean_rel(&self.manifest_rel)
            || !clean_rel(&self.scope_rel)
            || !clean_rel(&self.image_rel)
            || self.scope_rel != format!(".vmcrate/p/{}", &self.owner[..25])
            || decode_hex::<32>(&self.manifest_sha256)? == [0; 32]
            || decode_hex::<32>(&self.image_sha256)? == [0; 32]
            || decode_hex::<32>(&self.spawn_sha256)? == [0; 32]
            || !(1..=8).contains(&self.cpu)
            || !(1..=8192).contains(&self.memory_mib)
        {
            bail!("invalid exact Create proposal");
        }
        Ok(())
    }

    pub(super) fn digest(&self) -> Result<String> {
        Ok(hash(&canonical(self)?))
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    OpenSession {
        schema: String,
        proposal: Proposal,
    },
    PrepareCreate {
        schema: String,
        session_nonce: String,
        installation: String,
        host_boot_id: String,
        broker_incarnation: String,
        proposal_sha256: String,
        spawn_bytes: String,
    },
}

impl Request {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            bail!("invalid host effect frame length");
        }
        let request: Self = serde_json::from_slice(bytes)?;
        if canonical(&request)? != bytes {
            bail!("noncanonical host effect request");
        }
        match &request {
            Self::OpenSession { schema, proposal } => {
                if schema != SCHEMA {
                    bail!("wrong host effect protocol");
                }
                proposal.validate()?;
            }
            Self::PrepareCreate {
                schema,
                session_nonce,
                installation,
                host_boot_id,
                broker_incarnation,
                proposal_sha256,
                spawn_bytes,
            } => {
                if schema != SCHEMA
                    || decode_hex::<32>(session_nonce)? == [0; 32]
                    || decode_hex::<16>(installation)? == [0; 16]
                    || !canonical_boot_id(host_boot_id)
                    || decode_hex::<32>(broker_incarnation)? == [0; 32]
                    || decode_hex::<32>(proposal_sha256)? == [0; 32]
                    || spawn_bytes.is_empty()
                    || spawn_bytes.len() > MAX_SPAWN * 2
                    || !spawn_bytes.len().is_multiple_of(2)
                    || !spawn_bytes
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    bail!("invalid exact PrepareCreate identity or extent");
                }
            }
        }
        Ok(request)
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize)]
pub(super) struct Identity {
    pub session_nonce: String,
    pub installation: String,
    pub host_boot_id: String,
    pub broker_incarnation: String,
    pub proposal_sha256: String,
    pub deadline_ms: u64,
}

#[derive(Serialize)]
struct Reply<'a> {
    schema: &'static str,
    operation: &'static str,
    status: &'static str,
    #[serde(flatten)]
    identity: &'a Identity,
    growth_authorized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

pub(super) fn opened(identity: &Identity) -> Result<Vec<u8>> {
    canonical(&Reply {
        schema: SCHEMA,
        operation: "open_session",
        status: "session_opened",
        identity,
        growth_authorized: false,
        reason: None,
    })
}

pub(super) fn hold(identity: &Identity) -> Result<Vec<u8>> {
    canonical(&Reply {
        schema: SCHEMA,
        operation: "prepare_create",
        status: "hold",
        identity,
        growth_authorized: false,
        reason: Some("physical_headroom_unknown"),
    })
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Spawn {
    attempt_id: String,
    cpu: u32,
    disk_id: String,
    generation: String,
    image: String,
    image_digest: String,
    intent: String,
    memory_mb: u64,
    name: String,
    overlay: String,
    owner_run_id: String,
    vsock_port_id: u32,
    vsock_socket: String,
}

pub(super) fn exact_spawn(
    encoded: &str,
    proposal: &Proposal,
    scope: &Path,
    image: &Path,
) -> Result<[u8; 32]> {
    if encoded.is_empty() || encoded.len() > MAX_SPAWN * 2 || !encoded.len().is_multiple_of(2) {
        bail!("invalid exact spawn byte extent");
    }
    let mut bytes = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.as_bytes().as_chunks::<2>().0 {
        bytes.push(decode_hex::<1>(std::str::from_utf8(pair)?)?[0]);
    }
    let spawn: Spawn = serde_json::from_slice(&bytes)?;
    let slot = scope.join("micro").join(&proposal.machine);
    if canonical(&spawn)? != bytes
        || hash(&bytes) != proposal.spawn_sha256
        || spawn.name != proposal.machine
        || spawn.owner_run_id != proposal.owner
        || spawn.generation != proposal.generation
        || spawn.attempt_id != proposal.attempt
        || spawn.disk_id != proposal.attempt
        || spawn.intent != "create"
        || spawn.cpu != proposal.cpu
        || spawn.memory_mb != proposal.memory_mib
        || spawn.image != image.to_str().context("non-UTF8 image")?
        || spawn.image_digest != format!("sha256:{}", proposal.image_sha256)
        || spawn.overlay
            != slot
                .join("overlay.img")
                .to_str()
                .context("non-UTF8 overlay")?
        || spawn.vsock_socket != slot.join("rpc.sock").to_str().context("non-UTF8 socket")?
        || spawn.vsock_port_id != 1024
    {
        bail!("noncanonical or changed exact Create spawn bytes");
    }
    Ok(Sha256::digest(bytes).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_hex_and_canonical_requests() {
        assert_eq!(decode_hex::<2>("01af").unwrap(), [1, 175]);
        assert!(decode_hex::<2>("01AF").is_err());
        assert!(decode_hex::<2>("0").is_err());
        for path in ["", "/tmp/out", "a/../b", "a//b", "a/./b"] {
            assert!(!clean_rel(path));
        }
        assert!(clean_rel(".vmcrate/p/p012345678901234567890123"));
        let raw = br#"{"broker_incarnation":"x","host_boot_id":"x","installation":"x","operation":"prepare_create","proposal_sha256":"x","schema":"veltile.dev/host-effect-session/v2","session_nonce":"x","spawn_bytes":"x"}"#;
        assert!(Request::parse(raw).is_err());
        assert!(valid_machine("dev-1"));
        for rejected in [
            "-dev",
            ".dev",
            "Logs",
            "TERMINALS",
            "Firecracker",
            "WORKSPACE-my",
            "a/b",
            "",
        ] {
            assert!(!valid_machine(rejected));
        }
        let valid = canonical(&Request::PrepareCreate {
            schema: SCHEMA.to_owned(),
            session_nonce: "11".repeat(32),
            installation: "22".repeat(16),
            host_boot_id: "01234567-89ab-cdef-abcd-001122334455".to_owned(),
            broker_incarnation: "33".repeat(32),
            proposal_sha256: "44".repeat(32),
            spawn_bytes: "7b7d".to_owned(),
        })
        .unwrap();
        assert!(Request::parse(&valid).is_ok());
        let mut extra = valid;
        extra.push(b'\n');
        assert!(Request::parse(&extra).is_err());
    }

    #[test]
    fn canonical_client_and_broker_corpus_matches() {
        let owner = format!("p{}", "a".repeat(64));
        let scope_rel = format!(".vmcrate/p/p{}", "a".repeat(24));
        let scope = Path::new("/home/fixture").join(&scope_rel);
        let image = Path::new("/home/fixture/image");
        let slot = scope.join("micro/alpha");
        let attempt = "c".repeat(32);
        let generation = "b".repeat(32);
        let spawn = Spawn {
            attempt_id: attempt.clone(),
            cpu: 2,
            disk_id: attempt.clone(),
            generation: generation.clone(),
            image: image.to_str().unwrap().to_owned(),
            image_digest: format!("sha256:{}", "e".repeat(64)),
            intent: "create".to_owned(),
            memory_mb: 512,
            name: "alpha".to_owned(),
            overlay: slot.join("overlay.img").to_str().unwrap().to_owned(),
            owner_run_id: owner.clone(),
            vsock_port_id: 1024,
            vsock_socket: slot.join("rpc.sock").to_str().unwrap().to_owned(),
        };
        let spawn_bytes = canonical(&spawn).unwrap();
        assert_eq!(
            spawn_bytes.as_slice(),
            include_bytes!("p2_golden/spawn.json")
        );
        assert_eq!(
            hash(&spawn_bytes),
            "68b56c4bfc28881f266cbb5b5b372d9447a272e3ab3d00ebe6c766660f08d25b"
        );
        let proposal = Proposal {
            owner,
            machine: "alpha".to_owned(),
            generation,
            attempt,
            manifest_rel: "project.yaml".to_owned(),
            scope_rel,
            image_rel: "image".to_owned(),
            manifest_sha256: "d".repeat(64),
            image_sha256: "e".repeat(64),
            spawn_sha256: hash(&spawn_bytes),
            cpu: 2,
            memory_mib: 512,
        };
        let proposal_sha256 = proposal.digest().unwrap();
        assert_eq!(
            proposal_sha256,
            "46a4c93bdb6f583ae6923faf1add99b7bbfc222b9a83a2b31cd52aae1c4a4cb9"
        );
        let open = canonical(&Request::OpenSession {
            schema: SCHEMA.to_owned(),
            proposal: proposal.clone(),
        })
        .unwrap();
        assert_eq!(
            hash(&open),
            "b7503d61d3790e45bd7765f0ce4cde4b62e99f70fa17687ffb3eee2f5f2755ae"
        );
        assert_eq!(open.as_slice(), include_bytes!("p2_golden/open.json"));
        assert!(Request::parse(&open).is_ok());
        let identity = Identity {
            session_nonce: "1".repeat(64),
            installation: "2".repeat(32),
            host_boot_id: "12345678-1234-1234-1234-123456789abc".to_owned(),
            broker_incarnation: "3".repeat(64),
            proposal_sha256,
            deadline_ms: 20000,
        };
        assert_eq!(
            hash(&opened(&identity).unwrap()),
            "511141875fa94d983dffb9fb291c9ff459441c77a8ddee925b252e1e72af6012"
        );
        assert_eq!(
            opened(&identity).unwrap().as_slice(),
            include_bytes!("p2_golden/opened.json")
        );
        let encoded = hex(&spawn_bytes);
        let prepare = canonical(&Request::PrepareCreate {
            schema: SCHEMA.to_owned(),
            session_nonce: identity.session_nonce.clone(),
            installation: identity.installation.clone(),
            host_boot_id: identity.host_boot_id.clone(),
            broker_incarnation: identity.broker_incarnation.clone(),
            proposal_sha256: identity.proposal_sha256.clone(),
            spawn_bytes: encoded.clone(),
        })
        .unwrap();
        assert_eq!(
            hash(&prepare),
            "69212ca624315d06c567617b6256b4187371a6a78909574d915071b93fb5f29e"
        );
        assert_eq!(prepare.as_slice(), include_bytes!("p2_golden/prepare.json"));
        assert!(Request::parse(&prepare).is_ok());
        assert_eq!(
            exact_spawn(&encoded, &proposal, &scope, image).unwrap(),
            decode_hex::<32>(&proposal.spawn_sha256).unwrap()
        );
        assert!(exact_spawn(&encoded, &proposal, Path::new("/foreign"), image).is_err());
        assert_eq!(
            hold(&identity).unwrap().as_slice(),
            include_bytes!("p2_golden/hold.json")
        );
        assert_eq!(
            hash(&hold(&identity).unwrap()),
            "93d14d5b31c1ed77a76f11df3e1ee590585f1fb0037b4e869a05d68215169261"
        );
    }
}
