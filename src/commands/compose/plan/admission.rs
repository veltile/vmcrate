//! Advisory evidence only. Never promote a snapshot, matching ID or name
//! into a write-capable request. See ADR 0004 for the missing provider gate.

use super::{Service, VmSpec, public_image_ref};
use crate::state::{State, VmMetadataRevision};
use serde::Serialize;
use std::{fs, io};

/// Private receipt. It may cover secrets, so it is neither printable nor part
/// of the public plan fingerprint. An absent root must not be initialized.
pub(super) enum Snapshot {
    EmptySelection,
    AbsentRoot,
    Present(VmMetadataRevision),
    Unavailable,
}

impl Snapshot {
    pub(super) fn capture(state: &State, names: &[String]) -> Self {
        if names.is_empty() {
            return Self::EmptySelection;
        }
        match fs::symlink_metadata(&state.dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::AbsentRoot,
            Ok(meta) if meta.is_dir() => state
                .vm_metadata_revision(names)
                .map(Self::Present)
                .unwrap_or(Self::Unavailable),
            _ => Self::Unavailable,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Metadata {
    EmptySelection,
    AbsentAtBothReads,
    EqualAtBothReads,
    Changed,
    Unavailable,
}

impl Metadata {
    pub(super) fn compare(before: Snapshot, after: Snapshot) -> Self {
        match (before, after) {
            (Snapshot::Unavailable, _) | (_, Snapshot::Unavailable) => Self::Unavailable,
            (Snapshot::EmptySelection, Snapshot::EmptySelection) => Self::EmptySelection,
            (Snapshot::AbsentRoot, Snapshot::AbsentRoot) => Self::AbsentAtBothReads,
            (Snapshot::Present(a), Snapshot::Present(b)) if a == b => Self::EqualAtBothReads,
            _ => Self::Changed,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Comparison {
    NotRequested,
    Matched,
    Stale,
    Unverifiable,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Binding {
    VacantUnreserved,
    LocalMetadataOnly,
    Unverified,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Image {
    BuildRecipe,
    Invalid,
    LocalBundle,
    DeclaredOciDigest,
    MutableReference,
}

/// A fixed-size vocabulary, never provider errors, paths, IDs or raw YAML.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Blocker {
    LifecycleBlocked,
    ProjectOwnershipUnverified,
    ProviderGenerationUnverified,
    AtomicReservationUnavailable,
    ImageContentsUnverified,
    Build,
    Mounts,
    Provision,
    Links,
    Secrets,
}

impl Blocker {
    fn description(&self) -> &'static str {
        match self {
            Self::LifecycleBlocked => "lifecycle check blocked",
            Self::ProjectOwnershipUnverified => "project ownership unverified",
            Self::ProviderGenerationUnverified => "provider generation unverified",
            Self::AtomicReservationUnavailable => "provider name not reserved",
            Self::ImageContentsUnverified => "image bytes unverified",
            Self::Build => "build outside write scope",
            Self::Mounts => "mounts outside write scope",
            Self::Provision => "provisioning outside write scope",
            Self::Links => "links outside write scope",
            Self::Secrets => "secrets outside write scope",
        }
    }
}

#[derive(Serialize)]
pub(super) struct Entry<'a> {
    service: &'a str,
    binding: Binding,
    image: Image,
    write_blockers: Vec<Blocker>,
}

impl<'a> Entry<'a> {
    pub(super) fn classify(row: &Service<'a>, spec: &VmSpec, image: &str) -> Self {
        let mut blockers = Vec::new();
        let binding = match row.decision.action {
            "create" => {
                blockers.push(Blocker::AtomicReservationUnavailable);
                Binding::VacantUnreserved
            }
            "start" | "noop" => {
                // CREATED, linked metadata, a matching guest ping and even a
                // fresh local revision do not prove a project/provider binding.
                blockers.push(Blocker::ProjectOwnershipUnverified);
                blockers.push(Blocker::ProviderGenerationUnverified);
                Binding::LocalMetadataOnly
            }
            _ => {
                blockers.push(Blocker::LifecycleBlocked);
                Binding::Unverified
            }
        };
        let image = if spec.build.is_some() {
            Image::BuildRecipe
        } else if !public_image_ref(image) {
            Image::Invalid
        } else if row.mode == "micro" {
            Image::LocalBundle
        } else if image.contains("@sha256:") {
            Image::DeclaredOciDigest
        } else {
            Image::MutableReference
        };
        // A digest-shaped reference is a declaration, not verification of
        // immutable bytes that a provider is guaranteed to consume.
        blockers.push(Blocker::ImageContentsUnverified);
        for (present, blocker) in [
            (spec.build.is_some(), Blocker::Build),
            (!spec.mounts.is_empty(), Blocker::Mounts),
            (!spec.provision.is_empty(), Blocker::Provision),
            (!spec.links.is_empty(), Blocker::Links),
            (!spec.secrets.is_empty(), Blocker::Secrets),
        ] {
            if present {
                blockers.push(blocker);
            }
        }
        Self {
            service: row.service,
            binding,
            image,
            write_blockers: blockers,
        }
    }
}

#[derive(Serialize)]
pub(super) struct Admission<'a> {
    schema_version: u8,
    mode: &'static str,
    comparison: Comparison,
    local_metadata: Metadata,
    services: Vec<Entry<'a>>,
}

impl<'a> Admission<'a> {
    pub(super) fn new(
        services: Vec<Entry<'a>>,
        local_metadata: Metadata,
        blocked: bool,
        expected: Option<&str>,
        actual: &str,
    ) -> Self {
        let comparison = match expected {
            None => Comparison::NotRequested,
            Some(id) if id != actual => Comparison::Stale,
            Some(_)
                if blocked
                    || matches!(
                        local_metadata,
                        Metadata::EmptySelection | Metadata::Changed | Metadata::Unavailable
                    ) =>
            {
                Comparison::Unverifiable
            }
            Some(_) => Comparison::Matched,
        };
        Self {
            schema_version: 1,
            mode: "read_only",
            comparison,
            local_metadata,
            services,
        }
    }

    pub(super) fn exit_code(&self) -> i32 {
        match self.comparison {
            Comparison::NotRequested | Comparison::Matched => 0,
            Comparison::Stale | Comparison::Unverifiable => 1,
        }
    }

    pub(super) fn print(&self) {
        let check = match self.comparison {
            Comparison::NotRequested => "not requested",
            Comparison::Matched => "matched (covered lifecycle fields only)",
            Comparison::Stale => "stale: the lifecycle fingerprint changed",
            Comparison::Unverifiable => {
                "unverifiable: check selection, lifecycle blockers and local metadata"
            }
        };
        let metadata = match self.local_metadata {
            Metadata::EmptySelection => "no selected services",
            Metadata::AbsentAtBothReads => "absent at both reads",
            Metadata::EqualAtBothReads => "equal at both reads",
            Metadata::Changed => "changed between reads",
            Metadata::Unavailable => "unavailable",
        };
        println!("Read-only admission: local metadata {metadata}; plan ID check: {check}");
        for entry in &self.services {
            let issues = entry
                .write_blockers
                .iter()
                .map(Blocker::description)
                .collect::<Vec<_>>()
                .join("; ");
            println!("  {}: write blockers: {issues}", entry.service);
        }
    }
}
