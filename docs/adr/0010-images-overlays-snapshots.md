# ADR 0010: Images, overlays, and snapshots

Status: accepted.

## Context

Live snapshots are not portable across providers, and partial-failure
rollback can destroy user data. Disposable microVMs and persistent full VMs
have different recovery needs.

## Decision

Do not promise portable live snapshots. The v1 model is a clean, immutable
image plus a managed writable overlay with an explicit lifetime;
snapshot/restore is a per-provider capability declared for a specific
provider/version pair and validated with a dedicated privacy/content test —
never a universal flag. Delegated images resolve to a local bundle before
any mutation; digest-only references fail closed until a vmicro image
manifest can map them to bytes. Lifecycle errors stop at the boundary of
irreversibility: no automatic rollback that deletes user disks, and client
upgrades/downgrades never roll guest disks back with them.
