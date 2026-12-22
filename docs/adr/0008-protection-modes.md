# ADR 0008: Protection modes for v1

Status: accepted.
Note (release candidate): the rc claims platform profiles (`macos/arm64
full/tart`, `macos/arm64 micro/micro`, `linux/arm64 micro/micro`) instead of
the named trust postures; the posture lives on as the manifest policy —
deny by default, and the project refuses what its profile cannot enforce
(ADR-0015).

## Context

vmcrate runs on a trusted host for a local owner, but also hosts explicitly
constrained workloads (delegated microVMs, agent-isolated sessions). Claims
must not exceed what a backend actually enforces.

## Decision

v1 supports exactly two trust postures: the local owner on a trusted host,
and explicitly constrained workloads under a profile (`dev-vm`,
`agent-isolated`, `ci-ephemeral`). Disks, secrets, and network policy follow
the stricter posture for constrained workloads: no implicit host mounts, no
guest-side secrets, no egress without a host-enforced grant. Unsupported
multi-tenancy, shared privileged services, and internet-facing control are
out of scope until an independent review and a documented trust model exist.
A profile may only promise protections its backend has evidenced; declared
guest-side restrictions are advisory until a host enforcement point carries
them.
