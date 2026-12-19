# ADR 0007: Guest access — SSH where it is a full-VM property, agent transport for micro

Status: accepted.

## Context

Full VMs (Tart/vetu/Hyper-V) have network identities and SSH as part of their
machine model. MicroVMs are NIC-less; their only control channel is the
vmagent over the local vsock/AF_HYPERV socket. A single mechanism cannot
serve both without weakening one side.

## Decision

One execution semantics, two transports with different capability levels:
SSH (separate trust store, explicit `ssh_opts`, non-root login by default)
for full VMs; the compact guest agent over the local control channel for
microVMs, with no mandatory network and no SSH. There is no automatic
fallback between transports and no automatic weakening of policy when a
transport is unavailable. Streaming, cancellation, and PTY are declared per
transport by negotiated capabilities; a missing capability degrades honestly
instead of being silently emulated.
