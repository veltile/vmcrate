# ADR 0009: Observability — three distinct sources, versioned samples

Status: accepted; the typed guest sample is `src/metrics.rs`, surfaced by
`project stats` (in the rc the host section is reported `unsupported`).

## Context

Host/runtime numbers (process or VM resources, adapter errors), guest numbers
(agent heartbeat, CPU ticks, memory, filesystem), and orchestrator numbers
(apply/exec durations, transport failures, policy decisions) come from three
different observers. RSS of a helper is not guest RAM; Firecracker metrics
describe the VMM and its devices, not Linux processes. Control decisions must
never rest on guest self-report.

## Decision

Keep host/runtime, guest, and orchestrator metrics as distinct sources with
an explicit source label, schema version, timestamp, units, and sample status
(`fresh/stale/unavailable/unsupported` plus a reason). A missing sample is
never rendered as zero. Guest collection is diagnostic only: read-only,
request-scoped over the local control channel (or explicitly requested SSH
for Linux full VMs), without inbound guest network services, without process
arguments or environment, and never authoritative for host-side enforcement.
Export (OTLP/Prometheus) and long-term history are separate opt-in layers.
