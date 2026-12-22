# ADR 0006: microVM runtime boundary is the pinned external vmicro binary

Status: accepted; operational details live in `docs/micro/contract.md`.

## Context

The micro runner is a separate repository (`vmicro`) with its own release
cycle. vmcrate must consume it without a Rust workspace dependency, without
embedding a VMM, and without a process that needs the privileges of every
hypervisor at once. `--version` self-reports are not proof of authenticity.

## Decision

The boundary is a versioned CLI/JSON/NDJSON contract to a pinned external
`vmicro` binary: one invocation per operation, spec on stdin, typed exit
codes, and an independently verified digest (`VMCRATE_MICRO_SHA256` checked
against file bytes before every invocation). Direct APIs, FFI, or an
embedded VMM are out of scope for v1. If subprocess overhead ever becomes
measurable, discuss a persistent local IPC with the same API — never change
the protocol and the business logic in the same step. Cross-repository CI
must test the released pair of versions, not two separately green builds.
