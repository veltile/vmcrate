# ADR 0012: Versioned project configuration schema

Status: accepted; the loader and the declarative lifecycle have landed
(`src/project.rs`, `src/commands/project/lifecycle.rs`; schema fixtures and
negative tests in `docs/project-schema.md`). The rc admits a narrower subset
than the schema — `profile`, `ttl`, `disk_gb`, non-agent readiness, transfer/
tty and `routes` are refused at admission (ADR-0015).
Amendment (release candidate): the API group was renamed — the manifest is
`apiVersion: veltile.dev/v1alpha1` and every output document is
`veltile.dev/<kind>/v1`; `bewray.dev` is refused without an alias. The
`bewray.dev` spelling below is historical.

## Context

Compose today is the de-facto project format, but it mixes three concerns:
the desired machines (what to raise), the profile/policy (what is allowed),
and the observed local state (what happened). The orchestrator plan calls
for a declarative project file with versioned, strict schema, JSON Schema
hints, and a priority order that can never turn a local or CLI override
into a permission extension.

## Decision

Introduce a versioned project document (`apiVersion: bewray.dev/v1alpha1`,
`kind: Project`) as a strict, additive-evolution schema that names machines
with `mode`, `driver`, `profile`, digest-pinned `image`/`imageDigest`,
`resources`, per-machine `readiness` (`ssh` / `agent` / `process` /
`healthcheck`), per-machine `policy` (`network`, `transfer`, `exec`, `tty`)
and optional `ttl`. Unknown fields fail validation; additive minor versions
keep legacy readers working.

Profile and security-limit definitions live in a separate versioned object
referenced by a stable link, never inline in the project file. The
precedence order is fixed: immutable host denials → profile ceilings →
narrowing project rules → narrowing per-VM/launch overrides. No layer may
widen what a higher layer restricts; an explicit deny wins everywhere; an
unknown action, field, or unsupported enforcement blocks apply.

Admission happens before mutation: requested capabilities are checked
against what the selected backend can actually enforce, and a missing
enforcement refuses creation instead of warning afterwards. Diagnostics
carry a decision ID, the matched rule and the layer that bound it, without
secrets, bearer tokens, or data-bearing arguments in any output format.

## Consequences

- Compose remains compatible; the project schema is a new, separate
  surface, not a reinterpretation of Compose files.
- `project plan/apply` semantics (guarded preview, revision fingerprints,
  no-op re-apply) follow ADR 0004's boundary: a plan ID is a fingerprint,
  not an authorization token.
- The loader lands with schema fixtures and negative tests before any
  mutation path consumes it.
