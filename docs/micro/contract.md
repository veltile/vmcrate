# vmcrate ↔ vmicro CLI / exit-code contract (pointer copy)

**Adopted 2026-12-12.** This is the short in-repo copy of the vmcrate↔vmicro
contract (task M1.1/M1.3 of `docs/plan/micro-runner-backlog.md`). The
**authoritative copy lives in the vmicro repository**
(`~/Dev/Infra/vmicro/docs/contract.md`) — when the two disagree, that file
wins and this one must be re-synced. Operation verbs remain fail-closed
placeholders in vmicro until implemented.

## Consuming pattern (ADR-0001 external-pinned-binary house pattern)

- vmcrate does **not** depend on vmicro as a Rust crate. It consumes a pinned
  external `vmicro` binary through a thin `src/backends/micro.rs` adapter
  that shells out per operation (`run_bounded` / `run_bounded_input`).
- `MICRO_BIN` (env: `VMCRATE_MICRO_BIN`, default `vmicro`) selects the binary.
  Set `VMCRATE_MICRO_SHA256` to a trusted SHA-256 (64 hexadecimal digits, with
  optional `sha256:` prefix) to verify the resolved executable before every
  invocation. An invalid or mismatched expectation or a missing runtime fails
  closed. With this environment variable unset, legacy local developer use
  remains unverified. Do not obtain the expected digest from the candidate
  binary itself. Store the binary under a path that is not writable by other
  actors; verification and execution are separate, and this does not verify
  helpers, dynamically loaded dependencies, or guest images.
- All session policy (run tokens, secret providers, wall-clock run budget,
  egress gating) stays host-side in vmcrate; vmicro never receives or proxies
  credentials.

## The six verbs

Command shape: `vmicro <verb> [args]`. Human-readable diagnostics go to
stderr; machine-readable results go to stdout. `-h/--help` and `-V/--version`
exist on the top level and per verb.

| Verb | Effect | Stdout (draft) |
|---|---|---|
| `spawn` | Boot a microVM from a JSON spec on stdin (image, resources, vsock socket and optional overlay) | VM id + control socket path (one line) |
| `exec` | Run one command in the guest over the serial control channel (protocol v1 EXEC; v2 adds a per-exec deadline) | guest stdout as raw bytes; guest stderr goes to vmicro's stderr |
| `copy-in` | Copy files/dirs host → guest in chunks of at most 6 MiB per frame; guest reassembles | copied paths (one per line) |
| `export-diff` | Stream the guest filesystem diff as chunks of at most 6 MiB per frame | archive as raw bytes |
| `stop` | Stop the VM and release its state dir (idempotent: stop on a stopped VM succeeds) | nothing |
| `status` | Report VM state (`booting`/`running`/`stopped`/`failed`) + socket path | one-line state + socket path |

`status` on an unknown instance fails; the other verbs are idempotent where
the semantics allow it. Instance addressing for `spawn` comes from the JSON
spec on stdin; `spawn` takes no command-line arguments. The other verbs use
`--name <vm>`. vmcrate sets `VMICRO_STATE_DIR` to `$STATE_DIR/micro`, so
vmicro's registry record is `$VMICRO_STATE_DIR/<name>/instance.json`.

### vmcrate `exec` and `cp` routing

For a Micro instance, `vmcrate exec <vm> -- <argv...>` invokes the configured
vmicro binary as `vmicro exec --name <vm> -- <argv...>`, with
`VMICRO_STATE_DIR` set to `$STATE_DIR/micro`. The VM must be running. Stdin,
stdout, and stderr are inherited by vmicro, and vmcrate returns its exit code
unchanged. The current exec CLI has no timeout option, so vmcrate does not add
`--timeout-ms`.

Micro `vmcrate cp` supports host-to-guest copy only. It invokes
`vmicro copy-in --name <vm> --src <host-path> --dst /workspace`; vmicro places
the input at `/workspace/<basename>`. The guest-side cp spec must be exactly
`/workspace` or a bare filename (which means `/workspace/<filename>`).
Other guest paths and guest-to-host copies fail closed with guidance to use
`vmicro export-diff`. Other backends keep their existing SSH/IP-based exec
and scp behavior. Secrets remain unavailable over this route.

## Exit codes

For `exec`, vmicro returns the guest command's exit code when it is in
`0..=125`. Codes `126..=130` are reserved for transport/tool errors:

| Code | Meaning |
|---|---|
| `126` | Frame/protocol violation |
| `127` | Dial/connect failure |
| `128` | Deadline timeout |
| `129` | Unknown instance |
| `130` | Cancelled |

Other verbs use `0` for success and fail-closed nonzero errors. Until
implemented, verbs exit `2`; clap usage errors also exit `2`. The adapter
maps every reserved code to a named error string (never a bare exit status).

## Data and versioning decisions

- Spawn specs are **JSON on stdin, never argv**, so secrets and parameters do
  not appear in process listings.
- `spawn` accepts these fields: required `name`; either optional `image` (a
  directory) or the `kernel` plus `rootfs` pair; optional `initrd` and
  `overlay`; required positive `cpu` and `memory_mb`; required
  `vsock_socket`; and optional `vsock_port_id` (default `1024`). `overlay`
  defaults to absent. An image
  directory contains `vmlinux` and `rootfs.ext4`. vmcrate supplies `image`,
  `overlay`, and `vsock_port_id: 1024`; it does not send `kernel` or `rootfs`.
- When an image is pinned, vmcrate sends `image_digest` with the `sha256:`
  prefix and 64 lowercase hexadecimal digits. vmicro validates this format and
  verifies the bundle bytes against the digest before any provider side effect.
  This is the pinned image identity contract; an absent field preserves
  unpinned image behavior.
- Delegated spawns additionally send the flat optional `owner_run_id`
  (a runtime-safe instance name). vmicro binds it into its per-VM runtime
  record. The delegated command is host-side audit metadata and never part of
  the spawn spec: vmicro has no command field, and vmcrate refuses to send
  fields the runtime would silently drop.
- Every spawn attempt carries a fresh 32-character lowercase hexadecimal
  `attempt_id`. vmcrate stores it with the project run and replaces it on
  every create or resume attempt; generation remains stable for the project
  run. Resume spawns also carry the expected `disk_id` read from `disk.json`.
  A resume without a proven disk identity fails closed. An interrupted
  project's absent runtime must be reconciled by an exact bound stop before
  the orchestrator issues a new attempt. A generation-only receipt cannot
  acknowledge a project attempt.
- Image resolution for `vmcrate delegate`: the allowlisted `--digest` is the
  authorization identity; the bytes at hand are the proof. vmcrate computes
  the canonical bundle digest itself (streamed, the published recipe) and
  refuses to clone bytes that do not hash to the admitted digest — for a
  local `--image` bundle and for the store object the vmicro manifest
  resolves (`vmicro image add` publishes content-addressed store objects;
  `vmicro image resolve` re-hashes the object before answering).
  Resolution happens before the lease is issued: an unusable, unknown, or
  tampered image creates no lease record and consumes no quota.
- Machine-readable payloads are raw bytes with explicit length framing;
  vmicro does not require UTF-8.
- `copy-in` and `export-diff` use chunked streams, with each frame at most
  6 MiB; the guest reassembles chunks.
- Generations, attempts, and name reservations: an instance record may carry an
  opaque `generation` (up to 64 hex digits). `vmicro stop --generation <hex>`
  refuses — before any signal — when the record holds a different
  generation. A stop supplies `--attempt <hex>` and, for an owned project,
  `--owner <id>`; a missing runtime marker permits acknowledgement only from
  a matching stop receipt. Receipts use schema 1 and contain `name`, optional
  `owner_run_id` and `disk_id`, `attempt_id`, optional `generation`,
  `stopped_unix`, and `flush` (`confirmed`, `skipped`, `failed`, or `none`).
  `--flush-guest` refuses to acknowledge a receipt unless `flush` is
  `confirmed`. An unconfirmed teardown keeps the record for
  reconciliation. Spawn names are claimed by a create-exclusive reservation
  at `$STATE_DIR/reservations/<name>.json` before any resource is created,
  so two concurrent clients cannot both win a name; the VZ helper publishes
  its reservation flow. vmcrate stores the generation per instance when the
  binding work (PR 05/06) starts using it. vmcrate stops always pass the
  generation returned by status and refuse to stop when a record exists but
  its generation is missing or unreadable; metadata and pid evidence remain
  available for reconciliation.
- Standalone checked stop requires the status record supplying the generation
  to still say `running` or `stopped`. An uncertain, degraded, or malformed
  follow-up does not dispatch a stop. Status exit `129` is idempotent only
  with the explicit matching schema-v2 `absent` record (null PID and image);
  it causes no stop call. A bare `129` from the stop verb, including after
  an earlier `stopped` sample, is not evidence of release. The adapter
  reports failure and retains local VM state for reconciliation.
- Proof checks share four verdicts with vmicro: `Valid` means the evidence
  matches the requested identity, `Missing` means it is absent, `Invalid(reason)`
  means present evidence contradicts the request, and `Unknown(reason)` means
  evidence could not be read or interpreted. Only `Valid` authorizes a mutation;
  every other verdict fails closed and retains its reason for reconciliation.
- Project purge supplies `--generation`, `--attempt`, `--owner`, and the
  recorded `--disk-id`; vmicro rechecks the binding and disk identity while
  holding its lock before deleting provider state. Missing runtime markers
  never grant mutation authority. Project admission also requires helper
  capability fields `process_identity`, `disk_id`, and `intent`.
- Transport parametricity: vmicro's guest access is one shared code path
  over the platform dialer (`DialerKind`) — unix sockets on unix hosts,
  the Hyper-V named pipe on windows; windows `stop` tears down Hyper-V
  instances through the provider and refuses records without a binding
  before any effect. The Windows host binary now passes the
  `--bin vmicro` MSVC cross-check (the review §6 compile block is fixed);
  native windows tests and a live Hyper-V scenario remain separate gates.
- `vmicro --version` prints `vmicro <semver> sha256-<hex>`, where the digest
  is claimed by the running binary and is informational only. The independent
  expected SHA-256 is checked against file bytes before running this command.

## Socket layout (draft)

One control socket per VM, created by `spawn`:

    $MICRO_STATE/micro/<vm-id>/rpc.sock

The socket speaks the vmcrate serial control protocol v1 (see
`docs/protocol.md`); one request per connection; the host bounds every
exchange. The vmcrate adapter passes its own per-VM path
(`$STATE_DIR/micro/<vm>/rpc.sock`) as `vsock_socket` inside the spawn spec so
the socket lands inside the registry dir vmcrate already manages. The
optional overlay path is `$STATE_DIR/micro/<vm>/overlay.img`; the default
vsock port id is `1024`.

## Non-goals

- No daemon/supervisor in v1: one `vmicro` invocation per operation;
  `spawn` + `stop` bracket the VM lifetime. A long-lived daemon is a possible
  v2 change and would be a contract break requiring a new review.
- No credential plumbing, no guest networking guarantees (the v1 microVM
  path is NIC-less; the serial channel is the only guest path).

## Delegation admission

New leases require `vmicro capabilities` with schema version 1 and
`delegated_spawn: true`. A configured VZ helper must advertise support for
owner and generation binding. Update the paired binaries together. The
lease uses a pinned image digest and its own run generation; status must
confirm owner, generation, and guest readiness before the lease reports
success. An uncertain or legacy unbound lease stays in the journal for
reconciliation; a same-name instance or a local registry file is not proof.

### Pending spawn observations

A runner may add an observed `pending_spawn` v1 object to status v2
`process_unknown`. Only the startup waiter can use it, after comparing the
name, owner, generation and attempt with the persisted `Starting` operation
(and disk ID for resume). All probes and sleeps fit the same readiness
deadline. This observation is neither absence nor readiness and does not
authorize a new spawn, exec, or cleanup.
