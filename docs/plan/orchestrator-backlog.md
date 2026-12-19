# Orchestrator backlog (wave 2026-12-14)

Source plan: `bewray_ архитектурный план оркестратора VM и microVM.md`
(parent directory, dated 2026-12-14, cut at `vmcrate@cd83315`). Gate for
every task: the repo gate in `AGENTS.md` (fmt, clippy `-D warnings`, tests,
MSVC cross-check). Evidence labels are precise: shim tests are never live
proof.

## Done in this wave

- **Blocker 1 (readiness without IP)** — micro `start` waits on the typed
  guest status instead of an IP; `compose post_up` is policy-aware and skips
  IP/SSH steps for micro; unsupported secret/provision requirements are
  rejected at admission (`compose_admission` tests). Shim-tested; live
  e2e smoke remains a live gate.
- **Blocker 2 (ambiguous exit 129)** — legacy 129 is never read as stopped
  without an explicit v2 `absent` status; spawn/stop/delete refuse
  uncertain state (`state_checked_timeout`, shim tests pin the decision).
- **Blocker 3 (weak pin)** — `VMCRATE_MICRO_SHA256` verifies the resolved
  vmicro executable before every invocation, canonical path only
  (`tests/micro_integrity.rs`). Shim-tested. Helper/kernel/rootfs pins are
  a vmicro image-store item.
- **Blocker 4 (field/platform consistency, this repo)** — delegated spawn
  spec carries flat `owner_run_id` (runtime-validated), no nested
  `delegation`, no host-only fields on the wire; `delegate` resolves a
  local bundle (`--image`) or a digest through the vmicro image manifest —
  the lookup is implemented, but byte verification at use and bundle
  immutability are not finished (review §1, PR 03); contract documented in
  `docs/micro/contract.md`. Shim-tested.
- **Decision records** — ADR 0005–0011 record the plan's §9 decisions
  (control plane, runtime boundary, guest access, protection modes,
  observability, images/overlays, contract stability).
- **Surfaces landed earlier in this working tree** (see
  `docs/support-matrix.md` for exact labels): typed guest stats
  (`vmcrate stats`), HTTP policy validate/explain, guarded compose
  plan/apply preview (ADR 0004), TUI metrics pane with stable selection.
- **Wave 2 (2026-12-14, same session):**
  - **O1 done** — `vmcrate info <vm> --json`: versioned report with
    identity, spec, one observation snapshot (`state`, `source`, timestamp,
    bounded error) and the micro incarnation. Shim-tested.
  - **O2 done** — one inventory read model (`src/commands/inventory.rs`);
    `ps` and the TUI render the same collected rows.
  - **O4 done** — delegation concurrency quota counts only active leases
    (revoked/expired history is retained but never blocks admission), and
    the expiry reaper is wired into every delegation admission (lazy,
    warning-tolerant). Unit + shim tested.
  - **O3 done (host side)** — `exec --timeout <seconds>`: forwards the
    guest deadline to vmicro (`--timeout-ms`) and independently kills a
    child that outlives the host budget (grace 5 s), exit 124. Shim-tested.
    `exec cancel <id>` still needs the vmicro EXEC2/CANCEL wiring.
  - **Plan blocker 5 verified done upstream** — vmicro's exec path already
    treats a terminal as no stdin, bounds stdin reads with the request
    deadline, and caps the frame.
  - **vmicro image manifest (lookup done, hardening pending)** —
    `vmicro image add|resolve` records content-addressed bundles (canonical
    versioned, length-framed digest) in `$STATE_DIR/images/manifest.json`;
    `delegate` digest-only requests resolve through it and still fail closed
    on a miss. Status per review §1: **lookup implemented; byte verification
    at use and immutability are not finished** (whole-file hash, relative
    paths stored as passed, non-transactional manifest writes, split
    first/repeat output — PR 03). vmicro gate green (fmt/clippy/90 tests +
    both target checks).
  - **ADR-0012** records the v1alpha1 project schema design (precedence,
    admission-before-mutation, redacted diagnostics).

## Open work (vmcrate)

Delivery plan per `Ревью bewray и план исправлений.md` (2026-12-14, working
tree). Each PR adds or changes one scenario plus its test and docs; every
PR-sized unit must pass the repo gate before the next one starts.

| PR | Change and dependency | Check before merge | Status |
|---|---|---|---|
| 01 | Baseline: pin current CLI/JSON, negative examples, platform status, known Windows error; reproducible tests of found discrepancies land next to their fixes | stdout/stderr/code/external-call lists compared, not just codes | done (this wave) |
| 02 | Safe boundary: block unconfirmed constrained launches and group deletion until the full mechanism exists; move the `start` preflight before any resource mutation | no un-admitted scenario mutates the provider; plain local mode stays compatible | done: replays never launch (live-lease-without-instance refuses concretely, revoked/expired records are readable history), a partial instance marker without a journal record refuses instead of succeeding, compose `down` checks every target before the first deletion, tears down in reverse dependency order, and stops on a mid-loop failure without compensating deletions, the compose group snapshot is re-checked under the lock, `start` validates every mount before touching resources. Full gate green (658 tests + MSVC) |
| 03 | Images M → C (after 01): fix the manifest, golden vector, publication, byte verification at use, pinned-reference hand-off; update both contract copies | independent vectors, two concurrent writes, repeat, cwd change, modified bytes | done: vmicro publishes content-addressed store objects (`images/objects/<hex>`) through a bounded manifest lock + atomic rename, hashes bytes while streaming them into a private staging copy (bounded 64 KiB chunks), prints one digest for every success path, and resolve re-hashes the object and refuses legacy user-path records; vmcrate verifies the bundle bytes against the admitted digest (streamed, both request variants) and resolves before the lease is issued — a damaged, changed, or missing image creates no lease and consumes no quota. Tests pin real digests, concurrent imports, cwd independence, and tampered objects |
| 04 | Generation M/VZ (after 01): name reservation, owner record, overlay isolation, safe teardown, typed state | concurrent spawn + late teardown; Swift tests + one disposable VM before enabling | done (VZ + Rust, host-side): VZMicroKit claims the name with a create-exclusive reservation at the state root before any resource exists, records carry an opaque `generation`, `writeInstance` refuses to overwrite instead of delete-retrying, cleanup is generation-keyed (a late teardown never deletes a newer generation's record), `stop` distinguishes absent/unreadable/confirmed/unconfirmed (absent stays idempotent; an unreadable record preserves resources), signal delivery is no longer proof of death (ESRCH or a Linux zombie confirms), Rust `vmicro stop --generation` refuses a foreign binding before any effect, Firecracker workspace/jail/vsock names carry the generation, and `VMEngine` handles `.pausing/.resuming/.saving` explicitly (compiler warning gone). Swift 19/19, vmicro cargo tests 102+ |
| 05 | Leases C (after 03–04): mandatory capabilities, cross-process journal, replay/quota, reconciliation after interruption | full replay matrix, quota-1 competition, unclear stop, owner match up to VZ | done: the journal runs every mutation inside a bounded create-exclusive file lock with the file re-read under it (reads are split from writes and never create the file), the concurrency quota follows CONFIRMED stops — an expired lease whose stop failed still holds capacity until revocation (the reaper settles expired leases on every admission first), and the replay matrix is pinned by tests: two real processes racing quota 1 produce exactly one lease and one spawn, expired-unconfirmed keys refuse, owner-scoped stop isolation stays. Capability enforcement on the lease itself remains with the broker/agent-policy work (review §15 layering) |
| 06 | Compose: common DAG selection, bounded workers and outcomes (independent of 03); bindings + group action journal after 04; `apply` stays closed | failures do not start dependents; a foreign instance is never mutated; partial report possible | done (selection + isolation): one `admissible_selection` guards the plan AND `up` — a profile/--vm-excluded dependency refuses instead of silently breaking the graph; execution is graph-isolated (`created`/`ready`/`failed` sets): every per-service error — image resolution, backend mismatch, create, start, post-up — fails that service only; a service starts only when its own create succeeded and every dependency is Ready; blocked services sit at `Created` and are never started; links sync only among ready guests; post-up attaches only to ready services; the start phase runs through a bounded worker queue (4) instead of one thread per level item; a partial run reports `failed` and `blocked` separately with a non-zero exit. Tests: DAG isolation under `--keep-going` (failed branch named, dependent blocked and never started, independent branch up) and a profile-excluded dependency refusal. `apply` stays closed; provider-side bindings and the group action journal remain with PR 11 |
| 07 | Exec (after 01): one budget computation, errors, code preservation; separate cancel version after 04 | synthetic clocks, slow stages, lost ack, old-agent compatibility | done (host side): one monotonic `Deadline` at the command entry — the status probe (deadline-aware budget, capped by the backend query timeout), the pre-spawn stage, and the child wait all spend the SAME budget and none of them can extend it; the kill-and-reap window (5 s) is documented cleanup that never extends the guest's work right, and the old +5 s wait grace is gone; exhausted-before-start reports exit 124 with an explicit nothing-left-running note; signal exits still map through 128+n (code preservation). The cancel version (`exec cancel <id>`) stays blocked on the vmicro EXEC2/CANCEL host budget (O7, review §10 second half) |
| 08 | Observations (after 01): unified `VmObservation`, inventory errors, TUI queues, bounded output, freshness; generation link after 04 | all surfaces agree, backend refusal, delayed answer, VM swap | done (host side): one `api::observe_vm(cfg, state, name)` model with source labels and the degradation reason — the FULL effective per-VM config decides the backend, so a micro VM under a Tart-default process config keeps the verified path (a kind check used to refuse it); `inventory::collect` returns `Result` (a registry read failure is an error, never a silent empty list; an absent registry is empty by the documented rule), `ps` no longer gates on the process-default backend up front — rows carry their own failures; the TUI collects inventory OFF the key loop (one in-flight worker, a stale answer can never overwrite a fresh one) and shows a registry error as a visible notice; event tails and ':' command output are byte-capped (256 KiB, pipes keep draining so the child never wedges), command exit codes survive empty output, and headings carry the action name only. Generation links stay with PR 11. Tests: the cross-surface fixture (tart-default process + registered micro → `verified_runtime` in info + a micro row in ps) and a unit pin that an unreadable registry errors while an absent one is empty |
| 09 | Transfer and platforms (parallel): safe tar publication, Windows host bin, Firecracker UDS/jailer | destination survives an error; native and live proof separately per provider | done (transfer + Windows host bin): copy-in refuses stat-first at 6 MiB (a multi-gigabyte file never reaches memory), reads bounded by the declared size with change detection, and enforces per-batch caps — 1024 entries, 32 nesting levels, a one-frame byte budget with `checked_add`; export validates the WHOLE tar before the destination is touched, publishes through a same-directory temp file plus atomic rename, and keeps the previous file byte-identical on any failure; the tar writer is parametric over `Write`. Windows host bin: the review §6 compile block is FIXED — guest access is one shared path parametric over `DialerKind` (unix socket / Hyper-V named pipe, boxed stream), `stop` splits per platform (Hyper-V instances through the provider, records without a binding refuse before any effect), liveness probes are unix facets with honest `process_unknown` answers on windows, and `--bin vmicro` now passes the MSVC cross-check. Firecracker UDS/jailer protocol reconciliation stays open (review §9, needs the pinned-artifact protocol review) |
| 10 | Policy: read-only loader and vNext explanation first; wired to 03–06 only after capability checks | no layer widens rights; old v1 parses and decides the same | done (read-only loader): `apiVersion bewray.dev/v1alpha1` / `kind: Project` parses through a strict hand-rolled decoder (unknown fields refuse with field+location; serde_yaml deliberately NOT added — the repo's yaml-rust2 stays, no unmaintained deps); document validation names every finding as `field: code (layer)` with `PolicyLayer{Host,Profile,Project,Machine,Invocation}` — reserved/removed drivers are HOST facts, typos are PROJECT facts; the `narrow_scalar` property (a lower layer never widens a higher one) is implemented and unit-tested as the rule PR 11 must reuse; `vmcrate project validate [--json]` exits 0/1/2 (valid / violations / parse refusal) and never touches a provider, a secret, or state. Tests: golden fixture, unknown-field refusal naming the location, mixed violation set with host/project layer split, narrowing property, and the CLI integration test. Old v1 (agent/network policy) parses and decides exactly as before |
| 11 | Constrained apply (after 03–06, 08, 10 + exact-artifact pair check). VZ only, ADR-0004-coordinated actions only | zero operations on a wrong plan; re-apply of a correct result is a noop; interrupted execution never triggers deletion | todo |
| 12 | Cleanup: local renames travel with their PRs; provably unneeded adapters removed only after an agreed migration | old imports, CLI and JSON keep verified compatible paths or a declared new version | todo |

Pre-review open items, kept mapped: O5 (v1alpha1 project config loader) →
PR 10; O6 (plan/apply reconcile + recovery) → PR 06 + PR 11; O7
(`exec cancel`, blocked on the vmicro cancel path) → PR 07 second version.

## Firecracker reconciliation (PR 09 remainder, review §9 — upstream-verified)

Subagent research against upstream docs (docs/vsock.md, docs/jailer.md,
jailer sources) confirms THREE blockers plus one high-severity path bug —
all static, none need a KVM host to verify the fix:

| # | Upstream | vmicro today | Fix anchor |
|---|---|---|---|
| 1 | Jailer has no `--chroot`; only `--chroot-base-dir` (unknown flag = exit before exec) | `firecracker.rs:34` emits `--chroot`; test `:453` asserts it | `--chroot-base-dir <base>`; jail dir `<base>/<exec>/<id>`; real pid from the jail's pid file |
| 2 | Host-initiated vsock = text `CONNECT <port>\n` → `OK <port>\n`, then a RAW byte stream (the binary `{op,len}` format is device-internal) | `firecracker.rs:338–389` invented a binary REQUEST/RESPONSE + RW-packet framing; the "published protocol" comment at `:246–248` is a false premise | Rewrite `VsockStream` as a plain passthrough after the text handshake; delete the packet layer |
| 3 | A control channel needs one dialer AND one listener; guest-initiated connections surface at `<uds_path>_<port>` | vmagent dials CID 2:1024 AND the host also dials — nobody listens on `v.sock_1024` | Keep guest-initiated: host `UnixListener::bind("v.sock_1024")` → `serve_stream`; drop `VsockDialer` (used at `main.rs`) |
| 4 | API socket lives at `<jail>/root/run/firecracker.socket` | `firecracker.rs:152` waits on `chroot/firecracker/run/firecracker.socket` (extra component, missing `root`) | Fix the path or pass explicit `--api-sock` |

The existing mock test (`firecracker.rs:474–531`) proves only the invented
protocol — rewrite it to the documented handshake (still KVM-free). The
HTTP/1.1 PUT layer, endpoints, bodies, guest CIDs, and netns handling are
compatible as-is. A single KVM-host live pass remains the final gate for
items 2–3 and the 204 checks.

## Watch items

- One flaky test was observed once during PR 10's first gate run (1 of
  ~670, binary-level name not captured before the re-run); two consecutive
  full runs after it were 670/0 clean. Not reproduced; if it recurs, run
  `cargo test --locked 2>&1 | tee /tmp/tests.log` and root-cause from the
  failure block (check the Temp-root collision class first).

## Known Windows error (vmicro, review §6)

The vmicro host binary fails
`cargo check --offline --locked -p vmicro --bin vmicro --target
x86_64-pc-windows-msvc` with 11 compile errors: `UnixSocketDialer`
references, Unix-only exec/signal checks, and an incompatible I/O→error
conversion (`main.rs`). The vmcrate-side Windows cross-check does not see
this. Windows micro must not be offered as a working option until a
mandatory Windows check job passes and a live Hyper-V scenario runs.

## Live gates (need real hosts)

| Gate | Condition |
|---|---|
| Mac e2e smoke through vmcrate | clean state → micro start returns 0 after agent PING → ps running → bounded exec → stop → confirmed teardown (plan §2 first-PR acceptance) |
| Guest stats acceptance | guest CPU/RAM/FS vs an independent reference; offline/NIC-less absence; restart counter reset |
| Delegation profile | end-to-end live lease → spawn → owner stop; do not declare the profile ready before this |
| Windows/Linux hosts | Hyper-V (incl. Windows vmcrate→vmicro lifecycle) and KVM/Firecracker live runs per `docs/support-matrix.md` |

## vmicro side (that repository's backlog)

Windows check job (the local `--bin vmicro` MSVC cross-check is green
after PR 09; wire the same command into CI as mandatory); Windows
detachment story for spawn; EXEC2/CANCEL host budget for `exec cancel`
(review §10); name reservation and generation record in VZMicroKit
(review §4, PR 04). The image manifest lookup and the exec stdin/deadline
items are done; image hardening is PR 03.
