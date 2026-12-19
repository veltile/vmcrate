# Support matrix — 0.1.0-rc.1

One matrix for the release candidate. Evidence labels are used precisely; nothing is
"supported" beyond what the evidence column states. The claimed tuples come from
`src/application/profile.rs`; everything else is refused with a typed `unsupported`
result (exit 3) before any provider is contacted.

## Claimed profiles

| Profile | Host | Driver (runtime) | Guest target | What works in this candidate | Evidence |
|---|---|---|---|---|---|
| `macos/arm64 full/tart` | macOS on Apple Silicon | `tart` (Tart 2.42.x) | `linux/arm64` only | `validate`, static `plan`, `apply` (clone from the local Tart cache, start, readiness), `status`, `exec` over the held channel, `stats`, `logs`, `tui`, `stop`, `destroy`; `policy.network: allow` rides Tart's shared NAT | **live-run 2026-12-19: PASS** — `vmcrate project` on a real VM (macOS 27.0, Apple M3 Max, Tart 2.42.0, bare metal), pair vmcrate `dbc9e7e` / vmicro `391b320`: `validate`, `plan`, `apply`, `status`, `exec` (fresh nonce marker and passed-through statuses), `stats`, `stop`, `stop --force`, `destroy`, receipts recorded — `logs` and `tui` were not exercised; plus the offline end-to-end test with a FAKE tart (`tests/project_tart.rs`) |
| `macos/arm64 micro/micro` | macOS on Apple Silicon | `micro` (pinned `vmicro`, Apple Virtualization) | `linux/arm64` only | same command set; no network device — `policy.network: allow` is refused; image is a local `vmlinux` + `rootfs.ext4` bundle pinned by `imageDigest` | **live-run 2026-12-19: lifecycle PASS, nonce marker not verified** — same host and pair, Apple Virtualization through an ad hoc signed helper built from vmicro `391b320`: `validate`, `plan`, `apply` (4 s), `status`, `exec` (guest output and exit statuses carried), `stats`, `stop`, `destroy` with receipts — `logs` and `tui` were not exercised; the nonce echo was SKIP because the only bundle tried, the agent-only demo image, has no program that can print an argument; plus offline tests with a FAKE vmicro |
| `linux/arm64 micro/micro` | arm64 Linux host | `micro` (pinned `vmicro`, Firecracker/KVM) | `linux/arm64` only | same command set as `macos/arm64 micro/micro` | cross-compiled only, never executed; live: NOT verified |

## Not verified in this candidate

Two of the three profiles have a recorded live run from 2026-12-19; the Evidence column
says exactly what passed. Still not verified:

- `linux/arm64 micro/micro` — no Linux host was available; cross-compiled only.
- The nonce marker of `macos/arm64 micro/micro` — no guest bundle with a shell was
  available (see the Evidence column). Until a nonce PASS exists, that profile does not
  carry a full PASS.

No profile may carry a "passed" label beyond what a recorded verdict supports
(see [e2e.md](e2e.md)).

Everything outside the three tuples above is refused with exit 3 before any effect
and is **not claimed by this candidate**:

- Windows hosts (any mode/driver) — not claimed.
- x86-64 hosts — not claimed.
- `vetu` (removed), Hyper-V (not a project driver), `avf`/`qemu` (reserved) — refused
  by name with a typed reason.
- macOS guests, x86-64 guests — the profiles run linux/arm64 guests only; an explicit
  `target` that disagrees is refused.
- Full VMs on Linux hosts — vetu was removed and no other full-VM driver is released.

## Evidence labels

- **offline-fake** — the behaviour is covered by tests that run the real binary against
  a fake provider binary (`tart`/`vmicro` stand-ins) with temporary state directories.
  This proves orchestration logic, exit codes and document shapes; it is never live
  proof of a VM.
- **live-run-2026-12-19** — a real provider ran a real VM through `vmcrate project` on
  the artefact pair vmcrate `dbc9e7e` / vmicro `391b320`, with the recorded receipts.
  Carried by `macos/arm64 full/tart` (full PASS) and, for the lifecycle only, by
  `macos/arm64 micro/micro`.
- **cross-compile-only** — the target was compiled for the host OS/architecture and
  never executed.
- **not claimed** — the tuple is refused by the profile factory; there is no code path
  to verify.

## Limits observed in the live run

- `project exec` on `full/tart` runs one `tart exec` child and passes its exit status and
  its stderr through as the guest's own. A failure of `tart exec` itself that shows only as
  an exit status is therefore indistinguishable from a guest status, and a guest process
  killed by a signal is reported as code `128 + signal` with `"signal": null` (observed:
  143 for SIGTERM). `vmicro` reserves 126..=130 for its own failures; Tart has no such
  contract.
- A micro machine's control socket is `<state>/p/<owner>/micro/<vm>/rpc.sock`, and an
  AF_UNIX path is capped at 104 bytes: a state directory longer than about 56 bytes is
  refused with `project socket path is too long; choose a shorter VMCRATE_STATE_DIR`
  before any effect.
- `stats` reports the host side as `unsupported` with no sample on both profiles; only
  the guest sample is recorded.

## What counts as PASS / SKIP / FAIL

A verification run (see the [E2E recipe](e2e.md)) records one of three verdicts per
machine:

- **PASS** — the exact own guest returned the expected marker over the held channel and
  a terminal receipt was proven within the deadline.
- **SKIP** — a precondition was absent BEFORE any effect and is not green (for example,
  the pinned image is not in the local Tart cache). A SKIP never follows an effect.
- **FAIL** — an effect may have happened and the outcome is unknown. This includes a
  timeout after an effect: the run is quarantined and not retried automatically.

A profile moves from "NOT verified" to a live-run label only through recorded PASS
verdicts on the same vmcrate/vmicro artefact pair; release history lives in Git and in
[docs/releases/](releases/0.1.0-rc.1.md).
