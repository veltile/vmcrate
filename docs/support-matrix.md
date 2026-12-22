# Support matrix

One matrix for the release. Evidence labels are used precisely; nothing is
"supported" beyond what the evidence column states. The implemented tuples come from
`src/application/profile.rs`; everything else is refused with a typed `unsupported`
result (exit 3) before any provider is contacted. UTM has a separate
stopped-import preview; it is not one of the supported Apply profiles.

## Published ARM64 prerelease: 0.2.0-rc.1

For the [release under test](https://github.com/veltile/vmcrate/releases/tag/v0.2.0-rc.1), the exact vmcrate/vmicro commits are
`110d215be16e05712b6f0a586a980e7b5d22010e` and
`0d63f6d5ecd89c422523bdcb0f8375d5bebd6629`. The acceptance report covers
one Apple VZ microVM lifecycle, one Tart 2.42.0 lifecycle (bound private registry,
no resume or destroy), and two Firecracker ARM64 cycles in a privileged nested-KVM
guest (retained disk, guest commands and statistics, checked stops).
It does not certify native Linux, x86-64 KVM, Hyper-V, a full live TUI flow,
UTM lifecycle, a production guest image or guest-to-guest proxy routes.


For source builds, the [engine pin](../release/vmicro.sha) may be newer than
the published pair. The acceptance report above applies only to the listed
commits and images, not to a later engine or a rebuilt guest image.

## Managed Firecracker history v2 in the pinned source

The pinned engine records the disk, owner and provider resources for each
managed launch in its [version 2 history format](https://github.com/veltile/vmicro/blob/8e1a61679be91c2f51dbc7c7b884cc9b7f0dcaf5/docs/contract.md).
Checked Stop requires evidence that the whole recorded process has exited,
not just its main thread. Destroy checks the retained resources for every
attempt before removing them; ambiguous or older records are refused, not
adopted.

The published ARM64 archives above are unchanged. No live result for this
source pair is recorded here. Before promoting it, run two managed Linux
ARM64 boots with the same disk, observe each provider exit independently,
verify persisted guest data after Resume, and confirm Destroy retires only
the recorded resources. A passing build or a previous engine's run does
not satisfy this check.

## Implemented profiles and earlier evidence

CLI and TUI share project operations. In the dashboard, `e` accepts a JSON argument
array and requires explicit confirmation against the selected verified run; `l`
opens the shared bounded, read-only Logs. Historical live evidence below applies
only to the stated revision pairs, not to newly introduced dashboard flows.

| Profile | Host | Driver (runtime) | Guest target | What works in this release | Evidence |
|---|---|---|---|---|---|
| `macos/arm64 full/tart` | macOS on Apple Silicon | `tart` (Tart 2.42.x) | `linux/arm64` only | `validate`, static `plan`, `apply` (fresh clone from the local Tart cache, start, readiness; verified running identity can be reported unchanged), `status`, `exec` on the verified running instance, `stats`, `logs`, `tui`, ordinary `stop`; stopped-VM resume and Destroy are refused in both CLI and TUI; `policy.network: allow` rides Tart's shared NAT | **live-run 2026-12-19: PASS** — `vmcrate project` on a real VM (macOS 27.0, Apple M3 Max, Tart 2.42.0, bare metal), pair vmcrate `dbc9e7e` / vmicro `391b320`: `validate`, `plan`, `apply`, `status`, `exec` (fresh nonce marker and passed-through statuses), `stats`, `stop`, `stop --force`, `destroy` (historical CLI behavior, unavailable now), receipts recorded — `logs` and `tui` were not exercised; plus the offline end-to-end test with a FAKE tart (`tests/project_tart.rs`) |
| `macos/arm64 micro/micro` | macOS on Apple Silicon | `micro` (pinned `vmicro`, Apple Virtualization) | `linux/arm64` only | full CLI/TUI lifecycle including stopped-VM resume and confirmed Destroy; no network device — `policy.network: allow` is refused; image is a local `vmlinux` + `rootfs.ext4` bundle pinned by `imageDigest` | **live-run 2026-12-19: PASS (lifecycle)** and **live-run 2026-12-20: PASS (full recipe, nonce marker included)** — same host and pair (vmcrate `dbc9e7e` / vmicro `391b320`), Apple Virtualization through an ad hoc signed helper built from vmicro `391b320`: on 2026-12-19, `validate`, `plan`, `apply` (4 s), `status`, `exec` (guest output and exit statuses carried), `stats`, `stop`, `destroy` with receipts — `logs` and `tui` were not exercised; on 2026-12-20 the whole [e2e recipe](e2e.md) passed in one attempt with a disposable end-to-end bundle (the official kernel and rootfs plus one static `/busybox`, digest `sha256:da7182b9…`): `validate`, static `plan`, `apply` (2 s), `status`, nonce `exec` with stdout byte-exact `e2e-<nonce>` (exit 0), statuses passed through (`exit 42` → 42), `stats`, `stop` (`flush: confirmed`), `destroy` preview and `destroy --confirm` with receipts; plus offline tests with a FAKE vmicro |
| `linux/arm64 micro/micro` | arm64 Linux host | `micro` (pinned `vmicro`, Firecracker/KVM) | `linux/arm64` only | same command set as `macos/arm64 micro/micro` | **Nested lab PASS (2026-12-20)** — vmcrate `8a1e111` / vmicro `5af85b6`, Linux ARM64 in UTM on macOS, nested KVM, run as root with Firecracker/jailer v1.19.0. Two consecutive product cycles preserved guest data across stop/reapply; the Linux run recorded 26 E2E checks. A separate live TUI check exercised the read-only project view on the same revision pair. This does not verify a production bare-metal host, a rootless profile, or Linux x86-64. Older history without completion still blocks recreation (`retained_history`). |

## Later, artifact-specific acceptance

These are separate results on already built artifacts. They supersede earlier
HOLD or partial results only for the exact artifacts, host and cases stated
here. They do not establish live readiness of any later refactor or release
branch.

| Provider and exact scope | Confirmed | Remaining |
|---|---|---|
| Apple VZ on macOS ARM64, host-only pair `f60f1f7 / a99e7ef`, archive SHA-256 `cd095cf05ee49d786edeba03d7f92266c7b27969491d379861cc756ca92b5e53` | With a separately supplied pinned guest image: CLI/TUI Apply, literal guest Exec, guest metrics, logs, persistence after Resume, two checked stops and exact disposable Destroy. | This is not installation from a public distribution channel and not a result on later sources. |
| Firecracker on Linux ARM64, host-only pair `f60f1f7 / a99e7ef`, archive SHA-256 `010ac41a28534a60803f8766c77e7c913a0b89f1d3273a174270bbf86c017b8b` | Nested KVM with root controller and jailed Firecracker inside a direct Apple VZ Linux guest. Two product cycles with persistence, CLI Exec/Stats, live TUI metrics and two checked stops. On 2026-12-21 the corrected isolated direct-VZ fixture also verified Destroy of the exact disposable workspace, absent project record and provider slot, retirement receipt and ordinary outer shutdown. Serial SHA-256 `56272c873c105e1f1f2a634d4eaa0269a93d54f67568503f0a020050998c0740`. An older separate `5720ce1 / a99e7ef` pair also passed its scoped CLI lifecycle inside UTM. | This new acceptance is direct Apple VZ, not the UTM provider, and does not verify native Linux, rootless, x86-64 or later host binaries. |
| UTM on macOS ARM64, exact stopped-import debug revision `04baeed9` | Live UTM 5.0.9 stopped import and independent exact UUID/path/state readback on that build. | No supported Apply/Start, guest Exec/Stats, checked Stop or Destroy. Provider status is not guest readiness. See [UTM stopped import](utm-project.md). |
| Tart on macOS ARM64 | Historical live evidence covers fresh Apply, guest Exec/Stats and ordinary Stop. The final RC has a separate scoped live check above. | Stopped resume and by-name Destroy remain refused; historical deletion is not evidence for this path. |

A host-only archive does not include a guest image or Linux driver dependency.
A releasable package also needs an externally usable pinned guest acquisition
path, final distribution materials, and acceptance on its exact final bytes.

## Not verified in this release

The Evidence column distinguishes live runs on bare metal from runs in a nested
lab. Still not verified:

- `linux/arm64 micro/micro` — no completed live run on a production host; on Linux
  the product path has been exercised only in a disposable nested-KVM laboratory
  (see the Evidence column). A native Linux preflight receipt records
  prerequisites only; it does not attest to a live VM or lifecycle pass.

No profile may carry a "passed" label beyond what a recorded verdict supports
(see [e2e.md](e2e.md)).

For ordinary project Apply, choices outside the three tuples above are refused
with exit 3 before any effect and are **not claimed by this release**. The separate
UTM stopped-import preview does not change that gate:

- Windows hosts (any mode/driver) — not claimed. Windows CI covers fail-closed host
  behavior only, not a live Hyper-V run.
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
  Historical Tart CLI lifecycle PASS on that pair (including then-available deletion),
  and lifecycle evidence for
  `macos/arm64 micro/micro`.
- **live-run-2026-12-20** — the same artefact pair on the same host, the full
  [e2e recipe](e2e.md) of 2026-12-20 with the disposable `/busybox` guest bundle and
  the recorded receipts. Carried by `macos/arm64 micro/micro`.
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
  AF_UNIX path is capped at 104 bytes: the rule is
  `len(VMCRATE_STATE_DIR) ≤ 59 − len(longest micro machine name)` — about 56 bytes for
  a machine named `dev`; a longer path is refused with
  `project socket path is too long; choose a shorter VMCRATE_STATE_DIR` before any
  effect.
- On `micro` machines a guest status above 125 is reported as `125` with
  `"signal": null`, and so is a guest process killed by a signal (observed live on
  2026-12-20).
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
[docs/releases/](releases/0.1.1.md).
