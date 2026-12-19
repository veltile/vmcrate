# Support matrix — 0.1.0-rc.1

One matrix for the release candidate. Evidence labels are used precisely; nothing is
"supported" beyond what the evidence column states. The claimed tuples come from
`src/application/profile.rs`; everything else is refused with a typed `unsupported`
result (exit 3) before any provider is contacted.

## Claimed profiles

| Profile | Host | Driver (runtime) | Guest target | What works in this candidate | Evidence |
|---|---|---|---|---|---|
| `macos/arm64 full/tart` | macOS on Apple Silicon | `tart` (Tart 2.42.x) | `linux/arm64` only | `validate`, static `plan`, `apply` (clone from the local Tart cache, start, readiness), `status`, `exec` over the held channel, `stats`, `logs`, `tui`, `stop`, `destroy`; `policy.network: allow` rides Tart's shared NAT | offline end-to-end test with a FAKE tart (`tests/project_tart.rs`); live run through `vmcrate project` on a real VM: NOT verified in this candidate |
| `macos/arm64 micro/micro` | macOS on Apple Silicon | `micro` (pinned `vmicro`, Apple Virtualization) | `linux/arm64` only | same command set; no network device — `policy.network: allow` is refused; image is a local `vmlinux` + `rootfs.ext4` bundle pinned by `imageDigest` | offline tests with a FAKE vmicro only; live: NOT verified |
| `linux/arm64 micro/micro` | arm64 Linux host | `micro` (pinned `vmicro`, Firecracker/KVM) | `linux/arm64` only | same command set as `macos/arm64 micro/micro` | cross-compiled only, never executed; live: NOT verified |

## Not verified in this candidate

None of the three profiles has a live run yet — the Evidence column above says so
verbatim, and no profile may carry a "passed" label until a recorded PASS exists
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
- **live-run-date** — a real provider ran a real VM through `vmcrate project` on the
  same artefact pair, with the recorded receipt. No profile of this candidate carries
  this label yet.
- **cross-compile-only** — the target was compiled for the host OS/architecture and
  never executed.
- **not claimed** — the tuple is refused by the profile factory; there is no code path
  to verify.

## What counts as PASS / SKIP / FAIL

A verification run (see the [E2E recipe](e2e.md)) records one of three verdicts per
machine:

- **PASS** — the exact own guest returned the expected marker over the held channel and
  a terminal receipt was proven within the deadline.
- **SKIP** — a precondition was absent BEFORE any effect and is not green (for example,
  the pinned image is not in the local Tart cache). A SKIP never follows an effect.
- **FAIL** — an effect may have happened and the outcome is unknown. This includes a
  timeout after an effect: the run is quarantined and not retried automatically.

A profile moves from "NOT verified" to a live-run-date only through recorded PASS
verdicts on the same vmcrate/vmicro artefact pair; release history lives in Git and in
[docs/releases/](releases/0.1.0-rc.1.md).
