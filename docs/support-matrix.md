# Support matrix

The project profile factory defines which host/guest tuples may be attempted.
A recognized tuple, a successful build, and an actually verified lifecycle are
three different assertions. Exact source, linked executables, guest image and
provider prerequisites must match the recorded scope. This integrated source
has not yet completed its own native release acceptance; previous results are
retained as historical evidence, not a substitute for that gate.

## Current candidate scope

| Profile | Implemented boundary | Qualification status |
|---|---|---|
| `macos/arm64 micro/micro` | Apple Virtualization; authenticated guest readiness, Exec/Stats, checked guest quiescence and same-helper terminal evidence; modern Resume only, held typed Purge. No NIC. | Prior exact pair `f882b158` / `f469dee7`: native application 448 tests, engine 499, helper 65; real two-attempt CLI/TUI lifecycle including persistence, typed Purge/replay, exact binary Exec exit 37, metrics and guest console nonce passed. Stricter Resume successor `cd77fff5` passed native fixture tests but is not the earlier live pair. Integrated artifact: native acceptance pending. Separate boot/agent log qualification pending for this scope. |
| `linux/arm64 micro/micro` | Firecracker/KVM 1.19.0 with held lifecycle storage, pinned executable identity, dynamic host admission, immutable attempts, guest shutdown and verified child exit; read-only root and separate writable `/workspace`, all-attempt typed Purge. No NIC. | Prior exact pair `093bc3fe` / `a4d91d8f`: real nested ARM64 KVM lifecycle passed, including two distinct attempts, retained workspace, root EROFS, guest byte-exact Exec/Stats/bounded live agent journal, CLI/TUI Stop, terminal v3 and all-attempt retirement/CID release; outer guest stopped normally. This is a nested laboratory result, not bare-metal or non-root qualification. Integrated artifact: pending. |
| `macos/arm64 full/utm` | One reviewed diskless registered Linux ARM64 import; `prepare --confirm`, offline Plan, provider-only Start/Stop and exact owned deletion. Provider-started is not authenticated guest-ready. Exec, Stats and guest Logs unsupported. | Prior current-custody pair `5626c829` completed real import, TUI Start, explicit guest feature refusals, checked CLI Stop and restart of same UUID. TUI Stop preview refused before confirmation; the stand was subsequently stopped by normal CLI. This is partial evidence, not full PASS. Revised TUI preview and integrated artifact require new live acceptance. |
| `macos/arm64 full/tart` | Older ordinary-provider implementation remains recognized; stopped Resume/Destroy unsupported. No qualified typed terminal+disk retirement contract. | Not qualified for this candidate. Earlier lifecycle legs remain historical only; do not start persistent projects relying on a complete lifecycle. |
| Windows, x86-64 hosts, other targets | Not claimed by the public project profile. Windows Hyper-V and held NTFS primitives remain gated. | Cross-compile/fixtures only where measured; no current native Hyper-V or bare-metal x86-64 KVM proof. |

Linux growth requires an externally pinned `vmicro` executable
(`VMCRATE_MICRO_SHA256`) and reviewed Firecracker, jailer and mkfs pins,
KVM API 12, PIDFS/peer-pidfd support, and qualified private ext-family state.
The engine reports availability dynamically and revalidates before growth;
existing exact scoped operations remain possible without growth tools.
A positive `native-preflight` receipt is not proof of a live VM. An unavailable
or unknown precondition never authorizes an alternative runtime or force-delete.

UTM uses a trusted-local-owner boundary, not protection against concurrent hostile
same-owner/provider modification. Its fixed UUID and held package/config/media
proof are checked before each effect. A failed provider query is not absence;
retirement requires an affirmative independent exact-UUID registry query and held
package absence, with a durable dispatch record. Uncertain effects are retained
without retry or import adoption.

Account compute reservation is an opt-in limited cooperating-account boundary,
not host-wide physical resource scheduling. No capacity credit is inferred from
unverified completion. Guest-to-guest route admission and transport primitives
remain unqualified for live production routing. No profile may claim general
balancing, public guest connectivity, direct LAN access or unsupported host
telemetry. Updated production image construction has not been independently
rebuilt through its privileged release workflow. See the [native-release
preflight](native-release-preflight.md) and [release provenance](native-release-provenance.md).

## Evidence and release verdicts

- **PASS:** exact own guest and provider identities, required current scenario
  evidence, terminal receipt and owned retirement are all independently verified
  on the exact linked pair. A diskless provider-only profile has its own narrower
  scenario; it is never marked guest-ready.
- **SKIP:** a required precondition was unavailable before any provider effect.
  This is not green.
- **FAIL / HOLD:** an asserted scenario failed or a possibly-dispatched effect
  cannot be proven. Preserve state and evidence; no automatic new attempt or
  destructive fallback.
- **Compile-only / offline fixture:** proves its compilation or isolated contract,
  not a live provider. A nested-host PASS does not establish bare-metal support.

Release qualification belongs to the exact integrated artefact pair, including
its signed helper, image, host matrix and checksums. A validation-only package is
not a publishable release. See [E2E](e2e.md) and release history.

## Historical evidence through 0.1.4

The following is retained for traceability. All language about "this release",
profile capabilities, or then-current restrictions in the historical rows refers
to those old revision pairs. These records are not current support instructions.

| Profile | Host | Driver (runtime) | Guest target | Historical implemented scope | Evidence |
|---|---|---|---|---|---|
| `macos/arm64 full/tart` | macOS on Apple Silicon | `tart` (Tart 2.42.x) | `linux/arm64` only | `validate`, static `plan`, `apply` (fresh clone from the local Tart cache, start, readiness; verified running identity can be reported unchanged), `status`, `exec` over the held channel, `stats`, `logs`, `tui`, ordinary `stop`; stopped-VM resume and Destroy are refused in both CLI and TUI; `policy.network: allow` rides Tart's shared NAT | **live-run 2026-12-19: PASS** — `vmcrate project` on a real VM (macOS 27.0, Apple M3 Max, Tart 2.42.0, bare metal), pair vmcrate `dbc9e7e` / vmicro `391b320`: `validate`, `plan`, `apply`, `status`, `exec` (fresh nonce marker and passed-through statuses), `stats`, `stop`, `stop --force`, `destroy` (historical CLI behavior, unavailable now), receipts recorded — `logs` and `tui` were not exercised; plus the offline end-to-end test with a FAKE tart (`tests/project_tart.rs`). **Live verification 2026-12-24: PASS on the 0.1.3 pair (full/tart, ×2 projects)** — the released bundle bytes (vmcrate `36a887e` / vmicro `e4bf9a9`), macOS 27.0 arm64 bare metal, Tart 2.42.0: `apply` (124 s) on two isolated projects, guest-channel `exec` with a fresh nonce returned byte-exact and exit statuses passed through (`exit 42` → 42), witness store/readback in the guest, `stats`, graceful `stop` with the holder identity retraction verified live; the designed refusals pinned live on the released bytes — resume of the parked VM refused (`apply cannot verify the identity of the parked Tart VM; no resume is attempted`, exit 3) and `destroy` refused in preview and `--confirm` (exit 3); caveat: the provider `logs` tail is empty on Tart 2.42.0 (exit 0; the `[boot]`/`[agent]` sections are micro-profile-only by design); `tui` was not exercised — archived run `r16-lab-tart/` (label `multi-os-campaign-2026-12-24`) |
| `macos/arm64 micro/micro` | macOS on Apple Silicon | `micro` (pinned `vmicro`, Apple Virtualization) | `linux/arm64` only | full CLI/TUI lifecycle including stopped-VM resume and confirmed Destroy; no network device — `policy.network: allow` is refused; image is a local `vmlinux` + `rootfs.ext4` bundle pinned by `imageDigest` | **live-run 2026-12-19: PASS (lifecycle)** and **live-run 2026-12-20: PASS (full recipe, nonce marker included)** — same host and pair (vmcrate `dbc9e7e` / vmicro `391b320`), Apple Virtualization through an ad hoc signed helper built from vmicro `391b320`: on 2026-12-19, `validate`, `plan`, `apply` (4 s), `status`, `exec` (guest output and exit statuses carried), `stats`, `stop`, `destroy` with receipts — `logs` and `tui` were not exercised; on 2026-12-20 the whole [e2e recipe](e2e.md) passed in one attempt with a disposable end-to-end bundle (the official kernel and rootfs plus one static `/busybox`, digest `sha256:da7182b9…`): `validate`, static `plan`, `apply` (2 s), `status`, nonce `exec` with stdout byte-exact `e2e-<nonce>` (exit 0), statuses passed through (`exit 42` → 42), `stats`, `stop` (`flush: confirmed`), `destroy` preview and `destroy --confirm` with receipts; plus offline tests with a FAKE vmicro. **Pre-release lab 2026-12-23: PASS (clean-profile install of the release bundle)** — fresh `HOME` and dedicated state root, install of `veltile-0.1.2-macos-arm64.tar.gz` (SHA-256 `2ff5336…`), pair vmcrate `0.1.2` / vmicro `0.1.2` (vmicro binary SHA-256 `8f63818b…`, ad-hoc signed `vz-micro` helper, Apple Virtualization), guest image `sha256:f25dd0c9…`: `validate`/`plan`, `apply`, nonce `exec` with the witness stored in the guest (`SMOKE_STORED`), `stats`, `logs`, the scripted-PTY TUI smoke (passed on its corrected second attempt; the first attempt's scenario defect is on record), graceful `stop`, resume with the witness read back (`SMOKE_RETAINED`), graceful `stop`, `destroy` preview and `destroy --confirm` with generation- and disk-scoped purge receipts, and an identical CLI/TUI stats cross-check — archived run `r7-lab-macos/`. **Pre-release lab 2026-12-24: PASS (clean-profile install of the release bundle)** — fresh `HOME` and dedicated state root, install of `veltile-0.1.3-macos-arm64.tar.gz` (SHA-256 `1fa397ff…`), pair vmcrate `0.1.3` / vmicro `0.1.3` (vmicro binary SHA-256 `8be8c84f…`, ad-hoc signed `vz-micro` helper, Apple Virtualization), guest image `sha256:562924ee…`: `validate`/`plan`, `apply`, nonce `exec` with the witness stored in the guest (`SMOKE_STORED`), `stats`, `logs`, the scripted-PTY TUI smoke (PASS on the first attempt), graceful `stop`, resume with the witness read back (`SMOKE_RETAINED`), graceful `stop`, `destroy` preview and `destroy --confirm` — both F7b stops complete with `flush: "confirmed"` receipts and the helper process gone (capture steps 0 s and 1 s), the purge is generation- and disk-scoped with the digest-addressed image object store kept, and the shipped exec-deny template needed exactly its two sanctioned field adaptations (image path, `policy.exec.mode` deny→allow) — archived run `r13-lab-macos/`. **Pre-release lab 2026-12-25: PASS (clean-profile install of the release bundle)** — fresh `HOME` and dedicated state root, install of `veltile-0.1.4-macos-arm64.tar.gz` (SHA-256 `4b6920bc…`), pair vmcrate `0.1.4` / vmicro `0.1.4` (vmicro binary SHA-256 `facb2a9b…`, ad-hoc signed `vz-micro` helper, Apple Virtualization), guest image `sha256:64b35425…` digest-verified (negative controls with the 0.1.2-era and the true 0.1.3 pins refused): `validate`/`plan`, `apply`, nonce `exec` with the argv markers round-tripped byte-exact and the witness stored in the guest (`SMOKE_STORED`), `stats`, `logs`, the scripted-PTY TUI smoke (PASS on the first attempt), graceful `stop`, resume with the witness read back (`SMOKE_RETAINED`), graceful `stop`, `destroy` preview and `destroy --confirm` — both F7b stops complete with `flush: "confirmed"` receipts, the purge is generation- and disk-scoped with the digest-addressed image object store kept, the shipped exec-deny template needed exactly its two sanctioned field adaptations (image path, `policy.exec.mode` deny→allow), and the CLI/TUI stats cross-check matches; one recorded robustness note: the first `apply` on the fresh install refused fail-closed before any effect (the freshly extracted helper's first-exec capability probe exceeded vmicro's 2 s deadline; the recorded warm-up probes then read every capability field true and the retry applied — `steps/S14*`; a retry/warm-up allowance is planned) — archived run `r22-lab-macos/` |
| `linux/arm64 micro/micro` | arm64 Linux host | `micro` (pinned `vmicro`, Firecracker/KVM) | `linux/arm64` only | same command set as `macos/arm64 micro/micro` | **Nested lab PASS (2026-12-20)** — vmcrate `8a1e111` / vmicro `5af85b6`, Linux ARM64 in UTM on macOS, nested KVM, run as root with Firecracker/jailer v1.19.0. Two consecutive product cycles preserved guest data across stop/reapply; the Linux run recorded 26 E2E checks. A separate live TUI check exercised the read-only project view on the same revision pair. This does not verify a production bare-metal host, a rootless profile, or Linux x86-64. Older history without completion still blocks recreation (`retained_history`). **Pre-release lab 2026-12-23: PASS incl. Destroy (0.1.2 bundle bytes, corrected scenario)** — disposable direct Apple VZ L1 with nested `/dev/kvm`, run as root, pair vmcrate `0.1.2` / vmicro `0.1.2` (linux-arm64 vmicro binary SHA-256 `261960e6…`), guest image `sha256:f25dd0c9…` digest-verified (negative control refused): two full cycles with the smoke witness retained across resume (`RESUME_DATA_RETAINED` 1 and 2), four graceful stops every receipt `flush: "confirmed"`, live `destroy --confirm` with an independent in-guest shell diff proving exactly the jail directory, the instance directory and the workspace file removed (image object store kept), and the live flush-`0x40` ack (`features: "0x7d"` from the running agent during both cycles). CLI-only scope — the Linux TUI set was not exercised. Two earlier attempts died on recorded test-infrastructure (scenario) defects before the pass. Records in `r7-lab-linux/`. **Pre-release lab 2026-12-24: PASS incl. Destroy (0.1.3 bundle bytes)** — disposable direct Apple VZ L1 with nested `/dev/kvm`, run as root, pair vmcrate `0.1.3` / vmicro `0.1.3` (linux-arm64 vmicro binary SHA-256 `3da8b97e…`), guest image `sha256:562924ee…` digest-verified (negative control with 0.1.2-era pins refused): two full cycles on one state root, passed on the first run with no test-infrastructure failures this round, the smoke witness retained across resume (`RESUME_DATA_RETAINED` 1 and 2), four graceful stops with every captured receipt `flush: "confirmed"` (three captured on the serial record; the fourth path-evidenced in the kept receipts tree), live `destroy --confirm` with an independent in-guest shell diff proving exactly the jail directory, the instance directory and the workspace file removed (40 entries, 5/5 checks; image object store kept), and the live flush-`0x40` ack (`features: "0x7d"` from the running agent during both cycles). CLI-only scope — the Linux TUI set was not exercised. Records in `r13-lab-linux/`. **Pre-release lab 2026-12-25: PASS incl. Destroy (0.1.4 lab bundle bytes)** — disposable direct Apple VZ L1 with nested `/dev/kvm`, run as root, pair vmcrate `0.1.4` / vmicro `0.1.4` (linux-arm64 vmicro binary SHA-256 `d627ff01…`), guest image `sha256:64b35425…` digest-verified (negative control with the 0.1.3 pins refused, exit 2): two full cycles on one state root, passed on the first run with no test-infrastructure failures this round, the smoke witness retained across resume (`RESUME_DATA_RETAINED` 1 and 2), four graceful stops with every captured receipt `flush: "confirmed"` (three captured on the serial record; the fourth path-evidenced in the kept receipts tree), live `destroy --confirm` with an independent in-guest shell diff proving exactly the jail directory, the instance directory and the workspace file removed (41 entries, 5/5 checks; the same verdict re-derived host-side from the captured tree files: before 69 = after 28 + removed 41, no overlap; image object store kept), and the live flush-`0x40` ack (`features: "0x7d"` from the running agent during both cycles). CLI-only scope — the Linux TUI set was not exercised. Records in `r22-lab-linux/` |
| `macos/arm64 full/utm` | macOS on Apple Silicon | `utm` (UTM 5.0.9 in `/Applications/UTM.app`; registered stopped import) | `linux/arm64` only | `validate`; static `plan` reporting `prepare-required` until one machine is registered; `prepare --confirm` registers one reviewed, digest-pinned, diskless UTM bundle as a **stopped** import — search-only custody of UTM's Documents directory before any Apple Event, fresh UUID and exact config, independent exact stopped-state readback, a different UUID or any uncertain outcome preserved as pending; `apply` then performs the receipt-bound approved launch (`utmctl start` on the exact registered package, the byte-pinned diskless config re-hashed before dispatch as the accessory-isolation proof, accepted only from the owned started readback); `status`/`tui` display the owned provider observation (never guest readiness); `stop` is the checked shutdown (`utmctl stop` once, accepted only from the owned stopped readback; `--force` is consulted only when a stop dispatch would be spent and refuses typed `unsupported` before anything is recorded or dispatched, while a confirmed-stopped machine is the same no-op as plain `stop`); `destroy --confirm` is the deletion admission (shutdown verification, compare-and-delete of the exact registered package, package-absence proof, staging cleanup); the dashboard (TUI) destroy runs the same identity guard — its preview/confirm ticket pins the registered package's exact device/inode/config-digest identity and re-proves the live package before the deletion admission (offline-pinned only, no live run); a pending reservation refuses every command; `exec`/`stats`/`logs` refuse with the typed guest-channel refusal (no SPICE channel, the guest agent is not installed) | **Live preview verification 2026-12-24: PASS (stopped import, custody, status, refusal pins)** — live stopped import of the 0.1.3 release bytes on a real UTM 5.0.9 installation: search-only custody of UTM's Documents directory confirmed before any Apple Event, `prepare --confirm` exit 0 with the bound receipt (fresh UUID, exact config, staged package inode recorded), owned-provider `status` reading `utm_provider_stopped` (`steady: false`), the designed refusals pinned live — `prepare` without `--confirm` exit 4, static `plan` reporting `utm-apply-blocked`, `apply` and `destroy` (preview and `--confirm`) exit 3 before any provider contact — and a guarded lab-tooling cleanup with the registered UTM fleet identical before and after; archived run `r16-lab-utm-preview/` (label `multi-os-campaign-2026-12-24`). The earlier `04baeed9` stopped-import debug run (**pre-release-lab-2026-12-23**; stopped import with independent UUID, path and stopped-state verification) stays on record as a mocked run, now superseded by this live import; plus **offline-fake** orchestration tests against a fake `utm` binary (`tests/utm_project_preview.rs`). **Implemented-provider live verification 2026-12-24: PASS (prepare → apply → stop → destroy on one guest/one host)** — the full implemented chain ran on a real UTM 5.0.9 installation, on the rc-tip bytes (vmcrate `222bb6e…`, built `--locked --release` from a clone of the read-only primary; the binary reports "vmcrate 0.1.3" — the 0.1.3+ bytes this release promotes): `prepare --confirm` exit 0 in ~5 s (fresh UUID, bound receipt, staging 0700/0400; the registered package, its inode and the exact config verify against the receipt), `apply` ~3.6 s to the owned started readback (the UTM fleet shows exactly the import UUID started, the other 21 guests unchanged; the wrapper's exit-code echo was lost to a test-infrastructure date-format bug — the acceptance proof is the owned state readback plus the idempotent `apply` re-run, exit 0), `status` reading the owned provider observation `utm_provider_started` (`steady: false`, binding honestly unknown `utm_no_authenticated_guest_binding`), checked `stop` exit 0 in ~3 s (fleet row stopped), then `destroy` preview listing the registered package (exit 0) and `destroy --confirm` exit 0 in ~3 s (registered package absent, private staging absent, machines record empty; the whole registered fleet of 22 guests identical before and after — diff empty — and the candidate VM outside the project untouched, its media digest identical to the pre-lab values); the designed refusals pinned live on the same bytes (`prepare` without `--confirm` exit 4, nothing imported; a tampered registered config +1 byte refused pre-dispatch, exit 6, "UTM configuration no longer matches the receipt", phase untouched; `stop --force` on the started machine refused typed Unsupported, exit 3, no dispatch; `exec` refused with the agent-absent OSStatus −2700 text, management-failure exit 200; `stats` refused typed, exit 3, error document kind `unsupported`) — archived run `r19-lab-utm-full/` (`RESULT.tsv`, per-step files, ledger notes; label `utm-implemented-chain-2026-12-24`). Honest scope: single guest, single host; CLI only — `tui` was not exercised; the guest channel stays the designed typed agent-absent refusal on this diskless profile (no SPICE channel), and the dashboard destroy refuses UTM targets by design. The implemented chain's fail-closed refusals stay pinned offline as well (registered-machine CLI tests plus backend fake-runtime unit tests) |

The subsequent UTM custody implementation records provider-started separately from guest
ready and re-hashes the held boot files before Start. It is a trusted-local-owner
profile: UTM opens registered paths itself, so it does not promise isolation
from an owner or provider concurrently editing those paths. Destruction
requires an independent successful exact-UUID registry query, absence relative
to the original held Documents directory, and a durable dispatch record.
Uncertain dispatch marks are never spent a second time. Version-1 import
receipts lack the new custody pin; they are retained without automatic
adoption. Those live previews are not qualification of the revised custody implementation.


### Historical unverified profiles

The Evidence column distinguishes live runs on bare metal from runs in a nested
lab. Still not verified:

- `linux/arm64 micro/micro` — no completed live run on a production host; on Linux
  the product path has been exercised only in a disposable nested-KVM laboratory
  (see the Evidence column). A native Linux preflight receipt records
  prerequisites only; it does not attest to a live VM or lifecycle pass.

No profile may carry a "passed" label beyond what a recorded verdict supports
(see [e2e.md](e2e.md)).

Everything outside the four tuples above is refused with exit 3 before any effect
and is **not claimed by this release**:

- Windows hosts (any mode/driver) — not claimed. Windows CI covers fail-closed host
  behavior only, not a live Hyper-V run. **multi-os-campaign-2026-12-24, Windows lane
  (PARTIAL):** a real `x86_64-pc-windows-gnu` cross-link was proven for the first time
  on the 0.1.3 pair — the `rust-mingw` rustup component plus a dlltool shim recipe (the
  prior "self-contained toolchain" premise was wrong for rustc 1.100.1, and the older
  cross-evidence log was a cached `cargo check`); PE32+ `vmcrate.exe`/`vmicro.exe` of
  both products built from the pinned tips, sha256 recorded. The in-guest CLI run was
  not executed: the UTM guest's QEMU/SPICE guest agent never came up (OSStatus -2700,
  two boots); the recorded next step is a one-time interactive spice-guest-tools
  install, and the guest payload (`run-lab.ps1`) is preserved
  (`r16-lab-windows/`).
- x86-64 hosts — not claimed. **multi-os-campaign-2026-12-24, x86-64 emulated lane
  (PARTIAL):** musl x86-64 binaries of both products ran in a real emulated x86-64
  guest (lab-local QEMU 10.2.4 TCG, Alpine 3.25.1 virt; not native KVM, not bare
  metal): versions report correctly, `validate` and `status` behave read-only, and the
  product's platform gate refused linux/x86_64 live with the designed typed refusal
  (exit 3, "x86-64 Linux hosts are not a verified profile of this candidate") — pinned
  as designed. The UTM AppleScript VM-creation route was blocked (-1712) and is
  documented (`r16-lab-x64linux/`).
- `vetu` (removed), Hyper-V (not a project driver), `avf`/`qemu` (reserved) — refused
  by name with a typed reason.
- macOS guests, x86-64 guests — the profiles run linux/arm64 guests only; an explicit
  `target` that disagrees is refused.
- Full VMs on Linux hosts — vetu was removed and no other full-VM driver is released.

### Historical evidence labels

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
- **pre-release-lab-2026-12-23** — the 0.1.2 pre-release lab runs on the 0.1.2 bundle
  bytes (one macOS 27.0 arm64 host): the `macos/arm64 micro/micro` clean-profile
  install is a live run on real hardware; the `linux/arm64 micro/micro` run is
  laboratory evidence in the disposable nested lane (direct Apple VZ L1, nested KVM,
  run as root), CLI-only. The same label carries the UTM stopped-import debug run
  `04baeed9` recorded by the requirements catalog outside this repository — a mocked
  debug record of the stopped import only, not a live import of the current archive.
  Step records live outside the repository; see the Evidence
  column and the [release notes](releases/0.1.2.md).
- **pre-release-lab-2026-12-24** — the 0.1.3 pre-release lab runs on the 0.1.3 release
  bundle bytes (the same macOS 27.0 arm64 host): the `macos/arm64 micro/micro`
  clean-profile install is a live run on real hardware; the `linux/arm64 micro/micro`
  run is laboratory evidence in the disposable nested lane (direct Apple VZ L1,
  nested KVM, run as root), CLI-only. Both labs ran the guest image
  `sha256:562924ee…`. Step records live outside the repository; see the Evidence
  column and the [release notes](releases/0.1.3.md).
- **pre-release-lab-2026-12-25** — the 0.1.4 pre-release P0 lab runs on the 0.1.4
  release bundle bytes (a macOS 27.0 arm64 host; sessions recorded
  2026-12-24T21:00–21:12Z into 2026-12-25 UTC): the `macos/arm64 micro/micro`
  clean-profile install is a live run on real hardware; the `linux/arm64
  micro/micro` run is laboratory evidence in the disposable nested lane (direct
  Apple VZ L1, nested KVM, run as root), CLI-only. Both lanes ran the guest image
  `sha256:64b35425…`. Step records live outside the repository; see the Evidence
  column and the [release notes](releases/0.1.4.md).
- **utm-implemented-chain-2026-12-24** — the implemented-provider live verification of
  the `macos/arm64 full/utm` chain (prepare → apply → stop → destroy) on the rc-tip
  bytes (vmcrate `222bb6e…`, built `--locked --release` from a clone of the read-only
  primary; the binary reports "vmcrate 0.1.3" — the 0.1.3+ bytes this release
  promotes), one guest on one host (a real UTM 5.0.9 installation on the macOS 27.0
  arm64 host), CLI only (`tui` not exercised); the guest channel is the designed typed
  agent-absent refusal on this diskless profile (no SPICE channel) and the dashboard
  destroy refuses UTM targets by design. Step records live outside the repository; see
  the Evidence column and the [release notes](releases/0.1.4.md).
- **multi-os-campaign-2026-12-24** — the four-lane live verification campaign on the
  released 0.1.3 bytes (2026-12-24), exact verdicts per lane: the Tart lane is a live
  bare-metal PASS on the claimed legs (×2 projects); the Windows lane is PARTIAL (the
  windows-gnu cross-link proven, the in-guest CLI run not executed); the x86-64 lane
  is PARTIAL and fully emulated (TCG, no native KVM; the linux/x86_64 platform-gate
  refusal pinned live); the UTM lane is a live PASS in the preview scope only
  (stopped import; `apply` stays blocked by design). None of the PARTIAL lanes claims
  a host or a profile. Step records live outside the repository; historical run `r16-lab-…`; see the
  [release notes](releases/0.1.3.md).
- **cross-compile-only** — the target was compiled for the host OS/architecture and
  never executed.
- **not claimed** — the tuple is refused by the profile factory; there is no code path
  to verify.
