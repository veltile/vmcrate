# Support matrix — 0.1.7

One matrix for the release. Evidence labels are used precisely; nothing is
"supported" beyond what the evidence column states. The implemented tuples come from
`src/application/profile.rs`; everything else is refused with a typed `unsupported`
result (exit 3) before any provider is contacted. The `macos/arm64 full/utm` row
below is the boundary case: the whole lifecycle runs only on a registered import,
`prepare --confirm` remains the only creation path, and the implemented launch,
checked stop and deletion admission are live-verified on the rc-tip bytes on a
real UTM 5.0.9 installation, with the 0.1.5 release adding the three new UTM
surfaces live-verified on the same-pin 0.1.5 rebuild (binary `9331f2db…` at
release pin `cfcf988a`, not the bundle binary `49733e95…`; see the row), alongside the
earlier preview-scope evidence (stopped import, custody, status, refusal pins).
0.1.7 is the current release — the Linux-robustness release that changes no
implemented profile and no surface; both P0 lanes PASS on the 0.1.7 bytes
(2026-12-27, label `pre-release-lab-2026-12-27 (0.1.7)`): the macOS
clean-profile lane (`r32-lab-macos/`, 48 steps; the 5.577 s cold-helper
first-apply with the timing-consistent-inference wording — the bounded probe
retry absorbing a real first-exec miss on these bytes, the attempt count not
observable on success) and the Linux nested-KVM lane (`r32-lab-linux/`, two
cycles, LIVE Destroy 5/5 with the host-side re-derivation 69 = 28 + 41, the
live flush-`0x40` ack `features: "0x7d"`, and the END-TO-END vsock
fail-closed refusal verified in-guest on the fixed bytes —
`vmagent --vsock-listen --stdio` exits 2 where the Astra pre-fix build
served forever); both lanes digest-verified the new guest image
`sha256:14fc2d55…`, and the macOS lane installed the released bundle
`veltile-0.1.7-macos-arm64.tar.gz` (sha `5b5fe211…`, 18 742 308 B, the
license texts inside from the start); the other rows stand on their recorded
0.1.6-and-earlier lanes. There is no UTM lane at 0.1.7 — the 0.1.5 UTM
verification and the post-release 0.1.6 bundle-byte UTM lane stand (see the
[0.1.7 notes](releases/0.1.7.md)).

## Implemented profiles

CLI and TUI share project operations. In the dashboard, `e` accepts a JSON argument
array and requires explicit confirmation against the selected verified run; `l`
opens the shared bounded, read-only Logs. Historical live evidence below applies
only to the stated revision pairs, not to newly introduced dashboard flows.

| Profile | Host | Driver (runtime) | Guest target | What works in this release | Evidence |
|---|---|---|---|---|---|
| `macos/arm64 full/tart` | macOS on Apple Silicon | `tart` (Tart 2.42.x) | `linux/arm64` only | `validate`, static `plan`, `apply` (fresh clone from the local Tart cache, start, readiness; verified running identity can be reported unchanged), `status`, `exec` over the held channel, `stats`, `logs`, `tui`, ordinary `stop`; stopped-VM resume and Destroy are refused in both CLI and TUI; `policy.network: allow` rides Tart's shared NAT | **live-run 2026-12-19: PASS** — `vmcrate project` on a real VM (macOS 27.0, Apple M3 Max, Tart 2.42.0, bare metal), pair vmcrate `dbc9e7e` / vmicro `391b320`: `validate`, `plan`, `apply`, `status`, `exec` (fresh nonce marker and passed-through statuses), `stats`, `stop`, `stop --force`, `destroy` (historical CLI behavior, unavailable now), receipts recorded — `logs` and `tui` were not exercised; plus the offline end-to-end test with a FAKE tart (`tests/project_tart.rs`). **Live verification 2026-12-24: PASS on the 0.1.3 pair (full/tart, ×2 projects)** — the released bundle bytes (vmcrate `36a887e` / vmicro `e4bf9a9`), macOS 27.0 arm64 bare metal, Tart 2.42.0: `apply` (124 s) on two isolated projects, guest-channel `exec` with a fresh nonce returned byte-exact and exit statuses passed through (`exit 42` → 42), witness store/readback in the guest, `stats`, graceful `stop` with the holder identity retraction verified live; the designed refusals pinned live on the released bytes — resume of the parked VM refused (`apply cannot verify the identity of the parked Tart VM; no resume is attempted`, exit 3) and `destroy` refused in preview and `--confirm` (exit 3); caveat: the provider `logs` tail is empty on Tart 2.42.0 (exit 0; the `[boot]`/`[agent]` sections are micro-profile-only by design); `tui` was not exercised — records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r16-lab-tart/` (label `multi-os-campaign-2026-12-24`) |
| `macos/arm64 micro/micro` | macOS on Apple Silicon | `micro` (pinned `vmicro`, Apple Virtualization) | `linux/arm64` only | full CLI/TUI lifecycle including stopped-VM resume and confirmed Destroy; no network device — `policy.network: allow` is refused; image is a local `vmlinux` + `rootfs.ext4` bundle pinned by `imageDigest` | **live-run 2026-12-19: PASS (lifecycle)** and **live-run 2026-12-20: PASS (full recipe, nonce marker included)** — same host and pair (vmcrate `dbc9e7e` / vmicro `391b320`), Apple Virtualization through an ad hoc signed helper built from vmicro `391b320`: on 2026-12-19, `validate`, `plan`, `apply` (4 s), `status`, `exec` (guest output and exit statuses carried), `stats`, `stop`, `destroy` with receipts — `logs` and `tui` were not exercised; on 2026-12-20 the whole [e2e recipe](e2e.md) passed in one attempt with a disposable end-to-end bundle (the official kernel and rootfs plus one static `/busybox`, digest `sha256:da7182b9…`): `validate`, static `plan`, `apply` (2 s), `status`, nonce `exec` with stdout byte-exact `e2e-<nonce>` (exit 0), statuses passed through (`exit 42` → 42), `stats`, `stop` (`flush: confirmed`), `destroy` preview and `destroy --confirm` with receipts; plus offline tests with a FAKE vmicro. **Pre-release lab 2026-12-23: PASS (clean-profile install of the release bundle)** — fresh `HOME` and dedicated state root, install of `veltile-0.1.2-macos-arm64.tar.gz` (SHA-256 `2ff5336…`), pair vmcrate `0.1.2` / vmicro `0.1.2` (vmicro binary SHA-256 `8f63818b…`, ad-hoc signed `vz-micro` helper, Apple Virtualization), guest image `sha256:f25dd0c9…`: `validate`/`plan`, `apply`, nonce `exec` with the witness stored in the guest (`SMOKE_STORED`), `stats`, `logs`, the scripted-PTY TUI smoke (passed on its corrected second attempt; the first attempt's scenario defect is on record), graceful `stop`, resume with the witness read back (`SMOKE_RETAINED`), graceful `stop`, `destroy` preview and `destroy --confirm` with generation- and disk-scoped purge receipts, and an identical CLI/TUI stats cross-check — records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r7-lab-macos/`. **Pre-release lab 2026-12-24: PASS (clean-profile install of the release bundle)** — fresh `HOME` and dedicated state root, install of `veltile-0.1.3-macos-arm64.tar.gz` (SHA-256 `1fa397ff…`), pair vmcrate `0.1.3` / vmicro `0.1.3` (vmicro binary SHA-256 `8be8c84f…`, ad-hoc signed `vz-micro` helper, Apple Virtualization), guest image `sha256:562924ee…`: `validate`/`plan`, `apply`, nonce `exec` with the witness stored in the guest (`SMOKE_STORED`), `stats`, `logs`, the scripted-PTY TUI smoke (PASS on the first attempt), graceful `stop`, resume with the witness read back (`SMOKE_RETAINED`), graceful `stop`, `destroy` preview and `destroy --confirm` — both F7b stops complete with `flush: "confirmed"` receipts and the helper process gone (capture steps 0 s and 1 s), the purge is generation- and disk-scoped with the digest-addressed image object store kept, and the shipped exec-deny template needed exactly its two sanctioned field adaptations (image path, `policy.exec.mode` deny→allow) — records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r13-lab-macos/`. **Pre-release lab 2026-12-25: PASS (clean-profile install of the release bundle)** — fresh `HOME` and dedicated state root, install of `veltile-0.1.4-macos-arm64.tar.gz` (SHA-256 `4b6920bc…`), pair vmcrate `0.1.4` / vmicro `0.1.4` (vmicro binary SHA-256 `facb2a9b…`, ad-hoc signed `vz-micro` helper, Apple Virtualization), guest image `sha256:64b35425…` digest-verified (negative controls with the 0.1.2-era and the true 0.1.3 pins refused): `validate`/`plan`, `apply`, nonce `exec` with the argv markers round-tripped byte-exact and the witness stored in the guest (`SMOKE_STORED`), `stats`, `logs`, the scripted-PTY TUI smoke (PASS on the first attempt), graceful `stop`, resume with the witness read back (`SMOKE_RETAINED`), graceful `stop`, `destroy` preview and `destroy --confirm` — both F7b stops complete with `flush: "confirmed"` receipts, the purge is generation- and disk-scoped with the digest-addressed image object store kept, the shipped exec-deny template needed exactly its two sanctioned field adaptations (image path, `policy.exec.mode` deny→allow), and the CLI/TUI stats cross-check matches; one recorded robustness note: the first `apply` on the fresh install refused fail-closed before any effect (the freshly extracted helper's first-exec capability probe exceeded vmicro's 2 s deadline; the recorded warm-up probes then read every capability field true and the retry applied — `steps/S14*`; a retry/warm-up allowance is planned) — records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r22-lab-macos/`. **Pre-release lab 2026-12-26: PASS (clean-profile install of the release bundle)** — fresh `HOME` and dedicated state root, install of `veltile-0.1.5-macos-arm64.tar.gz` (SHA-256 `136413815e3ea1751900f5ee9efcdc12d24d97ae36da0f175012cfefb4463341` — the exact bytes the lab installed), pair vmcrate `0.1.5` / vmicro `0.1.5` (vmicro binary SHA-256 `c53cf965…`, ad-hoc signed `vz-micro` helper, Apple Virtualization), guest image `sha256:ffe44212…` digest-verified (negative controls with the 0.1.4 and the true 0.1.3 pins refused, exit 2): `validate`/`plan`, `apply` on the COLD helper exit 0 first-try in 2.877 s (`S14-apply-coldprobe` — the 0.1.4 first-apply robustness note above is closed by the probe warm-up/retry fix shipped in the paired vmicro 0.1.5; no deadline miss occurred on this host, so the bounded-retry path itself was not exercised live and remains unit-tested), nonce `exec` with the argv markers round-tripped byte-exact and the witness stored in the guest (`SMOKE_STORED`), `stats`, `logs`, the scripted-PTY TUI smoke (PASS on the first attempt), graceful `stop`, resume with the witness read back (`SMOKE_RETAINED`), graceful `stop` — both F7b stops complete with `flush: "confirmed"` receipts, `destroy` preview and `destroy --confirm` with the purge receipts scoped to the exact generation and disk, the digest-addressed image object store kept, the shipped exec-deny template needed exactly its two sanctioned field adaptations (image path, `policy.exec.mode` deny→allow), and the CLI/TUI stats cross-check matches; a single clean pass with no harness corrections (46 steps, S00–S40) — records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r28-lab-macos/`. **Pre-release lab 2026-12-26: PASS (clean-profile install of the 0.1.6 release bundle)** — fresh `HOME` and dedicated state root, install of `veltile-0.1.6-macos-arm64.tar.gz` (SHA-256 `4f516f0ffd79d9726df6bad05eedc24f33ccc9a033d081e7e4e41457e9c8378d` — the exact bytes the lab installed; the license texts inside from the start, the internal `SHA256SUMS` 8 entries verified), pair vmcrate `0.1.6` / vmicro `0.1.6` (installed vmicro binary sha256-`faad08a1…`, ad-hoc signed `vz-micro` helper `e83914ab…`, Apple Virtualization), guest image `sha256:b0c810b6…` digest-verified (`verify-guest.py` exit 0 on the 0.1.6 pin; negative controls with the 0.1.5, 0.1.4 and 0.1.3 pins refused, exit 2), and — new this round — the embedded `vmagent` pin `7e5e6dac…` proven directly by debugfs extraction from the shipped rootfs (`S08e`): the shipped exec-deny template needed exactly its two sanctioned field adaptations (image path, `policy.exec.mode` deny→allow), `apply` on the COLD helper exit 0 first-try in 2.664 s (`S14-apply-coldprobe` — the 0.1.5 probe observation stays closed; no deadline miss and no `EAGAIN` contention occurred on this host, so the probe-retry and EAGAIN-retry paths were not exercised live and stay unit-tested), nonce `exec` with the argv markers round-tripped byte-exact and the witness stored in the guest (`SMOKE_STORED`), `stats`, `logs`, the scripted-PTY TUI smoke (PASS), graceful `stop`, resume with the witness read back (`SMOKE_RETAINED`), graceful `stop` — both F7b stops complete with `flush: "confirmed"` receipts, `destroy` preview and `destroy --confirm` with the purge receipts scoped to the exact generation and disk, the content-addressed image cache retained under `objects/b0c810b6…`, and the CLI/TUI stats cross-check matches — a 49-step pass with every step first-try — records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r29-lab-macos/`. **Pre-release lab 2026-12-27: PASS (clean-profile install of the 0.1.7 release bundle)** — fresh `HOME` and dedicated state root, install of `veltile-0.1.7-macos-arm64.tar.gz` (SHA-256 `5b5fe2117fb1ade5ab081a05d3b925dac73da71370274852c70a0a595ddd1be2`, 18 742 308 B — the exact bytes the lab installed; the license texts inside from the start, the internal `SHA256SUMS` 8 entries verified), pair vmcrate `0.1.7` / vmicro `0.1.7` (installed vmicro binary sha256-`505a25b3…`, ad-hoc signed `vz-micro` helper `ab7635a0…`, Apple Virtualization), guest image `sha256:14fc2d55…` digest-verified (`verify-guest.py` exit 0 on the 0.1.7 pin; negative controls with the 0.1.6, 0.1.5, 0.1.4 AND 0.1.3 pins refused, exit 2), and the embedded `vmagent` pin `ac4b4be3…` carried through the shipped rootfs digest `b9700332…` (the bundle build proved the rootfs embeds that vmagent; unlike 0.1.6 the lane has no in-lane debugfs extraction — `verify-guest.py` has no agent flag): the shipped exec-deny template needed exactly its two sanctioned field adaptations (image path, `policy.exec.mode` deny→allow), `apply` on the COLD helper exit 0 first-try in 5.577 s wall (`S14-apply-coldprobe` — the first live probe-retry data point: the timing is consistent with the bounded probe retry absorbing one first-exec deadline miss on these bytes, and the attempt count is not observable on a successful apply, so the absorbed-miss reading is a timing-consistent inference, not an observation), nonce `exec` with the argv markers round-tripped byte-exact and the witness stored in the guest (`SMOKE_STORED`), `stats`, `logs`, the scripted-PTY TUI smoke (PASS), graceful `stop`, resume with the witness read back (`SMOKE_RETAINED`), graceful `stop` — both F7b stops complete with `flush: "confirmed"` receipts, `destroy` preview and `destroy --confirm` with the purge receipts scoped to the exact generation and disk, the content-addressed image cache retained under `objects/14fc2d55…`, and the CLI/TUI stats cross-check matches — a 48-step pass — records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r32-lab-macos/` |
| `linux/arm64 micro/micro` | arm64 Linux host | `micro` (pinned `vmicro`, Firecracker/KVM) | `linux/arm64` only | same command set as `macos/arm64 micro/micro` | **Nested lab PASS (2026-12-20)** — vmcrate `8a1e111` / vmicro `5af85b6`, Linux ARM64 in UTM on macOS, nested KVM, run as root with Firecracker/jailer v1.19.0. Two consecutive product cycles preserved guest data across stop/reapply; the Linux run recorded 26 E2E checks. A separate live TUI check exercised the read-only project view on the same revision pair. This does not verify a production bare-metal host, a rootless profile, or Linux x86-64. Older history without completion still blocks recreation (`retained_history`). **Pre-release lab 2026-12-23: PASS incl. Destroy (0.1.2 bundle bytes, corrected scenario)** — disposable direct Apple VZ L1 with nested `/dev/kvm`, run as root, pair vmcrate `0.1.2` / vmicro `0.1.2` (linux-arm64 vmicro binary SHA-256 `261960e6…`), guest image `sha256:f25dd0c9…` digest-verified (negative control refused): two full cycles with the smoke witness retained across resume (`RESUME_DATA_RETAINED` 1 and 2), four graceful stops every receipt `flush: "confirmed"`, live `destroy --confirm` with an independent in-guest shell diff proving exactly the jail directory, the instance directory and the workspace file removed (image object store kept), and the live flush-`0x40` ack (`features: "0x7d"` from the running agent during both cycles). CLI-only scope — the Linux TUI set was not exercised. Two earlier attempts died on recorded test-infrastructure (scenario) defects before the pass. Records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r7-lab-linux/`. **Pre-release lab 2026-12-24: PASS incl. Destroy (0.1.3 bundle bytes)** — disposable direct Apple VZ L1 with nested `/dev/kvm`, run as root, pair vmcrate `0.1.3` / vmicro `0.1.3` (linux-arm64 vmicro binary SHA-256 `3da8b97e…`), guest image `sha256:562924ee…` digest-verified (negative control with 0.1.2-era pins refused): two full cycles on one state root, passed on the first run with no test-infrastructure failures this round, the smoke witness retained across resume (`RESUME_DATA_RETAINED` 1 and 2), four graceful stops with every captured receipt `flush: "confirmed"` (three captured on the serial record; the fourth path-evidenced in the kept receipts tree), live `destroy --confirm` with an independent in-guest shell diff proving exactly the jail directory, the instance directory and the workspace file removed (40 entries, 5/5 checks; image object store kept), and the live flush-`0x40` ack (`features: "0x7d"` from the running agent during both cycles). CLI-only scope — the Linux TUI set was not exercised. Records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r13-lab-linux/`. **Pre-release lab 2026-12-25: PASS incl. Destroy (0.1.4 lab bundle bytes)** — disposable direct Apple VZ L1 with nested `/dev/kvm`, run as root, pair vmcrate `0.1.4` / vmicro `0.1.4` (linux-arm64 vmicro binary SHA-256 `d627ff01…`), guest image `sha256:64b35425…` digest-verified (negative control with the 0.1.3 pins refused, exit 2): two full cycles on one state root, passed on the first run with no test-infrastructure failures this round, the smoke witness retained across resume (`RESUME_DATA_RETAINED` 1 and 2), four graceful stops with every captured receipt `flush: "confirmed"` (three captured on the serial record; the fourth path-evidenced in the kept receipts tree), live `destroy --confirm` with an independent in-guest shell diff proving exactly the jail directory, the instance directory and the workspace file removed (41 entries, 5/5 checks; the same verdict re-derived host-side from the captured tree files: before 69 = after 28 + removed 41, no overlap; image object store kept), and the live flush-`0x40` ack (`features: "0x7d"` from the running agent during both cycles). CLI-only scope — the Linux TUI set was not exercised. Records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r22-lab-linux/`. **Pre-release lab 2026-12-26: PASS incl. live Destroy (0.1.5 lab bundle bytes)** — disposable direct Apple VZ L1 with real nested `/dev/kvm` (device 0:34:660, preflight clean), run as root, pair vmcrate `0.1.5` / vmicro `0.1.5` (linux-arm64 vmicro binary SHA-256 `0579ef1b…`; the in-guest readback reports vmcrate 0.1.5 / vmicro 0.1.5 sha256-0579ef1b…), guest image `sha256:ffe44212…` digest-verified (negative controls with the 0.1.4 and the 0.1.3 pins refused, exit 2): two full cycles on one state root, the smoke witness retained across resume (`RESUME_DATA_RETAINED` 1 and 2), four graceful stops with every captured receipt `flush: "confirmed"` (three captured on the serial record; the fourth path-evidenced in the kept receipts tree), the live flush-`0x40` ack (`features: "0x7d"` from the running agent during both cycles), live `destroy --confirm` with an independent in-guest shell diff proving exactly the jail directory, the instance directory and the workspace file removed (41 entries, 5/5 checks; the same verdict re-derived host-side from the captured tree files: before 69 = after 28 + removed 41, no overlap; image object store kept). CLI-only scope — the Linux TUI set was not exercised; the lane's outer lab launcher was rebuilt from the lead's archived sources (harness-only, byte-proven — not a product claim). Records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r28-lab-linux/`. **Pre-release lab 2026-12-26: PASS incl. live Destroy (0.1.6 lab bundle bytes)** — disposable direct Apple VZ L1 with real nested `/dev/kvm` (device 0:34:660, preflight clean), run as root, pair vmcrate `0.1.6` / vmicro `0.1.6` (linux-arm64 vmicro binary SHA-256 `cdc54966…`; the in-guest readback reports vmcrate 0.1.6 / vmicro 0.1.6 sha256-cdc54966…), guest image `sha256:b0c810b6…` digest-verified: two full cycles on one state root, the smoke witness retained across resume (`RESUME_DATA_RETAINED` 1 and 2), four graceful stops with every captured receipt `flush: "confirmed"` (three captured on the serial record; the fourth path-evidenced in the kept receipts tree), the live flush-`0x40` ack (`features: "0x7d"` from the running agent during both cycles — the running instance image `objects/b0c810b6…`, the new digest), live `destroy --confirm` with an independent in-guest shell diff proving exactly the jail directory, the instance directory and the workspace file removed (41 entries, 5/5 checks; the same verdict re-derived host-side from the captured tree files: before 69 = after 28 + removed 41, no overlap; image object store kept). CLI-only scope — the Linux TUI set was not exercised; the outer lab launcher came from the durable `lab-nested-lineage/` pin `4be94e96…` (no rebuild — the r28 harness deviation did not recur). **Pre-release lab 2026-12-27: PASS incl. live Destroy (0.1.7 lab bundle bytes)** — disposable direct Apple VZ L1 (initramfs-only guest, fresh boot) with real nested `/dev/kvm` (device 0:34:660, preflight clean), run as root, pair vmcrate `0.1.7` / vmicro `0.1.7` (linux-arm64 vmicro binary SHA-256 `646d9d85…`; the in-guest readback reports vmcrate 0.1.7 / vmicro 0.1.7 sha256-646d9d85…), guest image `sha256:14fc2d55…` digest-verified (negative controls with the 0.1.6, 0.1.5, 0.1.4 and 0.1.3 pins refused, exit 2; the verifier sanity check passes the 0.1.6 bundle image against its own pins, exit 0): two full cycles on one state root, the smoke witness retained across resume (`RESUME_DATA_RETAINED` 1 and 2), four graceful stops with every captured receipt `flush: "confirmed"` (three captured on the serial record; the fourth path-evidenced in the kept receipts tree), the live flush-`0x40` ack (`features: "0x7d"` from the running agent during both cycles — the running instance image `objects/14fc2d55…`, the new digest), live `destroy --confirm` with an independent in-guest shell diff proving exactly the jail directory, the instance directory and the workspace file removed (41 entries, 5/5 checks; the same verdict re-derived host-side from the captured tree files: before 69 = after 28 + removed 41, no overlap; image object store kept), and — new this round — the vsock fail-closed refusal verified end-to-end in-guest on the shipped bytes: `vmagent --vsock-listen --stdio` — and `--stdio --vsock-listen 2048` — exit 2 fail-closed before any bind or serve with the recorded refusal `vmagent: --stdio cannot be combined with a transport mode` (the exact Astra pre-fix serve-forever case, now refuses), plus the invalid-port refusals (`--vsock-listen abc`, `--vsock-listen 0`); scope note: the `stdio_native` unit suite itself was not compiled in this lane — the initramfs-only L1 guest has no compiler and the suite belongs to the host-test lanes — what was reproduced against the shipped bytes is the suite's pinned failure argv. CLI-only scope — the Linux TUI set was not exercised; the outer lab launcher came from the durable `lab-nested-lineage/` pin `4be94e96…` (no rebuild — the r28 harness deviation did not recur). Records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r32-lab-linux/` |
| `macos/arm64 full/utm` | macOS on Apple Silicon | `utm` (UTM 5.0.9 in `/Applications/UTM.app`; registered stopped import) | `linux/arm64` only | `validate`; static `plan` reporting `prepare-required` until one machine is registered; `prepare --confirm` registers one reviewed, digest-pinned, diskless UTM bundle as a **stopped** import — search-only custody of UTM's Documents directory before any Apple Event, fresh UUID and exact config, independent exact stopped-state readback, a different UUID or any uncertain outcome preserved as pending; `apply` then performs the receipt-bound approved launch (`utmctl start` on the exact registered package, the byte-pinned diskless config re-hashed before dispatch as the accessory-isolation proof, accepted only from the owned started readback); `status`/`tui` display the owned provider observation (never guest readiness); `stop` is the checked shutdown (`utmctl stop` once, accepted only from the owned stopped readback; `--force` is consulted only when a stop dispatch would be spent and refuses typed `unsupported` before anything is recorded or dispatched, while a confirmed-stopped machine is the same no-op as plain `stop`); `destroy --confirm` is the deletion admission (shutdown verification, compare-and-delete of the exact registered package, package-absence proof, staging cleanup); the dashboard (TUI) destroy runs the same identity guard — its preview/confirm ticket pins the registered package's exact device/inode/config-digest identity and re-proves the live package before the deletion admission (the success path is live-verified on the same-pin 0.1.5 rebuild, binary `9331f2db…` at release pin `cfcf988a`, not the bundle binary `49733e95…`; the refusal branches stay offline-pinned); a pending reservation refuses every command; `exec`/`stats`/`logs` refuse with the typed guest-channel refusal (no SPICE channel, the guest agent is not installed); with `-o json` the exec/stats refusal travels as the single `veltile.dev/error/v1` stdout document (kind `unsupported`, exit 3; stderr empty) | **Live preview verification 2026-12-24: PASS (stopped import, custody, status, refusal pins)** — live stopped import of the 0.1.3 release bytes on a real UTM 5.0.9 installation: search-only custody of UTM's Documents directory confirmed before any Apple Event, `prepare --confirm` exit 0 with the bound receipt (fresh UUID, exact config, staged package inode recorded), owned-provider `status` reading `utm_provider_stopped` (`steady: false`), the designed refusals pinned live — `prepare` without `--confirm` exit 4, static `plan` reporting `utm-apply-blocked`, `apply` and `destroy` (preview and `--confirm`) exit 3 before any provider contact — and a guarded lab-tooling cleanup with the registered UTM fleet identical before and after; records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r16-lab-utm-preview/` (label `multi-os-campaign-2026-12-24`). The earlier `04baeed9` stopped-import debug run (**pre-release-lab-2026-12-23**; stopped import with independent UUID, path and stopped-state verification) stays on record as a mocked run, now superseded by this live import; plus **offline-fake** orchestration tests against a fake `utm` binary (`tests/utm_project_preview.rs`). **Implemented-provider live verification 2026-12-24: PASS (prepare → apply → stop → destroy on one guest/one host)** — the full implemented chain ran on a real UTM 5.0.9 installation, on the rc-tip bytes (vmcrate `222bb6e…`, built `--locked --release` from a clone of the read-only primary; the binary reports "vmcrate 0.1.3" — the 0.1.3+ bytes this release promotes): `prepare --confirm` exit 0 in ~5 s (fresh UUID, bound receipt, staging 0700/0400; the registered package, its inode and the exact config verify against the receipt), `apply` ~3.6 s to the owned started readback (the UTM fleet shows exactly the import UUID started, the other 21 guests unchanged; the wrapper's exit-code echo was lost to a test-infrastructure date-format bug — the acceptance proof is the owned state readback plus the idempotent `apply` re-run, exit 0), `status` reading the owned provider observation `utm_provider_started` (`steady: false`, binding honestly unknown `utm_no_authenticated_guest_binding`), checked `stop` exit 0 in ~3 s (fleet row stopped), then `destroy` preview listing the registered package (exit 0) and `destroy --confirm` exit 0 in ~3 s (registered package absent, private staging absent, machines record empty; the whole registered fleet of 22 guests identical before and after — diff empty — and the candidate VM outside the project untouched, its media digest identical to the pre-lab values); the designed refusals pinned live on the same bytes (`prepare` without `--confirm` exit 4, nothing imported; a tampered registered config +1 byte refused pre-dispatch, exit 6, "UTM configuration no longer matches the receipt", phase untouched; `stop --force` on the started machine refused typed Unsupported, exit 3, no dispatch; `exec` refused with the agent-absent OSStatus −2700 text, management-failure exit 200; `stats` refused typed, exit 3, error document kind `unsupported`) — records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r19-lab-utm-full/` (`RESULT.tsv`, per-step files, ledger notes; label `utm-implemented-chain-2026-12-24`). Honest scope: single guest, single host; CLI only — `tui` was not exercised; the guest channel stays the designed typed agent-absent refusal on this diskless profile (no SPICE channel), and the dashboard destroy refused UTM targets by design (the r19-era scope; 0.1.5 admits the dashboard destroy under the exact package identity — the 0.1.5 lane below). The implemented chain's fail-closed refusals stay pinned offline as well (registered-machine CLI tests plus backend fake-runtime unit tests). **0.1.5 release lane 2026-12-26: PASS on the same-pin rebuild (the three new UTM surfaces live)** — vmcrate rebuilt from the release pin `cfcf988a` (binary SHA-256 `9331f2db…` — same source and toolchain as the released bundle binary `49733e95…`, but not the bundle binary itself), real UTM 5.0.9 on the lab host, the lane's boot media digest-pinned (`sha256:3a57cd7c…`, kernel family `53a3e6a7…`, byte-identical to the r19 media): `prepare --confirm` → the stopped import with the bound receipt (the registered package's path, device, inode and configuration digest recorded), `apply` → the owned started readback (3 s), `status` honest (`utm_no_authenticated_guest_binding`, `steady: false`, exit 1 by design), plain `stop` → the owned stopped readback (3 s), and the tamper pin: an edited registered configuration makes `apply` refuse PRE-dispatch (exit 6) with the registry byte-identical. The three new UTM features live: the exec typed refusal visible in `-o json` (the additive `error.exit_code: 3` field; exit code and stderr text unchanged — the plain refusal exit 200 pinned alongside), `stop --force` as a typed refusal before any record change (registry sha256 byte-identical before/after, the fleet row still started, then the plain stop exit 0; `project stop` has no `-o json` mode — the refusal contract there is text-only), and the dashboard (TUI) destroy under the exact package identity — the ticket identity triple proven against the live package, the real deletion effects proven (registered package and private staging absent, the registry clean) and the fleet identical before/after: the FIRST live exercise of that path. Honest scope: one guest on one host; the destroy refusal branches remain offline-pinned (the success path is the live claim) — records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r28-lab-utm/` (`RESULT.tsv`, per-step files, ledger notes; label `pre-release-lab-2026-12-26`). **Post-release bundle-byte lane 2026-12-26: PASS (all legs on the 0.1.6 bundle bytes)** — the full chain, all three feature legs and the negative pins re-run on the TRUE 0.1.6 bundle binary (SHA-256 `90885bd2…`, `vmcrate --version` = "vmcrate 0.1.6"; input identity asserted at lane start and re-checked at lane end; no rebuild, no clone): `prepare --confirm` (the stopped import, 4 s) → `apply` (the approved launch, 2 s) → honest `status` → the exec typed refusal in `-o json` (exit 3, the additive `error.exit_code: 3` field; the plain refusal exit 200) → `stop --force` typed refusal (registry byte-identical) then the checked stop exit 0 → the scripted-PTY dashboard destroy (the ticket triple vs the live package, package-absence proof, the fleet identical before/after) → the tamper pin exit 6 pre-dispatch; 29/29 product steps exit 0 — records in `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r30-lab-utm6/` (`RESULT.tsv`, per-step files, ledger notes) |

## Not verified in this release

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
  two boots). The lane is closed as **not-pursued**: the disposable Windows guest was
  backed up (the `r29-lab-windows` round, 2026-12-26) and deleted from the lab fleet
  (the 2026-12-27 fleet cleanup), so the one-time interactive spice-guest-tools
  install it would have needed is off the table — no Windows lane exists at 0.1.7;
  the PE32+ cross-link recipe and the guest payload (`run-lab.ps1`) stay on record
  with no live lane (`~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r16-lab-windows/`,
  `r29-lab-windows/`).
- x86-64 hosts — not claimed. **multi-os-campaign-2026-12-24, x86-64 emulated lane
  (PARTIAL):** musl x86-64 binaries of both products ran in a real emulated x86-64
  guest (lab-local QEMU 10.2.4 TCG, Alpine 3.25.1 virt; not native KVM, not bare
  metal): versions report correctly, `validate` and `status` behave read-only, and the
  product's platform gate refused linux/x86_64 live with the designed typed refusal
  (exit 3, "x86-64 Linux hosts are not a verified profile of this candidate") — pinned
  as designed. The UTM AppleScript VM-creation route was blocked (-1712) and is
  documented (`~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r16-lab-x64linux/`).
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
- **pre-release-lab-2026-12-26** — the 0.1.5 pre-release lab runs on the released
  0.1.5 bytes (the `v0.1.5` tags on both repositories; the release pair vmcrate
  `cfcf988…` / vmicro `dea0b470…`; sessions recorded 2026-12-26 UTC), all three
  lanes PASS: the `macos/arm64 micro/micro` clean-profile install is a live run on
  real hardware; the `linux/arm64 micro/micro` run is laboratory evidence in the
  disposable nested lane (direct Apple VZ L1, nested KVM, run as root), CLI-only;
  the `macos/arm64 full/utm` lane is one guest on one host (a real UTM 5.0.9
  installation), with the dashboard destroy success path live and the destroy
  refusal branches offline-pinned. The macOS and Linux lanes ran — and
  digest-verified — the guest image `sha256:ffe44212…`; the UTM lane digest-pinned
  its own boot media (`sha256:3a57cd7c…`, kernel family `53a3e6a7…`). Step records
  live outside the repository under
  `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/` (`r28-lab-macos/`,
  `r28-lab-linux/`, `r28-lab-utm/`); see the Evidence column and the
  [release notes](releases/0.1.5.md).
- **pre-release-lab-2026-12-26 (0.1.6)** — the 0.1.6 pre-release lab runs on
  the released 0.1.6 bytes (the `v0.1.6` tags on both repositories; the
  release pair vmcrate `bbb15ca…` / vmicro `feb9c51…`; sessions recorded
  2026-12-26 UTC), both P0 lanes PASS: the `macos/arm64 micro/micro`
  clean-profile install is a live run on real hardware; the `linux/arm64
  micro/micro` run is laboratory evidence in the disposable nested lane
  (direct Apple VZ L1, nested KVM, run as root), CLI-only — the Linux TUI set
  is not exercised. There is no UTM lane this release — the UTM surface is
  unchanged since 0.1.5, and the 0.1.5 UTM verification stands on the 0.1.5
  bytes. Both lanes ran — and digest-verified — the new guest image
  `sha256:b0c810b6…`. The probe-retry and EAGAIN-retry paths were not
  exercised live (no deadline miss and no `EAGAIN` contention on these
  hosts); both stay unit-tested. Step records live outside the repository
  under `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/`
  (`r29-lab-macos/`, `r29-lab-linux/`); see the Evidence column and the
  [release notes](releases/0.1.6.md).
- **pre-release-lab-2026-12-27 (0.1.7)** — the 0.1.7 pre-release lab runs on
  the released 0.1.7 bytes (the `v0.1.7` tags on both repositories; the
  release pair vmcrate `c497569…` / vmicro `1d6ca38…`; sessions recorded
  2026-12-27 UTC), both P0 lanes PASS: the `macos/arm64 micro/micro`
  clean-profile install is a live run on real hardware; the `linux/arm64
  micro/micro` run is laboratory evidence in the disposable nested lane
  (direct Apple VZ L1, nested KVM, run as root), CLI-only — the Linux TUI
  set is not exercised; nested ≠ bare metal. There is no UTM lane at 0.1.7 —
  the UTM surface is unchanged since 0.1.5, and the 0.1.5 UTM verification
  plus the post-release 0.1.6 bundle-byte UTM lane (`r30-lab-utm6/`,
  2026-12-26, all PASS) stand. Both lanes ran — and digest-verified — the
  new guest image `sha256:14fc2d55…`. The probe-retry path has one live
  cold-apply observation consistent with a single absorbed miss (macOS —
  timing-consistent inference; the attempt count is not observable on
  success), while the EAGAIN-retry path was not exercised live (no `EAGAIN`
  contention on these hosts) and stays unit-tested. Step records live
  outside the repository under
  `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/`
  (`r32-lab-macos/`, `r32-lab-linux/`); see the Evidence column and the
  [release notes](releases/0.1.7.md).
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
  a host or a profile. Step records live outside the repository under
  `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r16-lab-…/`; see the
  [release notes](releases/0.1.3.md).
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
[docs/releases/](releases/0.1.7.md).
