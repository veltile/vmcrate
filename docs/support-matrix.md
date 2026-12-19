# Host and backend support matrix

Evidence labels are used precisely, four distinct marks:

- **build-verified** — compile/target-check evidence only; no behavior ran.
- **implemented (shim-tested)** — the code path exists and passes shim / fake-binary tests (imitation); shim tests are never live proof.
- **host-probed** — a host facility was checked, but the VM path itself was not run.
- **live-verified** — a real VM run performed in this workspace.

“Live smoke” records only checks performed in this workspace; it does not imply full feature parity.

## Host × backend × guest × GUI × mode matrix

| Host platform | Backend | Guest OS | GUI | Run mode | Create and lifecycle | SSH access, secrets, provision | Host mounts | Guest networking | Evidence and status in this workspace |
|---|---|---|---|---|---|---|---|---|---|
| macOS on Apple Silicon | Tart | macOS, Linux | Yes (window) | GUI + headless | Supported | Supported by the command path when the image provides SSH | Supported subject to mount policy | Managed peer links supported between Tart VMs | **live-verified**: Ubuntu clone/start/IP/stop/delete smoke (2026-12-10); SSH key setup, mounts, managed networking, secrets/OAuth, Docker transport were not live-tested |
| Linux with Tart installed | Tart | macOS, Linux | Yes (command path) | GUI + headless | Adapter host gate accepts; runtime depends on Tart's Linux support | Supported by the command path when the image provides SSH | Supported subject to mount policy | Managed peer links supported by the command path | **implemented (shim-tested)** only; no Linux host was available for a live check |
| Linux | Vetu | Linux | No — headless-only; vmcrate rejects GUI | Headless | Supported | Supported by the command path when the image provides SSH | Rejected by vmcrate | Default Vetu network is host-local; managed peer links rejected | **implemented (shim-tested)**; no Linux host or Vetu binary was available for live validation |
| Windows x86_64 / aarch64 | Hyper-V (`hyperv`, `hyper-v`) | Windows, Linux (capability tables present; guest profiles reserved) | Yes via `vmconnect` (Enhanced Session viewer) | GUI + headless | Adapter implemented: differencing clone, resource management, lifecycle, per-VM registry | SSH/SCP command path toward reported IP; guest-side integration was never exercised | Limited one-way push-copy snapshot at start | Managed peer links rejected | **implemented (shim-tested)**; no live Windows host was available; Windows guest profiles remain reserved pending host and guest gates |
| macOS on Apple Silicon | micro (`micro`, Virtualization.framework) | Linux | No — headless | micro | vmicro VZ helper boots Linux guests | Guest access via vsock | Contract copy-in/export-diff | vsock agent transport | **live-verified**: micro guest boot and VZ path verified |
| Windows x86_64 | micro (`micro`, Hyper-V) | Linux | No — headless | micro | Hyper-V micro path uses an EFI-stub image and AF_HYPERV bridge | Guest access via AF_HYPERV named pipe | Contract copy-in/export-diff | AF_HYPERV bridge | **build-verified** + **host-probed**: the `--bin vmicro` Windows cross-check now PASSES (review §6 compile block fixed; transport is parametric over the named pipe, `stop` routes Hyper-V instances through the provider); PowerShell argv planners tested; native windows tests and live verification still need a Hyper-V host |
| Linux x86_64 | micro (`micro`, Firecracker) | Linux | No — headless | micro | Firecracker jailer, netns, and seccomp path | Guest access via vsock-over-UDS Firecracker framing | Contract copy-in/export-diff | vsock-over-UDS Firecracker framing | **host-probed**: implementation and host setup path checked; live verification needs a KVM host |
| Any host | AVF (`apple` alias), QEMU | Not applicable | — | — | Reserved; selection fails closed | Not available | Not available | Not available | No adapter implementation |

## Native projects beta

**Pipeline: implemented (fail-closed provenance checks).** The release
workflow requires an exact vmicro kernel artifact run ID and SHA-256, checks
the downloaded bytes against that digest and the checked-out vmicro pin, and
records source/toolchain provenance in the build manifest. Missing provenance
or mismatches fail the job; there is no latest-run fallback. A live VZ smoke
was **not performed** for this package. Nothing was published. Ad hoc helper
signing does not equal publisher signing. See [Native projects](native-beta.md).

## Profile and driver axes

`create`/`init` select the hypervisor with `--driver` (`--backend` is the
deprecated alias with the same values; passing both is a conflict). The
machine mode a VM runs in derives from that driver (or from a `--sandbox`
profile, which implies its driver) and is persisted as the per-VM `MODE=`
conf key at create time; `ps` and the TUI render it, falling back to `full`
for confs that predate M1.4.

| Driver (`--driver`) | Sandbox profile | Machine mode (`MODE=`) | Notes |
|---|---|---|---|
| `tart` | `tart-macos`, `tart-linux`, `tart-linux-rosetta` | `full` | Complete guest machine; macOS/Linux guests |
| `vetu` | `vetu-linux` | `full` | Complete guest machine; Linux guests, Linux hosts |
| `hyperv` | `hyperv-windows`, `hyperv-linux` | `full` | Complete guest machine; profiles reserved pending live host proof |
| `micro` | `micro-linux` | `micro` | microVM via the external pinned vmicro binary (`docs/micro/contract.md`); Linux guests, headless, NIC-less v1 |
| `avf` / `qemu` | — | — | Reserved; selection fails closed |

## Additional capability notes

- The microVM runtime is the separate `github.com/bewray/vmicro` project,
  consumed by this repository as an external pinned binary through the
  `micro` driver adapter (`backends/micro.rs`). The adapter is **implemented
  (shim-tested)**. The macOS Virtualization.framework path is **live-verified**.
  Windows Hyper-V and Linux Firecracker paths are **host-probed**; their live
  guest runs require Hyper-V and KVM hosts respectively.
- The vmicro binary can be independently pinned with `VMCRATE_MICRO_SHA256`;
  the resolved executable is hashed before every invocation and a mismatch
  fails closed. **Implemented (shim-tested)** (`tests/micro_integrity.rs`).
  This covers the binary only — helpers, loaded dependencies, and guest
  images are not covered by this check.
- Guest stats (`vmcrate stats`) return a typed, versioned sample with an
  explicit status (`ok/unsupported/unreachable/absent/record_error`) — never
  a zero-filled guess. The micro path reads vmicro's guest collector; the
  full-VM path is explicit `--via-ssh` for registered Linux full VMs only.
  **Implemented (shim-tested)**; no live guest sample has been compared
  against an independent reference yet.
- `vmcrate info <vm> --json` prints a versioned report: identity (name,
  backend, mode, os, image), recorded spec, one bounded observation
  snapshot (state, source label, timestamp, error) and the micro runtime
  incarnation. **Implemented (shim-tested)**.
- `vmcrate exec --timeout <seconds>` forwards the guest deadline to vmicro
  (`--timeout-ms`) and kills a child that outlives the independent host
  budget, reporting exit 124. `exec cancel <id>` is not implemented (it
  needs the vmicro EXEC2/CANCEL path). **Implemented (shim-tested)**.
- Compose lifecycle preview (`vmcrate compose plan [--json]
  [--expect-plan-id ID]`) is a read-only admission surface; the plan ID is a
  fingerprint, not an authorization token (ADR 0004). **Implemented
  (shim-tested)**.
- HTTP policy inspection (`vmcrate policy validate|explain`) is a local,
  VM-independent surface and prints redacted results only. **Implemented
  (shim-tested)**.
- Delegated micro spawns carry a flat `owner_run_id` binding into the vmicro
  runtime record; the delegated command stays host-side. Image resolution
  accepts a local bundle (`--image`) or resolves a digest through the
  vmicro image manifest (`vmicro image add|resolve`, content-addressed
  bundles); unknown digests and unusable sources fail closed.
  **Implemented (shim-tested)**; the delegation profile is not live-verified
  end to end.
- Full-VM tracks are Tart (macOS), vetu (Linux), and Hyper-V (Windows).
- `ps` / `list` combine the Tart and Vetu instance registries. Hyper-V registry
  enumeration in `ps` is follow-up work, not landed.
- `doctor` checks are advisory: they report host status and never fail the
  command.
- Compose's mixed-backend selection/routing test uses Tart and Vetu shims.
  Local image cloning across backends is rejected.
- Vetu is headless and vmcrate rejects GUI, host mounts, and Rosetta for it.
  Hyper-V GUI targets the `vmconnect` Enhanced Session viewer.
- Tart is the only backend accepted for vmcrate-managed Compose `links` and
  peer-network operations.
- Rosetta is a Tart/macOS-host capability for supported Linux guests. It was
  not exercised in the live smoke and is not offered by Vetu or Hyper-V.
- Docker socket forwarding is a separate, explicit Linux-guest feature over
  SSH. It grants guest processes the host Docker daemon's authority. A live
  guest forwarding check was not performed; it is not offered on Hyper-V.
- OAuth provider flows and remote provisioning were not exercised against
  live services or guests.

## Windows host compile status

The Windows compile seam sweep brought the MSVC cross-check to 0 errors:
`cargo check --locked --target x86_64-pc-windows-msvc` is green, and the pinned
CI `check-windows` job is a hard gate. This is compile evidence only; no live
Windows host run has happened.

## Host evidence

On 2026-12-10 the available host reported macOS 27.0, arm64, Tart 2.42.0, and
completed the live Ubuntu lifecycle smoke. Vetu, Docker CLI, and a Linux or
Windows host were unavailable. The macOS micro path (VZ helper + vsock guest
boot) was subsequently live-verified in this workspace (see the matrix row
above and the backlog live gates); live `agent_ready`, `session_teardown`, and
`wall_clock_expired` measurements remain shim-tested only.
