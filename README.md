# vmcrate

<p align="center"><img src="docs/assets/kraken.png" alt="vmcrate mascot — the kraken" width="160"></p>

**vmcrate operates declarative VM projects for safe AI agent work.** A project is one
manifest — `apiVersion: veltile.dev/v1alpha1`, `kind: Project` — listing the machines it
wants. One command surface drives it:

```
vmcrate project <validate|plan|prepare|apply|status|exec|stats|tui|logs|stop|destroy>
```

> [Русская версия](README.ru.md) · [User wiki](wiki/README.md) · [Documentation index](docs/README.md)

The release (0.1.5) ships this surface only. The earlier imperative
VM manager and its commands (`create`, `start`, `rm`, `compose`, `run`, `init`, …),
GUI desktop mode, host mounts, secrets, OAuth, sandboxes, Sandboxfile, and the vetu
driver were removed; release history lives in Git. Hyper-V is not a project driver:
its adapter code stays in the tree, unreachable from the shipped surface, for the
future Windows work.

## What a project gives you

- **Declare machines, not scripts.** The manifest names each machine's mode, driver,
  pinned image, resources and policy. `project apply` starts exactly what the manifest
  admits, in `dependsOn` order (machines that do not depend on each other start in
  name order) — no implicit replacement, no adoption of foreign VMs.
- **Deny by default.** A machine can do nothing to the host unless the manifest grants
  it. `policy.exec: allow` is what enables `project exec`; everything else — host
  transfer, TTY, guest networking — is denied or refused by this release.
- **Typed results.** Every command exits with one of the documented codes below and can
  print one versioned JSON document instead of text.
- **Static planning.** `project plan` shows what an apply would do without contacting
  a provider, writing state, or downloading anything.

## Requirements

| Profile | Host | Runtime | Guest |
|---|---|---|---|
| `macos/arm64 full/tart` | Apple Silicon Mac | [Tart](https://tart.run) 2.42.x | Linux arm64 |
| `macos/arm64 micro/micro` | Apple Silicon Mac | pinned `vmicro` binary (Apple Virtualization) | Linux arm64 |
| `linux/arm64 micro/micro` | arm64 Linux host | pinned `vmicro` binary (Firecracker/KVM) | Linux arm64 |
| `macos/arm64 full/utm` (preview; apply blocked) | Apple Silicon Mac | UTM 5.0.9 in `/Applications/UTM.app` (stopped-import preview) | Linux arm64 bundle, imported stopped and never booted |

Everything else — Windows hosts, x86-64 hosts, `vetu`, Hyper-V (not a project
driver), any other mode/driver
pair — is refused with a typed `unsupported` result (exit 3). Guests are Linux arm64
only. `mode` and `driver` must be set explicitly on every machine; nothing is defaulted.

The `micro` driver consumes a separate, pinned `vmicro` binary: point `VMCRATE_MICRO_BIN`
at it and, optionally, `VMCRATE_MICRO_SHA256` at its expected SHA-256 so every invocation
is verified before it runs. See the [vmicro contract](docs/micro/contract.md).

## Install

Download a release artefact and its checksums from the release page:

- `vmcrate-<version>-aarch64-apple-darwin.tar.gz` — the macOS/arm64 binary
- `SHA256SUMS` — SHA-256 of every artefact
- `BUILD-MANIFEST.json` — what was built, from which revisions

The artefacts are produced by `scripts/rc-build.sh` in this repository.

```bash
shasum -a 256 -c SHA256SUMS          # must say OK for the tarball
tar -xzf vmcrate-<version>-aarch64-apple-darwin.tar.gz
install -m 0755 "vmcrate" /usr/local/bin/vmcrate
vmcrate --version
```

`/usr/local/bin` stands for any directory on your `PATH`.

## Quickstart — full VM on macOS (Tart)

Existing projects must keep their original manifest path. Pass it with `-f` (or positionally for `validate`). Moving the file changes project identity. Existing Tart records retain their original VM names.

Save this as `veltile.yaml`:

```yaml
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: dev
    mode: full
    driver: tart
    image: ghcr.io/cirruslabs/ubuntu
    imageDigest: sha256:9e9d40768b0ebc54a2f63077bfd248c69c9f9bf0246539aa3d8668f5d0b35723
    resources:
      cpu: 2
      memory_mib: 2048
    policy:
      exec: { mode: allow }
```

The repository name carries no tag; the `imageDigest` is the pin, and it must be the
digest you actually admit. `project apply` never downloads: pull the pinned
reference into the local Tart cache yourself first.

```bash
tart pull ghcr.io/cirruslabs/ubuntu@sha256:9e9d40768b0ebc54a2f63077bfd248c69c9f9bf0246539aa3d8668f5d0b35723
```

Then run the project:

```bash
vmcrate project validate veltile.yaml
vmcrate project plan -f veltile.yaml
vmcrate project apply -f veltile.yaml
vmcrate project status -f veltile.yaml
vmcrate project exec -f veltile.yaml dev -- uname -m
vmcrate project stats -f veltile.yaml dev
vmcrate project stop -f veltile.yaml
```

`stop` keeps the disk. Fresh `apply` and ordinary `stop` are available for Tart;
reapplying a running Tart VM leaves it unchanged only when the exact recorded
process identity is verified. Resuming a stopped Tart VM and destroying a Tart
VM are refused from both CLI and TUI. The project does not adopt or delete a VM
by name. To allow networking, add `network: { mode: allow }` on the Tart
profile; guest traffic then uses Tart's shared NAT.

## Quickstart — microVM (macOS or arm64 Linux)

A micro machine runs from a local image bundle — a directory holding `vmlinux` and
`rootfs.ext4` — pinned by digest. The path is resolved relative to the manifest.

```yaml
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: sandbox
    mode: micro
    driver: micro
    image: images/micro-linux-arm64
    imageDigest: sha256:04cbad81b6c9f7b5608c8aeecddff57a3a836601169405847dc90f9aa03d6e3f
    resources:
      cpu: 1
      memory_mib: 512
    policy:
      exec: { mode: allow }
```

```bash
vmcrate project validate veltile.yaml
vmcrate project apply -f veltile.yaml
vmcrate project exec -f veltile.yaml sandbox -- /path/to/program
```

The `imageDigest` in this example is an illustration — replace it with the digest of
the bundle you actually run. There is no vmcrate command that computes a bundle
digest: micro bundles are published content-addressed by the vmicro tooling
(`vmicro image add` / `vmicro image resolve`, see the
[vmicro contract](docs/micro/contract.md)), so take the digest from the bundle's
producer or publishing record. A micro machine has no network device;
`network: { mode: allow }` is refused for it.

## Commands

| Command | Effect |
|---|---|
| `vmcrate project validate FILE` | Check the manifest against the schema; no provider, no state. |
| `vmcrate project plan` | Show the actions a local apply would take. Static by contract. |
| `vmcrate project prepare` | UTM preview only (macOS/arm64): with `--confirm`, register one reviewed, digest-pinned, diskless UTM bundle as a stopped import; never boots, resumes, retries, adopts by name or deletes. `apply` stays blocked for this profile. |
| `vmcrate project apply` | Start the admitted machines in `dependsOn` order; machines that do not depend on each other start in name order. |
| `vmcrate project status` | Observed state of the project's machines. |
| `vmcrate project exec MACHINE -- ARGV…` | Run argv inside an admitted guest. No shell interpolation. |
| `vmcrate project stats MACHINE` | Guest-agent metrics for one machine. |
| `vmcrate project tui` | Live status and guest-metrics dashboard; press `p` for the shared read-only plan, `a` to preview Apply, `s` to preview a normal Stop, and `d` to preview deletion of stopped microVMs. Confirm Apply/Stop with `y`, or deletion with uppercase `Y`; ambiguous runs are refused instead of recovered automatically. Press `e` to enter a JSON argument array (for example `["/usr/bin/true"]`), then explicitly confirm Exec for the selected run; `l` opens the same bounded, read-only Logs as the CLI. The metrics toggle (key `m`) shows the same guest sample as `project stats` for the selected machine's verified run. |
| `vmcrate project logs MACHINE` | Bounded tail of one machine's provider log stream. |
| `vmcrate project stop` | Stop this project's machines; disks are retained. |
| `vmcrate project destroy` | Preview owned disks of stopped microVMs; `--confirm` removes them after ownership checks. Tart is refused. |

`plan`, `prepare`, `apply`, `status`, `exec`, `stats`, `tui`, `logs`, `stop` and
`destroy` take `-f FILE` (default `veltile.yaml`). `exec` takes `--timeout N` (seconds,
1–300, default 30) before `--`. Global flags: `-v`/`-vv` raise stderr log levels, `-q`
silences them. `validate`, `plan`, `status`, `exec` and `stats` accept `-o human`
(explicit text) or `-o json`; `apply`, `prepare`, `stop`, `destroy`, `logs` and `tui`
take no `-o`.

## Output: rows or one JSON document

Without `-o json`, commands print tab-separated rows for a terminal: `plan` prints
`machine<TAB>action` rows, `status` prints `machine<TAB>runtime<TAB>phase` rows, and
`validate` prints one verdict line or one `field: code (layer)` line per violation.
`stats` is the exception: it prints the `veltile.dev/stats/v1` JSON document by
default, exactly as with `-o json`; only `-o human` renders the sample as
`name<TAB>value` lines.

With `-o json`, stdout carries exactly one versioned document:

| Document | Produced by |
|---|---|
| `veltile.dev/validate/v1` | `validate -o json` |
| `veltile.dev/plan/v1` | `plan -o json` |
| `veltile.dev/status/v1` | `status -o json` |
| `veltile.dev/exec/v1` | `exec -o json` |
| `veltile.dev/stats/v1` | `stats` (default and `-o json`) |
| `veltile.dev/error/v1` | any command that fails under `-o json`, and `stats` whenever its output is not `human` (default included) |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. For `status`/`stats`: every admitted machine is in a confirmed steady state. |
| 1 | Invalid spec, unknown machine, or a refusal that happened before any effect. For `status`/`stats` also: a machine is not in a confirmed steady state (the rows say which). |
| 2 | Command-line usage error. |
| 3 | Unsupported: the (host, mode, driver, target) tuple is not a claimed profile. |
| 4 | Denied by project policy. |
| 5 | Busy: another cooperating process holds the project lock; nothing happened. |
| 6 | Timeout or uncertain: an effect may have happened, the outcome is unknown. |
| 7 | Provider failure reported by the runtime. |
| 200 | `exec` without `-o json` only: the management plane failed. |
| other | `exec` only: the guest command's own exit status. |

## Resource limits

Admission enforces 1–8 vCPUs and 256–8192 MiB of RAM per machine, and 8 vCPUs /
8192 MiB total per project. Omitted values default to 1 vCPU and 512 MiB. The manifest
fields `profile`, `ttl` and `disk_gb` are refused by this release, as are `routes`
(no runtime serves them) and every `policy.transfer`/`policy.tty` grant.

A failed start has two kinds with different ways out; the recovery document sorts
them by the status output: [docs/recovery.md](docs/recovery.md).

## Safety model

- Deny by default: a machine without an explicit `policy.exec: { mode: allow }` cannot
  be entered with `project exec`; `policy.network` is grantable only on the Tart profile.
- A project owns only the machines it created. Tart VMs are named
  `veltile-p<project hash>-<machine>`, and no command adopts, stops or deletes anything
  else — an ordinary VM that happens to match a machine name is never addressed.
- Project state lives under the vmcrate state directory in a scope keyed by the
  canonical manifest path. Upgrading from an earlier release leaves all old VMs, disks
  and state untouched and unadopted; there is no automatic conversion.
- `plan` writes nothing and contacts no provider; `apply` re-checks the whole admission
  under the project lock before its first effect, so a manifest that changed between
  `plan` and `apply` is re-admitted, not assumed.

## Evidence status

| Profile | Evidence |
|---|---|
| `macos/arm64 full/tart` | Earlier live evidence: TUI Plan, fresh Apply and ordinary Stop; CLI guest Exec/Stats/Logs. CLI Destroy passed on an older revision only and is now intentionally refused. No fresh full E2E is claimed for the new dashboard flows. |
| `macos/arm64 micro/micro` | An earlier Apple Virtualization CLI E2E passed. **Earlier TUI HOLD:** Apply passed, but Stop could not prove the process identity (`cannot read process identity`); no end-to-end PASS for the current candidate. |
| `linux/arm64 micro/micro` | **Nested lab PASS:** Firecracker/KVM on Linux ARM64 as root, both with a direct Apple Virtualization lab and in UTM. Earlier TUI checks covered Plan, cancellation, Apply, Stop, resume with data retained, and confirmed Destroy with empty state. An earlier UTM candidate passed 26 checks, including guest Exec/Stats and isolation. A native Linux preflight receipt is not live VM evidence. Native bare metal, non-root and x86-64 remain unverified. |
| `macos/arm64 full/utm` (preview; apply blocked) | Offline coverage only: `validate`, static `plan` (`utm-apply-blocked`) and the `prepare --confirm` stopped-import paths run against a fake `utm` binary. The recorded stopped-import debug run `04baeed9` (carried by the pre-release-lab-2026-12-23 label) is a mocked record, not a live import. No live VM is claimed for this profile. |
| Windows and x86-64 hosts | Not claimed. Windows CI tests fail-closed host behavior; it does not exercise Hyper-V. |

These results are not interchangeable: the nested Linux run does not establish
production-host support, and no live route between guests is implemented. See the [support matrix](docs/support-matrix.md), [E2E recipe](docs/e2e.md), and the
[release notes](docs/releases/0.1.5.md).

## Development

```bash
./scripts/check.sh --baseline
cargo check --locked --all-targets --target x86_64-pc-windows-msvc
```

The baseline runs format, Clippy with warnings as errors, the workspace tests and their
inventory, doctests, the documentation checks and the available dependency tools. The Windows
cross-check needs the `x86_64-pc-windows-msvc` target (`rustup target add
x86_64-pc-windows-msvc`); it is what catches Unix-only code leaking into a shared path, so it is
part of the gate and not optional. This is the local gate every change must pass;
[CONTRIBUTING.md](CONTRIBUTING.md) explains each step. CI
([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs every lane of it except the
Windows cross-check, which stays local-only, and adds: clippy and `cargo check` against the Linux
cross targets `aarch64-unknown-linux-musl` and `x86_64-unknown-linux-gnu`, the SBOM generator
tests, a second full test + inventory lane on ubuntu, rustdoc with `-D warnings`,
`cargo deny check advisories`, and `typos`.

The test suite uses fake provider binaries and temporary state directories only; no
test starts a real VM. SBOM and third-party licence reports are generated offline by
`scripts/sbom.py` and `scripts/check-licenses.sh` — see [docs/sbom.md](docs/sbom.md).

## License

Distributed under MIT OR Apache-2.0, as declared in `Cargo.toml`; the full
texts are [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
