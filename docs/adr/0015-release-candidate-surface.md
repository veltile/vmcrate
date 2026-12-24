# ADR 0015: The release-candidate surface — one declarative project contract

Status: accepted for 0.1.0-rc.1; released as 0.1.1 (2026-12-20).
Date: 2026-12-19.
Scope: `vmcrate` product surface, its exit codes and output documents, and the
removal of the legacy imperative VM manager.

Post-0.1.1 amendment: new projects default to `veltile.yaml`, new Tart
names use `veltile-p…`, and native bundles use Veltile identifiers and
`VELTILE_ALLOW_UNPINNED_KERNEL`. Older manifests must be addressed at
their original path with the original state directory. Existing Tart
records remain valid after owner, generation and exact name checks.
After 0.1.1 the surface also gained `project prepare`, which registers
one reviewed UTM diskless bundle, stopped, and never boots it — the
preview profile `macos/arm64 full/utm` (`driver: utm`; apply blocked),
documented in [../utm-project.md](../utm-project.md). The verb list in
the Decision below predates this amendment. The identifiers below
describe the shipped 0.1.1 release.

Amendment (0.1.1): the surface described here was released as 0.1.1 on
2026-12-20 ([release notes](../releases/0.1.1.md)). Since rc.1 the dead
configuration layer, the dead `api` wrappers and the dead agent-sandbox guest
tree are removed; `VMCRATE_VM_NAME_PREFIX` is no longer read — the only
breaking change since rc.1; the MIT and Apache-2.0 license texts were added;
the `imageDigest` refusal names the machine, the bundle and both digests; and
the runbook in `docs/e2e.md` states the state-root formula, the micro nonce
bundle and the guest-status clamp as observed. The evidence changed:
`macos/arm64 micro/micro` now carries a full live-run PASS (2026-12-20, the
nonce marker included), and the Firecracker path of `linux/arm64 micro/micro`
is not claimed — the first live attempt on 2026-12-20 showed the rc.1 path
did not run end to end.

Amendment (post-0.1.4): the guest image digest is version-sensitive by
design. The guest crates inherit the workspace version
(`version.workspace = true`), so a workspace version bump changes their
package metadata and therefore the linked `vmagent` bytes even when the
guest sources are byte-identical — and the digest, which chains over the
rootfs that embeds `vmagent` verbatim, changes with them. Every release
consequently rebuilds and re-verifies the whole image chain (agent, rootfs,
digest) instead of assuming byte stability. Both observed digest changes
followed version bumps: 0.1.2 → 0.1.3 rode the strict-campaign guest-source
edits on top of the version bump, and 0.1.3 → 0.1.4 was version metadata
alone — control builds reproduced the 0.1.3 agent bytes from
version-reverted 0.1.4 metadata, isolating the bump as the sole cause
(recorded with the 0.1.4 release inputs).

## Context

Through 0.1.0-beta.2 vmcrate shipped an imperative, Docker/Compose-compatible
VM manager (create/start/stop/ps-style verbs over named VMs, SSH guest access,
host mounts, a secrets store, an agent-delegation route, a compose-compatible
project layer). That surface accumulated mechanisms the product never
evidenced end to end, and its documentation and tests described a manager that
no profile of the release candidate claims. The rc branch therefore removes
the legacy manager from the CLI and the library
(`remove(rc): strip the legacy VM-manager surface from the CLI and library`,
`refactor(rc): remove already-dead compose modules`,
`test(rc): drop legacy suites, trim the harness, add the removal guard`,
`chore(rc): remove legacy-manager documentation`) and ships one contract
instead. What remains is the declarative project surface developed for the
native beta (ADR-0013) plus the full/tart profile.

## Decision

### One declarative surface

The rc ships exactly one product surface: `vmcrate project
<validate|plan|apply|status|exec|stats|logs|tui|stop|destroy>` over a
versioned manifest (`apiVersion: veltile.dev/v1alpha1`, `kind: Project`,
[ADR-0012](0012-project-config-schema.md)). Every other subcommand is refused
by the argument parser before any state directory, log file or provider
binary is touched; the refusal is pinned by the parser-level removal guard
(`tests/legacy_removed.rs`). There is no second CLI, no hidden compatibility
mode, no alias. The TUI is a view of the same project scope, reachable only as
`project tui -f <manifest>`.

### The API group and the document schemas are `veltile.dev/*`

The organisation behind the product was renamed to `veltile`, and the release
candidate carries the rename into the contract: the manifest API group is
`veltile.dev/v1alpha1`, and every JSON document schema is `veltile.dev/…`
(`veltile.dev/validate/v1`, `veltile.dev/plan/v1`, `veltile.dev/status/v1`,
`veltile.dev/exec/v1`, `veltile.dev/stats/v1`, `veltile.dev/error/v1`).
Product identifiers that the API group does not namespace keep their names:
the default manifest file name `bewray.yaml`, the `bewray-p…` Tart registry
prefix, and the `BEWRAY_*`/`BWRAY_*` build variables. The pre-rename spelling
(`bewray.dev`, in the manifest and in every schema) is refused without any
effect and has no alias — pinned by
`tests/legacy_removed.rs::bewray_dev_api_version_is_refused_without_any_effect`.
The rename is a breaking change for manifests and tooling written against
earlier builds (`bewray.dev/*`); it is accepted deliberately before the first
release, while no manifests in the wild need migration.

### Claimed profiles

Profiles are matched as a whole (host, architecture, mode, driver) tuple in
`src/application/profile.rs`; anything else is a typed `unsupported` refusal
(exit 3) before any provider is contacted.

| Profile | Host | Driver | Guest |
|---|---|---|---|
| `macos/arm64 full/tart` | macOS, Apple Silicon | `tart` (verified release 2.42.x only) | `linux/arm64` |
| `macos/arm64 micro/micro` | macOS, Apple Silicon | pinned external `vmicro` (Apple Virtualization) | `linux/arm64` |
| `linux/arm64 micro/micro` | arm64 Linux | pinned external `vmicro` (Firecracker/KVM) | `linux/arm64` |

Removed drivers never fall back to a default: `vetu` no longer parses and is
refused by name; Hyper-V is not a project driver; `avf`/`qemu` are reserved;
the removed backend names (`openvmm`, `microvm`, `micro-vm`, `microsandbox`)
fail closed with a pointer to the vmicro project (`src/backends/mod.rs`,
`removed_backend_error`).

### Typed exit codes

One exit-code contract for every project command
(`src/application/exit.rs`): `0` success, `1` invalid, `2` command-line usage,
`3` unsupported, `4` denied by policy, `5` busy (project lock held), `6`
timeout/uncertain, `7` provider failure. A guest command's own status is
**data, not a management result**: `project exec` passes it through (the
ssh/time convention, `128 + signal` for signals), and its management failures
are `200` in the default mode so a guest status can never be read as a
management code. Failure kinds travel inside the error value and survive
`context` hops.

### The JSON documents

With `-o json`, stdout carries exactly one versioned document:
`veltile.dev/validate/v1`, `veltile.dev/plan/v1`, `veltile.dev/status/v1`,
`veltile.dev/exec/v1`, `veltile.dev/stats/v1` — and a failure that produces no
data document is itself one document, `veltile.dev/error/v1`, carrying the exit
code, the failure kind and the message. Documents carry no host paths, no
secret values, no data-bearing arguments. In the default mode the same facts
render as terminal rows; nothing else is printed on stdout.

### A static plan

`project plan` is static by contract: the schema, the profiles, the policy,
the dependencies, the local images and the filesystem-visible history are
checked; **no provider is contacted and nothing is written**. Where the next
action depends on a runtime observation, the plan honestly says so (a `verify`
row) instead of promising an outcome; `apply` re-runs the whole admission
under the project lock before its first effect. Read-only commands contact no
provider and write nothing — pinned at the CLI level by
`tests/project_cli_ux.rs::unsupported_profile_is_exit_3_without_a_provider_call`
and `tests/project_admission_fence.rs`.

### Refusal over conversion

State records are strict (`deny_unknown_fields`, hex-validated
generation/attempt binding). A record without a valid attempt binding, a
record bound to another owner or generation, an existing provider registry
name without a project record — all are **refused**, never adopted, converted
or cleaned up automatically. Interrupted phases are reconciled explicitly:
an interrupted start or stop without terminal proof refuses further action
with `reconciliation_required` until the operator records the outcome through
the project surface; micro stops require a receipt keyed by generation *and*
attempt; resumes re-prove the disk identity.

### Tart machines are addressed by the kernel identity of `tart run`

A project Tart machine is its vmcrate-owned record (`instance.conf` bound by
`OWNER_RUN_ID`/`GENERATION`), a derived registry name
(`bewray-p<project-hash>-<machine>`), and the kernel identity (pid **plus**
start time) of its `tart run` process. A bare VM name addresses nothing; a
reused PID passes for nothing; kernel/provider disagreement is an error, not
a guess. With `network: deny` the machine's only network attachment is a
discard-only socket held by a dedicated holder process — the hidden
`__net-holder` subcommand served before any context exists — so the wire is
dead by construction; an explicit `network: allow` rides Tart's shared NAT
and exists only on the full/tart profile.

### Apply never downloads

`apply` clones a full-VM machine only from a digest-pinned reference already
in the local Tart cache, and starts a microVM only from a local
`vmlinux` + `rootfs.ext4` bundle whose host-computed digest matches the
manifest. An absent image is an explicit operator step (`tart pull`), never a
side effect of a command.

### Network is deny by default

Every policy rule defaults to deny; absence is not a grant. Only `exec` can be
granted on micro profiles, only `network` on the full profile, and the
project refuses what its profile cannot enforce instead of warning.

## Consequences

**Easier.** One contract to document, test and verify: one help tree, five
output documents, one exit-code table. The provider surface shrank to the
operations the project lifecycle needs; the harness shrank to two fakes.
Removal is guarded twice — at the parser (`src/cli.rs` unit test) and in
integration (`tests/legacy_removed.rs`, which also proves a removed verb
touches neither state nor a provider binary).

**Harder.** Operators used to imperative verbs must express their work as a
project manifest; there is no transition command and no conversion of legacy
state — records that predate the attempt binding are refused, not migrated.
The full/tart profile is bounded by what its driver evidences (verified Tart
2.42.x, linux/arm64 guests, no host shares, no SSH).

**Breaking by design.** The API group and the document schemas move from
`bewray.dev/*` to `veltile.dev/*` with this candidate; manifests written
against earlier builds must update `apiVersion`. Accepted before the first
release; the product identifiers (`bewray.yaml`, the `bewray-p…` VM prefix,
the `BEWRAY_*`/`BWRAY_*` variables) do not change.

**Costs accepted.** When this ADR was written, no profile had a live run. The recorded
run of 2026-12-19 gave `macos/arm64 full/tart` a full PASS and `macos/arm64 micro/micro`
a lifecycle-only PASS (its nonce marker was skipped: no guest bundle with a shell was
available); `linux/arm64 micro/micro` has none. The evidence labels of
[../support-matrix.md](../support-matrix.md) are authoritative and say so per profile.

## Removal list

Removed with the legacy manager (the parser-level guard `tests/legacy_removed.rs`
names the representative set; the wider never-advertised list is asserted in
its help test; git history keeps the details):

- Imperative VM lifecycle over bare names: `run`, `attach`, `create`, `start`,
  `stop`, `restart`, `rm`, `ps`, `info`, `ip`, `logs`, `stats`, `exec`, `ssh`,
  `cp`, `sync`, `events`, `pull`, `provision`, `keyinstall`, `mount`, `os`,
  `net`, `provider`, `policy`, `secret`, `oauth`, `doctor`, `init`, `build`,
  `new`, `sandboxes`, `kits`, `skills`, `runs`, `stack`, and the top-level
  `tui` (the dashboard is now `project tui`).
- Compose compatibility: `compose up` and the compose modules
  (`refactor(rc): remove already-dead compose modules`).
- Agent-sandbox and delegation route: `delegate`, the hidden
  `__sandbox-runtime` worker, `docker enable`.
- UTM interoperability verbs (`utm …`).
- With the surface went: the SSH transport and its key/config machinery, the
  host directory mounts (including sanitized copies), the host-side secret
  store and OAuth broker, the serial-control protocol (moved to the vmicro
  project with the runner), the legacy per-VM imperative state helpers, the
  gated live E2E test, and their documentation (USER_CASES, plans, beta
  notes).

Kept and still authoritative: `docs/support-matrix.md` (evidence),
[../micro/contract.md](../micro/contract.md) (vmicro contract),
[ADR-0005](0005-local-control-plane.md) (no daemon),
[ADR-0006](0006-micro-runtime-boundary.md) (pinned binary),
[ADR-0012](0012-project-config-schema.md) (schema),
[ADR-0013](0013-declarative-machine-lifecycle.md) (declarative lifecycle).
