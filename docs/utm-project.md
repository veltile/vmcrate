# UTM ordinary VM project (macOS full profile)

This profile is **macOS/arm64 host → Linux ARM64 guest** and separate from
Apple VZ and Firecracker microVMs. It uses the common project CLI and TUI.
The legacy standalone UTM command remains removed; use the project commands below.

```yaml
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: demo
    mode: full
    driver: utm
    target: {os: linux, arch: arm64}
    image: linux.utm
    imageDigest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

A UTM project admits exactly one driver and no other backends or routes.
The manifest admits the profile only with the digest-pinned project-relative
`.utm` bundle, no readiness promise, no network, no guest-operation, transfer,
TTY or service grants. A UTM machine is never created by `project apply` or
`plan`: only `project prepare --confirm` imports and registers one, and every
later action addresses exactly the registered package of that import's bound
receipt — never a name, a manifest string, or a fresh probe.

## The stopped import (`project prepare --confirm`)

`prepare --confirm` requires the reviewed already-running signed UTM 5.0.9 in
`/Applications/UTM.app`. It copies the two digest-pinned inputs into private
staging with a host-generated exact Apple Virtualization config and fresh UUID.
Before creating project state or dispatching any Apple Event it holds the
canonical UTM Documents directory with Darwin search-only access; it does
not list other virtual machines' package files. If the current macOS
permission context cannot establish this custody, prepare refuses with no
reservation or import. It fsyncs the owned project reservation before
sending the single import event.
It accepts only the returned reserved UUID and a separate canonical copy below
UTM's registered Documents directory, then verifies device/inode, config bytes,
boot media, and an independent exact stopped-state readback. A reply with a
different UUID or any uncertain outcome is preserved as pending: it is not a
failed import that can be retried safely, and the pending reservation refuses
prepare, apply, stop, destroy and the guest channel until it is resolved.

The first scope is a **single diskless** direct-boot guest. Its source directory
supplies only `Data/Image` and `Data/outer.cpio`. No supplied plist, disk,
network configuration, host directory share, Rosetta, or accessory assignment
is copied. The example digest is deliberately a placeholder. The v1 digest is
SHA-256 of the ASCII domain `veltile-utm-boot-v1` plus a NUL, followed by
`Image`, NUL, its 8-byte big-endian length and bytes, then `outer.cpio`, NUL,
its 8-byte big-endian length and bytes. Both media must be regular owned files
with no links and bounded size. Provision only a trusted boot image.

The read-only / mocked checks do not establish that this native import is
accepted on a live installation; the 2026-12-24 live run did exactly that on
one host (see `docs/support-matrix.md`).

## Status

Shared `status`/`tui` can display an owned provider observation after exact
receipt verification: the exact UUID, the exact registered package, the Apple
backend and the provider state (`utm_provider_started`,
`utm_provider_stopped`, `utm_provider_transition`). Provider state is never
guest readiness and never a permission to run guest commands; the rows always
carry `utm_no_authenticated_guest_binding`.

## Apply: the approved launch

`project apply` starts the imported guest only from the bound receipt. Before
anything is dispatched it re-proves the registered package (device, inode and
the byte-pinned configuration against the digest retained at import) and the
reviewed application (one running, signature-verified UTM process from the
pinned path), and requires the owned readback to confirm the exact package
stopped. The dispatch is `utmctl start <uuid>` — the XPC route that works
from any process context, never a Terminal-specific one; a missing macOS
Automation grant refuses with a typed failure instead of falling back.

The accessory-isolation proof is the pinned configuration itself: the
registered package's `config.plist` is re-hashed immediately before the
dispatch, and that digest is the host-generated diskless configuration with
no drives, no network, no directory shares, no display, and no accessory
attachment for its Apple backend to realize. UTM cannot grant a scripting
no-passthrough USB lease, so none is relied on; any other configuration is
refused before the launch.

The launch is accepted only when the owned readback confirms the exact
package started within the launch deadline. Everything before the dispatch
refuses with its own kind (nothing happened); everything after the dispatch
is Uncertain (exit 6) and leaves the recorded phase `Starting` for
inspection. `utm_provider_started` is still not guest readiness.

## Stop: the checked shutdown

`project stop` dispatches `utmctl stop <uuid>` once and accepts it only when
the owned readback confirms the exact package stopped within the deadline;
an unconfirmed shutdown is an unknown outcome (exit 6) with the recorded
phase left at `Stopping`. `--force` has no other stop to select — no kill,
no default stop method, and no guest-flush step to skip — so it is consulted
only when a stop dispatch would be spent (the owned readback reports started
or transitioning): there `stop --force` refuses typed `unsupported` before
anything is recorded or dispatched, leaving the phase record exactly as it
was. A machine whose owned readback already confirms stopped needs no
dispatch, so `stop --force` is the same silent no-op as plain `stop` (exit
0, the record completes to `Stopped`). This is the VZ checked-stop
discipline: `--force` only changes how a stop that is about to be dispatched
behaves, and never turns a refused shutdown into a kill.

## Destroy: the deletion admission

`project destroy --confirm` is shutdown-then-delete with the identity guard.
Before the dispatch it proves the exact registered package against the held
UTM Documents directory and the receipt's device/inode, and requires the
owned readback to confirm the exact package stopped. The delete is
dispatched for the exact UUID and is accepted host-side: UTM's delete removes
the registered package itself, so the proof is the registered path's absence
plus the owned readback failing because its object is gone. The private
staging bound to the receipt's reservation is then removed and the machine
record is dropped. A `Destroying` record whose package is already gone
completes the previous attempt's cleanup without a second dispatch; a package
that disappears outside a destroy refuses with an Uncertain outcome and
changes nothing. The dashboard's destroy runs the same identity guard: its
preview/confirm ticket pins the registered package's exact identity (path,
device, inode, configuration digest) from the bound receipt, re-proves the
live package against it at preview and again before each deletion, and only
then hands the target to the deletion admission above. That dashboard path
is live-verified twice: the 0.1.5 UTM lane (`r28-lab-utm/`) exercised it
first, and the 0.1.6 post-release bundle-byte lane (`r30-lab-utm6/`,
2026-12-26) re-ran it on the TRUE 0.1.6 bundle binary — both PASS, with the
real deletion effects proven and the registered fleet identical
before/after; the refusal paths stay pinned offline.

## Guest channel

`exec`, `stats` and `logs` are refused for this profile with a typed refusal:
the diskless profile has no SPICE channel and the guest agent is not
installed inside the guest (the live lab record is OSStatus −2700). This is
guidance, not a crash. With `-o json` the same typed refusal travels as
stdout's only document, `veltile.dev/error/v1` with kind `unsupported`
(the typed management code itself, exit 3, stderr empty); the default mode
keeps the management-failure report — exit 200 with the typed message on
stderr. Both output modes are pinned by tests. An agent-equipped profile
would be a separate, individually verified scope.

## Agent-equipped profiles (investigation)

An agent channel for UTM guests exists in principle. The reviewed
`utmctl` inside the pinned `/Applications/UTM.app` (5.0.9, captured from
its own help output) exposes `exec` (one `--cmd <cmd>` line with `--env
NAME=VALUE` repeats and stdin forwarding via `--input`; the guest command's
return value is returned from the tool), `file pull <uuid> <path>` (guest
file to stdout) and `file push <uuid> <path>` (stdin to a guest path), plus
`ip-address`. UTM's published guest-support documentation states for the
QEMU backend that command execution, file read/write and the IP lookup
require the **QEMU guest agent** installed inside the guest (the
`qemu-guest-agent` package); `spice-vdagent` only provides clipboard
sharing and display resolution, and `spice-webdavd` only a directory
share — none of them is a command channel.

This does not make the current scope agent-capable. The registered import
is a diskless **Apple**-backend guest (`Backend = Apple`, one pseudo-tty
serial, no drives, no network, no display, no shares); the QEMU guest agent
channel is a QEMU-backend feature and does not exist in that
configuration. An agent-equipped profile would be a different,
individually prepared and verified scope, not an extension of this one.
Nothing of it has been exercised: the fleet's Linux guests exist stopped
and no guest was booted for this investigation.

What such a profile would need:

- A new import scope: a QEMU-backend configuration with the guest-agent
  channel present (a changed pinned configuration digest, a fresh
  import), and a guest image with `qemu-guest-agent` installed and its
  service started.
- The identity guard unchanged: `utmctl exec` and `file` also accept the
  machine's complete name as the identifier, so the product would
  dispatch only for the exact registered UUID, behind the reviewed
  application admission and the owned readback, exactly like the launch
  and the checked stop.
- A bounded dispatch: `utmctl exec` has no deadline flag and its
  stdout/stderr separation is undocumented, so the product would run it
  under its own process budget and type every unconfirmed outcome as
  uncertain.
- Port adapters, not a new surface: `project exec`/`stats`/`logs` keep
  their contract, and a guest without the agent keeps a typed refusal.

What remains unverified: that `utmctl exec` works at all from a process
context outside Terminal on 5.0.9 (the `start` route is live-proven from
any process context; `exec` is not), the exit-status fidelity for the
guest's own statuses and signals, output encoding and size behaviour, and
the in-guest service setup on an ARM64 Linux image. Sources captured for
this section: the `utmctl` help output of the pinned 5.0.9 installation,
and UTM's published guest-support and scripting documentation.

## Uncertainty rules

If any command reports an uncertain result, leave the reservation, the UTM
registration and the recorded phase untouched. Nothing is retried
automatically, adopted by name, resumed by name, or deleted outside the
admission above. If prepare reports an uncertain result, leave the
reservation and any UTM registration untouched as well.

## What is verified

The implemented chain is live-verified on a real UTM 5.0.9 installation
(one guest on one host, CLI-only, 2026-12-24, on the 0.1.3+ rc-tip bytes):
`prepare --confirm` imported and registered the stopped guest in ~5 s,
`apply` reached the owned started readback in ~3.6 s, the checked `stop`
confirmed the owned stopped readback in ~3 s, and `destroy --confirm`
completed with the package-absence proof and the registered fleet identical
before and after. The negative pins were exercised live on the same bytes:
`prepare` without `--confirm` refused before any import, a tampered
registered config refused `apply` pre-dispatch (exit 6, "UTM configuration
no longer matches the receipt"), `stop --force` on the started machine
refused typed `unsupported` (exit 3, no dispatch), and the guest channel
refused with the typed agent-absent refusal on this diskless profile. The
custody, import and status contract keeps its earlier preview-scope live
PASS from the same day, and the offline pins stay in place
(`tests/utm_project_preview.rs` plus the backend unit tests). Records:
`release-inputs/zcode-rc-20261219/r19-lab-utm-full/` (per-step files,
ledger notes) and `release-inputs/zcode-rc-20261219/r16-lab-utm-preview/`.

Everything else is pinned offline against the real refusal paths with a
fake runtime seam: the pending-reservation replay block, the mixed-project
admission ordering, and — since the stop `--force` semantics and the
dashboard's destroy identity guard were pinned in code — those two
dashboard/CLI surfaces as well. Honest scope: `tui` was not exercised in
the live run, the dashboard paths are offline-pinned only, and no second
host or second guest has ever been verified — see the support matrix
before claiming more.
