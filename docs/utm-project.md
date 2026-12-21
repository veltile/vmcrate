# UTM ordinary VM project (experimental stopped import)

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
    image: ./linux.utm
    imageDigest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

The first scope is a **single diskless** direct-boot guest. Its source directory
supplies only `Data/Image` and `Data/outer.cpio`. No supplied plist, disk,
network configuration, host directory share, Rosetta, or accessory assignment
is copied. The example digest is deliberately a placeholder. The v1 digest is
SHA-256 of the ASCII domain `veltile-utm-boot-v1` plus a NUL, followed by
`Image`, NUL, its 8-byte big-endian length and bytes, then `outer.cpio`, NUL,
its 8-byte big-endian length and bytes. Both media must be regular owned files
with no links and bounded size. Provision only a trusted boot image.

`project validate` recognizes the driver; `project plan` reports
`utm-apply-blocked`. Plain Plan does not open the media, check its digest,
contact UTM, or record verified runtime evidence. This profile admits no
mixed-driver plan, routes, dependencies, guest-agent readiness, network,
transfer, shell access, or guest exec.

`project prepare --confirm` is a separate, experimental **stopped import**.
It requires the reviewed already-running signed UTM 5.0.9 in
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
different UUID or any uncertain outcome is preserved as pending. The tool never
retries automatically, adopts a VM by name, deletes, or resumes a guest.
The read-only / mocked checks do not establish that this native import is
accepted on a live installation.

Shared status/tui can display an owned provider observation after exact receipt
verification; `utm_provider_started` is **not** verified guest readiness or
permission to run guest commands. No normal `project apply` startup, guest
exec/stats/log retrieval, `stop` or `destroy` is provided by this increment.
Actual startup requires independent no-passthrough proof (a zero scripting USB
list does not establish that no devices are app-assigned). Deletion needs its
own identity-safe design; UTM's scripting delete does not compare-and-delete.

If prepare reports an uncertain result, leave the reservation and any UTM
registration untouched. It is not a failed import that can be retried safely.

## Why native start and stop still refuse

UTM 5.0.9 adds an XHCI controller when building its Apple Virtualization
configuration on macOS 15 and newer regardless of the generated plist's
empty network/share/device choices. On supported hosts, USB devices are
assigned to the **UTM application**, not fenced by this Veltile launch.
The official scripting USB list can be empty before an appropriate VM is
running. An empty list, an offline/no-shares plist, or a prior user's
confirmation is therefore not a fresh, enforced isolation proof for a new
guest. Sources: [UTM Apple configuration at v5.0.9](https://github.com/utmapp/UTM/blob/v5.0.9/Configuration/UTMAppleConfiguration.swift#L286-L318),
[UTM USB documentation](https://docs.getutm.app/guest-support/sharing/usb/),
[UTM scripting reference](https://docs.getutm.app/scripting/reference/#utm-usb-devices-suite).

Static Plan now distinguishes a fresh UTM preview (`utm-apply-blocked`), a
matching recorded import (`utm-start-blocked`), and an unresolved existing
intent (`utm-reconciliation-hold`). These rows never claim runtime evidence.
An existing different manifest/driver/package is refused, not adopted.

The tested supervisor contract is deliberately unwired: a native start must
retain exact app process birth, project owner, imported UUID, canonical
package path/device/inode/config digest, and a scoped non-replayable device
exclusion lease. It must fsync an exact attempted transition before
dispatch, use one deadline for all provider work, and reject later, foreign
or only partial provider evidence without clearing a pending operation.
A requested stop additionally requires the same owned launch lease and
distinct stop attempt; a generic `stopped` observation is not proof that
Veltile's request completed. Force and deletion are not substitutes for
these missing guarantees. No CLI/TUI flag or saved confirmation disables
the native gate.
