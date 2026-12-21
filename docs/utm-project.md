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

Project validation recognizes the driver. Plan and Prepare share static
eligibility: exactly one diskless machine, 1–8 CPUs (default 2), and 128–4096
MiB (default 512). Plan reports `utm-apply-blocked` for a fresh preview,
`utm-start-blocked` for a matching recorded stopped import receipt, or
`utm-reconciliation-hold` for a matching record without an accepted
receipt. The latter two labels describe the local journal, not the provider.
Plan never opens the media, contacts UTM, or records runtime evidence.
A different recorded machine or image is refused, not adopted. This profile
admits no mixed drivers, routes, dependencies, guest-agent readiness,
network, transfer, shell access, or guest exec.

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
[UTM documents app-wide accessory assignment and automatic connection on newer
macOS hosts](https://docs.getutm.app/guest-support/sharing/usb/#macos-27-apple-backend).
[UTM scripting request-stop](https://docs.getutm.app/scripting/reference/)
asks the guest to shut down, but does not give a Veltile-owned termination
receipt. No wait, force flag or empty USB enumeration substitutes for those
missing guarantees.

If prepare reports an uncertain result, leave the reservation and any UTM
registration untouched. It is not a failed import that can be retried safely.
