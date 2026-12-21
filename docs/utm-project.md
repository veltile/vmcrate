# UTM ordinary VM project preview

This experimental profile is for an Apple Silicon **host** and an ARM64 Linux
**guest**. It is separate from the Apple Virtualization and Firecracker microVM
profiles. It does not restore the former imperative `vmcrate utm` command.
The same project manifest, CLI and TUI plan entrypoints are used.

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

`project validate` recognizes the driver; `project plan` reports
`utm-apply-blocked`. The digest above is a placeholder, not an approved VM.
Preview does not open a bundle, check its digest, call UTM, or establish ability
to import or boot. It accepts no mixed-driver plan or route, network, transfer,
TTY, guest exec, or guest readiness contract. No previous VMs are adopted.

Shared status can display an independently verified managed receipt's exact
provider state without asserting guest readiness. It verifies the stored
owner, machine, generation, attempt and reservation, exact UUID, canonical
path, package device/inode, and hashed config. A running UTM process is a
prerequisite; provider absence, duplicates or a malformed response stay unknown.
The receipt verifier is groundwork, not a way to import or manually authorize
a VM. This increment cannot create such a receipt. There is no start, stop,
destroy or supported guest transport. Do not edit project state or substitute
a VM UUID when testing.

A future stopped import must commit a durable reservation first; use a sealed
package generated from pinned inputs and a fresh UUID; accept only the
returned exact UUID plus independent path, identity, configuration, and
stopped-state readback. UTM can copy or re-identify an imported package; any
ambiguous reply or timeout after dispatch stays parked, with no retry, name
lookup, adoption or cleanup. Boot requires separate global accessory
admission (an empty scripting USB list is not proof). Deletion has a separate
identity problem because the UTM delete command is not an atomic compare-and-delete.
