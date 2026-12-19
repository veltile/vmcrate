# Overview and platform matrix

`vmcrate` creates and operates VM sandboxes for software development and AI-agent work. It keeps host and guest interaction explicit: guests receive only configured shared folders, secrets are delivered separately, and the manager records security decisions.

## Host backends

| Host | Backend | Guest OS | Notes |
|---|---|---|---|
| macOS on Apple Silicon | Tart | macOS and Linux | GUI, Rosetta for Linux guests, and host directory mounts are available subject to image/backend support. |
| Linux | vetu | Linux | Headless; host directory mounts and Rosetta are not supported by vmcrate's vetu adapter. |
| Windows | none | none | QEMU is reserved, not implemented. |

A vmcrate configuration selects the backend for standalone VMs. The [native project beta](../docs/native-beta.md) uses Linux microVMs on Apple Silicon through VZ, with a separate project state directory and an explicit backend. Direct guest pairing is only available for compatible standalone Tart VMs.

## Main workflows

- Create a VM: `init → create → start → keyinstall → exec/ssh`.
- Share selected project folders with `mount`; use `sanitize` to give the guest a filtered read-only copy.
- Store credentials with `secret` or configure OAuth on the host and push short-lived access tokens.
- Describe related VMs in `bewray.yaml`.
- Build a reusable stopped VM image from `Sandboxfile.yaml`.

See [getting started](getting-started.md) and [user-case verification](testing.md).
