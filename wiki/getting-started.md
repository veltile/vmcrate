# Getting started

## Requirements

One claimed profile per host — everything else is refused with exit 3
([support matrix](../docs/support-matrix.md)):

- `macos/arm64 full/tart` — an Apple Silicon Mac with [Tart](https://tart.run) 2.42.x
  installed.
- `macos/arm64 micro/micro` — an Apple Silicon Mac with the pinned `vmicro` binary
  (Apple Virtualization backend).
- `linux/arm64 micro/micro` — an arm64 Linux host with the pinned `vmicro` binary
  (Firecracker/KVM backend).

Guests are Linux arm64 only. The `micro` driver shells out to a separate, pinned
`vmicro` binary — see the [vmicro contract](../docs/micro/contract.md), a
byte-identical copy of vmicro's historical `docs/contract.md` at `5b7caa4`
resynced by copying at release time, for the `VMCRATE_MICRO_BIN` /
`VMCRATE_MICRO_SHA256` verification model.

## Install

Install from a release artefact (`vmcrate-<version>-aarch64-apple-darwin.tar.gz`
plus `SHA256SUMS` and `BUILD-MANIFEST.json`, produced by `scripts/rc-build.sh`):

```bash
shasum -a 256 -c SHA256SUMS
tar -xzf vmcrate-<version>-aarch64-apple-darwin.tar.gz
install -m 0755 "vmcrate" /usr/local/bin/vmcrate
vmcrate --version
```

Or build from a checkout:

```bash
cargo build --workspace --locked --release
# binary at target/release/vmcrate
```

## Your first project

Save a manifest. This one is for the Tart profile — a micro machine differs only in
`mode`/`driver`/`image` (see [project manifest](project-manifest.md)):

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
digest you actually admit. Put the pinned reference into the local Tart cache —
`apply` never downloads:

```bash
tart pull ghcr.io/cirruslabs/ubuntu@sha256:9e9d40768b0ebc54a2f63077bfd248c69c9f9bf0246539aa3d8668f5d0b35723
```

Run it:

```bash
vmcrate project validate veltile.yaml
vmcrate project plan -f veltile.yaml
vmcrate project apply -f veltile.yaml
vmcrate project status -f veltile.yaml
vmcrate project exec -f veltile.yaml dev -- uname -m
vmcrate project stop -f veltile.yaml
```

`plan` is static: it contacts no provider and writes nothing. `apply` starts the
machines in `dependsOn` order. `stop` keeps the disks;
`vmcrate project destroy --confirm` removes the disks of stopped machines — use it
only on a disposable lab.

## Where state lives

Project state is written under the vmcrate state directory (`VMCRATE_STATE_DIR`,
default `~/.vmcrate`), in a scope keyed by the canonical manifest path. The Tart VMs
of a project are named `veltile-p<project hash>-<machine>`; no command addresses any
other VM, and VMs from a previous release are neither adopted nor touched. A project
never spans manifests: two manifests are two isolated projects, each with its own
lock and its own state.

The whole surface is read-only-friendly: `validate` and `plan` write nothing at all,
so you can point them at any manifest without side effects.
