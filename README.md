# vmcrate

<p align="center"><img src="assets/kraken.png" alt="Veltile" width="120"></p>

A Rust CLI and terminal dashboard for declarative virtual machine projects.
Define machines, images, resource limits and execution policy in YAML. The
orchestrator plans the project and delegates permitted operations to the
selected host runtime.

## Platforms

The current development scope is ARM64 hosts and Linux ARM64 guests.

| Host | Backend | Qualification |
| --- | --- | --- |
| macOS ARM64 | Apple Virtualization via [vmicro](https://github.com/veltile/vmicro) | Earlier managed microVM lifecycle tested on Apple Silicon; current-source live qualification pending |
| Linux ARM64 | Firecracker/KVM via vmicro | Earlier managed microVM lifecycle tested with nested KVM; current-source non-root fixtures are not live provider qualification |
| macOS ARM64 | UTM | Earlier provider-only lifecycle tested; authenticated guest Exec, metrics and logs unavailable |
| macOS ARM64 | Tart | Partial lifecycle; managed Resume and Destroy are refused |
| Windows and other host architectures | | Not qualified |

Linux ARM64 development uses an independently enrolled root V3 authority.
It admits one fresh catalog allocation; subsequent guest operations use the
same verified generation and attempt. Managed Resume, catalog reuse, guest
routing, and multi-VM balancing are not qualified. Missing, changed, or
uncertain authority fails closed. Native tests alone do not establish
production support.

## Build

Use the pinned Rust toolchain and locked dependency graph:

```sh
cargo build --release --locked
cargo install --locked --path .
vmcrate --version
```

MicroVM projects require an independently verified vmicro executable, image
and provider prerequisites. See the [vmicro repository](https://github.com/veltile/vmicro)
for installation and the runtime contract. Set `VMCRATE_MICRO_BIN` to the
absolute executable path and `VMCRATE_MICRO_SHA256` to its verified SHA-256.
Do not supply an unverified executable or digest.

On Linux ARM64, these user settings do not grant host authority. The root
service must be separately built, pinned, and enrolled by an administrator;
normal project commands never initialize or install it. The current
development service expects the fixed root-owned catalog, immutable image
and executable pins, an explicit resource budget, and dedicated cgroup v2
management and provider leaves. The default service entry uses V3.
Initialization is an explicit one-time operation (`--initialize-v3`) that
refuses incomplete or prior enrollment; it does not adopt or replace files.
This path remains subject to live qualification before production use.

## Project manifest

Place the verified `vmlinux` and `rootfs.ext4` image files in
`images/micro-arm64/`, relative to the manifest. The example below is
intentionally deny-by-default. Replace the `imageDigest` placeholder with
the exact lowercase SHA-256 supplied by the verified image producer before
validation.

```yaml
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: dev
    mode: micro
    driver: micro
    target: {os: linux, arch: arm64}
    image: images/micro-arm64
    imageDigest: sha256:REPLACE_WITH_VERIFIED_IMAGE_DIGEST
    resources: {cpu: 2, memory_mib: 512, disk_gb: 2}
    readiness: agent
    policy:
      network: {mode: deny}
      transfer: {mode: deny}
      exec: {mode: deny}
      tty: {mode: deny}
```

Save the manifest as `veltile.yaml`. Validate and plan before requesting a
provider operation:

```sh
vmcrate project validate veltile.yaml
vmcrate project plan -f veltile.yaml
vmcrate project --help
```

Plan is not execution authority. Apply, Stop, Destroy, guest operations and
routes have separate capability and ownership requirements. The terminal
dashboard uses the same project operations and refusal rules as the CLI.
Keep the manifest at its original absolute path: that path is part of the
project identity. Do not adopt or delete a machine by name.

## Unrecorded start

If an interrupted start has no exact runtime record or terminal receipt,
the project remains unresolved. Inspect status and the bounded machine log.
Preserve its state directory, disks and ownership records. Do not force-stop,
delete or recreate it to clear the journal. Reconcile ownership and provider
state before any destructive operation.

## Development

```sh
./scripts/check.sh
cargo test --workspace --locked --all-targets --all-features
```

The shared `crates/project-spec` library validates declarative manifests;
`crates/host-command` defines the bounded V3 request and response grammar.
The separate Linux ARM64 authority service and its independent tests are
under `tools/host-authority-proof`. Standard tests run without a root
service or provider. Release artifacts require exact source pins,
independent artifact checks and separate live platform qualification.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
