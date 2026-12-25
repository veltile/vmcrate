# vmcrate

<p align="center"><img src="assets/kraken.png" alt="Veltile" width="120"></p>

A Rust CLI and terminal dashboard for declarative virtual machine projects.
Define machines, images, resource limits and execution policy in YAML, then
plan and operate the project with one command surface.

## Platforms

| Host | Backend | Status |
| --- | --- | --- |
| macOS ARM64 | Apple Virtualization via [vmicro](https://github.com/veltile/vmicro) | Managed microVM lifecycle tested on Apple Silicon |
| Linux ARM64 | Firecracker/KVM via vmicro | Managed microVM lifecycle tested in a nested-KVM laboratory; bare-metal validation pending |
| macOS ARM64 | UTM | Reviewed diskless provider lifecycle; no authenticated guest operations |
| macOS ARM64 | Tart | Partial lifecycle; forced Stop, managed Resume and Destroy are refused |
| Windows and other host architectures | | Not qualified |

The microVM guest is Linux ARM64. Guest-to-guest routes and host-wide resource
admission are not production-qualified. A missing capability fails closed.

## Installation

Use a reviewed target artifact and its independent checksums, or build the
CLI from an exact reviewed checkout with the pinned Rust toolchain:

```sh
cargo build --release --locked
cargo install --locked --path .
vmcrate --version
```

MicroVM projects require a separate exact vmicro binary. Follow the
[vmicro installation instructions](https://github.com/veltile/vmicro) for the
host provider, image and required tool pins. Linux requires the actual
host privileges and kernel capabilities documented there; a nested laboratory
pass does not qualify arbitrary Linux hosts. Set `VMCRATE_MICRO_BIN` to the
absolute executable path and `VMCRATE_MICRO_SHA256` to the independently
reviewed SHA-256 of that binary. Do not use an unverified executable or digest.

## Quickstart

Place the reviewed `vmlinux` and `rootfs.ext4` in `images/micro-arm64/`.
Use the image digest from the same verified producer; the following digest is
for the reviewed ARM64 image from guest-image run
[51842776415](https://github.com/veltile/vmicro/actions/runs/51842776415).
Other images require their own exact digest.

```yaml
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: dev
    mode: micro
    driver: micro
    image: images/micro-arm64
    imageDigest: sha256:c426044d542c7dac9e8bf5d5e0d76ea71782ec7dd8b94ac2db500cdc9d48ce67
    resources: {cpu: 2, memory_mib: 512}
    policy:
      network: {mode: deny}
      exec: {mode: allow}
```

Save as `veltile.yaml`. Validate and plan first; neither contacts a provider
or writes state. Apply is the separate provider-effect operation.

```sh
vmcrate project validate veltile.yaml
vmcrate project plan -f veltile.yaml
vmcrate project apply -f veltile.yaml
vmcrate project status -f veltile.yaml
vmcrate project exec -f veltile.yaml dev -- /bin/sh -c 'printf hello'
vmcrate project stats -f veltile.yaml dev
vmcrate project logs -f veltile.yaml dev
vmcrate project tui -f veltile.yaml
vmcrate project stop -f veltile.yaml
```

Stopping preserves the disk. Applying the same manifest resumes a verified
stopped microVM. Destruction is a separate explicit confirmation after Stop:

```sh
vmcrate project destroy -f veltile.yaml
vmcrate project destroy -f veltile.yaml --confirm
```

Keep the manifest at its original absolute path: that path is part of the
project identity. No adoption or deletion by name. UTM import uses a
separate, explicitly confirmed Prepare operation. Run
`vmcrate project --help` for the command list, including the opt-in account
admission controls.

## Runtime contract

The orchestrator calls the pinned runtime via its CLI. Management errors
are distinct from guest exit statuses; see the
[vmicro exit-code contract](https://github.com/veltile/vmicro#command-contract).
Use JSON output for structured results where supported. MicroVMs have no
direct network device or host shares; guest Exec needs explicit permission.

### Unrecorded start

If an interrupted start has no exact runtime record or terminal receipt,
the project remains unresolved. Inspect status and the bounded machine log.
Preserve its state directory, disks and ownership records; do not force-stop,
delete or recreate it to clear the journal. Resolve the provider failure and
reconcile ownership before any further destructive operation.

## Development

```sh
./scripts/check.sh
cargo check --locked --all-targets --target x86_64-pc-windows-msvc
```

Tests and builds do not authorize a real VM launch. Release-candidate builds
are artifact-only; require exact source pins, independent artifact checks and
separate platform qualification before distribution. The manual RC workflow
produces a binary pair only. Use `scripts/prepare-release-candidate.py --help`
for target-separated qualification bundles with an independently reviewed
official image and binary inventory; assembly is not release authorization.


### Linux KVM qualification

On a dedicated disposable ARM64 Linux KVM host, independently review an exact
binary pair from `scripts/rc-build.sh` (`BUILD-MANIFEST.json`), pinned
Firecracker/jailer/mkfs binaries, and the matching official guest-image ZIP,
authenticated run metadata and raw job log. Review the SHA-256 of the JSON
input plan and runner scripts out of band. The manual entrypoint is:

```sh
python3 -B scripts/check-linux-kvm-e2e.py --help
```

All root-run scripts, tools, source checkouts and review files must be trusted
administrator-controlled inputs; do not run from a contributor-writable checkout.
Verify-only checks exact source/input pins and archive metadata; actual selected
image member bytes are rehashed at staging.
Verify-only is the default; `--run-one` explicitly authorizes one logical
machine and two boots in an existing short private ext-family directory.
A fresh nonce and reviewed approval directory are required. The runner consumes
the plan exactly once, retaining an exclusive marker in that directory before
first growth. Do not remove the marker or relocate the approval.
Exit 77 means NOT_RUN (including
unsupported x86_64 and missing KVM), not a pass. On HOLD, retain the dedicated
host and evidence directory; do not force-stop, delete or retry. Use
`--verify-evidence` to replay saved typed evidence without booting a VM.
KVM availability alone does not prove bare-metal execution. No automatic
hosted-runner VM launch or privilege change is included.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
