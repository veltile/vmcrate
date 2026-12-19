# Native projects: macOS Apple Silicon beta

`bewray.yaml` is the only multi-machine project format. There is no
`compose` command or import step. This beta admits Linux microVMs with the
signed Apple Virtualization helper only. Standalone full-VM commands are
separate and unchanged; full-VM project orchestration is not part of this beta.

## Start here

Use matching builds of vmcrate, vmicro, and the Linux ARM64 vmagent, plus a
locally signed VZ helper. See [prepare-vz-helper](../../vmicro/docs/vz-helper.md)
in the sibling workspace. An image is a local directory with `vmlinux` and an
ext4 `rootfs.ext4`. It needs the current `/vmagent` as PID 1 and any programs
you want to execute. The minimal agent-only image intentionally has no shell.
Get the bundle digest with `vmicro image add --path /absolute/image/bundle`;
it prints a content-addressed SHA-256. VZ needs APFS clonefile support for disks.

```yaml
apiVersion: bewray.dev/v1alpha1
kind: Project
machines:
  - name: builder
    mode: micro
    driver: micro
    image: ./image
    imageDigest: sha256:<replace-with-the-digest>
    resources: {cpu: 2, memory_mib: 512}
    readiness: agent
    policy:
      network: {mode: deny}
      exec: {mode: allow}
```

```sh
vmcrate project validate bewray.yaml
vmcrate project plan
vmcrate project apply
vmcrate project status
vmcrate project exec builder -- /path/to/program 'literal argument'
vmcrate project stats builder
vmcrate project tui
vmcrate project logs builder
vmcrate project stop
vmcrate project destroy             # preview only
vmcrate project destroy --confirm   # only after confirmed stop
```

Commands default to `bewray.yaml` in the working directory; use `-f` to select
another manifest. Paths inside the manifest resolve relative to that manifest.
Keep the same canonical manifest path for the lifetime of the project.
The TUI refreshes every three seconds; arrows select, **m** toggles guest metrics,
and **q** exits. Guest metrics are counters: CPU ticks, uptime, available and
total RAM. They are not host CPU/memory use.

## Behavior and limits

- Plan verifies capabilities, the image contents and recorded runtime state.
  It does not create project state. Apply recomputes checks and does not
  silently replace a guest. Repeated apply preserves a ready guest and its disk.
- The VZ guest has no NIC or host mounts. Transfer and TTY are not available.
  Exec defaults to deny. Changing to deny takes effect immediately;
  granting it needs explicit apply. A stopped or unconfirmed guest cannot exec.
  Project exec and stats pass the admitted owner and attempt to the runner.
- Stop checks the exact owner, generation and start attempt and requires the guest to flush
  its root filesystem before stopping. Stop applications cleanly first if they
  have in-memory state. Use `stop --force` only for an unresponsive/older guest:
  it skips flush and can lose buffered data, but still checks ownership.
- Unknown ownership or an unconfirmed launch never triggers replacement or
  deletion. Destroy reruns the checks and removes only stopped owned guest disks.
  The source image, image cache and diagnostic logs are retained.
- If an interrupted start has no runtime record, apply refuses to assign a new
  attempt. When the project has a recorded disk identity, run `project stop`
  to reconcile the previous attempt against its provider stop receipt. Apply
  can resume the disk after the stop is confirmed. A missing or generation-only
  receipt leaves the project awaiting reconciliation.
- Resource totals are capped at 8 vCPUs and 8192 MiB per project. Guest profiles,
  TTL, disk resizing, networking, an interactive guest shell, automatic restart,
  non-VZ backends, and multi-host scheduling are not part of this beta.
- Moving the manifest changes its scope; stop and destroy using the original
  path first. This is a local operator CLI, not isolation from another host
  process running as the same user.

Repeat the live test with matching source checkouts and a known-good ARM64 kernel:

```sh
scripts/check-project-vz.sh /absolute/path/to/Image /absolute/path/to/signed-vz-helper
```

It builds a disposable image with the current agent and a static test program.
The test verifies real boot, guest metrics, exact arguments and exit status,
disk persistence, preview, and teardown. It uses a separate state directory
and never starts or removes a pre-existing VM.

## Local bundle build

Build a local bundle from the vmcrate and sibling vmicro checkouts. Supply the
ARM64 `Image` from the pinned CI micro-kernel artifact and a locally signed
helper:

```sh
scripts/build-native-beta.sh --kernel /absolute/path/Image \
  --helper /absolute/path/vz-micro --out /absolute/path/native-beta
```

The script defaults both repositories to the sibling workspace layout. Use
`--build-helper` to build the Swift package in Release and sign its exact
`.build/release/vz-micro` output with vmicro's `prepare-vz-helper.sh`. Host
vmcrate and vmicro binaries are built offline, locked, and in Release; vmagent
is cross-built in Release with rust-lld. The script builds the entire bundle in
a private staging directory, checks the kernel pin, helper signature and
entitlements, helper copy hash, manifest, and checksums, then publishes it.
The builder places a `.bewray-native-beta` marker in the staging bundle and
published output. It contains the UTC build timestamp and SHA-256 of the
builder script, and is included in `SHA256SUMS`. Choose a new `--out` path for
each build. The builder does not replace existing paths or accept `--force`.
It publishes the completed bundle atomically without overwriting the destination,
even if the destination appears during the build.

`BUILD-MANIFEST.txt` records `source_state: dirty|clean`, source version,
`git rev-parse HEAD`, the
`git stash create` commit-ish for a dirty tree (or `clean-tree`), and a SHA-256
of `git status --porcelain` for each source checkout. These fields label the
source snapshot as a commit-ish plus dirty-tree status digest; they do not
claim a clean checkout when edits exist. It also records each binary's build
profile, kernel verdict, helper and agent hashes, image digest, and toolchain
versions. This is not a bit-reproducible bundle: the marker records the
current build time and the ext4 metadata is not normalized.

Dirty source checkouts produce a warning on stderr. Use `--require-clean` to
refuse a build unless both vmcrate and vmicro checkouts are clean. Public
release preparation must also use independently pinned source revisions and
a separately prepared, reviewed helper:

```sh
scripts/build-native-beta.sh --kernel /absolute/path/Image \
  --kernel-source-run "$reviewed_run_id" --require-clean \
  --helper /absolute/path/vz-micro --helper-sha256 "$reviewed_helper_sha256" \
  --out /absolute/path/native-beta
```

Use the independently recorded digest, not a fresh hash of an unreviewed
input. The builder checks the provided helper before compilation and checks
the staged and final helper bytes against the same digest. The signature and
entitlement checker runs on the staged helper. Without the independent pin,
`--require-clean` proves no helper provenance; `--build-helper` remains a
local/CI diagnostic mode and cannot be combined with `--helper-sha256`.
The dirty checkout snapshot does not authenticate untracked file contents.

## Release candidate artifact contract

The `native-beta-release` CI job is manually dispatched with required
`vmcrate_ref`, `vmicro_ref`, `kernel_run_id`, and `kernel_sha256` inputs. It
downloads `kernel-arm64` from that exact `bewray/vmicro` run, then compares its
SHA-256 with both the supplied digest and `SHA256_KERNEL` in the checked-out
vmicro manifest. Either mismatch, or a missing artifact, fails closed. The
builder receives that downloaded kernel path and source run ID; the unpinned
kernel override environment variable is unset. The builder runs with
`--require-clean`, and the
bundle is uploaded as a named workflow artifact with its `SHA256SUMS` and
`BUILD-MANIFEST.txt`. CI downloads that exact artifact and runs
`scripts/check-project-vz.sh --verify-only` after unpacking. That shared
verifier checks the marker, exact listed file set, every checksum, the helper
signature and entitlement, and the kernel digest against vmicro's checked-in
pin. Missing verifiers or failed checks block the job. A successful artifact
is a candidate tied to the two supplied source refs; it is not itself a
publisher signature. Those jobs use `--build-helper` and do not independently pin the helper, so
their results are diagnostic artifacts, not a release gate. The kernel path
requires an explicit provenance source and never falls back to the latest
successful run. The `native-beta-bundle` job takes the
same run ID and digest from dispatch inputs or repository variables
`NATIVE_BETA_KERNEL_RUN_ID` and `NATIVE_BETA_KERNEL_SHA256`. Ad hoc signed
builds are **not publisher-signed**. No bundle was published in this work. A
live VZ smoke was **not performed**; the disabled `native-beta-live-vz`
marker is not live evidence. Compile-only checks are not live verification.

Run the local artifact-flow scenarios with:

```sh
scripts/test-build-native-beta.sh [absolute-path-to-pinned-kernel]
```

The script invokes the real builder with `--build-helper` in temporary paths.
It checks fresh publication, byte-for-byte preservation when an existing
verified output is refused, checksum detection of a tampered file, and refusal
of an incomplete copied bundle. It never targets the existing `dist` output.

## Live check

On Apple Silicon macOS, boot and exercise the exact bundle with:

```sh
scripts/check-project-vz.sh --bundle /absolute/path/native-beta
```

This verifies `SHA256SUMS` before using the bundle's wrapper, binaries, helper,
demo manifest and image. It uses a fresh state directory under `/tmp` and
performs the same live lifecycle checks as the source smoke.

The demo kernel comes from the pinned CI micro-kernel artifact. Public
redistribution of the demo kernel is not promised until its provenance and
licensing are settled; this bundle remains a local artifact.
