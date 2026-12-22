# Release build (`rc-build.sh`)

The release is an **artefact pair**: the `vmcrate` binary and the
pinned `vmicro` binary it drives. `scripts/rc-build.sh` builds both from
clean, pinned commit SHAs in detached temporary worktrees and publishes one
new output directory per build. It never overwrites an existing output
directory, never strips anything, and refuses to build anything that is not
exactly the requested clean commit.

## Pinned source pair in CI

Tagged builds read the engine revision from `release/vmicro.sha` in the exact
vmcrate commit. A pull request changing the pairing or the build workflow
exercises the same build before integration. The pin is a full lowercase Git
commit ID; it must be fetchable from `veltile/vmicro` before the paired build
runs. There is no repository variable or default-branch fallback.

A manual workflow run accepts two full commit IDs. If the selected vmcrate
commit already records an engine pin they must agree; older snapshots with
no pin can only be rebuilt by specifying both exact revisions manually.
This CI produces a host pair, not the published host-only archive and not
hardware acceptance evidence.

The host pair does not include the Linux guest executable `vmagent`. To use
the guest-side vsock argument fix, build `vmagent` from the [pinned engine
revision](../release/vmicro.sha) into the guest image and verify its new
`imageDigest`. Replacing host binaries does not update an existing guest.

## Build

All five arguments are required. `--vmcrate` takes this vmcrate checkout,
`--vmicro` the vmicro checkout to build, `--vmcrate-sha` and `--vmicro-sha`
the exact commits to build (full lowercase 40-character commit ids), and
`--out` the output directory. From the vmcrate root, building the sibling
vmicro checkout:

    scripts/rc-build.sh \
      --vmcrate . --vmcrate-sha <40-hex-sha> \
      --vmicro ../vmicro --vmicro-sha <40-hex-sha> \
      --out <output-directory>

Both SHAs must be full lowercase 40-character commit ids that resolve in the
respective repository. For each repository the script:

1. `git worktree add --detach <private temp dir> <sha>`;
2. verifies `git rev-parse HEAD` equals the requested SHA and that
   `git status --porcelain` is empty;
3. builds inside the worktree with `SOURCE_DATE_EPOCH` set to the vmcrate
   commit time and `cargo build --release --locked`;
4. copies the binary out (`target/release/vmcrate`, `target/release/vmicro`);
5. removes exactly that temporary worktree again.

The output is

```
<out>/veltile-rc-<vmcrate-sha-12>/
  vmcrate
  vmicro
  vmcrate-<version>-<host-target>.tar.gz   # the pair archive, both binaries
  SHA256SUMS
  BUILD-MANIFEST.json
```

Refusals (exit 2 with a clear message): missing repository, SHA that does
not resolve, dirty checkout, build failure, existing output directory
(re-checked immediately before publication), RPC protocol version that
cannot be read.

## The VZ helper is not part of the artefact

The macOS Virtualization.framework helper (`vz-micro`) is **not** a build
product of this pair. Per vmicro's `docs/vz-helper.md` it is a separate
SwiftPM executable (not a Cargo workspace member) that only `swift build`
produces, and vmicro's own `scripts/check-vz-helper.sh` refuses any helper
without a verified ad hoc signature and the
`com.apple.security.virtualization` entitlement. This release has no
signature or notarisation step, so a helper shipped here would be unusable
and would fail vmicro's own check. Operators who want to boot micro VMs
prepare the helper separately exactly as vmicro documents
(`prepare-vz-helper.sh`) and point `VMICRO_VZ_HELPER` (or the config
`platform_runtime`) at it; without it `vmicro spawn` fails closed with an
actionable diagnostic, which is the documented behaviour.

## How a verifier checks SHA256SUMS

```sh
cd <out>/veltile-rc-<vmcrate-sha-12>
shasum -a 256 -c --strict SHA256SUMS
```

`SHA256SUMS` covers **every other file in the directory**: `vmcrate`,
`vmicro`, the archive and `BUILD-MANIFEST.json` itself, one `<hex>  <name>`
line each. A verifier therefore runs one command to confirm the directory
is exactly the set of files the build published, bytes untouched.

`BUILD-MANIFEST.json` cannot contain its own digest, so the manifest records
the sha256 of every *built* output (`vmcrate`, `vmicro`, the archive) plus
provenance, while its own bytes are anchored by `SHA256SUMS` and by
whatever out-of-band channel publishes the manifest. Nothing in this
release is signed.

## What the manifest proves and does not prove

`BUILD-MANIFEST.json` (JSON, sorted keys) records:

- `vmcrate_sha`, `vmicro_sha` — the exact commits built;
- `vmcrate_version`, `vmicro_version` — the crate versions of those commits;
- `rpc_protocol_version` — the `PROTOCOL_VERSION` constant read from
  `<vmicro>/crates/micro-rpc/src/`; this is the vmicro ↔ vmcrate RPC
  protocol version that makes the pair's compatibility unambiguous;
- `rustc_version_verbose` (`rustc -Vv`), `cargo_version` (`cargo -V`),
  resolved *inside* the vmcrate worktree so `rust-toolchain.toml` applies
  (both repositories must pin the same toolchain or the build refuses);
- `host_os`, `host_arch`, `host_target` (the rustc host triple);
- `source_date_epoch` (the vmcrate commit time) and `build_timestamp_utc`;
- `outputs` — the sha256 of every built output;
- `commands` — the exact commands run, with `<tmp>`/`<out>` path
  placeholders. The manifest contains no absolute user paths, no tokens and
  no logs.

It **proves**: which source commits, toolchain and protocol version produced
the recorded binary hashes, and (via `SHA256SUMS`) that the published bytes
are those hashes.

It does **not** prove:

- **authorship or trust**: nothing is signed; a manifest can be produced by
  anyone who runs the script;
- **runnability on real VM state**: `vmicro --version` smoke checks are not
  boot evidence; the helper (and therefore VZ booting) is not part of the
  artefact;
- **Bit-for-bit reproducibility across machines** (see below).

## What is and is not reproducible

Normalised by the script, so two runs from the same SHAs on the same host
produce byte-identical **binaries and archive** (`scripts/test-rc-build.sh`
asserts this):

- both builds run with the pinned toolchain (`rust-toolchain.toml`) and
  `--locked` dependency set;
- `SOURCE_DATE_EPOCH` is the vmcrate commit time, and the archive members'
  mtimes are pinned to it;
- the archive is built from an explicit file list and `gzip -n` (no
  timestamp or original name in the gzip header); nothing is stripped.

Not reproducible / intentionally different between runs:

- `build_timestamp_utc` in the manifest is wall-clock time, so
  `BUILD-MANIFEST.json` and consequently `SHA256SUMS` differ between any two
  runs (the test verifies the difference is exactly that field);
- the tarball records the building user's numeric uid/gid and names, so
  cross-machine archive bytes may differ even when member content is
  identical; absolute build paths may also differ between machines;
- no signature, no notarisation, no Developer ID identity exists in this
  release.

## Two-run identity check

```sh
scripts/test-rc-build.sh \
  --vmcrate-sha <40-hex-sha> --vmicro-sha <40-hex-sha>
```

builds twice into fresh temporary directories under `target/`, verifies
`SHA256SUMS`, the manifest pins, the protocol version, sandboxed
`--version` runs of both binaries, byte-identity of the pair across runs,
and that no temporary worktree is left in either repository.

The repository paths default to this checkout itself and to its sibling
`../vmicro`, both derived from the test script's own location (this
repository is the parent of `scripts/`). To point the test at other
checkouts, pass `--vmcrate` / `--vmicro` paths on the command line, or set
the `VMCRATE_REPO_DEFAULT` / `VMICRO_REPO_DEFAULT` environment variables;
the `--vmcrate-sha` / `--vmicro-sha` arguments are always required.

## Relation to the older release tooling

`scripts/build-native-beta.sh`, `scripts/prepare-native-release.py`,
`scripts/verify-native-release.py` and `scripts/verify-native-bundle.sh`
target the earlier "native beta" bundle layout (`bin/`, `demo/`, kernel
Image pinning, a signed `vz-micro` helper and a `vmcrate` wrapper script)
and are unchanged by the release build; `scripts/install.sh` installs a locally
built `vmcrate` only. The release artefact pair deliberately ships the two bare
binaries plus manifest instead.

## Creating distributable host-only archives

The CI pair archive above is a build artifact, not the public distribution.
`scripts/package-host-only.py` packages already verified files, without
executing the binaries, starting guests or uploading anything. It only reads
the requested Git commits. Versions in both Cargo manifests must match their
lockfiles, and vmcrate's committed engine pin must match the requested engine.

1. Build each target from the exact two release commits with locked
   dependencies. Put only that target's binaries in a fresh directory:
   `vmcrate` and `vmicro`, plus `vz-micro` on macOS. Verify the Apple
   helper's ad hoc signature and virtualization entitlement with the pinned
   engine's `scripts/check-vz-helper.sh`. Do not reuse an older guest to
   claim a guest-side change.
2. Keep a separate JSON build record for each target. Obtain its digests
   from the verified builds, not by hashing files inside the archive to be
   accepted. Required fields are `target` (`macos-arm64` or `linux-arm64`),
   `source` (full commit IDs under `vmcrate` and `vmicro`) and
   `host_artifacts` (one lowercase SHA-256 per binary, keyed by filename).
3. Run the packager twice into different existing empty directories. For
   the Linux target, from the vmcrate checkout:

   ```sh
   python3 -I scripts/package-host-only.py \
     --vmcrate=. --vmcrate-sha "$VMCRATE_SHA" \
     --vmicro ../vmicro --vmicro-sha "$VMICRO_SHA" \
     --target linux-arm64 --bin-dir "$BIN_DIR" \
     --build-record "$BUILD_RECORD" --out "$OUTPUT_DIR"
   ```

   Compare the two archives byte for byte. A target's allowlist, payload
   digests, paths, sort order, owners, permissions and modification times
   are fixed; there is no wall-clock packaging timestamp. Given the same
   inputs and packaging toolchain this reproduces the archive, not a
   guarantee of identical compiler output on another host.
4. Verify and extract a fresh archive and run the real acceptance scenarios
   on those very bytes. Record the exact source, hashes, host, guest,
   provider, failures and omissions. Only after that, prepare the top-level
   checksums, exact source archives and platform notice companions from
   these locked sources. Check the first-party identities in each
   `ATTRIBUTION.json` against both package versions in `PROVENANCE.json`;
   check each companion's archive SHA against the final archive, not a
   previous release. Do not reuse an older companion simply by renaming it.
   `ACCEPTANCE.json` and the notices are separate release assets, not
   generated by this packager.
