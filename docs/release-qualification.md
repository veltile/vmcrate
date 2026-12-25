# Release qualification

`scripts/verify-release-qualification.py` is a read-only gate for a named
release scope. It checks independently reviewed **exact bytes**. It does not
build, start VMs, publish, or authenticate a reviewer.

## Trust boundary and inputs

The maintainer independently verifies provenance, actual raw hardware/CI
results, and the scope to be released. Store the review outside the
candidate-controlled artifact and evidence directories, and transmit its
SHA-256 over a trusted protected channel. A hash computed from an untrusted
approval file on the same channel is **not** independent approval. Do not use
an arbitrary user-dispatched CI variable as a production approval. No
workflow automatically publishes from this gate.

Run against sibling clean upstream checkout roots of the exact app/runtime
pair. For example:

```sh
python3 -I -B scripts/verify-release-qualification.py \
  --mode preview --profile linux-firecracker \
  --approval /trusted/review.json --approval-sha256 APPROVED_SHA256 \
  --vmcrate=/source/veltile/vmcrate/ --vmicro /source/veltile/vmicro \
  --artifacts /qualification/bundles --evidence /qualification/evidence
```

The approval is strict JSON (duplicate/unknown fields fail):
```text
schema: 1
mode: preview | production
profiles: ordered array of explicitly released profile names
pair:
  vmcrate: {commit, tree, version}
  vmicro: {commit, tree, version}
  rpc_protocol: integer
  rustc: exact rustc --version
  cargo: exact cargo --version
bundles:
  TARGET: {inventory_sha256, native_mac_pins}
reviewed_cases:
  - {profile, case, receipt, receipt_sha256, log, log_sha256, review_source}
```

`review_source` is `independently-reviewed-bytes`, a required scope marker;
it is not proof that an independent reviewer actually verified the result.
Each receipt contains the complete pair, target, profile, case, proof kind,
verdict, inventory SHA and log SHA, and schema 1. Review pins both raw log and
receipt bytes. The verifier does not interpret arbitrary logs as evidence
of the claimed hardware event. The independent review must do that. Output
`REVIEWED_EVIDENCE_STRUCTURE_VERIFIED` means only that the approved structure,
source and artifact/evidence bytes match the explicit requested scope.

## Platform scopes

- `macos-vz`, `macos-tart`, `macos-utm`: target
  `aarch64-apple-darwin`. Use the existing complete native bundle and its exact
  SHA256SUMS inventory. Native verification must run on ARM64 macOS and calls
  the existing helper-signature/kernel verifier. Supply
  `native_mac_pins: {kernel_run, kernel_sha256, helper_sha256}`.
- `linux-firecracker`: target `aarch64-unknown-linux-musl`. Full
  `linux-native` bundle contract, schema 1, with exact pair and target in
  BUILD-MANIFEST.json. Inputs: README, wrapper and runtime pin,
  `bin/vmcrate`, `bin/vmicro`, `guest/vmlinux`, `guest/rootfs.ext4`,
  `guest/vmagent`, `vendor/firecracker`, `vendor/jailer`, and SHA256SUMS.
  Attach only genuine pinned binaries and kernel from independently reviewed
  builds; two-binary build-only RC artifacts are not eligible. The final
  Linux bundle still requires assembly from the integrated shipping build.
  `native_mac_pins` must be null.
- Preview Linux requires real nested-KVM receipts. Production requires
  native Linux receipts; nesting, cross-build and fixtures do not qualify
  native runtime. Windows and Linux x86-64 remain unavailable under this
  gate; new supported profiles require separately reviewed contract changes.

Every scope requires cold install, owned shutdown/deletion, isolation,
TUI, and backend-specific guest execution/metrics/logs and persistence
(or diskless UTM lifecycle/registry/boot evidence). Cross-compilation and
offline regressions are distinct required cases. Consult the verifier's
fixed profile matrix for exact case identifiers. Missing, failing,
incomplete, stale or wrong-target receipts block qualification. No case
can be silently substituted or re-used.

This gate does not claim host-wide admission, multi-tenant isolation or a
guest network broker unless those capabilities have separate approved
contracts and real endpoint qualification. Tests in
`scripts/test-verify-release-qualification.py` are synthetic format and
refusal tests only, not VM proof.
