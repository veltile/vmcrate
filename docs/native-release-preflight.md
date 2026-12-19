# Preflight a macOS candidate before building

Use a trusted runner with fresh, sibling HTTPS checkouts of the independently
approved veltile/vmcrate and veltile/vmicro commits. Install toolchain/dependencies
outside both worktrees. Use an authenticated gh CLI that can read the exact
upstream archive from veltile/vmicro. Do not assume a token scoped to the
vmcrate workflow can read this cross-repository artifact; verify read access
before wiring the job and do not reuse a publication credential.

Stage the already verified Image and an existing signed VZ helper in a private,
inactive directory outside both checkouts. Do not expose credentials to build
jobs or run code from an unreviewed ref. Supply independently authenticated
pins, not digests or identities taken from the input files being checked:

    python3 -I -B scripts/prepare-native-release.py \
      "$VMCRATE_COMMIT" "$VMICRO_COMMIT" "$KERNEL_ARCHIVE" \
      "$KERNEL_RUN_ID" "$KERNEL_RUN_ATTEMPT" "$KERNEL_WORKFLOW_HEAD" \
      "$KERNEL_ARTIFACT_ID" kernel-arm64 "$KERNEL_ARCHIVE_SHA256" \
      "$KERNEL_IMAGE" "$KERNEL_IMAGE_SHA256" "$HELPER" "$HELPER_SHA256"

The preflight returns an inputs_verified_not_built receipt, not a signature,
release artifact, or VM result. It does not call the builder, change sources,
extract, sign, dispatch, or upload anything. The checkouts, archive, staging
files and receipt must remain trusted and unchanged until consumed.

A separate build job can use these exact input paths and pins, with gh
credentials removed, to invoke build-native-beta.sh with --require-clean,
--kernel-source-run, --kernel, --helper and --helper-sha256 (not --build-helper). Before handing
off the candidate, run verify-native-release.py with the independent source and
kernel pins, the independently reviewed helper SHA-256 (`--helper-sha256`)
and the SHA-256 of SHA256SUMS captured directly from the trusted build output. After upload, select the exact upload artifact ID, check the
downloaded archive against the archive digest carried out of band from the
trusted build job, then repeat strict bundle verification with the original
SHA256SUMS and helper digests. Do not generate expected values from downloaded files.
This document does not enable CI or claim a publisher identity.
