# Verify the upstream arm64 kernel before packaging

From a trusted checkout with a trusted, authenticated GitHub CLI on `PATH`, run:

    python3 -I scripts/verify-kernel-source.py \
      /private/absolute/path/kernel-artifact.zip \
      "$KERNEL_RUN_ID" "$KERNEL_RUN_ATTEMPT" "$KERNEL_WORKFLOW_HEAD" \
      "$KERNEL_ARTIFACT_ID" kernel-arm64 "$KERNEL_ARCHIVE_SHA256" "$KERNEL_IMAGE_SHA256"

Use independently reviewed release inputs. Obtain the exact archive through
the authenticated GitHub artifact download for the pinned artifact ID, not
a “latest” lookup. The verifier re-reads GitHub's exact attempt, run and
artifact metadata over the authenticated gh client for github.com, only
from veltile/vmicro. It accepts the original attempt only if the run has
not been rerun: the artifact API does not identify a producing attempt.
Ensure the GH CLI and its authentication configuration are trusted; the
script does not accept metadata JSON or an API host as input.

The verifier hashes the local archive and the uncompressed Image and reads
only the three fixed regular members of a standard ZIP. ZIP64 and split
archives are rejected before the ZIP library is called. It does not extract files or
write a kernel. On success it prints JSON containing the verified identity
and digests. Keep the original archive and JSON in trusted build storage.
When separately staging an Image from that exact archive, verify its SHA-256
again before packaging, record the verified run ID, and apply the independent
release package pins. JSON produced here is a local verification record,
not a cryptographically signed attestation or proof of kernel behavior.
