# Verify a macOS native release bundle

The standalone integrity checker reads an inactive, extracted bundle without
depending on the live project smoke script:

    /bin/bash scripts/verify-native-bundle.sh /absolute/path/to/native-beta

Its result is local integrity evidence, not release provenance. The legacy
live script’s --verify-only entry point remains unchanged. To check release
pins in addition to local integrity:

```sh
python3 -I scripts/verify-native-release.py \
  /absolute/path/to/native-beta \
  "$VMCRATE_COMMIT" "$VMICRO_COMMIT" \
  "$KERNEL_RUN_ID" "$KERNEL_SHA256" "$SHA256SUMS_SHA256" \
  --helper-sha256 "$HELPER_SHA256"
```

Use reviewed full commit IDs from the intended build; get the run ID and
kernel SHA-256 from the authenticated upstream repository/workflow and the
selected artifact from its successful run. Get the SHA-256 of the published
`SHA256SUMS` from a trusted build record or separately authenticated release
attestation. Use the independent SHA-256 of the reviewed signed helper
recorded before building. Both helper fields in the manifest and the actual
packaged helper bytes must match this pin; a matching pin does not replace
the existing signature/entitlement check.
**Do not derive pins from the bundle being verified.** Run the
verifier from a trusted checkout alongside the trusted sibling `vmicro`
checkout, with its existing helper signature verifier and kernel pin. Extract
to a private directory with no concurrent writers and verify that exact
directory before handoff.

This offline tool checks the bundle against the supplied trust record; it
does not query CI, authenticate a run ID, upload ID, archive digest or a pin supplied by the caller, or
test a VM. The trusted inventory digest binds the packaged artifacts;
a source-ref string by itself cannot show what produced a binary.
