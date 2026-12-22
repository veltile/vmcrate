# Rebuild the pinned Linux ARM64 nested Firecracker lab offline

This is a **local test fixture**, not the UTM backend, a published installer,
or support for bare metal, rootless Linux, x86-64, or Windows. The known live
profile used one disposable no-NIC Linux ARM64 outer guest in UTM Apple
Virtualization; the controller inside it was root and Firecracker ran jailed as
UID 1000/GID 34. The captured live scope was CLI only, with checked stop/resume,
not TUI or Destroy.

A failed setup attempt packed a mutable copy of the outer root from which empty
mountpoint trees had been removed. It reached PID 1 but could not mount
`/proc`; Firecracker never started. The stager now uses only independently
known immutable base bytes, checks mountpoints and console, then revalidates the
complete emitted newc archive before writing the package. A current candidate
will not silently reuse these fixture pins: changing bytes requires independent
review, new hashes and a new live run.

## Stage without starting a guest

Use the known private inputs from the reviewed lab, supplied out of band. This
does not download them, claim publication/redistribution clearance, or trust
hashes from a new input. The script contains the full verified pins:

| Input | SHA-256 |
| --- | --- |
| Immutable prior outer Linux CPIO | `1ad404d9b6c312acc6ea6f89759839bee2070e37cebeb12dcffd358f09e32e13` |
| Linux ARM64 Image | `53a3e6a71ed2d5f8d8b76b0d293524ee3c22828d9afdbe0651fabb9e221b0b8f` |
| New candidate's complete checksum inventory | `ebfc3e7e0b20ee01ea514bbfe69e8009c14656ebcee7ef7f520831c92ff199cd` |
| Assembled outer CPIO compared to the two-cycle live fixture | `9593b5fe8aae978e41cce2259fbc316eed13f4ade21f7e74ca8671b0879d25ee` |

With canonical absolute paths and a fresh output under a trusted, owner-only
staging directory:

```sh
python3 -I -B scripts/prepare-linux-arm64-utm-lab.py \
  --base-cpio "$PINNED_BASE_CPIO" --kernel "$PINNED_ARM64_IMAGE" \
  --candidate "$PINNED_CANDIDATE_DIR" --output "$PRIVATE_STAGE/new-f3c62e.utm"
```

`PREPARED_NOT_IMPORTED` means precisely that. Every stage has a fresh UUID,
relative boot file references, Ptty-only serial, no drives/NIC/shares, and
clipboard and Rosetta disabled. The preparer never calls UTM, starts a VM,
performs KVM ioctls, or overwrites a pre-existing package.

A separate operator must identify and scope the UTM test object by exact UUID
and staged package, confirm no assigned host accessories or unexpected imported
configuration, and collect serial for that same object's approved run. An inner
failure at or after a possibly effective Apply retains HOLD and does not issue a
forced cleanup. A setup failure before any Apply emits
`F3C62E_V2_EARLY_NO_INNER_START` and powers off the outer guest; this is
negative evidence, not a successful lifecycle. Never count a previously stopped
guest or a copied test transcript as proof of this run.

The offline serial verifier accepts completed, stable regular-file captures.
It reads at most 1 MiB plus one sentinel byte and rejects reordered, duplicate,
or omitted evidence. It checks same-generation/disk/owner and distinct-attempt
receipts, framed argv, and guest-origin metrics. It does **not** independently
authenticate the log source, prove a Destroy, or prove that UTM reports the same
fresh UUID stopped. Do not use it on a live serial stream; verify the completed
capture only after the operator has checked the exact outer guest.

```sh
python3 -I -B scripts/fixtures/linux-arm64-utm-lab/verify-serial.py "$EXACT_RAW_PTY_LOG"
python3 -I -B scripts/test-prepare-linux-arm64-utm-lab.py
```
