# Documentation index

Current documentation for the release — one product surface:
`vmcrate project …` over a `veltile.dev/v1alpha1` / `kind: Project` manifest.

## For users

- [../README.md](../README.md) — overview, quickstarts, safety model, install
  ([Russian](../README.ru.md)).
- [../wiki/README.md](../wiki/README.md) — user wiki: getting started, CLI
  reference, manifest guide, troubleshooting.
- [project-schema.md](project-schema.md) — the field-level manifest schema
  (v1alpha1) with validation codes.
- [support-matrix.md](support-matrix.md) — the claimed profiles and exactly what
  evidence backs each.
- [e2e.md](e2e.md) — the end-to-end recipe a verifier follows for a live run.

## Reference

- [micro/contract.md](micro/contract.md) — the vmcrate↔vmicro CLI / exit-code
  contract snapshot at vmicro `5b7caa4`. For Linux checked Stop receipts and
  current behavior, see [the engine contract pinned by this checkout](https://github.com/veltile/vmicro/blob/8e1a61679be91c2f51dbc7c7b884cc9b7f0dcaf5/docs/contract.md).
- [sbom.md](sbom.md) — offline SBOM and third-party licence reports
  (`scripts/sbom.py`, `scripts/check-licenses.sh`).
- [rc-build.md](rc-build.md) — how the release artefact pair is built,
  checksummed and verified (`scripts/rc-build.sh`).
- [kernel-source-verification.md](kernel-source-verification.md) — provenance
  procedure for the vmicro kernel artifact (`scripts/verify-kernel-source.py`).
- [native-release-preflight.md](native-release-preflight.md) and
  [native-release-provenance.md](native-release-provenance.md) — release-input
  preparation and bundle verification procedures.

## History and decisions

- [0.1.1 release notes](releases/0.1.1.md) — the stable release.
- [0.2.0-rc.2 candidate notes](releases/0.2.0-rc.2.md) — managed Firecracker history, host-only archives and acceptance criteria.
- [0.2.0-rc.1 migration notes](releases/0.2.0-rc.1.md) — published ARM64 prerelease, source migrations and acceptance scope.
- [adr/](adr/) — architecture decision records. Some record decisions that later
  releases superseded; each file's status header is authoritative.

Release notes, plans and reports of the removed imperative VM manager were deleted
in this round; Git keeps their history.
