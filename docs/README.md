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
- [utm-project.md](utm-project.md) — the experimental UTM preview profile:
  the `project prepare` stopped import, and what apply refuses.

## Reference

- [micro/contract.md](micro/contract.md) — the vmcrate↔vmicro CLI / exit-code
  contract: a byte-identical copy of the paired vmicro repository's
  `docs/contract.md`, resynced by copying at release time.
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

- [releases/](releases/0.1.1.md) — release notes; 0.1.1 is the current release,
  earlier files are history. Release history lives in Git.
- [adr/](adr/) — architecture decision records. Some record decisions that later
  releases superseded; each file's status header is authoritative.

Release notes, plans and reports of the removed imperative VM manager were deleted
in this round; Git keeps their history.
