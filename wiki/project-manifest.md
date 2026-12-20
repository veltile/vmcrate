# Project manifest

A project is one YAML document: `apiVersion: veltile.dev/v1alpha1`, `kind: Project`,
a list of `machines`, and (form only — refused by this release) `routes`. The schema
is strict: an unknown field anywhere refuses the whole document with the field name
and location. The field-level reference lives in
[docs/project-schema.md](../docs/project-schema.md); this page is the practical guide.

```yaml
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: dev
    mode: full
    driver: tart
    image: ghcr.io/cirruslabs/ubuntu
    imageDigest: sha256:9e9d40768b0ebc54a2f63077bfd248c69c9f9bf0246539aa3d8668f5d0b35723
    resources:
      cpu: 2
      memory_mib: 2048
    policy:
      exec: { mode: allow }
    dependsOn: []
```

## Required fields per machine

- `name` — lowercase, at most 24 bytes, safe as a VM name; the runtime reserves
  `images`, `locks`, `logs`, `receipts`, `reservations`, `terminals`.
- `mode` — `full` or `micro`. No default.
- `driver` — `tart` or `micro`. No default. The (host, mode, driver) tuple must be a
  claimed [profile](../docs/support-matrix.md), or admission refuses it with exit 3.
- `image` — what to run:
  - `full/tart`: an OCI repository reference, optionally carrying the same digest
    inline (`repository@sha256:…`). It must already be in the local Tart cache;
    `apply` never downloads.
  - `micro`: a path to a local bundle directory containing exactly `vmlinux` and
    `rootfs.ext4`, resolved relative to the manifest's directory.
- `imageDigest` — `sha256:` followed by 64 lowercase hex digits; the pinned identity
  of the image. For tart the inline digest (if present) and this field must agree.

## Resources

`resources.cpu` (default 1) and `resources.memory_mib` (default 512). Admission
enforces 1–8 vCPUs and 256–8192 MiB per machine, 8 vCPUs / 8192 MiB summed per
project. `resources.disk_gb` parses but is refused by this release — omit it.

## Policy

Four rules, each `{ mode: allow }` or `{ mode: deny }`; an omitted rule is `deny`
(distinct from an explicitly empty set, which is refused):

- `exec` — the only way to open the machine to `vmcrate project exec`. Default deny.
- `network` — outbound guest networking. Grantable only on the `full/tart` profile
  (Tart's shared NAT); micro machines have no network device and the grant is refused.
- `transfer`, `tty` — host file transfer and TTY access. This release grants neither:
  any `allow` is refused at admission.

## Ordering and routes

`dependsOn: [names…]` orders the start: every machine starts only after all of its
dependencies, and independent machines keep name order. Cycles, self-dependencies and
unknown names are validation errors. `routes` parses as a list of directional grants
but is refused by this release — no runtime serves it, so `apply` does nothing and
exits 3 if the manifest declares any.

## Refused by this release

Setting any of these refuses the machine at admission, with the reason on stderr:
`profile`, `ttl`, `disk_gb`, any `policy.transfer`/`policy.tty` allow, `network:
allow` on a non-Tart profile, any `routes` entry, and any explicit `target` other
than `linux/arm64` (the profiles run that guest only; `readiness` other than `agent`
is likewise refused).

## Checking a manifest

```bash
vmcrate project validate veltile.yaml
```

prints `project: valid (N machine(s))`, or one `field: code (layer)` line per
violation; with `-o json` it prints one `veltile.dev/validate/v1` document. `validate`
never contacts a provider and never writes state, so it is safe on any file.
`vmcrate project plan -f veltile.yaml` adds the profile resolution, the dependency
order and the local image checks — still without side effects.
