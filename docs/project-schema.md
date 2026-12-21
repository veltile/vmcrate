# Project document schema (v1alpha1)

`apiVersion: veltile.dev/v1alpha1`, `kind: Project` — the versioned, strict project
document (ADR-0012). The read-only admission surface is
`vmcrate project validate FILE`: parse → normalize → validate, redacted
diagnostics (`field`, `code`, `layer`), no provider, no secrets, no state mutation.
A valid document exits 0; schema violations and parse refusals exit 1; a wrong
command line exits 2. The schema is wider than what this release admits — the
executable subset is listed under "Refused by this release" below.

Each file must contain exactly one YAML document. Empty files and files with
multiple documents are refusals.

## Golden example

```yaml
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: builder
    mode: micro
    driver: micro
    image: images/micro-linux-arm64
    imageDigest: sha256:04cbad81b6c9f7b5608c8aeecddff57a3a836601169405847dc90f9aa03d6e3f
    resources:
      cpu: 2
      memory_mib: 512
    readiness: agent
    policy:
      network: { mode: deny }
      exec: { mode: allow }
    dependsOn: [cache]
    services: [{ name: http, port: 8080, protocol: tcp }]
```

The image path and digest above are illustrations (they mirror the schema's own test
fixture); admission requires the digest of the bundle or image you actually run.

## Fields

| Field | Values | Notes |
|---|---|---|
| `apiVersion` | `veltile.dev/v1alpha1` | any other spelling: `unsupported_api_version` |
| `kind` | `Project` | `unsupported_kind` otherwise |
| `machines[].name` | safe VM name | `invalid_machine_name`, `duplicate_machine_name`; the case-insensitive aliases of runtime directories (`images`, `locks`, `logs`, `receipts`, `reservations`, `terminals`) are `reserved_machine_name` |
| `machines[].mode` | `full` \| `micro` | `unknown_mode`; admission additionally requires the (host, mode, driver) tuple to be a claimed [profile](support-matrix.md) |
| `machines[].driver` | `tart` \| `micro` \| `utm` (preview only) | unknown spelling: `unknown_driver`; `avf`/`qemu`: `driver_reserved`; removed runtimes (`vetu`, `hyperv`, …): `driver_removed` |
| `machines[].image` | OCI reference (tart) or local bundle path (micro) | admission: tart images must be `repository[@sha256:…]` already in the local Tart cache; micro images are directories holding `vmlinux` and `rootfs.ext4` |
| `machines[].imageDigest` | `sha256:<64 lowercase hex>` | `malformed_image_digest`; an inline digest in `image` must agree |
| `machines[].resources` | positive `cpu`, `memory_mib`, `disk_gb` | `invalid_resource_value` on zero; admission limits are 1–8 vCPUs and 256–8192 MiB per machine, 8 vCPUs / 8192 MiB per project; `disk_gb` is refused by this release |
| `machines[].readiness` | `ssh` \| `agent` \| `process` \| `healthcheck` | `unknown_readiness`; admission supports `agent` only |
| `machines[].policy` | `network`/`transfer`/`exec`/`tty`, each `{ mode: allow \| deny }` | `unknown_policy_mode`; an explicit null is `explicit_null_not_allowed`; absent ≠ explicitly empty |
| `machines[].target` | `{ os, arch }` | both required; vocabulary `linux\|macos\|windows` × `arm64\|x86_64` (`unknown_target_os`, `unknown_target_arch`); admission runs linux/arm64 guests only |
| `machines[].dependsOn` | list of machine names | `unknown_dependency`, `duplicate_dependency`, `self_dependency`, `invalid_dependency_name`, `dependency_cycle` |
| `machines[].services` | `{ name, port, protocol: tcp }` | `invalid_service_name` (lowercase/digits/hyphen, ≤32, edge-anchored), `duplicate_service`, `invalid_service_port` (1–65535), `unsupported_service_protocol` |
| `routes[]` | `{ from, to, service }` | shape-checked, then refused by this release (`unsupported`) — no runtime serves routes |

Unknown fields anywhere refuse the document at parse time with the field name and
location. `profile`, `ttl` and `disk_gb` parse as strings/integers but are refused
at admission ("not enforced by this release"), as are `policy.transfer: allow`,
`policy.tty: allow`, and `policy.network: allow` on any profile without a network
device (only `full/tart` has one).

Layer precedence (host denials → profile ceilings → project → machine → invocation)
is fixed: a lower layer may only narrow. The `narrow_scalar` property (tests in
`src/project.rs`) is the rule the apply path reuses.

`vmcrate project validate FILE -o json` prints one `veltile.dev/validate/v1`
document (`valid`, `machines`, and one `{field, code, layer}` entry per violation).
`vmcrate project plan -f FILE` adds profile resolution, dependency order and local
image checks — still without contacting a provider or writing anything.
