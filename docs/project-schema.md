# Project document schema (v1alpha1)

`apiVersion: bewray.dev/v1alpha1`, `kind: Project` — the versioned,
strict project document (ADR-0012). The read-only surface is
`vmcrate project validate <file> [--json]`: parse → normalize → validate,
redacted diagnostics (`field`, `code`, `layer`), no provider, no secrets,
no state mutation. A valid document exits 0, schema violations exit 1, a
parse refusal exits 2. The executable subset is narrower than the schema; see the [native beta](native-beta.md).

Each file must contain exactly one YAML document. Empty files and files with
multiple documents are parse refusals (exit 2).

## Golden example

```yaml
apiVersion: bewray.dev/v1alpha1
kind: Project
machines:
  - name: builder
    mode: micro
    driver: micro
    profile: profiles/ci-ephemeral
    image: /images/micro
    imageDigest: sha256:04cbad81b6c9f7b5608c8aeecddff57a3a836601169405847dc90f9aa03d6e3f
    resources:
      cpu: 2
      memory_mib: 512
      disk_gb: 4
    readiness: agent
    policy:
      network: { mode: deny }
      exec: { mode: allow }
    ttl: 30m
```

## Fields

| Field | Values | Notes |
|---|---|---|
| `apiVersion` | `bewray.dev/v1alpha1` | any other spelling: `unsupported_api_version` |
| `kind` | `Project` | `unsupported_kind` otherwise |
| `machines[].name` | safe VM name | `invalid_machine_name`, `duplicate_machine_name` |
| `machines[].mode` | `full` \| `micro` | `unknown_mode` |
| `machines[].driver` | `tart` \| `vetu` \| `hyperv` \| `micro` | unknown spelling: `unknown_driver` (project); `avf`/`qemu`: `driver_reserved` (host); removed runtimes: `driver_removed` (host) |
| `machines[].profile` | link to a separate versioned profile object | ceilings are never inline |
| `machines[].imageDigest` | `sha256:<64 hex>` | `malformed_image_digest` |
| `machines[].resources` | positive `cpu`, `memory_mib`, `disk_gb` | `invalid_resource_value` on zero |
| `machines[].readiness` | `ssh` \| `agent` \| `process` \| `healthcheck` | `unknown_readiness` |
| `machines[].policy` | `network`/`transfer`/`exec`/`tty`, each `{ mode: allow \| deny }` | `unknown_policy_mode`; absent ≠ explicitly empty |
| `machines[].ttl` | positive `300s` / `30m` / `2h` | `malformed_ttl` |

Unknown fields anywhere refuse the document at parse time with the field
name and location. Layer precedence (host denials → profile ceilings →
project → machine → invocation) is fixed: a lower layer may only narrow,
and the `narrow_scalar` property (tests in `src/project.rs`) is the rule
the guarded apply path must reuse.
