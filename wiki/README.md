# vmcrate wiki

User and operator documentation for the released surface: declarative VM
projects driven by `vmcrate project …` over a `veltile.dev/v1alpha1` / `kind: Project`
manifest.

| Page | Contents |
|---|---|
| [Getting started](getting-started.md) | Requirements, install, first project, where state lives. |
| [CLI reference](cli.md) | Every action, flag, default and output form. |
| [Project manifest](project-manifest.md) | How to write `veltile.yaml`: fields, policy, limits, refusals. |
| [Troubleshooting](troubleshooting.md) | Exit-code triage and the common failure messages. |

Primary documents outside the wiki:

- [README](../README.md) — overview, quickstarts, safety model ([Russian](../README.ru.md)).
- [Support matrix](../docs/support-matrix.md) — claimed profiles and their evidence.
- [E2E recipe](../docs/e2e.md) — how a verifier performs and records a live run.
- [Project schema](../docs/project-schema.md) — the field-level manifest reference.
- [UTM project profile](../docs/utm-project.md) — the experimental UTM
  preview and the `project prepare` stopped import.
- [Documentation index](../docs/README.md) — everything else, current only.

This wiki describes the released surface only. Pages about the removed imperative VM
manager (compose files, Sandboxfile, secrets/OAuth, mounts, networking, agent
sandboxes) were deleted; Git keeps their history.
