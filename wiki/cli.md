# CLI reference

The whole surface is `vmcrate project` plus eleven actions. `vmcrate --help` and
`vmcrate project --help` show what the installed build accepts. Global flags `-v`
(debug logs on stderr), `-vv` (trace) and `-q` (errors only) go before the
subcommand. All exit codes are in the [troubleshooting page](troubleshooting.md).

| Action | Syntax | Notes |
|---|---|---|
| `validate` | `vmcrate project validate FILE [-o human\|json]` | Read-only schema check. The file is a positional argument. No provider, no state. |
| `plan` | `vmcrate project plan [-f FILE] [-o human\|json]` | Static: what an apply would do. `-f` defaults to `veltile.yaml`. |
| `prepare` | `vmcrate project prepare [-f FILE] [--confirm]` | macOS/arm64 UTM preview: register one reviewed, digest-pinned, diskless UTM bundle as a **stopped** import. Requires `--confirm`; without it nothing is imported. Never boots, resumes, retries, adopts by name or deletes. `plan` on this profile reports `utm-apply-blocked`; `apply` stays blocked. |
| `apply` | `vmcrate project apply [-f FILE]` | Start the admitted machines in `dependsOn` order. Never downloads. |
| `status` | `vmcrate project status [-f FILE] [-o human\|json]` | Observed machine state. Exit 0 only when the project is steady. |
| `exec` | `vmcrate project exec [-f FILE] MACHINE [--timeout N] [-o human\|json] -- ARGV…` | Run argv in a guest. `--timeout` is 1–300 seconds, default 30. No shell interpolation. |
| `stats` | `vmcrate project stats [-f FILE] MACHINE [-o human\|json]` | One guest-agent sample. |
| `tui` | `vmcrate project tui [-f FILE] [--refresh N]` | Live dashboard. `--refresh` is 1–60 seconds, default 3. |
| `logs` | `vmcrate project logs [-f FILE] MACHINE` | Bounded tail of the machine's provider log stream. |
| `stop` | `vmcrate project stop [-f FILE] [--force]` | Stop this project's machines; disks are retained. `--force` skips flushing an unresponsive guest — buffered writes can be lost. |
| `destroy` | `vmcrate project destroy [-f FILE] [--confirm]` | Without `--confirm`: preview of the owned disks. With it: delete the stopped disks. |

`-f FILE` defaults to `veltile.yaml` on every action that takes it; `validate` takes
the path positionally. `FILE` is canonicalized, and the canonical path identifies the
project: state, lock and VM names all derive from it, so the same manifest reached
through a different path is the same project.

## Output forms

Without `-o json`, output is tab-separated rows for a terminal:

```text
# plan (default and -o human): machine<TAB>action
dev	create
```

```text
# status (default): machine<TAB>runtime<TAB>phase
dev	running	ready
```

`status -o human` adds a header and the binding/diagnostic columns:
`MACHINE  PHASE  RUNTIME  BINDING  DIAGNOSTICS`. Empty projects print
`no machines applied`. `validate` prints `project: valid (N machine(s))` or one
`field: code (layer)` line per violation. `stats` prints `name<TAB>value` lines.

With `-o json`, stdout carries exactly one document — `veltile.dev/validate/v1`,
`plan/v1`, `status/v1`, `exec/v1`, `stats/v1` — or `veltile.dev/error/v1` when the
command fails. The documents are redacted: names, states and codes only; no host
paths, no argument values.

## Plan actions

`plan` rows name what apply would do to each machine:

- `create` — the machine is new to this project.
- `start` — registered but not running (prepared, pending or stopped).
- `verify` — registered and possibly running; apply decides from a fresh observation.
- `finish-destroy` — a destroy was interrupted and needs its final step.

`plan` is static, so `create`/`verify` rows are decisions a provider has not confirmed
yet; `apply` re-admits them under the project lock before its first effect and refuses
if the world changed.

## Machine identity

Machine names must be lowercase, at most 24 bytes, and safe as VM names; the names
`images`, `locks`, `logs`, `receipts`, `reservations` and `terminals` are reserved
for runtime state and refused. Two machines of one project cannot share a name.

## State and locks

Every mutable command holds the project lock; a second concurrent command exits 5
(`busy`) without effect. State files live under the vmcrate state directory in the
project's scope (see [getting started](getting-started.md#where-state-lives)).
