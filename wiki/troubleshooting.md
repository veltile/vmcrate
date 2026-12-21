# Troubleshooting

Every command exits with one documented code; run with `-v` or `-vv` to raise stderr
log verbosity, and re-run a read-only command with `-o json` to get the typed error
document (`veltile.dev/error/v1` with `kind` and `message`).

| Exit | Kind | Meaning and what to do |
|---|---|---|
| 0 | — | Success. For `status`/`stats`, also: every machine is in a confirmed steady state. |
| 1 | `invalid` | Bad spec, unknown machine, or a refusal before any effect. The message names the field or machine — see the manifest checks below. For `status`/`stats` it also means "not steady": the rows say which machine and why. |
| 2 | — | Usage error from the argument parser (wrong flag, missing argument). |
| 3 | `unsupported` | The (host, mode, driver, target) tuple is not a claimed profile. The message lists implemented profiles, including experimental Linux. Nothing ran; nothing to clean up. |
| 4 | `denied` | Project policy refused the action — typically `project exec` on a machine whose manifest lacks `policy.exec: { mode: allow }`. |
| 5 | `busy` | Another cooperating process holds the project lock. Nothing happened; retry when the other command finishes. |
| 6 | `uncertain` | The deadline elapsed or the outcome is unknown **after a possible effect**. Do not blindly retry: check `status`, reconcile by hand if you own the machines, and treat the run as suspect. |
| 7 | `provider_failure` | The runtime (Tart/vmicro) reported a failure. The message carries the runtime's reason. |
| 200 | — | `project exec` without `-o json` only: the management plane failed before the guest ran; the typed message is on stderr. |
| other | — | `project exec` only: the guest command's own exit status (or 128+signal). |

## Common messages

**`unsupported` on apply/plan** — the manifest's `mode`/`driver` pair is not a claimed
profile on this host, or an explicit `target` is not `linux/arm64`. Check the
[support matrix](../docs/support-matrix.md) and fix `mode`/`driver` (both fields are
mandatory; nothing is defaulted).

**`<machine>: admission limits are 1–8 vCPUs and 256–8192 MiB RAM`** — shrink
`resources.cpu`/`resources.memory_mib`. The combined project limit is 8 vCPUs and
8192 MiB.

**`profile, ttl and disk_gb are not enforced by this release`** — remove those fields
from the machine. They parse but this release refuses them.

**`only guest-agent readiness is supported`** — set `readiness: agent` or omit it;
other readiness probes are refused.

**`image requires regular files vmlinux and rootfs.ext4`** — a micro image must be a
local bundle directory with exactly those two files, resolved relative to the
manifest's directory, and pinned by `imageDigest`.

**`imageDigest must be sha256: followed by 64 lowercase hex digits`** — the digest
format is strict; a tart image reference may carry the same digest inline and the two
must agree.

**`'<name>' has a changed machine specification; stop and destroy before replacing it`**
— a registered machine's desired spec differs from the manifest. Machines are never
replaced in place: stop the project, run `destroy --confirm` (disposable lab only),
then apply again.

**`'<name>' has unowned runtime state; refusing adoption`** — runtime state exists for
that name from outside this project. The project never adopts it; clean the lab or
pick another machine name.

**`project socket path is too long; choose a shorter VMCRATE_STATE_DIR`** — micro
control sockets are unix sockets with a hard path limit; point `VMCRATE_STATE_DIR`
at a shorter path.

**`denied by project policy` (exit 4)** — the machine's manifest does not grant
`policy.exec`. Edit the manifest, then `stop` + `apply` so the new policy is admitted.

**Machine name faults** — names must be lowercase, at most 24 bytes; `images`,
`locks`, `logs`, `receipts`, `reservations`, `terminals` are reserved for runtime
state.

## Diagnosing state

`vmcrate project status` is the first stop: it prints phase, runtime condition,
binding and diagnostics per machine, and its exit code tells you whether the project
is steady. `vmcrate project tui` shows the same live. `vmcrate project logs MACHINE`
tails the provider log stream of one machine (boot console and guest-agent logs are
not exported by this contract). `vmcrate project stats MACHINE` returns a typed
sample with an explicit status — a missing sample is reported as such, never as
zeros.

`vmcrate project plan` is safe to run at any time: it is static, contacts no provider
and writes nothing.
