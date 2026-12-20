# Tart beta: what a preview does and does not prove

This note applies to the default-registry Tart beta on macOS arm64. It does
not widen the feature, authorize migration, or alter the Apple VZ microVM or
Firecracker support statements.

| Case | What this revision does |
| --- | --- |
| Fresh project, no machine record | Static Plan shows proposed `create` with runtime evidence still required. Apply checks the supported Tart release, exact derived name availability, and pinned image in the local cache before a clone. A pre-existing VM with the same name is not adopted. Clone disables Tart's automatic cache pruning; Tart itself can still pull if its cache changes between the check and clone. |
| Currently running, exact owned attempt | Static Plan shows `verify`. The dashboard may show `unchanged` only after it checks the retained attempt fields and current kernel process identity; confirmation checks again. `unchanged` is a no-op, not permission to reattach, change policy, start, resume, or delete by name. |
| Interrupted, unlisted, or ambiguous record | Keep the journal. Static `verify` describes unresolved work, not an action ticket or a successful admission. The dashboard does not offer automatic recovery. An unlisted name does not establish that the historical object was destroyed or that it is safe to recreate it. |
| Stopped Tart | Static Plan can show `resume-blocked`. Resume and Destroy remain unsupported in CLI and TUI; stopped metadata is not proof that a parked object still occupies the same Tart registry entry. |
| Ambient `TART_HOME` present | Refuse managed operation admission before contacting Tart; empty, relative and non-UTF-8 settings are also overrides. This does not affect static Validate/Plan or local Logs. |

## Why this revision does not classify historical root ownership

The persisted record binds the manifest-derived owner, generation, attempt
and derived name. A published live helper PID/birth proves only that the
kernel process is still the one recorded for this attempt. Neither the
project journal, Tart record nor holder identity includes a prior Tart
registry root identity or an independently held registry entry. The same
record fields could be present for the same name in different Tart roots.
The old `bewray-` prefix distinguishes a spelling, not the registry or the
object that was used; a newer `veltile-` spelling also does not resolve it.

There is no reliable format-based guard which rejects only the ambiguous
old root while preserving current proven behavior. This revision therefore
adds no name-age/mtime/default-path heuristic or automatic legacy guard.
Unsetting an override is not recovery: it cannot make old state identify a
different registry. Do not adopt by name, rewrite the record, or run resume
or delete to try to reconstruct the binding.

A future admission change would need explicit, freshly recorded registry
and object identities from one held provider authority, tested across
replacement of entry/root and concurrent operations. A metadata/schema
marker alone would not cure the provider's by-name operation boundary.
The current guest Exec/Stats transport addresses a derived name through
Tart's agent, not a held independently peer-pinned channel. Do not interpret
either a successful static Plan or a fake test as a real private run receipt.

## Evidence

The separate managed Tart beta worktree at `38bca68` passed the offline
Rust suite (352 tests), including 16 fake-provider Tart cases and 13 TUI
PTY cases; this audit does not change the code or that evidence. No current
real Tart registry, VM, or cache was contacted to perform this audit. See
the [support matrix](support-matrix.md) for separately scoped historical
live evidence.
