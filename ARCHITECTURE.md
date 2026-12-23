# ARCHITECTURE — the release tree

This document describes the code that is in the tree, not a plan. Every claim
names the file (and, where useful, the identifier) that proves it. For the
user-facing behaviour — quickstarts, manifest guide, troubleshooting — read
[README.md](README.md) ([Russian](README.ru.md)) and the [wiki](wiki/README.md);
for the claimed profiles and their evidence, [docs/support-matrix.md](docs/support-matrix.md).
The decision record for this surface is
[ADR-0015](docs/adr/0015-release-candidate-surface.md); how to build, test and
contribute is [CONTRIBUTING.md](CONTRIBUTING.md). What is live-verified is recorded per
profile in the support matrix; its evidence labels are authoritative.

## 1. The one surface

The release ships exactly one product surface: `vmcrate project
<validate|plan|apply|status|exec|stats|logs|tui|stop|destroy>` over a
`apiVersion: veltile.dev/v1alpha1` / `kind: Project` manifest
([src/cli.rs:52](src/cli.rs) — `ProjectAction`). Every other subcommand is
rejected by the argument parser itself, before any state directory, log file
or provider binary is touched ([src/cli.rs:2-6](src/cli.rs) module doc; pinned
by [tests/legacy_removed.rs:123](tests/legacy_removed.rs)
`removed_subcommands_are_rejected_by_the_parser_without_touching_state` and by
the unit test [src/cli.rs:167](src/cli.rs)
`project_surface_parses_and_everything_else_is_rejected`).

Query commands (`validate`, static `plan`, `status`, `logs`, `stats`) do not
change machine state. The TUI uses the same read-only plan and offers fenced
Apply, Stop and Destroy: preview alone has no effects; explicit confirmation
revalidates the approved scope and state under the project lock
([src/commands/project/lifecycle.rs:1-5](src/commands/project/lifecycle.rs)
module doc). The dashboard also dispatches explicit, confirmed Exec using a
JSON argv array, and bounded read-only Logs. Neither action shells out to the
vmcrate CLI.

## 2. Entry points and the command plane

- **[src/main.rs](src/main.rs)** — the thin binary. `run()` parses the CLI,
  dispatches, and prints an error in exactly one place
  ([src/main.rs:19-28](src/main.rs)). Two arms in `execute_command`
  ([src/main.rs:30-45](src/main.rs)):
  - a hidden network-holder subcommand is served **before any context exists**
    ([src/main.rs:32-35](src/main.rs); the identifier is
    `HOLDER_SUBCOMMAND` in [src/backends/tart.rs:874](src/backends/tart.rs)) —
    the holder of an isolated machine's network socket must not touch the
    state directory, the logs or the configuration. Its only input is a
    private regular 0600 JSON file, checked without following symlinks
    ([src/commands/project.rs:132-145](src/commands/project.rs)
    `run_net_holder`);
  - `project` builds a read-only context with `Ctx::from_env_read_only`
    ([src/ctx.rs:20-24](src/ctx.rs)), fixes the interface locale once
    ([src/i18n.rs](src/i18n.rs) `init`), and dispatches
    ([src/main.rs:39-44](src/main.rs)).
- **[src/cli.rs](src/cli.rs)** — the whole command surface as clap derive types:
  `Cli` (global `-v`/`-q` logging flags), `Cmd`, `ProjectAction`
  ([src/cli.rs:16-151](src/cli.rs)). The holder subcommand is `hide = true`.
- **[src/commands/mod.rs](src/commands/mod.rs)** — `dispatch` routes every
  action into the project family; `exit_code` delegates to the typed contract
  ([src/commands/mod.rs:18-26](src/commands/mod.rs)).
- **[src/commands/project.rs](src/commands/project.rs)** — the project
  dispatcher ([src/commands/project.rs:148-159](src/commands/project.rs)).
  `validate` is implemented here directly: parse → redacted diagnostics →
  `veltile.dev/validate/v1` document with `-o json`
  ([src/commands/project.rs:23-74](src/commands/project.rs)). `report_failure`
  ([src/commands/project.rs:106-117](src/commands/project.rs)) is the exit-code
  contract at the boundary: a JSON request gets one `veltile.dev/error/v1`
  document and the typed code; `project exec` in the default mode reports
  management failures as `EXIT_MANAGEMENT` (200) with the message on stderr,
  so a guest status 1–7 can never be read as a management code.
- **[src/commands/project/lifecycle.rs](src/commands/project/lifecycle.rs)** —
  the declarative lifecycle: admission
  (`decide_machine`, [src/commands/project/lifecycle.rs:566](src/commands/project/lifecycle.rs)),
  the static plan (`static_plan`, [src/commands/project/lifecycle.rs:2275](src/commands/project/lifecycle.rs)),
  apply/stop/destroy
  ([src/commands/project/lifecycle.rs:1086](src/commands/project/lifecycle.rs),
  [1482](src/commands/project/lifecycle.rs),
  [1617](src/commands/project/lifecycle.rs)),
  observation and status
  ([src/commands/project/lifecycle.rs:1896](src/commands/project/lifecycle.rs)),
  exec/stats/logs
  ([src/commands/project/lifecycle.rs:2015](src/commands/project/lifecycle.rs),
  [2091](src/commands/project/lifecycle.rs),
  [2122](src/commands/project/lifecycle.rs)).
- **[src/commands/project/lifecycle/tart.rs](src/commands/project/lifecycle/tart.rs)** —
  the `macos/arm64 full/tart` branch: the vmcrate-owned record
  (`instance.conf`), the derived Tart registry name, the kernel identity, and
  the per-phase budgets
  ([src/commands/project/lifecycle/tart.rs:20-39](src/commands/project/lifecycle/tart.rs)).
- **[src/commands/project/format.rs](src/commands/project/format.rs)** — the
  renderers. One observation pass feeds the row, table and JSON renderings;
  `StatusFacts::is_steady` defines the only two steady states
  ([src/commands/project/format.rs:30-40](src/commands/project/format.rs)).
- **[src/commands/tui.rs](src/commands/tui.rs)** (+
  [model.rs](src/commands/tui/model.rs),
  [shell.rs](src/commands/tui/shell.rs)) — the project dashboard. It is
  reachable only as `project tui -f <manifest>`
  ([src/commands/tui.rs:320-325](src/commands/tui.rs) `run_project`). The
  registry preview is emitted before any provider work, probes are bounded by
  a shared budget and a 64-row cap, and the registry read is limited to 2 MiB
  with no lock taken for the dashboard query. Confirmed actions call
  `project_apply_confirm`, `project_stop_confirm`, and `project_destroy_confirm`
  in [lifecycle.rs](src/commands/project/lifecycle.rs); the TUI does not spawn
  the CLI. The `e` action stages literal JSON argv against a verified run and
  requires confirmation before execution. The `l` action uses the same bounded
  log read as the CLI, with no state mutation. CLI and TUI both refuse Tart
  resume and destruction; fresh Apply and ordinary Stop are available. Apply
  reports a running Tart VM unchanged only when its recorded process identity
  is verified.
- **[src/commands/remote.rs](src/commands/remote.rs)** — `project exec` for the
  microVM profiles: one monotonic `Deadline` computed at entry covers the
  status probe, the spawn and the child wait; the runtime's reserved statuses
  126..=130 map to typed failures
  ([src/commands/remote.rs:30-56](src/commands/remote.rs),
  [src/application/exec.rs:53-95](src/application/exec.rs) `reserved_failure`).

## 3. The contract layer — `src/application/`

Frontend-neutral modules shared by the CLI and the TUI
([src/application/mod.rs](src/application/mod.rs)):

- **[exit.rs](src/application/exit.rs)** — one exit-code contract for every
  project command. The table lives in the module doc
  ([src/application/exit.rs:12-27](src/application/exit.rs)): `0` success,
  `1` invalid, `3` unsupported, `4` denied, `5` busy, `6` uncertain/timeout,
  `7` provider failure, `2` usage (clap), `200` management failure of a
  pass-through `project exec`. A `Failure` carries its kind next to the
  message (`CommandError`); `exit_code` walks the whole error chain so the
  kind survives `context` hops and recognises the typed errors of the lock
  ([Busy](src/operation_lock.rs)), the profile
  ([Unsupported](src/application/profile.rs)) and the transports
  ([src/application/exit.rs:141-172](src/application/exit.rs)). With `-o json`
  a failure that produces no data document is rendered as one
  `veltile.dev/error/v1` document
  ([src/application/exit.rs:182-192](src/application/exit.rs)
  `error_document`).
- **[out.rs](src/application/out.rs)** — the only stdout path. Rust ignores
  `SIGPIPE`, so every write goes through `bytes`/`line`: a closed reader makes
  writes no-ops and ends a read-only command; a mutating command finishes its
  effects and reports the outcome on stderr (`rescue`) so it is not lost; any
  other write failure is typed `uncertain`
  ([src/application/out.rs:1-15](src/application/out.rs)). Pinned by
  [tests/project_cli_ux.rs:366](tests/project_cli_ux.rs)
  (`broken_pipe_is_not_a_failure_for_a_read_only_command`) and
  [tests/project_cli_ux.rs:388](tests/project_cli_ux.rs)
  (`closed_reader_does_not_interrupt_apply_and_reports_on_stderr`).
- **[profile.rs](src/application/profile.rs)** — the claimed release profiles
  as a whole (host, arch, mode, driver) tuple:
  `macos/arm64 full/tart`, `macos/arm64 micro/micro`,
  `linux/arm64 micro/micro` ([src/application/profile.rs:16-20](src/application/profile.rs)
  `CLAIMED`, [77-84](src/application/profile.rs) `Profile`). `resolve` returns
  the typed `Unsupported` refusal for everything else — Windows hosts,
  x86-64 hosts, `vetu` (removed), Hyper-V (not a project driver), `avf`/`qemu`
  (reserved), unset axes, and any guest target other than linux/arm64
  ([src/application/profile.rs:132-205](src/application/profile.rs)).
- **[exec.rs](src/application/exec.rs)** — one result type for `project exec`:
  `GuestExit` is the status the runtime passed on — the guest's code, or `128 + signal`
  for a guest process killed by a signal (observed live with Tart: code 143 for SIGTERM);
  `Signal` is reserved for a runtime exec process that itself died from a signal.
  Management failures are separate. `vmicro` reserves `126..=130` for its own failures and
  those are mapped to named failures; the Tart driver passes its `tart exec` child's status
  through unreserved
  ([src/application/exec.rs:10-25](src/application/exec.rs),
  [53-95](src/application/exec.rs)).
- **[project.rs](src/application/project.rs)** — the read-only query port and
  frontend-neutral observation DTOs: `ProjectScopeKey`, `MachineKey`, `RunKey`,
  the `Binding` verdicts (`Verified` / `Missing` / `Invalid` / `Unknown`), the
  `ProbeBudget` shared deadline, and the `ProjectQueries` /
  `ProjectRuntimeObservation` traits
  ([src/application/project.rs:10-159](src/application/project.rs)). A
  registry-`Ready` phase or a running observation never forges an
  attempt-verified binding — that is pinned at the port level by unit tests
  ([src/application/project.rs:363-536](src/application/project.rs)).

## 4. The manifest — `src/project.rs`

`load` ([src/project.rs:636](src/project.rs)) is a read-only pipeline:
read one file → `yaml_rust2` parse (exactly one YAML document) → strict decode
→ validate. The strict decoder refuses unknown keys with the field name and
location, at the document root
([src/project.rs:153-192](src/project.rs) `decode_document`) and per machine
([src/project.rs:194-289](src/project.rs) `decode_machines`). Validation is
layered ([src/project.rs:21-40](src/project.rs) `PolicyLayer`: host → profile
→ project → machine → invocation; a lower layer may only narrow —
`narrow_scalar` at [src/project.rs:1147](src/project.rs)) and produces
`Violation`s that carry the field path, a machine-readable code and the layer —
never values, tokens or arguments ([src/project.rs:46-60](src/project.rs)).
Structural checks include dependency cycles
([src/project.rs:1064-1092](src/project.rs)), routes that must name registered
services on the destination machine
([src/project.rs:940-995](src/project.rs)), and reserved machine names
([src/project.rs:695-713](src/project.rs)). `start_order`
([src/project.rs:1099-1118](src/project.rs)) orders machines so every machine
follows all of its `dependsOn` entries; independent machines keep **name
order**, so the order is deterministic for every document (pinned by
[src/project.rs:1356](src/project.rs), `assert_eq!(start_order(...), [0, 2, 1])`).

The schema is deliberately wider than what this release admits: `profile`,
`ttl`, `disk_gb`, non-agent readiness, transfer/tty grants and `routes` are
refused at admission with a typed reason
([src/commands/project/lifecycle.rs:573-605](src/commands/project/lifecycle.rs));
`routes` refuse the whole apply
([src/commands/project/lifecycle.rs:717-725](src/commands/project/lifecycle.rs)).
The field-level reference is [docs/project-schema.md](docs/project-schema.md).

## 5. State and safety

**Layout.** A project is owned by the canonical manifest path: the owner id is
`p` + the first 24 hex digits of the SHA-256 of that path, and the project's
state root is `<state>/p/<owner>`
([src/commands/project/lifecycle.rs:384-390](src/commands/project/lifecycle.rs)
`ProjectScope::open`). Nothing outside a project can address its machines.
Inside the project root:

- `project.json` — the registry (`ProjectState`:
  owner + `machines: BTreeMap<String, MachineRun>`,
  [src/commands/project/lifecycle.rs:85-90](src/commands/project/lifecycle.rs));
  written atomically with mode 0600
  ([src/commands/project/lifecycle.rs:457-463](src/commands/project/lifecycle.rs)).
  A stored `generation`/`attempt_id` must be exactly 32 hex digits — a record
  without a valid attempt binding is refused, never converted
  ([src/commands/project/lifecycle.rs:443-454](src/commands/project/lifecycle.rs)
  `decode_state`).
- `<state>/full/<machine>/` — the Tart machine slot: `instance.conf` (the
  `KEY=value` ownership record), `runtime.json` (the identity the holder
  published; the holder retracts it once the child exits, so its absence is
  the steady state after an attempt ends), `holder.conf` (the holder's
  private input), `tart.log`
  ([src/commands/project/lifecycle/tart.rs:20-27](src/commands/project/lifecycle/tart.rs)).
- `<state>/micro/<vm>/` — the microVM slot: `instance.conf` and vmicro's own
  state, including `rpc.sock` and `disk.json`
  ([src/backends/micro.rs:134-147](src/backends/micro.rs); the spawn-spec path
  length is checked because AF_UNIX sockets cap at ~104 bytes,
  [src/commands/project/lifecycle.rs:839-841](src/commands/project/lifecycle.rs)).
- `logs/<machine>.log` — the provider run log
  ([src/state.rs:218-220](src/state.rs) `State::log_file`).

**The record binding.** A Tart record is addressed only after its
`OWNER_RUN_ID` and `GENERATION` match the project, and its `TART_NAME` equals
the derived registry name — otherwise the machine is refused, never adopted
([src/commands/project/lifecycle/tart.rs:146-172](src/commands/project/lifecycle/tart.rs)
`held`). The derived name is `veltile-p<16-hex>-<machine>` and can never
collide with an ordinary Tart VM
([src/backends/tart.rs:449-465](src/backends/tart.rs) `project_vm_name`).

**The kernel identity.** A running Tart machine is the `tart run` process,
identified by pid **and** kernel start time (`ProcessIdentity`) so a reused
PID can never pass for the recorded process
([src/backends/tart.rs:377-444](src/backends/tart.rs)). macOS reads
`proc_pidinfo`, Linux reads `/proc/<pid>/stat`; a zombie is gone. Observation
trusts a live recorded process first and spends a provider call only when the
process is gone — and a disagreement between kernel and provider is an error,
never a guess
([src/commands/project/lifecycle/tart.rs:190-218](src/commands/project/lifecycle/tart.rs)
`observe`). In `apply` a failed observation of a machine that already has a
record is typed `uncertain` (exit 6) on both profiles — the outcome of that
machine's earlier effects is unknown, so nothing is acted on — while a refusal
that follows a successful observation keeps its own kind
([src/commands/project/lifecycle.rs:867-871](src/commands/project/lifecycle.rs),
[913-916](src/commands/project/lifecycle.rs) `plan`).

**Permissions.** The state root is created 0700 and re-validated on every
open: real directory, owned by the current user, mode exactly 0700
([src/state.rs:167-185](src/state.rs) `State::ensure`,
[345-373](src/state.rs) `validate_private_root`; non-Unix hosts fail closed).
Records and logs are written 0600 through the atomic writer
([src/fsx.rs:38-75](src/fsx.rs) `write_atomic`/`write_bytes_atomic`:
O_NOFOLLOW temp sibling, fsync file and parent directory, rename over the
target). Pinned by
[src/state.rs:410-432](src/state.rs)
(`ensure_refuses_existing_root_with_non_private_mode_without_touching_entries`,
`ensure_refuses_symlinked_state_root`) and
[src/fsx.rs:139-156](src/fsx.rs) (`write_does_not_follow_symlink_at_temp_path`).

**Locks.** Mutating commands hold the project's operation lock for the whole
command (`OperationLocks::acquire_from_env` with `AdmissionMode::Exclusive`,
[src/commands/project/lifecycle.rs:465-468](src/commands/project/lifecycle.rs)).
Lock files are persistent names under `<state>/locks`; the kernel lock on the
open file — not the file's existence — denotes ownership, acquisition is in
lexical order so multiple locks cannot deadlock, and a timeout raises the
typed `Busy` (exit 5)
([src/operation_lock.rs:1-6](src/operation_lock.rs),
[17](src/operation_lock.rs) `DEFAULT_TIMEOUT` = 30 s,
[36-51](src/operation_lock.rs) `Busy`,
[71-115](src/operation_lock.rs) `acquire`).
Cross-process exclusion is pinned by [tests/operation_locks.rs](tests/operation_locks.rs).

**Names.** Every user-facing token that becomes a file name or reaches a guest
goes through the whitelist
([src/security.rs:32](src/security.rs) `check_vm_name`); project machine names
additionally are lowercase, ≤ 24 bytes, and not one of the runtime-owned
directory names
([src/commands/project/lifecycle.rs:528-541](src/commands/project/lifecycle.rs)
`check_name`; pinned by
[tests/project_admission_fence.rs:102](tests/project_admission_fence.rs)).

## 6. Providers

- **[src/backends/mod.rs](src/backends/mod.rs)** — the HAL. `BackendKind`
  parses the conf/driver vocabulary
  ([src/backends/mod.rs:51-66](src/backends/mod.rs)); removed names
  (`openvmm`, `microvm`, `micro-vm`, `microsandbox`) fail closed with a
  pointer to the vmicro project
  ([src/backends/mod.rs:85-93](src/backends/mod.rs) `removed_backend_error`);
  `select` is the single admission point and refuses reserved kinds
  ([src/backends/mod.rs:112-132](src/backends/mod.rs)). **Every provider call
  is bounded**: queries 30 s, mutations 120 s
  ([src/backends/mod.rs:233-237](src/backends/mod.rs)), executed by
  `run_bounded` — the child runs in its own process group, its output goes to
  private temp files capped at 4 MiB per stream, and a child that outlives its
  deadline is killed with its group
  ([src/backends/mod.rs:263-378](src/backends/mod.rs)).
- **[src/backends/tart.rs](src/backends/tart.rs)** — the full-VM driver. The
  project driver section (from
  [src/backends/tart.rs:364](src/backends/tart.rs)) implements everything
  section 5 describes: `verified_tart` refuses any Tart release other than the
  pinned 2.42.x before any effect
  ([src/backends/tart.rs:385](src/backends/tart.rs),
  [508-531](src/backends/tart.rs)); the listing is read as
  `tart list --format json` because the text listing is localized
  ([src/backends/tart.rs:533-559](src/backends/tart.rs)); `pinned_image_cached`
  checks the local cache so apply never downloads
  ([src/backends/tart.rs:564-568](src/backends/tart.rs));
  `clone_project_vm` refuses an existing name and never uses `--overwrite`
  ([src/backends/tart.rs:587-613](src/backends/tart.rs)); detached launches
  return the child's kernel identity read before the PID can be reused
  ([src/backends/tart.rs:628-646](src/backends/tart.rs) `spawn_detached`).
  Guest access is the Tart guest agent over a bounded exec
  ([src/backends/tart.rs:816-834](src/backends/tart.rs) `exec_guest` via
  [src/guest_transport.rs](src/guest_transport.rs)); the fixed power-off
  request and the `--force` power cut of the verified process are
  [src/backends/tart.rs:757-787](src/backends/tart.rs).
- **[src/backends/micro.rs](src/backends/micro.rs)** — the adapter over the
  pinned external `vmicro` binary (contract:
  [docs/micro/contract.md](docs/micro/contract.md), decision ADR-0006). The
  spawn spec travels on **stdin, never argv**; the binary digest is verified
  against `VMCRATE_MICRO_SHA256` before invocation
  ([src/backends/micro.rs:1-61](src/backends/micro.rs) module doc,
  [182-184](src/backends/micro.rs) `VMCRATE_MICRO_SHA256`,
  [184-258](src/backends/micro.rs) `resolve_vmicro`; pinned by
  [tests/micro_integrity.rs](tests/micro_integrity.rs)). Before a project uses
  vmicro it must advertise the project contract: generation-bound delegated
  spawn, native project disk-flush, and the process-identity/disk-id/intent
  helpers ([src/backends/micro.rs:856-904](src/backends/micro.rs)
  `require_project_capabilities`; pinned by
  [tests/project_recovery.rs:41](tests/project_recovery.rs)). The bound stop
  requires a receipt keyed by generation **and** attempt
  ([src/backends/micro.rs:1160-1214](src/backends/micro.rs) `stop_bound`;
  pinned by
  [tests/project_recovery.rs:528](tests/project_recovery.rs)).
- **[src/isolated_network.rs](src/isolated_network.rs)** — the deny-by-default
  network primitive. The machine's only network attachment is the guest end of
  a datagram socketpair handed to Tart via `--net-fd`; the host end is held and
  drained by a dedicated holder process that owns nothing else: while it lives
  the wire is dead by construction, and if it dies the guest still has no
  network. There is deliberately no forwarding socket, NAT, DNS or fallback
  ([src/isolated_network.rs:1-5](src/isolated_network.rs)). The holder is the
  hidden subcommand served before any context
  ([src/isolated_network.rs:212-238](src/isolated_network.rs) `serve_holder`);
  it publishes the child's kernel identity to a 0600 file once, and only into
  a real 0700 directory
  ([src/isolated_network.rs:243-254](src/isolated_network.rs)
  `publish_identity`); once the child has exited, the holder retracts that
  publication, removing the file only when it still holds exactly the identity
  this holder published — identity-matched, so a newer attempt's publication is
  never touched ([src/isolated_network.rs:256-272](src/isolated_network.rs)
  `retract_published_identity`; pinned by
  [tests/project_tart.rs:1032](tests/project_tart.rs)). A holder killed
  outright can leave the file behind; the leftover is inert, because no reader
  trusts it — every one re-asks the kernel for the recorded pid and start time
  ([src/backends/tart.rs:442-444](src/backends/tart.rs) `identity_alive`,
  [src/commands/project/lifecycle/tart.rs:171-174](src/commands/project/lifecycle/tart.rs)
  `alive`). An explicit
  `network: allow` instead rides Tart's shared NAT
  ([src/backends/tart.rs:722-744](src/backends/tart.rs)
  `launch_shared_network`); a non-Tart profile has no network device to grant,
  so the grant is refused at admission
  ([src/commands/project/lifecycle.rs:548-554](src/commands/project/lifecycle.rs)).
- **[src/guest_transport.rs](src/guest_transport.rs)** — the bounded guest
  channel trait (`GuestTransport`: exec/probe/shutdown with
  `ExecLimits`) and its Tart implementation, one `tart exec -i <vm>` child per
  exec ([src/guest_transport.rs:36-78](src/guest_transport.rs)); the guest
  argv follows the VM name verbatim — `tart exec` has no end-of-options
  separator on Tart 2.42.x (a `--` after the VM name is passed to the guest
  and fails there with exit 125), so a guest argument starting with `-` is
  parsed by tart itself and such commands are wrapped in `sh -c`
  ([src/guest_transport.rs](src/guest_transport.rs), both exec builders;
  pinned by `tests/guest_transport.rs`). No transport
  uses guest networking; there is no file push/pull and no interactive TTY in
  the contract ([src/guest_transport.rs:50-60](src/guest_transport.rs)).
- **[src/api.rs](src/api.rs)** — the only surface through which commands and
  domain modules talk to a backend. The release keeps the operations
  the project surface needs: admitted-run observation with generation/attempt
  binding, the bound lifecycle calls, guest metrics, and the bounded
  status reads ([src/api.rs:1-14](src/api.rs) module doc). Guest-operation
  admission (`admit_guest_operation`,
  [src/api.rs:47-69](src/api.rs)) re-checks the attempt binding and the
  negotiated agent capabilities before exec/stats.

## 7. Cross-cutting modules that remain

- [src/config.rs](src/config.rs) — the `VMCRATE_*` environment over defaults,
  and nothing else: there is no configuration file, the `config.toml` of the
  removed manager is not read (pinned by
  `a_config_file_in_the_home_directory_is_not_read`). The release keeps only the
  keys the project surface and the adapters honour (`STATE_DIR`, `BACKEND`,
  `LOCALE`, `TART_BIN`, `MICRO_BIN`, the Hyper-V tool paths)
  ([src/config.rs:1-16](src/config.rs)). `load_with`
  ([src/config.rs:156-160](src/config.rs)) is the whole loader — the
  environment reader and the home directory (the anchor of defaults, never a
  file to read) are injected, so the "no file" contract is testable.
- [src/ctx.rs](src/ctx.rs) — `Ctx::from_env_read_only` loads configuration and
  a state handle without creating anything; state is created only by provider
  adapters under the exclusive lock ([src/ctx.rs:15-24](src/ctx.rs)).
- [src/state.rs](src/state.rs) — the metadata, log and lock accessors plus the
  symlink-safe metadata reader ([src/state.rs:50-119](src/state.rs)).
- [src/fsx.rs](src/fsx.rs) (+ [fsx/unix.rs](src/fsx/unix.rs),
  [fsx/windows.rs](src/fsx/windows.rs)) — the platform seam for permission
  bits, `O_NOFOLLOW`, atomic rename, fsync; the Windows side fails closed.
- [src/platform.rs](src/platform.rs) — the single seam for host/guest OS
  specifics ([src/platform.rs:1-11](src/platform.rs)).
- [src/i18n.rs](src/i18n.rs) — locale resolution and catalogs; the locale is
  fixed once per run ([src/i18n.rs:1-8](src/i18n.rs)).
- [src/logging.rs](src/logging.rs) — `tracing` to stderr (`-v`/`-q`/`RUST_LOG`)
  and the audit trail; every written line passes the redaction filter.
- [src/secrets.rs](src/secrets.rs) — the process-wide redaction registry used
  by the project log tail
  ([src/commands/project/lifecycle.rs:2157](src/commands/project/lifecycle.rs)).
  The legacy host-side secret store is gone; production writers return with
  the first module that produces secrets again
  ([src/secrets.rs:1-11](src/secrets.rs)).
- [src/metrics.rs](src/metrics.rs) — the typed, read-only guest sample
  (`GuestStats`, launch milestones) — a missing field is absent, never zero.
- [src/ui.rs](src/ui.rs) — the `[vmcrate]`-prefixed user plane.
- [src/guest_transport.rs](src/guest_transport.rs), [src/api.rs](src/api.rs),
  [src/operation_lock.rs](src/operation_lock.rs), [src/security.rs](src/security.rs),
  [src/testutil.rs](src/testutil.rs) — described above.

## 8. Deliberately absent

Each of these is a decision, not a gap — see
[ADR-0015](docs/adr/0015-release-candidate-surface.md):

- **No SSH.** Guest access is the guest agent over a held channel, for both
  profiles ([src/guest_transport.rs:50-60](src/guest_transport.rs)); there is
  no SSH fallback and no SSH transport in the tree.
- **No host directory shares.** The project path never mounts a host directory
  ([src/security.rs:4-6](src/security.rs) module doc); the isolated launch
  refuses mount/Rosetta arguments outright
  ([src/isolated_network.rs:389-396](src/isolated_network.rs)).
- **No secrets channel.** No host-side secret store, no guest-side secrets.
- **No addressing by name.** A machine is addressed through its project record
  and the kernel identity; a bare VM name addresses nothing
  ([src/commands/project/lifecycle/tart.rs:1-7](src/commands/project/lifecycle/tart.rs)).
- **No adoption of foreign VMs.** An existing registry name without a project
  record is refused ([src/commands/project/lifecycle.rs:845-851](src/commands/project/lifecycle.rs),
  [src/commands/project/lifecycle/tart.rs:232-241](src/commands/project/lifecycle/tart.rs));
  a record bound to another owner/generation is refused, never converted
  ([src/commands/project/lifecycle/tart.rs:150-156](src/commands/project/lifecycle/tart.rs)).
- **No automatic download.** `apply` clones only from an image already in the
  local cache / a local bundle digest-verified on the host
  ([src/commands/project/lifecycle/tart.rs:242-250](src/commands/project/lifecycle/tart.rs),
  [src/commands/project/lifecycle.rs:622-638](src/commands/project/lifecycle.rs),
  [954-975](src/commands/project/lifecycle.rs)).
- **No provider stop by bare name for Tart.** The default stop asks the guest
  to power off through the agent; `--force` terminates exactly the verified
  process ([src/commands/project/lifecycle/tart.rs:439-484](src/commands/project/lifecycle/tart.rs),
  [src/backends/tart.rs:777-787](src/backends/tart.rs) `power_cut`).
- **No second CLI.** One binary, one subcommand tree
  ([src/cli.rs:2-6](src/cli.rs)); the TUI is a view of the same project scope,
  and its `:` input never shells out to subcommands
  ([src/commands/tui.rs:4-9](src/commands/tui.rs)).

## 9. Invariants

| # | Invariant | Where | Pinned by |
|---|---|---|---|
| I1 | Only `project` parses; removed verbs are a parse error before any state or provider access | [src/cli.rs:2-6](src/cli.rs), [src/cli.rs:167](src/cli.rs) | [tests/legacy_removed.rs:123](tests/legacy_removed.rs), [184](tests/legacy_removed.rs) |
| I2 | The holder subcommand is served before any context is built and reads one private 0600 file | [src/main.rs:32-35](src/main.rs), [src/commands/project.rs:132-145](src/commands/project.rs) | holder-config checks in `run_net_holder`; launch path [src/backends/tart.rs:654-699](src/backends/tart.rs) |
| I3 | One typed exit-code contract; kinds survive `context` hops; exec management failures are 200 in pass-through mode | [src/application/exit.rs:141-172](src/application/exit.rs), [src/commands/project.rs:106-117](src/commands/project.rs) | [src/application/exit.rs:198-239](src/application/exit.rs), [tests/project_cli_ux.rs:114](tests/project_cli_ux.rs) (golden cases + [snapshots](tests/project_cli_ux_snapshots)), [413](tests/project_cli_ux.rs) |
| I4 | All stdout goes through `application::out`; a closed reader never panics and never interrupts a mutation | [src/application/out.rs:23-70](src/application/out.rs) | [tests/project_cli_ux.rs:366](tests/project_cli_ux.rs), [388](tests/project_cli_ux.rs) |
| I5 | Exactly three claimed profiles; everything else is a typed refusal (exit 3) before any provider call | [src/application/profile.rs:16-20](src/application/profile.rs), [132-205](src/application/profile.rs) | [src/application/profile.rs:218-278](src/application/profile.rs), [tests/project_cli_ux.rs:236](tests/project_cli_ux.rs) |
| I6 | The manifest pipeline is read-only, strict, layered, redacted | [src/project.rs:1-8](src/project.rs), [636-652](src/project.rs) | golden + negative tests [src/project.rs:1186-1482](src/project.rs), [docs/project-schema.md](docs/project-schema.md) fixtures |
| I7 | Start order: dependencies first, then name order — deterministic | [src/project.rs:1099-1118](src/project.rs) | [src/project.rs:1356](src/project.rs) (`[0, 2, 1]`) |
| I8 | Project state is private to the manifest (`p<hash>`), 0700/0600, atomic, symlink-refusing | [src/commands/project/lifecycle.rs:384-390](src/commands/project/lifecycle.rs), [src/state.rs:345-373](src/state.rs), [src/fsx.rs:72-115](src/fsx.rs) | [src/state.rs:410-443](src/state.rs), [src/fsx.rs:139-156](src/fsx.rs) |
| I9 | Records without a valid attempt binding are refused, not converted; a foreign binding is never adopted | [src/commands/project/lifecycle.rs:443-454](src/commands/project/lifecycle.rs), [src/commands/project/lifecycle/tart.rs:146-172](src/commands/project/lifecycle/tart.rs) | [tests/project_recovery.rs:288](tests/project_recovery.rs), [392](tests/project_recovery.rs) |
| I10 | A Tart machine is the kernel identity of its `tart run` process; kernel/provider disagreement is an error | [src/backends/tart.rs:377-444](src/backends/tart.rs), [src/commands/project/lifecycle/tart.rs:190-218](src/commands/project/lifecycle/tart.rs) | the offline lifecycle suites [tests/cli.rs](tests/cli.rs), [tests/project_recovery.rs](tests/project_recovery.rs) (the fake `tart run` is a real process whose kernel identity appears and disappears) |
| I11 | Every provider call is bounded (30 s query / 120 s mutation) and killed with its process group | [src/backends/mod.rs:233-237](src/backends/mod.rs), [263-378](src/backends/mod.rs) | `run_bounded` deadlines in the same unit; harness asserts argv/logs in [tests/common/mod.rs:39-125](tests/common/mod.rs) |
| I12 | Static plan contacts no provider and writes nothing | [src/commands/project.rs:3-7](src/commands/project.rs), [src/commands/project/lifecycle.rs:1781-1786](src/commands/project/lifecycle.rs) | [tests/project_cli_ux.rs:236](tests/project_cli_ux.rs), [tests/project_admission_fence.rs:201](tests/project_admission_fence.rs) |
| I13 | Admission of the whole mutable set happens before the first effect, under the project lock | [src/commands/project/lifecycle.rs:1086-1098](src/commands/project/lifecycle.rs) (apply), [1482-1545](src/commands/project/lifecycle.rs) (stop), [1617-1631](src/commands/project/lifecycle.rs) (destroy) | [tests/project_admission_fence.rs:120](tests/project_admission_fence.rs), [201](tests/project_admission_fence.rs), [338](tests/project_admission_fence.rs) |
| I14 | An interrupted phase is reconciled, never guessed: `reconciliation_required`, attempt-keyed receipts, disk-identity proofs | [src/commands/project/lifecycle.rs:884-927](src/commands/project/lifecycle.rs), [src/backends/micro.rs:1160-1214](src/backends/micro.rs) | [tests/project_recovery.rs:315](tests/project_recovery.rs), [416](tests/project_recovery.rs), [528](tests/project_recovery.rs), [648](tests/project_recovery.rs) |
| I15 | Apply never downloads; images come from the local cache / local bundle verified by digest | [src/commands/project/lifecycle/tart.rs:242-250](src/commands/project/lifecycle/tart.rs), [src/commands/project/lifecycle.rs:954-975](src/commands/project/lifecycle.rs) | fake-cache behaviour in [tests/common/mod.rs:46-47](tests/common/mod.rs), [70-74](tests/common/mod.rs); digest recipe [tests/common/mod.rs:519-529](tests/common/mod.rs) |
| I16 | Network is deny by default; `allow` exists only on the Tart profile; deny means a discard-only holder-held socket | [src/commands/project/lifecycle.rs:586-612](src/commands/project/lifecycle.rs), [src/isolated_network.rs:1-5](src/isolated_network.rs) | admission refusals in [src/commands/project/lifecycle.rs:606-612](src/commands/project/lifecycle.rs); holder contract [src/isolated_network.rs:57-117](src/isolated_network.rs) |
| I17 | Cross-process mutations exclude each other; a timeout is the typed `Busy` (exit 5) | [src/operation_lock.rs:17-51](src/operation_lock.rs), [71-115](src/operation_lock.rs) | [tests/operation_locks.rs](tests/operation_locks.rs) |
| I18 | MicroVM Destroy requires a confirmed-stopped machine and disk-ownership proof; `--confirm` or uppercase `Y` separates preview from deletion. Tart has no project Destroy authority | [src/commands/project/lifecycle.rs:1605-1659](src/commands/project/lifecycle.rs), [1661-1679](src/commands/project/lifecycle.rs) | [tests/project_beta.rs:115](tests/project_beta.rs) (`native_project_binds_runtime_previews_destroy_and_enforces_exec`) |
| I19 | `status` exits 0 only when every admitted machine is in a confirmed steady state | [src/commands/project/lifecycle.rs:1896-1924](src/commands/project/lifecycle.rs), [src/commands/project/format.rs:30-40](src/commands/project/format.rs) | golden status cases [tests/project_cli_ux.rs:114](tests/project_cli_ux.rs), [tests/project_cli_ux_snapshots/](tests/project_cli_ux_snapshots) |
| I20 | The vmicro binary is digest-pinned before any invocation; the project contract is probed before first use | [src/backends/micro.rs:182-258](src/backends/micro.rs), [856-904](src/backends/micro.rs) | [tests/micro_integrity.rs](tests/micro_integrity.rs), [tests/project_recovery.rs:41](tests/project_recovery.rs) |

## 10. Testing the tree

The harness ([tests/common/mod.rs](tests/common/mod.rs)) builds a fake `tart`
(the 2.42 CLI surface the project driver uses, with per-VM state files and
failure knobs) and a fake `vmicro` (the documented contract surface with
`FAKE_MICRO_*` knobs), then runs the real binary against them in an isolated
`HOME`/`VMCRATE_STATE_DIR`. No test starts a real VM. The suites are listed in
[CONTRIBUTING.md](CONTRIBUTING.md). The gate every commit must pass is defined
there as well.
