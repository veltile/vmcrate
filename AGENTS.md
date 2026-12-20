# Repository guidance

## What this repo is

vmcrate is a Rust CLI (with a TUI dashboard) that operates declarative VM
projects: one product surface, `vmcrate project
<validate|plan|apply|status|exec|stats|logs|tui|stop|destroy>`, over a
`veltile.dev/v1alpha1` / `kind: Project` manifest. The claimed profiles and
their evidence are in `docs/support-matrix.md`; nothing is supported beyond
what that matrix records. Its sibling repository `../vmicro` hosts the
micro-VM runner; the `micro` driver shells out to a pinned `vmicro` binary,
as described in `docs/micro/contract.md`.

## Architecture rules

- Keep dependencies layered: `cli` → `commands` → `application`
  (the contract layer: `src/application/`) → domain (`src/project.rs`,
  `src/api.rs`) → backends behind `src/backends/`. Never skip a layer.
- Keep platform-specific code behind `cfg` seams; see `src/fsx.rs` and
  `src/platform.rs`. Non-Unix paths fail closed.
- The project drivers are `tart` and `micro`. `vetu` was removed (the name no
  longer parses and is refused by name); `hyperv` remains in the adapter layer
  but is not a project driver; `avf`/`qemu` are reserved. Removed backend
  names must fail closed with a pointer to the vmicro project
  (`src/backends/mod.rs::removed_backend_error`).

## Conventions

- Fail closed by default: an unconfirmable state is a refusal, never a guess.
  Label evidence precisely per `docs/support-matrix.md`; shim tests are never
  live proof.
- Security baseline of the current tree, never weaken in passing: policy is
  deny by default and a project refuses what its profile cannot enforce;
  no host directory mounts and no guest-side secrets; `network: deny` is a
  discard-only socket held by a dedicated holder process
  (`src/isolated_network.rs`); Tart machines are addressed by their project
  record and the kernel identity of the `tart run` process, never by a bare
  name; state is 0700/0600 and written atomically (`src/state.rs`,
  `src/fsx.rs`); every provider call is bounded
  (`src/backends/mod.rs::run_bounded`); every log line passes the redaction
  filter (`src/secrets.rs`).

## Required gate before any commit

```sh
set -o pipefail
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked --all-targets --no-fail-fast 2>&1 | tee test-log.txt
python3 -I scripts/check-test-inventory.py tests/inventory.txt < test-log.txt
cargo check --locked --all-targets --target x86_64-pc-windows-msvc
python3 -I scripts/check-docs.py
```

The cross-check needs the `x86_64-pc-windows-msvc` target (`rustup target add
x86_64-pc-windows-msvc`); it is what catches Unix-only code leaking into a
shared path, so it is part of the gate and not optional.

Never commit with a red gate. Executors report exactly what they ran.

## Executor workflow

- Keep tasks small and use explicit file lists. Do not edit files outside the
  task list.
- Do not change public contracts (CLI surface, JSON document shapes, or exit
  codes) unless the task says so.
- Executors work in their own worktree on their own branch and commit there
  in small logical commits (Conventional Commits, see `CONTRIBUTING.md`);
  they never push, and they never touch `main`, another checkout, or a real
  virtual machine. Never commit with a red gate.

## Pointers

- `docs/README.md` — the documentation index (current only).
- `ARCHITECTURE.md` — the tree's architecture and its invariants.
- `CODEBASE-GUIDE.ru.md` — guided tour for new contributors (Russian).
- `CONTRIBUTING.md` — gate, commit style, test harness.
- `docs/support-matrix.md` — as-built platform state.
- `docs/micro/contract.md` — vmicro integration contract: a byte-identical
  copy of vmicro's `docs/contract.md` at vmicro `72c3a55`, resynced by copying.
- `docs/adr/0015-release-candidate-surface.md` — the surface decision;
  superseded ADRs carry their status at the top.
