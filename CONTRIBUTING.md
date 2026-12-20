# Contributing to vmcrate

Short rules for changing the release tree. For what the code looks
like, read [ARCHITECTURE.md](ARCHITECTURE.md); for a guided tour (Russian),
[CODEBASE-GUIDE.ru.md](CODEBASE-GUIDE.ru.md); for what the product claims and
what evidence backs it, [docs/support-matrix.md](docs/support-matrix.md).

Repository: [github.com/veltile/vmcrate](https://github.com/veltile/vmcrate).
The toolchain is pinned by [rust-toolchain.toml](rust-toolchain.toml)
(1.100.1, rustfmt + clippy); builds are `--locked` and `Cargo.lock` is
committed.

## Ground rules

- The product surface is exactly `vmcrate project
  <validate|plan|apply|status|exec|stats|logs|tui|stop|destroy>` over a
  `veltile.dev/v1alpha1` / `kind: Project` manifest. Do not document or add any
  other command; removed subcommands are refused at the parser level and are
  pinned there ([tests/legacy_removed.rs](tests/legacy_removed.rs)).
- Fail closed: an unknown or unconfirmable state is a refusal, never a guess.
  Never weaken a check to make a test pass. If a requirement conflicts with a
  test you did not write and newer code did not deliberately introduce the
  behaviour, stop and ask.
- Never run a real hypervisor against real machines while developing: tests
  use fake provider binaries, fixtures and temporary directories only
  ([tests/common/mod.rs](tests/common/mod.rs)).
- Nothing is "supported" beyond what the support matrix records with evidence;
  a shim test is not a live run.
- Layering: `cli` → `commands` → `application` (the contract layer) →
  `project`/`api` → `backends`. Platform code stays behind the `cfg` seams
  ([src/fsx.rs](src/fsx.rs), [src/platform.rs](src/platform.rs)).
- Keep changes small and scoped to the task's file list. Say which checks you
  ran.

## Development model

- Work on a branch in your own checkout or worktree; never develop on or
  against another checkout, and never push without an explicit go-ahead from
  the maintainer. Commit in small, logical commits on your branch.
- Commit message style, as visible in `git log --oneline -40`:
  Conventional Commits, `type(scope): lowercase imperative subject`.
  Current types: `feat`, `test`, `docs`, `chore`, `refactor`, `remove`,
  `tooling`, `ci`, `release`. Current scopes: `rc`, `docs`, `harness`,
  `sbom`, `tooling`, `tui`. Examples from the log: `feat(rc): one project
  contract — profiles, typed exit codes, static plan, Tart driver`,
  `test(rc): drop legacy suites, trim the harness, add the removal guard`,
  `docs(rc): rewrite README and wiki for the project-only RC surface`.

## The gate — no commit on red

Run all of it before every commit and paste the real results in your change
description:

```sh
set -o pipefail
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo test --workspace --locked --all-targets --no-fail-fast 2>&1 | tee test-log.txt
python3 -I scripts/check-test-inventory.py tests/inventory.txt < test-log.txt
cargo check --locked --all-targets --target x86_64-pc-windows-msvc
python3 -I scripts/check-docs.py
```

This is the local gate every change must pass. CI
([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs every lane of it except the Windows
cross-check, which stays local-only, and adds: clippy and `cargo check` against the Linux cross
targets `aarch64-unknown-linux-musl` and `x86_64-unknown-linux-gnu`, the SBOM generator tests,
a second full test + inventory lane on ubuntu, rustdoc with `-D warnings`,
`cargo deny check advisories`, and `typos`. The test-inventory check
([tests/inventory.txt](tests/inventory.txt)) fails on a missing suite, a suite
that selected zero tests or a suite that is not registered — register a new
test file there in the same change. The last `cargo check` cross-checks the
whole tree for Windows (target from `rustup target add x86_64-pc-windows-msvc`)
so Unix-only code cannot leak into a shared path. `test-log.txt` is ignored.

A change is not accepted with a red gate — any red item blocks the commit.
`cargo update` is not part of the flow; dependencies change only through an
explicit, reviewed edit of `Cargo.toml` + `Cargo.lock`. The documentation
checker ([scripts/check-docs.py](scripts/check-docs.py)) enforces three rules
over tracked Markdown: relative links resolve on disk; no unknown or removed
CLI verb is advertised (in command position the word after `vmcrate` must be
`project`, `--help`, `-h`, `--version` or `-V`); [README.md](README.md) and
[README.ru.md](README.ru.md) show the same command lines. Release notes, ADRs
and the migration archive are exempt from the verb rule — they legitimately
describe superseded surfaces.

If a timing-sensitive test fails once while other builds run in parallel,
rerun that single test binary alone and report both results.

## Writing an integration test with the fake providers

The harness ([tests/common/mod.rs](tests/common/mod.rs)) writes a fake `tart`
(the 2.42 CLI surface the project driver uses) and a fake `vmicro` (the
documented contract surface), then runs the real binary in an isolated
environment. `Env::setup(tag)` returns that environment; `Env::run(args, vars)`
invokes the binary with isolated `HOME`, `XDG_CONFIG_HOME`, `VMCRATE_STATE_DIR`,
`VMCRATE_TART_BIN` and `VMCRATE_FAKE_DIR`.

The shape of such a test:

```rust
mod common;
use common::{assert_fail, assert_success, out_str, setup};

#[test]
fn plan_refuses_when_the_image_is_not_cached() {
    let env = setup("plan-no-cache");
    // knobs: files in the fake dir shape the provider's answers
    // (no env.tart_cache(...) here -> the pinned image is NOT cached)
    let out = env.run(&["project", "plan", "-f", manifest_path], &[]);
    assert_fail(&out, "plan without a cached image");
    assert!(out_str(&out).contains("not in the local Tart cache"));
}
```

Knobs you will actually use:

- fake `tart`: `$FAKE/images` (cached OCI references — `Env::tart_cache`),
  `$FAKE/names` (local VMs — `Env::tart_register`), `$FAKE/state.<vm>` (the
  running set; `tart run` is a real process that exits when the fake guest
  powers off), `$FAKE/run-refuses`, `$FAKE/run-crashes`, `$FAKE/procfs`,
  `FAKE_TART_VERSION`; every argv lands in `calls.log`
  (`Env::tart_calls`) ([tests/common/mod.rs:39-140](tests/common/mod.rs)).
- fake `vmicro`: the `FAKE_MICRO_*` environment variables — exit-code knobs
  (`FAKE_MICRO_EXIT`, `FAKE_MICRO_SPAWN_EXIT`, `FAKE_MICRO_STATUS_EXIT`,
  `FAKE_MICRO_STOP_EXIT`, `FAKE_MICRO_PURGE_EXIT`), capability knobs
  (`FAKE_MICRO_DELEGATED_SPAWN`, `FAKE_MICRO_PROJECT_FLUSH`,
  `FAKE_MICRO_HELPER_PROCESS_IDENTITY/_DISK_ID/_INTENT`, `FAKE_MICRO_EXEC2`,
  `FAKE_MICRO_FLUSH`), and receipt knobs (`FAKE_MICRO_STOP_RECEIPT` =
  `none|matching|mismatching|failed|legacy|skipped`,
  `FAKE_MICRO_FLUSH_REFUSE`) ([tests/common/mod.rs:150-363](tests/common/mod.rs)).
- Assertions read stdout/stderr (`out_str`, `assert_success`, `assert_fail`)
  and the fake call logs; golden CLI cases snapshot into
  [tests/project_cli_ux_snapshots/](tests/project_cli_ux_snapshots) — refresh
  them only when the contract change is the point of your patch, and say so.
- Model at least the negative case: a foreign binding, an interrupted phase or
  a missing receipt must stay refusals. See
  [tests/project_recovery.rs](tests/project_recovery.rs) for worked examples.

## Pull requests

1. Branch from the current release branch; keep the commit list clean (the
   style above).
2. The description states what changed, why, which files, and pastes the gate
   output. Any deviation from the rules above (a changed test, a new
   dependency, a touched contract) is called out explicitly.
3. A reviewer checks scope, contracts (exit codes, JSON document shapes,
   diagnostics text), the safety conventions
   ([CODEBASE-GUIDE.ru.md](CODEBASE-GUIDE.ru.md), "Конвенции"), the negative
   tests, and a green gate. Contract changes need the maintainer's explicit
   sign-off.

## Security issues

Do not open a public issue for a security vulnerability. Use GitHub Security
Advisories on [github.com/veltile/vmcrate](https://github.com/veltile/vmcrate)
("Report a vulnerability") so it reaches the maintainers privately.

## License

The project is distributed under **MIT OR Apache-2.0**, as declared in
[Cargo.toml](Cargo.toml) (`license` key). By contributing you agree that your
contributions are licensed under the same expression.
