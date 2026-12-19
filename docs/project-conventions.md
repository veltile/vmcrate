# Project conventions

This repository follows the same general rule we want across projects: discover and respect the project's existing conventions before introducing new ones. Keep durable guidance in versioned documentation, keep generated references tied to their source, and make a change understandable from the code, help text, and examples together.

## Working in this repository

- Treat `src/`, its tests, and CLI output as the authority for implemented behavior. `README.md`, `README.ru.md`, and `wiki/` explain supported use; plans describe future work. Do not describe a planned capability as shipped.
- Keep the user and operator wiki (`wiki/`) in sync with CLI behaviour; source code and tests are authoritative.
- Inspect `git status` before editing. Existing modifications and untracked files belong to the workspace owner unless the task says otherwise. Keep your edits scoped, and do not clean ignored files just because Git does not show them.
- When cleanup is requested, inspect contents and provenance first. Preserve research or diagnostic material by moving it to a clearly named archive outside the repository; check that the destination does not already exist. Record the path and counts without copying sensitive contents into reports.
- Keep platform (macOS/Linux/Windows), CPU architecture (arm64/x86-64), and workload mode (full/micro) distinct. Profile and capability checks must happen before state or VM mutations. When support differs, say which combination is supported and which constraint applies.
- Keep user-facing command names and backend identifiers canonical. Document aliases next to their canonical identifier and test parsing/round-tripping when behavior changes. Do not infer that similarly named products or terms are aliases without evidence.
- Keep English and Russian documentation in sync when changing user-visible behavior. CLI help, configuration examples, usage docs, and tests should tell the same story.
- Prefer small changes with focused validation. State which checks were run; a mocked backend test is not a real hypervisor run. Do not add broad validation unrelated to the changed behavior.
- Do not commit unless the task explicitly asks for a commit.

## Profile vocabulary and current baseline

The release candidate claims exactly three profiles, matched as a whole tuple in `src/application/profile.rs`: `macos/arm64 full/tart`, `macos/arm64 micro/micro`, and `linux/arm64 micro/micro`. Every other request — Windows hosts, x86-64 hosts, `vetu`, Hyper-V, `avf`/`qemu`, any other mode/driver pair, or a non-linux/arm64 guest target — resolves to a typed `unsupported` refusal (exit 3) before any provider is contacted. Removed backend names fail closed with a pointer to the vmicro project; they never fall back.

The `micro` driver consumes the sibling `vmicro` project as an external pinned binary (see `docs/micro/contract.md`); it is never a crate dependency. Guests are linux/arm64 only. Nothing about a profile is "supported" beyond what the [support matrix](support-matrix.md) records as evidence.

