# Compose (retired)

This command and its file format are not part of the current CLI. See the [native project beta](../docs/native-beta.md) for `bewray.yaml`, `project plan` and `project apply`.

<details>
<summary>Historical reference, not executable in current builds</summary>

# Multi-VM projects

Place `vmcrate-compose.yaml` in the project or pass `-f PATH`.

```yaml
settings:
  prefix: demo-
vm:
  - name: app
    os: macos
    mounts: ["../app:work:sanitize"]
    links: [worker]
  - name: worker
    os: linux
    depends_on: [app]
```

Each service uses its `backend` value or the configured default. The plan accepts a backend per service and validates each selection against the current host; the currently implemented Tart and Vetu adapters target different hosts, so no live mixed-backend project is currently available. On macOS/Tart both guests above run on Tart (the example is host-valid); on a Linux host, vetu is the default and only Linux guests are accepted.

`compose config` prints the **exact** project names (`demo-app`, `demo-worker`); `compose exec` and `compose logs` take the **service** names (`app`, `worker`). Tart supports both guest OS families; Vetu runs Linux guests. Host mounts, GUI and Rosetta are unavailable through vmcrate on Vetu. Managed peer networking requires both endpoints to use Tart's shared guest network; cross-backend links are rejected. `compose up` validates backend and guest capabilities before creating any VM.

```bash
vmcrate compose -f vmcrate-compose.yaml config
vmcrate compose -f vmcrate-compose.yaml plan --json
vmcrate compose -f vmcrate-compose.yaml pull
vmcrate compose -f vmcrate-compose.yaml up
vmcrate compose -f vmcrate-compose.yaml exec app uname -a
vmcrate compose -f vmcrate-compose.yaml logs app
vmcrate compose -f vmcrate-compose.yaml down
```

`depends_on` controls startup order; profiles and VM selection can narrow `up`. `.env` interpolation supports defaults and required-variable checks. Shell variables take precedence over `.env`. Treat `config` output as public because interpolated values are printed.

New VMs created by `compose up` receive three private host-side conf keys:
`PROJECT_UID` is the SHA-256 hex digest of the canonical compose file path,
`SERVICE_ID` is the service name, and `INSTANCE_GENERATION` is a fresh random
hex token for that creation. These bind the local VM metadata to its project,
service, and creation instance. Existing VMs are not silently adopted.

`compose down` covers every service in the whole compose file, including
services hidden by inactive profiles. It reads all target confs and verifies
the project and service bindings before making any changes. Immediately before
each removal it checks the binding and generation again; if ownership changed,
it stops and reports any earlier removals as partial. Unbound VMs need explicit
adoption, which is future work.

If a service's post-start key, secret, or provisioning step fails, that service
is reported as failed and its dependents remain blocked, including with
`--keep-going`. The failed VM is left as-is for inspection or recovery.

## Read-only lifecycle preview

`compose plan` previews the default selection of `compose up`, in dependency order.
Use `--json` for schema version 1. A valid preview exits 0 even if some services
are blocked: check the top-level `blocked` boolean before relying on a preview.
Invalid projects (for example a cycle or colliding resolved names) exit nonzero.

- `create`: local inventory has no such VM and no conflicting VM metadata.
- `start` or `noop`: the local provider reports stopped or running, respectively,
  and vmcrate metadata matches the basic machine settings. `readiness` is the
  expected startup signal (IP or guest agent), not a live guest health result.
- `blocked`: see `reason`. Unknown status, missing ownership evidence, managed
  agent sandboxes, conflicting specs, unverifiable existing builds or mounts,
  and blocked or excluded dependencies never suggest a mutation.

Tart and Vetu use bounded local `list` queries. MicroVMs require a local bundle
with `vmlinux` and `rootfs.ext4`. For existing instances, plan verifies local
ownership and the registry marker before a bounded
`vmicro status --name NAME --read-only` probe. Only a consistent schema-v2
report can yield `start` or `noop`. Explicit absence (exit 129 with a v2
`absent` record) means stopped only for an already registered instance without
a runtime record. Older binaries, ambiguous replies and unavailable agents are
blocked; there is no fallback to a log-writing probe. Hyper-V is also blocked:
its registry alone cannot rule out a foreign VM.

Plan never pulls images, builds, provisions, connects via SSH, or initializes vmcrate state.
This preview does not prove project ownership, reconcile drift, simulate post-boot
steps or reserve resources. It is not an apply token; `up` runs independently.

### Comparing previews

`plan_id` (`v1:sha256:<64 hex digits>`) is a local lifecycle fingerprint, not
an authorization. Compare two previews on the same host: a different ID means
the covered intent or observation changed. A matching ID does **not** make it
safe to skip admission, ownership or status checks. Every preview currently
has `apply_ready: false`; there is no apply operation.

```bash
vmcrate compose -f vmcrate-compose.yaml plan --json
# Pass the plan_id from a previous preview. This does not execute the plan.
vmcrate compose -f vmcrate-compose.yaml plan --expect-plan-id "$PLAN_ID" --json
```

Only `v1:sha256:` followed by exactly 64 lowercase hex digits is accepted.
Malformed IDs fail before the project is opened or providers are queried. The
versioned `admission` object is separate from the advisory lifecycle actions.
Without a requested ID its `comparison` is `not_requested`. With an ID:

- `matched` (exit 0): the covered lifecycle fingerprint matches a new preview.
- `stale` (exit 1): the fingerprint differs. Inspect the new plan.
- `unverifiable` (exit 1): even though the ID matches, the selection is empty,
  a lifecycle observation is blocked, or metadata changed or could not be checked.

These results do not grant write access. `admission.services` describes the
binding and image evidence, plus `write_blockers` for each service. A vacant
name is not a reservation. A matching local VM is not proof of project ownership
or provider generation. Declaring an OCI digest is not verification of image
contents. Build, mounts, provisioning, links and secrets remain outside the
proposed write profile. See [ADR 0004](../docs/adr/0004-guarded-compose-apply.md).

`admission.local_metadata` compares two read-only snapshots of the selected
VMs' configuration, mount and PID records, immediately before and after provider
inspection. The private revision is never printed or mixed into `plan_id`.
An absent state root is checked without creating it. Equality **only** compares
endpoints: this is not an atomic snapshot, does not guarantee detection of
change-and-revert (ABA), and does not lock out direct runtime calls or editors.
Other inputs are not re-read under a lock.

The digest covers ordered service/dependency rows, selected drivers and executable
paths, configured micro digest when valid, resolved image references and resources,
Rosetta, links, declared paths, readiness settings, the local state root, checked
status and matching creation/instance identity when available. Effective public
fields are taken after interpolation and default resolution. The stream is limited
to 1 MiB of canonical records and 1,024 selected services.

Raw environment and configuration files, passwords, OAuth values, secret names
and values are not fingerprinted (only the number of secret declarations is).
Never put credentials into public names, paths or image references. URL-like
or credential-bearing image syntax is blocked. Recipe, provision script, mount,
binary and image **contents** are not hashed; replacing bytes behind an unchanged
reference, rotating secrets or changing an unavailable observation can leave the
ID unchanged. Tart/Vetu do not prove an immutable provider instance ID.

</details>
