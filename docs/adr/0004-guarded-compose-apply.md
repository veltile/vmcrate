# ADR 0004: Guarded local Compose apply

Status: historical — the Compose surface this ADR describes was removed in the release candidate (see [ADR-0015](0015-release-candidate-surface.md)); its guarded-apply boundary lives on in the declarative project lifecycle, not in Compose.

Status at the time: proposed. The plan and its confirmation check are advisory. A matching
plan ID does not authorize lifecycle mutations.

## Decision

Keep desired state, local registry state, and provider runtime state separate.
Do not implement `compose apply` as verified-looking syntax for `compose up`.
An apply operation must execute the admitted actions, not re-interpret the Compose
file through an execution path with additional effects.

For the first write-capable profile, support only local create, start and noop.
Admission is all-or-nothing, before the first lifecycle action, for the selected
dependency closure. A partial execution may still occur after admission if a
provider fails. Stop, delete, prune, adoption, automatic replacement, build,
provision, host mounts, links, and secret resolution are out of scope. An
unsupported feature, inconclusive observation or unknown ownership blocks apply.

## Evidence at the write boundary

1. Bind intent to the selected project, its service graph and the exact
   resolved, supported inputs. Restrict initial images to pinned artifacts from
   a private immutable store; a mutable path or an OCI tag is not an image
   identity. Pass the verified artifact to the backend without resolving it
   again. A plan fingerprint is not an authentication token. Do not put raw
   credentials or fingerprints of secret values into user-visible plans.
2. For a new VM, require explicit absence from both inventories, followed by
   atomic provider name reservation. For start/noop, require a positive
   project UID and service binding in vmcrate and a matching provider
   generation. A matching VM name, config, time of creation, PID or guest PING
   is insufficient. Legacy entries are not implicitly adopted.
3. Lock in one order: vmcrate admission, sorted VM names, then the backing
   provider's reservation. Under those guards, re-read the local registry and
   project inputs and verify every planned action. Require the backend to
   enforce generation/absence at the mutation itself. The vmcrate lock only
   covers cooperating entry points; a direct vmicro/provider command must
   participate in the provider guard or the backend stays ineligible. A
   host-only compare-then-call does not satisfy this requirement.
4. Record operation ID, intended action and outcome before/after each external
   side effect. If the response is lost or a process dies, recovery may report
   partial or unknown and reconcile using proven generations. Never blindly
   replay an unknown action or automatically delete a VM to roll back. Do not
   claim atomicity across multiple provider operations.

## First provider slice: macOS VZ

Put the reservation in VZMicroKit, not only in the Rust forwarding CLI:
the Swift helper can be invoked directly. Introduce an additive capability
that distinguishes guarded execution from legacy observation. Make guarded and
legacy writers share the same name reservation before allowing guarded apply
on that runtime. A guarded client must not fall back to legacy mutation if
the capability is missing.

Reserve before overlay/listener creation, publish an opaque generation and an
owned provider handle, then fence finish and cleanup by the same generation.
A reservation interrupted before observation is not proof of a vacant name.
A stale worker may clean only its generation's artifacts. The reservation
filename must live outside anything these operations remove. For subsequent
Firecracker support, generation-scope the workspace and host-global resources
such as network namespaces across different state roots. For Hyper-V, map the
binding to the provider's GUID rather than relying on display names.

## Acceptance gates

- Offline CLI/shim tests assert zero lifecycle calls for a malformed/stale
  plan, changed image, duplicate name, unsupported feature, unknown status or
  unowned VM. Read-only checks never create lock files or state.
- Concurrent test processes prove at most one admission for a vacant name,
  including a cooperating direct runner entry point. Changing or replacing a
  provider generation before the side effect cannot mutate the replacement.
- An interrupted spawn records enough evidence to distinguish an owned result
  from an unknown job and leaves other generations untouched.
- A disposable positive live test is required per enabled backend. Until
  then, label compile and shim evidence separately; never validate by applying
  a plan to existing user VMs.

PID/mtime-based identities and external writer exclusions are not substitutes
for these gates. Deliberate tampering by the same local user or administrator
with private state and installed binaries is outside the lock threat model.
