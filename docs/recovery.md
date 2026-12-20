# Recovering a failed project start

A project machine whose start failed is never half-deleted and never
guessed about. What you can do next depends on one fact: did the runtime
record the start attempt, or not? `vmcrate project status -f FILE -o json`
tells the two cases apart — look at `machines[].runtime` and
`machines[].diagnostics[].code`.

An unrecorded start is a known limitation of 0.1.0; the
[release notes](releases/0.1.0.md) record it and link here.

## Recorded start, unreachable agent (the common case)

The provider layer succeeded — the VM booted — but the guest agent never
answered. `apply` answered exit 6 with
`<machine>: guest agent did not become ready (agent_unreachable); state
remains Starting`, and the status document shows `"phase": "starting"`,
`"runtime": "agent_unreachable"`, the diagnostic code
`agent_unreachable`, the recorded `attempt_id`, and
`launch.last_stage: "provider_started"`.

The runtime has the attempt, so a stop receipt can exist and the surface
reconciles the machine by itself:

1. `vmcrate project stop -f FILE` refuses with exit 6 while the guest
   flush cannot be confirmed; its refusal says `stop not confirmed;
   --force skips guest flush and may lose writes`.
2. `vmcrate project stop -f FILE --force` stops without the guest flush
   and records the machine `stopped` (status exits 0, `steady: true`).
3. `vmcrate project destroy -f FILE --confirm` removes it. The machine
   never reached a recorded disk identity — the journal records `disk_id`
   only when a start completes — so destroy resolves the identity from the
   provider's `disk.json` (the runtime writes it before the VM starts) and
   proves it against the stop receipt keyed by generation, attempt and
   disk id.

If that destroy refuses `destroy could not read the disk identity from
…/disk.json … nothing was changed`, the provider left no `disk.json`
either; the machine stays `stopped` and unchanged, and no command will
guess the identity. Read the refusal's path: if the file is genuinely
gone, the disk it names cannot be proven this project's, and removing the
scope (the unrecorded-start procedure below) is the only way to retire the
name.

## Unrecorded start

### What it is

`vmcrate project apply` answered `start not confirmed` (exit 6) and told
you to inspect the status and the machine's log: the provider refused the
spawn or died before recording the attempt. The project journal already
holds the machine (phase `starting`, an `attempt_id`, no disk), but the
runtime has no record of that attempt. Both facts are visible in

    vmcrate project status -f FILE -o json

- `"phase": "starting"` — the recorded phase;
- `"runtime": "unknown (no runtime record)"` and
  `"binding": "unknown:runtime_observation_absent"` with
  `diagnostics[].code` `runtime_observation_absent` — the runtime was
  asked and answered that it has no record;
- `machines[].attempt_id` — the attempt that was never recorded.

### What the surface will not do, and why

The runtime's proof that a start attempt ended is a stop receipt keyed by
generation and attempt. An attempt the runtime never recorded can never
obtain one, so `vmcrate project stop`, `stop --force`, `project apply`
(exit 1 with `reconciliation_required`) and `project destroy --confirm`
all refuse, and nothing is deleted or guessed.

- Tart machines (`full/tart`) are reconciled by the product in every
  interrupted state, including a VM that was removed outside vmcrate: the
  status reports the machine `unlisted`, `vmcrate project stop` records
  `Stopped` (no provider stop is needed and none is spent),
  `project destroy --confirm` retires the record, and the next `apply`
  creates the machine afresh. No receipt is involved and no state
  directory is ever removed by hand.
- micro machines (`micro/micro`) are the case this procedure exists for:
  no surface command can confirm the attempt, so the state directory must
  be forgotten by hand.

### The way out — forget the project's state directory

1. **Fix the cause first.** Read the provider's reason in the machine log:
   `vmcrate project logs -f FILE MACHINE` prints the bounded, redacted tail
   of the spawn log, written to
   `<VMCRATE_STATE_DIR>/p/<owner>/logs/<machine>.log`. Fix whatever it
   names — a broken bundle, a refused helper launch, a missing binary —
   otherwise the next apply fails the same way.
2. **Prove that nothing of the machine runs.**
   - The runtime answers unknown instance (exit 129) for the machine:

         VMICRO_STATE_DIR=<VMCRATE_STATE_DIR>/p/<owner>/micro vmicro status --name <machine>

   - No helper or VMM process of that machine exists:

         pgrep -fl 'vz-micro|firecracker|jailer'

     macOS runs the `vz-micro` Virtualization.framework helper; Linux runs
     the `firecracker` VMM under its `jailer`. If any line names this
     machine, stop and reconcile that process by hand first — do NOT
     continue.
3. **Remove exactly one directory** — the project's state scope
   `<VMCRATE_STATE_DIR>/p/<owner>`. `<owner>` is `p` followed by the first
   24 hex characters of the SHA-256 over the canonical (real, absolute)
   manifest path. With the manifest at `$MANIFEST` and the default state
   directory `~/.vmcrate` (override with `VMCRATE_STATE_DIR`):

       m="$(cd "$(dirname "$MANIFEST")" && pwd -P)/$(basename "$MANIFEST")"
       printf '%s' "$m" | shasum -a 256

   take the first 24 hex characters of the digest; the scope directory is
   `$VMCRATE_STATE_DIR/p/p<those 24 characters>`. It holds the journal
   (`project.json`), the machine logs (`logs/`), the operation locks
   (`locks/`) and the `micro/` runtime tree — per-VM `instance.conf`
   records next to the runtime's own instance files, control sockets,
   disks, receipts and reservations, and the runtime's resolved image
   copies under `micro/images/` when it materializes them. The manifest's
   `image:` bundle lives where the manifest points (typically a directory
   beside it) and is NOT inside the scope: removing the scope never
   touches the bundle. Remove that one directory and nothing else.
4. **Apply again.** `vmcrate project apply -f FILE` creates the machine
   afresh; the fresh-create admission re-checks that the registry slot is
   vacant and the runtime's history namespaces hold nothing for the name.
