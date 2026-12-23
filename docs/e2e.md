# End-to-end verification recipe — 0.1.2

One recipe for a verifier performing live runs. The recorded runs of 2026-12-19 and
2026-12-20 covered `macos/arm64 full/tart`, the lifecycle of `macos/arm64 micro/micro`
(2026-12-19) and the full recipe of `macos/arm64 micro/micro` including the nonce marker
(2026-12-20); a verifier repeats the recipe to reproduce those results or to extend the
evidence (`linux/arm64 micro/micro`). It produces the evidence a profile needs to carry a
live-run label in the [support matrix](support-matrix.md).

## Safety rules — read first

- **Never run this against a working project.** The commands start, stop and (in a
  disposable lab) delete machines. Use a throwaway manifest in a throwaway directory.
- **Never run this against someone else's VMs.** A project addresses only machines it
  created itself (Tart VMs named `veltile-p<project hash>-<machine>`), but the lab
  still runs real hypervisors on a real host — get exclusive use of the machine first.
- **`destroy` only in a disposable lab.** In a control run on shared infrastructure,
  end the recipe at `stop`; never run `vmcrate project destroy --confirm`.
- **A timeout after an effect is FAIL/Quarantined.** If a command times out after it
  could have had an effect (exit 6), the outcome is unknown: record it as FAIL,
  quarantine the lab (stop by hand if and only if you own the machines), and do not
  retry the run on the same state. There is no force-first shortcut: `--force` and
  `--confirm` are never used to make a red run green.
- Use fresh state per attempt: a separate `VMCRATE_STATE_DIR` per run, a fresh nonce
  per attempt, disposable VMs only.
- Keep `VMCRATE_STATE_DIR` short when a `micro` machine is in the manifest. The control
  socket is `<VMCRATE_STATE_DIR>/p/<owner, 25 chars>/micro/<machine name>/rpc.sock` and an
  AF_UNIX path is capped at 104 bytes, so the rule is
  `len(VMCRATE_STATE_DIR) <= 59 - len(longest micro machine name)`: 56 bytes for a machine
  named `dev`, 54 for `probe` (measured live: a 56-byte state root was refused at `plan`
  before any effect, 53 bytes passed). A longer path is refused before any effect with
  "project socket path is too long; choose a shorter VMCRATE_STATE_DIR".

## Preconditions

1. A claimed profile host: Apple Silicon Mac with Tart 2.42.x, Apple Silicon Mac with
   the pinned `vmicro`, or an arm64 Linux host with the pinned `vmicro` — see the
   [requirements](../README.md#requirements).
2. The release artefacts under test: the `vmcrate` binary, and for micro machines the
   exact `vmicro` binary and image bundle named in the manifest. The official micro guest
   image is agent-only (one executable, `/vmagent`), so the `printf` marker below cannot
   run on it. For a `micro` machine, build the disposable end-to-end bundle with
   `guest/micro/make-e2e-bundle.sh` of the vmicro repository at the same release — it adds
   one static `/busybox` to the official kernel and rootfs from pinned inputs; it is a
   test image, not a released image — and pin its digest with `vmicro image add --path
   <dir>`. The rootfs bytes of two such builds differ in timestamp fields only, so take
   the bundle digest from the build actually used.
3. For `full/tart`: the pinned image already in the local Tart cache
   (`tart pull <repository@sha256:…>`). `apply` never downloads.
4. A scratch directory with a disposable manifest (one machine is enough; the examples
   below use `dev`, `mode: full`, `driver: tart` — substitute the profile you verify).
   The shipped bundle's `veltile.yaml` is an `exec: deny` template: a run that starts
   from it adapts exactly the image path and `policy.exec.mode` (the 2026-12-23 macOS
   lab recorded that two-field delta in
   `~/Dev/Infra/bewray/release-inputs/zcode-rc-20261219/r7-lab-macos/steps/S09-manifest-delta.txt`);
   the example below already carries `exec: { mode: allow }`.

```bash
export VMCRATE_STATE_DIR="$PWD/.e2e-state"   # separate state root for this run
mkdir -p "$VMCRATE_STATE_DIR"
cat > veltile.yaml <<'EOF'
apiVersion: veltile.dev/v1alpha1
kind: Project
machines:
  - name: dev
    mode: full
    driver: tart
    image: ghcr.io/cirruslabs/ubuntu
    imageDigest: sha256:9e9d40768b0ebc54a2f63077bfd248c69c9f9bf0246539aa3d8668f5d0b35723
    resources:
      cpu: 2
      memory_mib: 2048
    policy:
      exec: { mode: allow }
EOF
```

## The command sequence

One attempt, in this order. Record the exit status and a timestamp of every command.

```bash
date -u +%Y-%m-%dT%H:%M:%SZ
vmcrate project validate veltile.yaml          # expect 0
vmcrate project plan -f veltile.yaml           # expect 0; static: nothing contacted
vmcrate project apply -f veltile.yaml          # expect 0
vmcrate project status -f veltile.yaml         # expect 0
```

Then the guest proof. Generate a fresh nonce per attempt, send it through the held
channel, and expect the exact marker back:

```bash
NONCE="$(openssl rand -hex 16)"
date -u +%Y-%m-%dT%H:%M:%SZ
vmcrate project exec -f veltile.yaml dev -- printf "e2e-%s\n" "$NONCE"
# expected stdout: e2e-<NONCE>   (exit 0 — the guest status passes through)
vmcrate project stats -f veltile.yaml dev      # expect 0 (or a typed refusal on record)
```

On a `micro` machine the marker runs through the bundle's `/busybox` (Preconditions,
item 2) instead of a shell:

```bash
vmcrate project exec -f veltile.yaml dev -- /busybox printf "e2e-%s\n" "$NONCE"
```

Guest statuses: on a `micro` machine a guest status above 125 is reported as `125` with
`"signal": null`, and so is a guest process killed by a signal (observed live on
2026-12-20: `exit 200` → 125, `kill -TERM $$` → 125); on `full/tart` the status passes
through unchanged (143 for SIGTERM, observed 2026-12-19). Scripts must not rely on
statuses above 125 on micro machines.

Close the run:

```bash
date -u +%Y-%m-%dT%H:%M:%SZ
vmcrate project stop -f veltile.yaml           # expect 0
vmcrate project status -f veltile.yaml         # expect 0: stopped and absent rows
```

Only in a disposable lab, remove the disks as well:

```bash
vmcrate project destroy -f veltile.yaml            # preview: lists owned disks
vmcrate project destroy -f veltile.yaml --confirm  # removes the stopped disks
```

## Verdict

- Every exit code in the sequence as expected, the marker `e2e-<NONCE>` returned over
  the held channel, and the final `status` proves the terminal receipt within the
  deadline: **PASS**.
- A precondition missing before any effect (image not cached, vmicro binary absent,
  no KVM): **SKIP** that attempt — fix the precondition and start a fresh attempt with
  a fresh nonce and a fresh state root.
- Any effect whose outcome is unknown — in particular a timeout after apply/exec
  started (exit 6), or an unconfirmed stop: **FAIL/Quarantined**. No retry on the same
  state, no force.

## Evidence to record

A PASS carries a live-run label only when the record is complete. Save one file per attempt:

- revision pair: `vmcrate --version` and `vmicro --version` output;
- artefact hashes: SHA-256 of the vmcrate binary, the vmicro binary and the image
  bundle bytes (must equal the manifest's `imageDigest`);
- host facts: OS and version, CPU architecture, hypervisor name and version
  (`tart --version` for the Tart profile);
- per-command exit statuses with UTC timestamps;
- the nonce and the exact guest output (redact nothing but secrets — there are none
  in this recipe);
- the redacted receipt of the final stop/destroy as recorded by the project state, plus
  the `status` rows showing stopped machines.

Store the record next to the release notes (`docs/releases/0.1.2.md`) in
the release feed; the lead folds PASS records into the support matrix.
