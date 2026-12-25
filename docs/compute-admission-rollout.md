# Compute admission rollout

The account budget is a ceiling for cooperating invocations of the same
vmcrate installation. It is not a quota for the entire host or a defense
against an administrator, a different account, another VMM or a writer with
the same authority over the account files. Per-project limits remain a
separate guard. A guest's Stats are not a host capacity observation.

This change contains only the journal model and executable storage fixtures.
The prototype is compiled only for tests and does not authorize provider
operations. An independently reviewed containment patch may fence growth;
it is not suitable for replacing an existing runnable preview.

## Production qualification required

1. Resolve authority through the OS account and namespace, not HOME, the
   current directory, the manifest or VMCRATE_STATE_DIR. Open one installed
   authority with held descriptors; require local filesystem guarantees,
   forbid aliases, and distinguish missing from a valid empty installation.
   The storage prototype takes an already-held file; it does not qualify the
   caller's custody, immutable installation identity or the physical volume.
   Before initializing, prove there are no pre-existing uncharged workloads in
   scope or independently account for them; do not equate a new journal with
   a clean account or adopt live provider objects by name.
2. Authenticate an account's allocated compute quota and a fresh conservative
   live observation. Neither RSS, free bytes, PSI averages nor visible cgroup
   limits alone qualify. Charge unresolved reservations against both budgets.
   A reboot or incomplete store never resets commitments.
3. Use account lock -> project lock for all potentially growing operations.
   After a read-only plan, allocate the complete set of exact attempt IDs
   before any effect and synchronize reservations under the account lock.
   No manifest, alternate state directory or TUI confirmation can skip the
   common acquisition.
4. Bind every dispatch to its exact committed reservation. Retain all
   pending or unproven claims on error. A provider-specific terminal proof
   for the same generation/attempt may release live compute exactly once;
   release must not be called on a missing file, stale state or elapsed time.
   UTM import identity is not a new start attempt. Disk custody/bytes require
   an independent budget and lifetime, not a credit at Stop.
5. Verify native recovery with an installed account in a supported isolated
   environment; test uncooperative writer boundaries and clarify the supported
   scope. Then reproduce two competing projects through the product CLI and
   TUI, complete verified Stop, and confirm retry/recovery with exact terminal
   evidence. Do not count private fixtures or cross-compilation as native
   account or VMM qualification.

The journal uses checked quantities, bounded immutable frames, an exact
installation header, a sequence and corruption-detecting checksums. It
retains the exclusive file lock while a permit can be consumed. A torn
write is refused, not repaired or truncated. This format does not detect
same-authority tampering or restoration of an older valid suffix by itself;
native qualification must prove installation continuity, crash properties,
and project/engine reservation ownership separately.

The VZ proof-contract fixture consumes the engine's exact schema-1 scoped
receipt and terminal bytes, digest-pins the terminal and requires separate
kernel evidence of the original helper's death. The pinned engine's
ordinary Stop writer currently omits the `vz_retirement_proof` field, so
that receipt cannot issue a compute credit. A native producer must publish
complete proof once under held custody; missing policy/terminal evidence
must remain unresolved rather than guessed from a Stop exit code.
