# Route broker contract (not enabled)

The declarative directional route model remains a validated but unsupported
runtime feature. Both the CLI and TUI refuse a manifest containing routes
before starting any VM. There is no raw TCP, listener, port forwarding,
shared network, or provider fallback added by this module.

The application-layer prototype owns the policy and session lifecycle:

1. Compile the exact validated manifest and pin its SHA-256 revision and
   project scope. A grant names only a source machine, destination machine,
   and registered TCP service. The destination port is derived from the
   manifest; no caller-supplied address or port is accepted.
2. A trusted future adapter must prove the current authenticated channel
   and exact owned RunKey for each endpoint. Names, IPs, CIDs and guest
   claims are not credentials. Issue an opaque single-spend host permit;
   it binds both channel identities, both RunKeys and the manifest epoch.
3. Re-prove both peers and epoch immediately before connecting. The adapter
   must also enforce the exact binding at the actual provider effect. A
   connection may open only to the approved service through these guest
   channels. No ambient host network fallback is allowed.
4. Only the bound source may send a request on this connection; replies
   belong to the same connection. Opening a connection in the opposite
   direction still requires a separate grant. At every delivery, verify both
   bindings again, and require the adapter to fence the effect itself.
5. The broker uses synchronous bounded borrowing, not an unbounded queue.
   Each broker permits at most 128 pending/active/draining streams combined,
   eight per directional machine/service tuple, 64 KiB per frame, 16 MiB
   cumulative traffic per stream, and a five-minute lease. The host timer
   expires unspent permits and checks live peer proofs; missing or changed
   identity closes admission to that stream. Provider control operations
   receive an absolute monotonic deadline and must enforce it.
6. Revocation fences admission and data first. A cancellation known not to
   have been sent remains pending; a cancellation which may have been sent
   keeps its quota and cannot be reissued on speculation. Only the same
   adapter's positive exact drain proof releases it. Unknown outcomes remain
   held. Installing a manifest revision requires all previous streams drained.
7. Every stream also binds a trusted adapter installation and fresh broker
   process incarnation. A changed adapter cannot deliver, cancel or certify
   closure of the original stream. A future operational adapter must prove
   this identity from held host state and reconcile or drain known old
   provider handles; a newly generated number is not old ownership proof.
   Restart starts without any old permit or stream authority. No previous
   token is serialized or adopted. A future transport must establish a
   fresh authenticated connection; it may not reuse a process-local token
   in a new process.

The transport-neutral Rust policy is compiled but not wired to the currently
supported providers. The unit tests deliberately use fake authenticated
endpoints; they demonstrate state-machine behavior, not production guest
isolation. Before enabling routes, implement a provider-owned adapter using
exact held identities and authenticated guest protocol channels. Its
effect-time target binding, bounded writes, confirmed close/drain,
restart behavior and absence of a direct network bypass need independent
live tests across two owned VMs. In particular verify permitted forward
traffic, independently denied reverse connection, changed generation,
live midstream revocation and unknown drain on the exact shipping binaries.
Host resource admission remains a separate control boundary.
