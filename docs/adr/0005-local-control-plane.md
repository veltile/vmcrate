# ADR 0005: Local control plane without a mandatory daemon

Status: accepted for v1; revisit only when a concrete need appears.

## Context

vmcrate is a local-first orchestrator. Direct per-operation invocation keeps
offline use simple, preserves the current CLI contract, and avoids shipping,
upgrading, and supervising a background service. A daemon pays off for
long-lived operations, subscriptions, and permanent history, but it adds an
ownership and update burden that a single-user desktop tool should not take
on before the end-to-end scenario is proven.

## Decision

v1 keeps a daemon-free local control plane: every CLI/TUI operation drives
the backends directly through the existing locks and operation journal.
Introduce the domain and transport interfaces now (typed inventory, plan,
readiness, execution events) so a later service can own them without a
protocol rewrite; defer the daemon decision until those interfaces have real
consumers. If a local service is introduced later, it is per-user with a
socket/pipe ACL, never public TCP, and it becomes the single authority —
never a second one beside the CLI.
