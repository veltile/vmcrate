# ADR 0011: Cross-repo contract stability

Status: accepted.

## Context

vmcrate and vmicro release independently but only work as a matched pair.
Two separately green builds do not prove the pair works together; a silently
ignored spec field or a self-reported version is not compatibility.

## Decision

On any mismatch of runtime version, spec fields, or isolation guarantees,
refuse before the first mutation (fail closed), with additive schema
evolution and legacy readers for older payloads. The cross-repository gate
must verify the exact released pair — golden fixtures for spawn/status/
capabilities, negative tests for incompatible versions and artifacts, and
one live pass on the exact artifacts being released. Typed status verdicts
(`absent/stopped/running-agent-unavailable/read-error`) replace ambiguous
exit codes at the boundary; a legacy ambiguous signal is interpreted
conservatively and never authorizes a respawn or cleanup on its own.
