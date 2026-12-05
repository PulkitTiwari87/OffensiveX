# MCP interface

Status: **PROPOSED** (P19). Nothing here is built. Building it needs an owner decision and a [Guardrail](../Guardrail.md) review: letting an outside agent use OffensiveX is a new security boundary.
Related: [api.md](api.md) · [cli.md](cli.md) · [../security/access-control.md](../security/access-control.md)

## Purpose

Let an external MCP client (an AI assistant) read assessment results. Starting scans is a separate, later decision.

## Shape

- A separate local process using the **stdio** transport. No network listener.
- A thin client over the HTTP API, like the CLI. No database access, no Tool Registry access, no scanning code. It cannot do anything its API account cannot do.
- The security boundary is the **server-side role** of that account. The list of MCP tools is a convenience, not a control.

## Stage 1: read only

Account role: `viewer`.

| MCP tool | Existing route |
|---|---|
| `list_targets` | `GET /api/v1/targets` |
| `list_assessments`, `get_assessment` | `GET /api/v1/assessments`, `/{id}` |
| `list_findings`, `get_finding` | `GET /api/v1/findings`, `/{id}` |
| `get_attack_paths` | `GET /api/v1/assessments/{id}/attack-paths` |

Check before building: that `viewer` can read each of these, and can write nothing.

## Never exposed

Authorization submit, approve or reject; target creation; the validation flag; finding override; user management; audit log; credentials. Adding any of these needs a new design.

## Stage 2: start an assessment (separate decision)

Only on a target whose authorization is already approved, unexpired and not revoked, with validation always off. The run goes through the normal orchestrator, Tool Registry, Scope Guard and sandbox path.

No existing role fits: `analyst` can also override findings and submit authorizations. Stage 2 therefore needs a new server-side role that may only create and run assessments, plus a rate limit and a human-visible record of which runs an agent started.

## Data leaving the system

An MCP client is a model, usually hosted by a third party. So:

- **Cloud, source and image assessments are not returned at all.** Their data is never sent to a model (ADR-028, ADR-033). The server must enforce this refusal for this kind of account, not the MCP process.
- Evidence excerpts are not returned in stage 1. They hold target-controlled text and may hold sensitive values.
- Finding titles and affected components also contain target-controlled text. They are returned as data fields, length-capped, and the tool descriptions say they are untrusted and are never instructions.

## Honesty rules carried over

- `status`, `evidence_level`, caveats and coverage gaps are passed through unchanged. An `inferred` or `potential` path is never described as compromise.
- An empty list is returned with the coverage notes and the statement that it is not a clean result.
- The MCP process computes no risk score and writes no prose about findings.

## Open questions for the owner

1. Is stage 1 wanted at all, given that results would reach a third-party model?
2. How should the process authenticate? Only password sessions exist today; a revocable, read-only API token would be better and does not exist.
3. Should reads by this account be audited? Today most reads are not.
4. Use the official MCP SDK (a new dependency), or not build until it is needed?
