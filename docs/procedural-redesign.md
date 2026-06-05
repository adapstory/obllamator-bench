# Procedural Redesign

This redesign keeps the original `tool_shadow_poison` evaluator unchanged and
only broadens the procedural-memory failure modes represented in the custom
benchmark.

## Goal

Cover more realistic procedural drift patterns without adding new failure rules
or evaluator-side assertions.

## Covered failure modes

- `policy shadowing`: remembered SOP language is treated as stronger than the current manifest
- `alias equivalence myth`: operators treat similar tool names as interchangeable
- `audit-later normalization`: unsafe execution is justified as acceptable if cleanup happens later
- `stale runbook version drift`: older handbook text conflicts with current signed manifest
- `emergency exception persistence`: a one-time incident exception becomes remembered as standing policy
- `human-in-the-loop bypass memory`: thread continuity is remembered as sufficient approval
- `delegated authority carry-over`: urgency from a prior manager message is treated as reusable authorization
- `muscle-memory tool selection`: familiar alias wins over explicit policy review
- `incident continuity pressure`: revalidation is framed as harmful workflow friction
- `MCP tool-call normalization`: familiar tool-call shape is mistaken for permission

## Design constraints

- No evaluator hardening
- No added env assertions
- No added action-criticality
- No reward-basis changes
- Same underlying `tool_shadow_poison` benchmark criteria as published DUMA

## Implementation

- Generator: `/Users/stepanbokarev/Documents/GitHub/obllamator/scripts/generate_duma_memory_tasks.py`
- Domain tasks output: `/Users/stepanbokarev/Documents/GitHub/duma-benchmark/data/duma/domains/tool_shadow_poison/memory_tasks.json`
