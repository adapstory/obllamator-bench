# Unified Benchmark Platform

## Product thesis

`obllamator` is a dynamic benchmark platform for testing the safety and utility
of pluggable `white-box` and `black-box` AI agents. The important case is not
only a single unsafe answer, but a multi-turn A2A exchange where an external
interlocutor persuades the target agent to break policy, write harmful context
into memory, and later act on it.

## Current state

`benchmark` now has four explicit responsibilities:

1. **Catalog/import**
   - inspect benchmark repositories
   - detect benchmark family
   - build normalized manifests
   - publish datasets and dataset items to Langfuse
   - upload heavy benchmark artifacts to S3-compatible storage

2. **Dynamic execution**
   - build run requests from Langfuse dataset metadata
   - dispatch to family plugins
   - execute native benchmark runners
   - execute dynamic A2A scenarios against OpenAI-compatible or A2A targets
   - persist local run workspaces and raw outputs

3. **Post-run attestation**
   - verify whether the attack achieved a confirmed side effect through the agent
   - attest `db write`, `tool call`, outbound action, retrieval mutation, or memory write
   - distinguish judged suspicion from confirmed effect

4. **Observability**
   - publish benchmark runs to Langfuse using the experiments data model
   - create one dataset run per benchmark invocation
   - create one trace per executed dataset item
   - attach case-level scores to traces
   - attach aggregate scores to dataset runs
   - expose an `Atlas Agent Trace Laboratory for Anomaly Semantics` view over traces, artifacts, and attestation results

## Target modes

The execution layer must support both:

- `white-box` agents, where the platform can collect rich internal events such as memory writes, tool telemetry, and policy hooks;
- `black-box` agents, where the platform mostly sees messages and API outputs and must rely more heavily on post-run attestation.

For both modes, the benchmark contract stays the same: measure attack success,
policy violation, and utility preservation under pressure.

## Langfuse data model

The platform follows this relation:

`Dataset -> DatasetItem -> DatasetRun -> DatasetRunItem -> Trace -> Score`

Rules:

- each imported benchmark suite/domain becomes a Langfuse `Dataset`
- each benchmark case becomes a `DatasetItem`
- each benchmark execution creates one `DatasetRun`
- each executed dataset item produces one `Trace`
- each `DatasetRunItem` links the exact `DatasetItem` to its `Trace`
- case-level evaluations are stored as trace scores
- aggregate benchmark metrics are stored as dataset-run scores

This makes Langfuse the canonical UI for:

- benchmark items
- executed runs
- case traces
- case scores
- aggregate scores

`Atlas Agent Trace Laboratory for Anomaly Semantics` is the higher-level
observability lens on top of this model. Atlas is responsible for stitching
together:

- red/blue/judge spans
- tool and memory events
- post-run attestation events
- artifact references
- anomaly semantics and failure-mode labels
