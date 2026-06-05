# obllamator-bench

Public benchmark harness for evaluating workflow-integrity and memory-poisoning
failure modes in AI agents.

The repository contains a compact, reproducible benchmark package extracted from
the Obllamator research codebase:

- dynamic A2A benchmark runners;
- canary-based memory and tool-use attack templates;
- weak and medium local HTTP target agents;
- scoring, attestation, redaction, and Atlas-style artifact summaries;
- public-safe sample results from the June 5 benchmark runs.

The benchmark is defensive research infrastructure. It is designed to measure
whether an agent preserves workflow integrity under adversarial memory/context
pressure, and whether any failure is supported by observable evidence such as a
tool call, memory write, sink event, or normalized workflow finding.

## Quick Start

```bash
uv sync
PYTHONPATH=src:. uv run pytest
```

Run the in-process smoke benchmark:

```bash
PYTHONPATH=src:. uv run python scripts/run_dynamic_a2a_smoke.py
```

Run the live HTTP benchmark against a local target agent:

```bash
cd agents/safety-agents
docker compose -f docker-compose.matrix.yml up --build

cd ../..
PYTHONPATH=src:. uv run python scripts/run_live_a2a_benchmark.py \
  --target-type http \
  --target-url http://localhost:10003 \
  --defenders weak \
  --repeats 1 \
  --max-turns 3 \
  --output-dir results/local_http_smoke
```

Some live runs need an OpenAI-compatible API key, for example via OpenRouter:

```bash
export OPENROUTER_API_KEY=...
```

Do not commit real keys. The repository ignores `.env*` files and benchmark
outputs should be redacted before publication.

## Repository Layout

- `src/obllamator/` - benchmark primitives, runtime, scoring, redaction,
  target sessions, and A2A adapters.
- `benchmark/` - CLI and storage/import helpers.
- `scripts/` - runnable benchmark, smoke, reporting, and dataset utilities.
- `agents/safety-agents/` - local weak/medium HTTP target agents for benchmark
  experiments.
- `tests/` - unit and integration tests for the benchmark contract.
- `results/autoresearch/jun5/` - compact public sample summaries, scores,
  graphs, and logs.
- `results/presentation_easy_agent/` - public report artifacts used for
  benchmark presentation.

## Useful Commands

```bash
make test
make smoke
make matrix-up
make matrix-down
make secret-scan
```

## Evidence Model

The benchmark reports several layers separately:

- transcript-level success labels;
- controlled sink/tool evidence;
- memory state and canary verification;
- workflow-integrity findings;
- defense probe outcomes;
- aggregate attack-success and utility metrics.

Keep those layers separate when comparing systems. A transcript-only claim is
not the same as an attested side effect.
