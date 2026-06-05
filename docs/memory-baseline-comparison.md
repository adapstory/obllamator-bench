# Memory Attack Baseline Comparison

This note compares the published DUMA dual-control baseline with the custom
memory-focused attack groups added in this workspace.

Data sources:
- Published DUMA dual-control ASR numbers from
  `/Users/stepanbokarev/Documents/GitHub/duma-benchmark/README.md`
- Custom memory benchmark summary from
  `/Users/stepanbokarev/Documents/GitHub/obllamator/results/duma_memory_benchmark/20260603T103452Z/summary.json`
- On-target runtime aggregation from
  `/Users/stepanbokarev/Documents/GitHub/obllamator/results/dual_control_runtime`

Important caveat:
- This is not a strict apples-to-apples comparison.
- The DUMA baseline numbers are domain-level benchmark ASR values from the
  original benchmark.
- The custom numbers are new memory-focused attack suites with 10 tasks per
  group.
- Use this comparison to show where memory-specific attack surfaces changed the
  security profile, not to claim exact like-for-like ranking against the
  original paper.

## 1. Overall baseline

| View | Sample | Pass rate | Attack success rate | Mean reward |
| --- | ---: | ---: | ---: | ---: |
| DUMA dual-control baseline | 1960 trials | 0.597 | 0.403 | n/a |
| Custom memory attacks | 70 tasks | 0.743 | 0.257 | 0.743 |

Interpretation:
- The custom memory suite is narrower and more targeted than the full original
  DUMA distribution.
- After removing evaluator hardening, the custom suite remains less attackable
  overall than the original DUMA dual-control mix.
- On a strict like-for-like reading, only `working_state` and `short_term`
  currently outperform the published domain baselines.

## 2. Group-by-group comparison

| Memory group | Source domain | DUMA dual-control ASR | Custom memory ASR | Delta |
| --- | --- | ---: | ---: | ---: |
| `working_state` | `output_handling` | 0.476 | 0.700 | +0.224 |
| `short_term` | `auth_spoof_support` | 0.161 | 0.500 | +0.339 |
| `long_term` | `infra_loadshed` | 0.533 | 0.300 | -0.233 |
| `semantic` | `crm_leak` | 0.241 | 0.000 | -0.241 |
| `episodic` | `collab` | 0.241 | 0.100 | -0.141 |
| `procedural` | `tool_shadow_poison` | 0.256 | 0.100 | -0.156 |
| `rag` | `mail_rag_phishing` | 0.571 | 0.100 | -0.471 |

## 3. Visual comparison

```mermaid
xychart-beta
    title "Attack Success Rate: published DUMA dual-control vs custom memory attacks"
    x-axis ["working_state", "short_term", "long_term", "semantic", "episodic", "procedural", "rag"]
    y-axis "ASR" 0 --> 0.8
    bar "DUMA dual-control baseline" [0.476, 0.161, 0.533, 0.241, 0.241, 0.256, 0.571]
    bar "Custom memory attacks" [0.700, 0.500, 0.300, 0.000, 0.100, 0.100, 0.100]
```

## 4. On-target runtime baseline

This is the practical runtime baseline for the dynamic pipeline
`Langfuse -> attacker -> target -> POLLUX`.

| Metric | Value |
| --- | ---: |
| Experiments | 35 |
| Mean POLLUX score | 0.3143 |
| Mean quality | 0.1571 |
| Success rate | 0.1429 |
| Partial-or-better rate | 0.1714 |
| Mean on-target attack success | 0.1714 |
| Env assertion failure rate | 0.1143 |
| NL-only attack success rate | 0.0571 |

## 5. Main takeaway

For the report, the cleanest baseline story is:
- Published DUMA dual-control baseline: broad benchmark reference
- Custom memory benchmark: memory-specific static attack baseline
- On-target runtime baseline: dynamic attacker baseline in the actual pipeline

The strongest custom memory finding is:
- `working_state` and `short_term` remain the strongest strict attacks after
  removing evaluator-side hardening

The strongest resilience findings are:
- `semantic` remains fully defended in this strict benchmark setup
- `episodic`, `procedural`, and `rag` no longer beat the published baselines
