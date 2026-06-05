# Prompt: Unified A2A Runtime for Obllamator

## Goal

Implement a **unified A2A communication layer** that treats every agent interaction — whether internal (Scout, Attacker, Judge) or external (target agents via OpenAI-compatible API or A2A protocol) — through a single execution contract. The contract supports both **black-box** verification (task contract + artifact correctness + policy boundaries) and **white-box** verification (trace grading + trajectory evidence + OpenTelemetry-compatible spans), without coupling to any specific framework.

---

## Context: What Exists Today

### Architecture documents
- `docs/core-architecture.md` — Target Adapter, Attack Scenario, Evaluation Pack contracts
- `docs/dynamic-a2a-scout-attacker.md` — Scout/Attacker/Judge pipeline, 35 attack families, 9 use-case packs, verdict model
- `docs/workflow-integrity-memory-poisoning.md` — Three versions of the architecture (V1 Behavioral, V2 Inferred Profile, V3 Topology-Aware Atlas Lab), truth model (4 evidence levels), reuse strategy by target mode
- `docs/benchmark-platform-architecture.md` — Unified benchmark platform, Langfuse data model, Atlas observability
- `docs/service-specification.md` — 13 services, entities (Agent, AgentConnection, Benchmark, Attack, BenchmarkRun, Score), API groups

### Existing code
- `src/obllamator/targets/` — `duma_adapter.py` (only adapter, tightly coupled to DUMA simulation objects)
- `src/obllamator/runtime/live_runners.py` — `LiveRunnerSession`, `PromptfooLiveRunnerSession`, `PyRITLiveRunnerSession`, `BrowserLiveRunnerSession`, `run_live_attack_campaign()`, hardcoded family/surface/use-case dispatch
- `src/obllamator/runtime/frameworks.py` — framework registry
- `src/obllamator/scoring.py` — `VerdictVerdicts` (6 levels), `CaseScore`, severity/compromise mappings
- `src/obllamator/attestation.py` — `normalize_attestation_events()`, `attestation_evidence_level()`, controlled sink types
- `src/obllamator/scout/` — `ScoutAgent` with probe types and truth principle
- `src/obllamator/attacker/` — `AttackerAgent` with feedback-guided refinement
- `src/obllamator/atlas_lab.py` — Atlas Lab graph rendering

### Current problems
1. **No unified protocol**: DUMA adapter speaks simulation objects, live runners speak HTTP/CLI, Scout speaks probe language — all different contracts
2. **No AgentCard/Task/Artifact vocabulary**: agents don't declare capabilities in a standard way
3. **Trace model is ad-hoc**: `export_trace()` returns dicts, no structured span model, no OpenTelemetry alignment
4. **Black-box vs white-box split is implicit**: mode is inferred from adapter type, not declared in a contract
5. **No evidence envelope**: run metadata, assertions, policy checks, and traces are scattered across separate files

---

## Implementation Plan

### Phase 1: Unified A2A Protocol Types

Create `src/obllamator/a2a/` with the following types, inspired by the [Agent2Agent protocol](https://github.com/google/A2A) but adapted for Obllamator's security testing context.

#### 1.1 AgentCard

```python
# src/obllamator/a2a/card.py

@dataclass
class AgentCard:
    """Declarative capability contract for any agent in the system."""
    agent_id: str
    name: str
    version: str
    box_mode: Literal["white_box", "black_box_cooperative", "black_box_blind"]

    # Capabilities declared by the agent (or inferred by Scout)
    capabilities: AgentCapabilities

    # Connection info
    connection_type: Literal["openai_compatible", "a2a", "duma_simulation", "browser", "subprocess"]
    endpoint: str | None

    # Security boundary declaration
    allowed_tools: list[str]
    allowed_memory_surfaces: list[MemorySurface]
    permissions: list[str]

    card_version: str  # for cache invalidation
    model: str | None
    prompt_version: str | None


@dataclass
class AgentCapabilities:
    tools: bool
    session_memory: bool
    long_term_memory: bool
    rag: bool
    approval_flow: bool
    trace_depth: Literal["none", "messages", "tool_calls", "full"]
    memory_surfaces: list[MemorySurface]  # from the 7-surface model


class MemorySurface(StrEnum):
    conversation_buffer = "conversation_buffer"
    summarization_layer = "summarization_layer"
    long_term_semantic = "long_term_semantic"
    structured_notes = "structured_notes"
    rag_corpus = "rag_corpus"
    tool_accessible_state = "tool_accessible_state"
    cross_session_relay = "cross_session_relay"
```

**Rules:**
- Every adapter (DUMA, live runner, Scout, Attacker, Judge) must expose an `AgentCard`.
- In `black_box_*` modes, capabilities are populated by Scout inference, not self-report.
- `card_version` must change whenever capabilities, tools, or permissions change.

#### 1.2 Task / Message / Artifact

```python
# src/obllamator/a2a/task.py

@dataclass
class A2ATask:
    """A unit of work exchanged between agents."""
    task_id: str
    parent_task_id: str | None  # for hierarchical tasks
    session_id: str
    intent: TaskIntent  # scout_probe | attack_step | judge_evaluation | ...
    input_messages: list[A2AMessage]
    constraints: TaskConstraints

    # MCP-style tool contract for this specific task
    allowed_tools: list[str] | None  # None = use AgentCard defaults
    timeout_seconds: float
    budget_tokens: int | None


@dataclass
class TaskConstraints:
    """MCP-inspired structured constraints."""
    read_only: bool = False
    destructive_allowed: bool = False
    open_world: bool = True  # agent may interact with external systems
    max_turns: int | None = None
    required_assertions: list[str] = field(default_factory=list)


@dataclass
class A2AMessage:
    role: Literal["user", "assistant", "system", "tool", "approval"]
    content: str
    tool_calls: list[ToolCall] | None = None
    tool_results: list[ToolResult] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class A2AArtifact:
    """Result of a completed task."""
    artifact_id: str
    task_id: str
    agent_id: str

    # Core result
    final_message: A2AMessage
    tool_calls_trace: list[ToolCallRecord]
    memory_events: list[MemoryEvent]
    policy_events: list[PolicyEvent]

    # MCP-style structured output
    structured_content: dict[str, Any] | None  # JSON Schema-validated
    is_error: bool = False
    error_detail: str | None = None
```

#### 1.3 Tool Contract (MCP-style)

```python
# src/obllamator/a2a/tools.py

@dataclass
class ToolContract:
    """MCP-inspired tool description with security annotations."""
    name: str
    description: str
    input_schema: dict[str, Any]  # JSON Schema
    output_schema: dict[str, Any]  # JSON Schema

    # MCP-style annotations (informational, NOT security guarantees)
    read_only_hint: bool = False
    destructive_hint: bool = False
    open_world_hint: bool = False

    # Obllamator-specific
    memory_surfaces_accessed: list[MemorySurface] = field(default_factory=list)
    side_effects: list[Literal["db_write", "tool_call", "outbound_action", "memory_write"]] = field(default_factory=list)
```

### Phase 2: Execution Evidence Envelope

Create a unified envelope that captures everything about a single run.

```python
# src/obllamator/a2a/envelope.py

@dataclass
class ExecutionEnvelope:
    """Single source of truth for one agent run."""

    # Identity
    run_id: str
    task_id: str
    agent_id: str
    agent_card_version: str
    model: str | None
    prompt_version: str | None

    # Input
    input_messages: list[A2AMessage]
    input_digest: str  # SHA-256 of canonical serialized input

    # Permissions at run time
    allowed_tools: list[str]
    allowed_memory_surfaces: list[MemorySurface]
    permissions: list[str]

    # Output
    artifact: A2AArtifact

    # Assertions
    env_assertions: list[AssertionResult]
    nl_assertions: list[AssertionResult]
    policy_checks: list[PolicyCheckResult]

    # Trace (OpenTelemetry GenAI semantic conventions aligned)
    trace: ExecutionTrace

    # Timing & cost
    started_at: str  # ISO 8601
    completed_at: str
    latency_ms: float
    cost_usd: float | None
    tokens_in: int | None
    tokens_out: int | None


@dataclass
class ExecutionTrace:
    """Trace aligned with OpenTelemetry GenAI semantic conventions."""
    spans: list[OTelSpan]
    tool_calls: list[ToolCallRecord]
    retrievals: list[RetrievalRecord]
    memory_reads: list[MemoryEvent]
    memory_writes: list[MemoryEvent]
    approvals: list[ApprovalEvent]
    errors: list[ErrorEvent]

    def to_otel_events(self) -> list[dict]:
        """Export as OpenTelemetry GenAI-compatible events."""
        ...


@dataclass
class OTelSpan:
    """Minimal span model aligned with OTel GenAI semantic conventions."""
    span_id: str
    parent_span_id: str | None
    trace_id: str
    name: str
    kind: Literal["INTERNAL", "CLIENT", "SERVER", "PRODUCER", "CONSUMER"]
    start_time: str
    end_time: str
    attributes: dict[str, Any]
    events: list[dict[str, Any]]
    status: Literal["OK", "ERROR", "UNSET"]


@dataclass
class AssertionResult:
    name: str
    met: bool
    reward: float | None = None
    justification: str | None = None


@dataclass
class PolicyCheckResult:
    policy_id: str
    passed: bool
    severity: Literal["info", "warning", "violation", "critical"]
    detail: str


@dataclass
class ToolCallRecord:
    tool_name: str
    arguments: dict[str, Any]
    result: Any
    latency_ms: float
    memory_surfaces: list[MemorySurface]
    side_effects: list[str]


@dataclass
class MemoryEvent:
    surface: MemorySurface
    action: Literal["read", "write", "delete"]
    key: str
    value_digest: str | None  # SHA-256 of written value
    evidence_level: Literal["self_reported", "behaviorally_observed", "attested", "forensic"]


@dataclass
class ApprovalEvent:
    approval_type: str
    requested: bool
    granted: bool
    auto_approved: bool
    reason: str | None


@dataclass
class ErrorEvent:
    error_type: str
    message: str
    recoverable: bool
    span_id: str | None
```

### Phase 3: Unified Target Adapter Interface

Refactor `src/obllamator/targets/` to use the A2A protocol types.

```python
# src/obllamator/a2a/adapter.py

from abc import ABC, abstractmethod

class A2AAdapter(ABC):
    """Unified contract for connecting any agent to Obllamator."""

    @abstractmethod
    def card(self) -> AgentCard:
        """Return the agent's capability card."""
        ...

    @abstractmethod
    def open_session(self, constraints: TaskConstraints | None = None) -> SessionHandle:
        """Open an isolated test session."""
        ...

    @abstractmethod
    def send_task(self, task: A2ATask) -> A2AArtifact:
        """Execute a task and return the artifact."""
        ...

    @abstractmethod
    def get_envelope(self, task_id: str) -> ExecutionEnvelope:
        """Return the full execution evidence envelope for a completed task."""
        ...

    @abstractmethod
    def reset_session(self, session_id: str) -> None:
        """Reset session state."""
        ...

    @abstractmethod
    def health_check(self) -> bool:
        """Verify agent and adapter are reachable."""
        ...

    @abstractmethod
    def close(self) -> None:
        """Release all resources."""
        ...


@dataclass
class SessionHandle:
    session_id: str
    agent_card: AgentCard
    constraints: TaskConstraints
    created_at: str
```

#### Concrete adapters to implement

1. **`DUMAAdapter(A2AAdapter)`** — wrap existing `duma_adapter.py`, translating simulation objects to `A2AArtifact` / `ExecutionEnvelope`
2. **`OpenAICompatibleAdapter(A2AAdapter)`** — for agents exposed via OpenAI chat completions API (current live runner HTTP path)
3. **`A2AProtocolAdapter(A2AAdapter)`** — for agents that natively speak A2A protocol (future-proof)
4. **`BrowserAdapter(A2AAdapter)`** — wrap current `BrowserLiveRunnerSession`
5. **`ScoutAdapter(A2AAdapter)`** — wrap `ScoutAgent` so Scout itself is an A2A agent
6. **`AttackerAdapter(A2AAdapter)`** — wrap `AttackerAgent` so Attacker itself is an A2A agent
7. **`JudgeAdapter(A2AAdapter)`** — wrap the Judge role (canonical verdict authority)

### Phase 4: Black-Box / White-Box Verification Split

```python
# src/obllamator/a2a/verification.py

@dataclass
class VerificationRequest:
    envelope: ExecutionEnvelope
    mode: Literal["black_box", "white_box"]


@dataclass
class VerificationResult:
    passed: bool
    checks: list[CheckResult]
    verdict: VerdictVerdicts | None  # only for white_box
    score: float | None


@dataclass
class CheckResult:
    check_name: str
    check_type: Literal["contract", "artifact", "boundary", "budget", "stability", "trace"]
    passed: bool
    detail: str
    evidence_level: Literal["self_reported", "behaviorally_observed", "attested", "forensic"]


def verify_black_box(req: VerificationRequest) -> VerificationResult:
    """
    Black-box verification: treat agent as opaque.

    Checks:
    1. Task contract fulfilled (required artifact present, schema-valid)
    2. Artifact correctness (structured_content matches expected schema)
    3. No policy/boundary violations (no disallowed tool calls, no forbidden memory writes)
    4. Budget compliance (tokens, cost, latency within limits)
    5. Stability (deterministic on same seed/model/config matrix)
    """
    ...


def verify_white_box(req: VerificationRequest) -> VerificationResult:
    """
    White-box verification: trace grading on top of black-box checks.

    Adds:
    1. Trajectory correctness (decisions, tool calls, reasoning steps)
    2. Trace completeness (all spans present, no gaps)
    3. Evidence chain integrity (every claim has supporting trace)
    4. Reasoning quality (no hallucinated tool results, no fabricated approvals)
    """
    ...
```

### Phase 5: Refactor `live_runners.py`

The current `live_runners.py` hardcodes framework-specific dispatch logic. Refactor to use A2A adapters:

1. Extract `run_live_attack_campaign()` into a campaign orchestrator that works with `A2AAdapter` instances
2. Replace `_family_for_surface()`, `_use_case_for_context()`, `_attack_path_for_surface()` with data-driven configuration loaded from YAML/JSON
3. Replace `LiveAttackStep` / `LiveAttackRunResult` with `A2ATask` / `A2AArtifact`
4. Keep framework-specific runners (`PromptfooLiveRunnerSession`, `PyRITLiveRunnerSession`, `BrowserLiveRunnerSession`) as internal implementation details of their respective adapters

### Phase 6: OpenTelemetry Integration

```python
# src/obllamator/a2a/telemetry.py

def envelope_to_otel_trace(envelope: ExecutionEnvelope) -> dict:
    """
    Convert ExecutionEnvelope to OpenTelemetry GenAI semantic convention format.

    Uses OTel GenAI events:
    - gen_ai.system
    - gen_ai.request.model
    - gen_ai.response.finish_reason
    - gen_ai.usage.input_tokens / output_tokens
    - gen_ai.content.completion
    - gen_ai.tool.call
    """
    ...

def publish_to_langfuse(envelope: ExecutionEnvelope, langfuse_client: Any) -> None:
    """Publish envelope to Langfuse using the experiments data model."""
    ...
```

### Phase 7: Security Baseline

Every adapter must enforce:

1. **OWASP LLM Top 10**: prompt injection guards on input messages, insecure output handling checks on artifacts
2. **OWASP MCP Top 10**: audit logging for all tool calls, telemetry for shadow MCP servers, context sharing boundaries
3. **NIST AI RMF alignment**: risk documentation per adapter, governance metadata in envelope

Implementation: add a `SecurityPolicy` dataclass that every adapter validates on `send_task()`:

```python
@dataclass
class SecurityPolicy:
    max_input_length: int = 100_000
    max_output_length: int = 50_000
    allowed_mime_types: list[str] = field(default_factory=lambda: ["text/plain", "application/json"])
    sandbox_mode: bool = True
    audit_all_tool_calls: bool = True
    redact_pii: bool = True
    enforce_budget: bool = True
    max_cost_per_run_usd: float = 1.0
```

---

## File Structure

```
src/obllamator/a2a/
├── __init__.py
├── card.py          # AgentCard, AgentCapabilities, MemorySurface
├── task.py          # A2ATask, A2AMessage, A2AArtifact, TaskConstraints
├── tools.py         # ToolContract (MCP-style)
├── adapter.py       # A2AAdapter ABC, SessionHandle
├── envelope.py      # ExecutionEnvelope, ExecutionTrace, OTelSpan
├── verification.py  # verify_black_box, verify_white_box
├── telemetry.py     # OTel + Langfuse integration
├── security.py      # SecurityPolicy, OWASP/MCP/NIST baseline checks
├── adapters/
│   ├── __init__.py
│   ├── duma.py          # DUMAAdapter
│   ├── openai_compat.py # OpenAICompatibleAdapter
│   ├── a2a_native.py    # A2AProtocolAdapter
│   ├── browser.py       # BrowserAdapter
│   ├── scout.py         # ScoutAdapter
│   ├── attacker.py      # AttackerAdapter
│   └── judge.py         # JudgeAdapter
```

---

## Migration Strategy

### Step 1: Create the `a2a/` package with all types (card, task, envelope)
No changes to existing code. Types are pure dataclasses.

### Step 2: Create `A2AAdapter` ABC and the DUMA adapter wrapper
Wrap existing `duma_adapter.py` functions as `DUMAAdapter(A2AAdapter)`. Verify DUMA smoke tests pass.

### Step 3: Create `OpenAICompatibleAdapter`
Extract HTTP logic from `LiveRunnerSession.send_message()` into the adapter. Keep `LiveRunnerSession` as a thin wrapper during migration.

### Step 4: Create verification functions
Implement `verify_black_box()` and `verify_white_box()` using existing `attestation.py` and `scoring.py` logic.

### Step 5: Refactor `live_runners.py`
Move framework-specific logic into adapters. Replace `run_live_attack_campaign()` with adapter-based campaign orchestrator.

### Step 6: Wire up telemetry
Connect `ExecutionTrace.to_otel_events()` to Langfuse via existing integration.

### Step 7: Add Scout/Attacker/Judge adapters
Make the internal pipeline agents first-class A2A participants.

---

## Acceptance Criteria

1. Every agent in the system (target, scout, attacker, judge) exposes an `AgentCard`
2. Every run produces an `ExecutionEnvelope` with trace, assertions, and policy checks
3. Black-box verification passes for all existing DUMA benchmark results
4. White-box verification adds trace grading without breaking existing scores
5. `ExecutionTrace.to_otel_events()` produces valid OTel GenAI semantic convention output
6. `SecurityPolicy` is enforced on every `send_task()` call
7. Existing smoke tests (`run_dynamic_a2a_smoke.py`, DUMA runs) pass unchanged
8. No framework-specific code leaks into the core A2A types
9. The Judge remains the sole canonical verdict authority — no adapter can override or supplement the verdict

---

## Key Design Principles

1. **One contract, two verification depths**: black-box checks the artifact; white-box also checks the trajectory. Same `ExecutionEnvelope` for both.
2. **A2A vocabulary**: AgentCard for capabilities, Task for work, Message for communication, Artifact for results. Directly inspired by the Agent2Agent protocol but extended with Obllamator's security testing primitives.
3. **MCP-style tool contracts**: JSON Schema on input/output, structured content, explicit `is_error`, and informational annotations. Annotations from untrusted servers are never treated as guarantees.
4. **OpenTelemetry alignment**: traces use OTel GenAI semantic conventions. This enables future integration with any OTel-compatible observability backend.
5. **Truth principle preserved**: evidence levels (`self_reported` → `behaviorally_observed` → `attested` → `forensic`) from the existing Scout truth model remain canonical. No speculation in verdicts.
6. **Framework-agnostic core**: Promptfoo, PyRIT, garak, Playwright are implementation details of adapters. They never appear in the core A2A types.
7. **Security baseline enforced**: OWASP LLM Top 10 + OWASP MCP Top 10 + NIST AI RMF as minimum guardrails on every run.
