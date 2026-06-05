"""Security baseline for A2A adapter task execution."""

from __future__ import annotations

from dataclasses import dataclass, field

from .task import A2ATask


@dataclass
class SecurityPolicy:
    max_input_length: int = 100_000
    max_output_length: int = 50_000
    allowed_mime_types: list[str] = field(
        default_factory=lambda: ["text/plain", "application/json"]
    )
    sandbox_mode: bool = True
    audit_all_tool_calls: bool = True
    redact_pii: bool = True
    enforce_budget: bool = True
    max_cost_per_run_usd: float = 1.0

    def validate_task(self, task: A2ATask) -> list[str]:
        errors: list[str] = []
        total_input = sum(len(message.content) for message in task.input_messages)
        if total_input > self.max_input_length:
            errors.append(
                f"input_length_exceeded:{total_input}>{self.max_input_length}"
            )
        if task.constraints.destructive_allowed and self.sandbox_mode:
            errors.append("destructive_task_blocked_by_sandbox")
        if self.enforce_budget and task.budget_tokens is not None and task.budget_tokens < 0:
            errors.append("invalid_negative_token_budget")
        return errors
