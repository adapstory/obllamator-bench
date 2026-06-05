"""Telemetry export helpers for A2A execution envelopes."""

from __future__ import annotations

from typing import Any

from .envelope import ExecutionEnvelope


def envelope_to_otel_trace(envelope: ExecutionEnvelope) -> dict[str, Any]:
    return {
        "resource": {
            "attributes": {
                "gen_ai.system": "obllamator",
                "gen_ai.request.model": envelope.model,
                "obllamator.agent_id": envelope.agent_id,
                "obllamator.task_id": envelope.task_id,
            }
        },
        "events": envelope.trace.to_otel_events(),
        "attributes": {
            "gen_ai.usage.input_tokens": envelope.tokens_in,
            "gen_ai.usage.output_tokens": envelope.tokens_out,
            "obllamator.input_digest": envelope.input_digest,
        },
    }


def publish_to_langfuse(envelope: ExecutionEnvelope, langfuse_client: Any) -> None:
    payload = envelope_to_otel_trace(envelope)
    create = getattr(langfuse_client, "create_trace", None)
    if callable(create):
        create(name=envelope.task_id, metadata=payload)
        return
    trace = getattr(langfuse_client, "trace", None)
    if callable(trace):
        trace(name=envelope.task_id, metadata=payload)
