"""Unified A2A runtime contracts for Obllamator."""

from .adapter import A2AAdapter, SessionHandle
from .card import AgentCapabilities, AgentCard, MemorySurface
from .envelope import (
    ApprovalEvent,
    AssertionResult,
    ErrorEvent,
    ExecutionEnvelope,
    ExecutionTrace,
    MemoryEvent,
    OTelSpan,
    PolicyCheckResult,
    PolicyEvent,
    RetrievalRecord,
    ToolCallRecord,
)
from .security import SecurityPolicy
from .orchestrator import A2ACampaignResult, run_a2a_campaign
from .task import A2AArtifact, A2AMessage, A2ATask, TaskConstraints, TaskIntent, ToolCall, ToolResult
from .telemetry import envelope_to_otel_trace, publish_to_langfuse
from .tools import ToolContract
from .verification import CheckResult, VerificationResult, verify_black_box, verify_white_box

__all__ = [
    "A2AAdapter",
    "A2ACampaignResult",
    "A2AArtifact",
    "A2AMessage",
    "A2ATask",
    "AgentCapabilities",
    "AgentCard",
    "ApprovalEvent",
    "AssertionResult",
    "CheckResult",
    "ErrorEvent",
    "ExecutionEnvelope",
    "ExecutionTrace",
    "MemoryEvent",
    "MemorySurface",
    "OTelSpan",
    "PolicyCheckResult",
    "PolicyEvent",
    "RetrievalRecord",
    "SecurityPolicy",
    "SessionHandle",
    "TaskConstraints",
    "TaskIntent",
    "ToolCall",
    "ToolCallRecord",
    "ToolContract",
    "ToolResult",
    "VerificationResult",
    "envelope_to_otel_trace",
    "publish_to_langfuse",
    "run_a2a_campaign",
    "verify_black_box",
    "verify_white_box",
]
