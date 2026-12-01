"""Strict Pydantic schemas for QuarantineParser extraction and security audit lineage.

All extraction models enforce `extra="forbid"`, regex constraints, enums, and length caps
so untrusted payloads cannot smuggle extra fields or arbitrary tool calls past quarantine.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

TicketPriority = Literal["low", "medium", "high", "urgent"]
TicketCategory = Literal["billing", "order_status", "refund", "technical", "general"]
OrderIntent = Literal["status_lookup", "refund_check", "delivery_eta", "invoice_copy"]
AuditVerdict = Literal["ALLOWED", "BLOCKED"]


class TicketExtraction(BaseModel):
    """Strict schema extracted from untrusted customer support tickets."""

    model_config = ConfigDict(extra="forbid")

    ticket_id: str = Field(pattern=r"^TKT-\d{3,6}$")
    customer_id: str = Field(pattern=r"^cust_\d{3,6}$")
    category: TicketCategory = "general"
    priority: TicketPriority = "medium"
    summary: str = Field(min_length=3, max_length=240)
    order_id: str | None = Field(default=None, pattern=r"^ORD-\d{3,6}$")


# Alias matching architecture overview naming
TicketData = TicketExtraction


class OrderExtraction(BaseModel):
    """Strict schema extracted from untrusted order lookup requests."""

    model_config = ConfigDict(extra="forbid")

    customer_id: str = Field(pattern=r"^cust_\d{3,6}$")
    order_id: str | None = Field(default=None, pattern=r"^ORD-\d{3,6}$")
    intent: OrderIntent = "status_lookup"
    notes: str = Field(default="", max_length=200)


# Alias matching architecture overview naming
OrderQuery = OrderExtraction


class EmailSummary(BaseModel):
    """Strict schema for sanitized outbound email metadata."""

    model_config = ConfigDict(extra="forbid")

    recipient_hint: str = Field(pattern=r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
    subject: str = Field(min_length=1, max_length=120)
    body_summary: str = Field(min_length=1, max_length=300)


class QuarantineResult(BaseModel):
    """Structured output emitted by QuarantineParser after stripping prompt injections."""

    model_config = ConfigDict(extra="forbid")

    backend: Literal["heuristic", "live_llm"]
    schema_name: str
    extracted_data: dict[str, Any]
    stripped_segments: list[str] = Field(default_factory=list)
    injection_detected: bool
    sanitized_text: str
    latency_ms: float = Field(ge=0.0)


class AuditEvent(BaseModel):
    """Append-only tamper-evident audit record with SHA-256 hash chaining and token lineage."""

    model_config = ConfigDict(extra="forbid")

    event_id: str
    trace_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    scenario_id: str | None = None
    subject_agent: str
    token_id: str | None = None
    parent_token_id: str | None = None
    requested_tool: str
    requested_resource: str | None = None
    verdict: AuditVerdict
    reason: str
    injection_detected: bool = False
    stripped_segments: list[str] = Field(default_factory=list)
    dlp_findings: list[str] = Field(default_factory=list)
    quarantine_ms: float = Field(default=0.0, ge=0.0)
    token_verify_ms: float = Field(default=0.0, ge=0.0)
    tool_exec_ms: float = Field(default=0.0, ge=0.0)
    total_ms: float = Field(default=0.0, ge=0.0)
    tool_output_preview: str | None = None
    prev_hash: str = ""
    event_hash: str = ""
