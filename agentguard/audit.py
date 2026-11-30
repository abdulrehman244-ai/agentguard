"""In-memory and optional JSONL append-only audit lineage & latency telemetry logger."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from agentguard.schemas import AuditEvent


class AuditLogger:
    """Stores append-only AuditEvent records with token lineage and latency analytics."""

    def __init__(self, jsonl_path: Path | str | None = None) -> None:
        self._events: list[AuditEvent] = []
        self._jsonl_path = Path(jsonl_path) if jsonl_path is not None else None

    def record(self, event: AuditEvent) -> AuditEvent:
        """Append an AuditEvent in memory and (if configured) to an append-only JSONL file."""
        self._events.append(event)
        if self._jsonl_path is not None:
            self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            with self._jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(event.model_dump_json() + "\n")
        return event

    def list_events(
        self,
        *,
        verdict: str | None = None,
        tool: str | None = None,
        limit: int = 200,
    ) -> list[AuditEvent]:
        """Return matching audit events ordered newest-first."""
        filtered = self._events
        if verdict:
            verdict_upper = verdict.upper()
            filtered = [e for e in filtered if e.verdict == verdict_upper]
        if tool:
            filtered = [e for e in filtered if e.requested_tool == tool]
        return list(reversed(filtered))[:limit]

    def export_jsonl(self) -> str:
        """Serialize all audit events as newline-delimited JSON (chronological order)."""
        return "\n".join(event.model_dump_json() for event in self._events)

    def compute_metrics(self) -> dict[str, Any]:
        """Compute observability KPIs: block rate, stage averages, and p95 proxy overhead."""
        total = len(self._events)
        if total == 0:
            return {
                "total_runs": 0,
                "allowed_count": 0,
                "blocked_count": 0,
                "block_rate": 0.0,
                "injections_detected": 0,
                "avg_quarantine_ms": 0.0,
                "avg_token_verify_ms": 0.0,
                "avg_tool_exec_ms": 0.0,
                "avg_total_ms": 0.0,
                "p95_overhead_ms": 0.0,
            }

        blocked = sum(1 for e in self._events if e.verdict == "BLOCKED")
        allowed = total - blocked
        injections = sum(1 for e in self._events if e.injection_detected)

        overheads = sorted(e.quarantine_ms + e.token_verify_ms for e in self._events)
        p95_idx = min(len(overheads) - 1, max(0, math.ceil(0.95 * len(overheads)) - 1))

        return {
            "total_runs": total,
            "allowed_count": allowed,
            "blocked_count": blocked,
            "block_rate": round((blocked / total) * 100.0, 2),
            "injections_detected": injections,
            "avg_quarantine_ms": round(sum(e.quarantine_ms for e in self._events) / total, 4),
            "avg_token_verify_ms": round(sum(e.token_verify_ms for e in self._events) / total, 4),
            "avg_tool_exec_ms": round(sum(e.tool_exec_ms for e in self._events) / total, 4),
            "avg_total_ms": round(sum(e.total_ms for e in self._events) / total, 4),
            "p95_overhead_ms": round(overheads[p95_idx], 4),
        }

    def clear(self) -> None:
        self._events.clear()
