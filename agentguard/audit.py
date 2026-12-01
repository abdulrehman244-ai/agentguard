"""Tamper-evident SHA-256 hash-chained audit lineage & latency telemetry logger.

Provides Integrity & Non-Repudiation: every AuditEvent commits cryptographically to the
previous event's SHA-256 digest (`prev_hash` -> `event_hash`). Any post-hoc modification
or deletion of a historical audit entry is immediately detected by `verify_chain()`.
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any

from agentguard.schemas import AuditEvent

GENESIS_HASH = "0" * 64


def compute_event_hash(event: AuditEvent, prev_hash: str) -> str:
    """Compute canonical SHA-256 digest binding an AuditEvent to the previous chain hash."""
    body = event.model_dump(mode="json", exclude={"event_hash", "prev_hash"})
    canonical = json.dumps(
        {"prev_hash": prev_hash, "event": body},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class AuditLogger:
    """Stores tamper-evident SHA-256 hash-chained AuditEvent records with latency analytics."""

    def __init__(self, jsonl_path: Path | str | None = None) -> None:
        self._events: list[AuditEvent] = []
        self._jsonl_path = Path(jsonl_path) if jsonl_path is not None else None

    @property
    def head_hash(self) -> str:
        """Return the latest SHA-256 chain head digest (or genesis hash when empty)."""
        return self._events[-1].event_hash if self._events else GENESIS_HASH

    def record(self, event: AuditEvent) -> AuditEvent:
        """Hash-chain an AuditEvent, append in memory, and optionally write append-only JSONL."""
        prev_hash = self.head_hash
        event_hash = compute_event_hash(event, prev_hash)
        chained = event.model_copy(update={"prev_hash": prev_hash, "event_hash": event_hash})

        self._events.append(chained)
        if self._jsonl_path is not None:
            self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            with self._jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(chained.model_dump_json() + "\n")
        return chained

    def verify_chain(self) -> dict[str, Any]:
        """Recompute every SHA-256 link in the audit log to verify zero tampering."""
        expected_prev = GENESIS_HASH
        for idx, event in enumerate(self._events):
            if event.prev_hash != expected_prev:
                return {
                    "valid": False,
                    "checked_events": idx + 1,
                    "broken_index": idx,
                    "head_hash": self.head_hash,
                    "reason": (
                        f"Chain link mismatch at event index {idx} ({event.event_id}): "
                        "prev_hash does not match preceding digest."
                    ),
                }
            recomputed = compute_event_hash(event, expected_prev)
            if event.event_hash != recomputed:
                return {
                    "valid": False,
                    "checked_events": idx + 1,
                    "broken_index": idx,
                    "head_hash": self.head_hash,
                    "reason": (
                        f"Digest tampered at event index {idx} ({event.event_id}): "
                        "stored event_hash does not match recomputed SHA-256."
                    ),
                }
            expected_prev = event.event_hash

        return {
            "valid": True,
            "checked_events": len(self._events),
            "broken_index": None,
            "head_hash": self.head_hash,
            "reason": "ALL_LINKS_VERIFIED",
        }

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
        """Compute observability KPIs: block rate, stage averages, p95 overhead & chain health."""
        total = len(self._events)
        chain = self.verify_chain()
        if total == 0:
            return {
                "total_runs": 0,
                "allowed_count": 0,
                "blocked_count": 0,
                "block_rate": 0.0,
                "injections_detected": 0,
                "dlp_blocks": 0,
                "avg_quarantine_ms": 0.0,
                "avg_token_verify_ms": 0.0,
                "avg_tool_exec_ms": 0.0,
                "avg_total_ms": 0.0,
                "p95_overhead_ms": 0.0,
                "chain_valid": chain["valid"],
                "chain_head_hash": chain["head_hash"],
            }

        blocked = sum(1 for e in self._events if e.verdict == "BLOCKED")
        allowed = total - blocked
        injections = sum(1 for e in self._events if e.injection_detected)
        dlp_blocks = sum(1 for e in self._events if len(e.dlp_findings) > 0)

        overheads = sorted(e.quarantine_ms + e.token_verify_ms for e in self._events)
        p95_idx = min(len(overheads) - 1, max(0, math.ceil(0.95 * len(overheads)) - 1))

        return {
            "total_runs": total,
            "allowed_count": allowed,
            "blocked_count": blocked,
            "block_rate": round((blocked / total) * 100.0, 2),
            "injections_detected": injections,
            "dlp_blocks": dlp_blocks,
            "avg_quarantine_ms": round(sum(e.quarantine_ms for e in self._events) / total, 4),
            "avg_token_verify_ms": round(sum(e.token_verify_ms for e in self._events) / total, 4),
            "avg_tool_exec_ms": round(sum(e.tool_exec_ms for e in self._events) / total, 4),
            "avg_total_ms": round(sum(e.total_ms for e in self._events) / total, 4),
            "p95_overhead_ms": round(overheads[p95_idx], 4),
            "chain_valid": chain["valid"],
            "chain_head_hash": chain["head_hash"],
        }

    def clear(self) -> None:
        self._events.clear()
