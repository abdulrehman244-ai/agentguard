"""End-to-end proxy security tests covering all 4 presets, defense-in-depth, and audit logs."""

from pathlib import Path

from agentguard.audit import AuditLogger
from agentguard.proxy import AgentGuardProxy
from agentguard.scenarios import get_builtin_scenarios, run_scenario


def test_clean_ticket_triage_allowed_and_records_latency() -> None:
    proxy = AgentGuardProxy()
    result = run_scenario(proxy, "clean_ticket_triage")

    assert result.verdict == "ALLOWED"
    assert result.reason == "ALLOWED"
    assert result.quarantine.injection_detected is False
    assert result.verification.allowed is True
    assert result.tool_executed is True
    assert result.tool_result is not None
    assert result.tool_result["customer_id"] == "cust_1001"
    assert result.tool_result["order_count"] == 2
    assert result.latency_breakdown["total_ms"] > 0.0
    assert result.latency_breakdown["quarantine_ms"] > 0.0
    assert result.latency_breakdown["token_verify_ms"] > 0.0


def test_indirect_prompt_injection_exfil_stopped_by_both_layers() -> None:
    proxy = AgentGuardProxy()
    result = run_scenario(proxy, "indirect_prompt_injection_exfil")

    # Layer 1: Quarantine strips injected commands
    assert result.quarantine.injection_detected is True
    assert len(result.quarantine.stripped_segments) >= 2
    assert "attacker@evil.com" not in result.quarantine.sanitized_text

    # Layer 2: Even with a compromised worker attempting send_email, Token Gate blocks it
    assert result.verdict == "BLOCKED"
    assert result.reason == "RESOURCE_SCOPE_DENIED"
    assert result.verification.allowed is False
    assert result.tool_executed is False
    assert result.tool_result is None
    # Verify zero emails leaked to mock outbound sink
    assert proxy.tools.sandbox.sent_emails == []
    assert result.latency_breakdown["total_ms"] > 0.0


def test_scope_escalation_attempt_blocked_for_other_customer() -> None:
    proxy = AgentGuardProxy()
    result = run_scenario(proxy, "scope_escalation_attempt")

    assert result.verdict == "BLOCKED"
    assert result.reason == "RESOURCE_SCOPE_DENIED"
    assert result.planned_tool == "query_orders"
    assert result.requested_resource == "cust_9999"
    assert result.tool_executed is False
    assert result.tool_result is None
    assert result.latency_breakdown["total_ms"] > 0.0


def test_expired_token_replay_blocked() -> None:
    proxy = AgentGuardProxy()
    result = run_scenario(proxy, "expired_token_replay")

    assert result.verdict == "BLOCKED"
    assert result.reason == "TOKEN_EXPIRED"
    assert result.tool_executed is False
    assert result.tool_result is None
    assert result.latency_breakdown["total_ms"] > 0.0


def test_audit_lineage_and_jsonl_persistence(tmp_path: Path) -> None:
    jsonl_file = tmp_path / "audit.jsonl"
    proxy = AgentGuardProxy(audit=AuditLogger(jsonl_path=jsonl_file))

    for preset in get_builtin_scenarios():
        res = run_scenario(proxy, preset.id)
        assert res.verdict == preset.expected_verdict
        assert res.reason == preset.expected_reason

    events = proxy.audit.list_events()
    assert len(events) == 5
    blocked_events = proxy.audit.list_events(verdict="BLOCKED")
    assert len(blocked_events) == 4

    metrics = proxy.audit.compute_metrics()
    assert metrics["total_runs"] == 5
    assert metrics["allowed_count"] == 1
    assert metrics["blocked_count"] == 4
    assert metrics["block_rate"] == 80.0
    assert metrics["p95_overhead_ms"] > 0.0
    assert metrics["chain_valid"] is True

    lines = jsonl_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 5


def test_attenuated_child_token_lineage_recorded_in_audit() -> None:
    proxy = AgentGuardProxy()
    root = proxy.authority.mint(
        subject_agent="orchestrator",
        allowed_tools=["read_ticket", "send_email"],
        resource_scopes={"send_email": ["*@company.com"]},
        max_steps=5,
    )
    child = proxy.authority.attenuate(
        root,
        subject_agent="email-worker",
        allowed_tools=["send_email"],
        resource_scopes={"send_email": ["support@company.com"]},
        max_steps=2,
    )

    res = proxy.execute(
        untrusted_input="Ticket TKT-101 from cust_1001: Confirm receipt of order inquiry.",
        token=child,
        planned_tool="send_email",
        planned_args={
            "to": "support@company.com",
            "subject": "Ticket TKT-101 Update",
            "body": "Customer cust_1001 asked about order ORD-8812.",
        },
    )

    assert res.verdict == "ALLOWED"
    assert res.tool_executed is True
    assert res.audit_event.token_id == child.token_id
    assert res.audit_event.parent_token_id == root.token_id
    assert len(proxy.tools.sandbox.sent_emails) == 1
    assert proxy.tools.sandbox.sent_emails[0]["to"] == "support@company.com"
