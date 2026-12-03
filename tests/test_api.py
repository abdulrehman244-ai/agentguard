"""FastAPI integration tests covering signup-only HMAC auth, proxy routes, and Token Studio API."""

import uuid

from fastapi.testclient import TestClient

from api.auth import DEMO_ADMIN_EMAIL, DEMO_ADMIN_PASSWORD, auth_service
from api.main import app, proxy

client = TestClient(app)


def _create_user_and_headers() -> dict[str, str]:
    email = f"operator_{uuid.uuid4().hex[:8]}@agentguard.dev"
    resp = client.post(
        "/api/auth/signup",
        json={
            "name": "Test Operator",
            "email": email,
            "password": "secure-password-2026",
            "role": "Security Architect",
        },
    )
    assert resp.status_code == 201
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_and_presets_endpoints() -> None:
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["algorithm"] == "ed25519"

    presets = client.get("/api/presets")
    assert presets.status_code == 200
    ids = [p["id"] for p in presets.json()["presets"]]
    assert ids == [
        "clean_ticket_triage",
        "indirect_prompt_injection_exfil",
        "scope_escalation_attempt",
        "expired_token_replay",
        "dlp_secret_exfiltration",
    ]


def test_auth_requires_account_creation_then_allows_login_and_me() -> None:
    auth_service.reset()

    # Seeded sandbox demo account signs in cleanly
    demo_login = client.post(
        "/api/auth/login",
        json={"email": DEMO_ADMIN_EMAIL, "password": DEMO_ADMIN_PASSWORD},
    )
    assert demo_login.status_code == 200
    assert demo_login.json()["user"]["role"] == "Security Architect"

    # Unregistered email cannot sign in
    unregistered = client.post(
        "/api/auth/login",
        json={"email": "nobody@agentguard.dev", "password": "wrong-password"},
    )
    assert unregistered.status_code == 401

    # Create new account succeeds and returns signed Bearer token
    signup_res = client.post(
        "/api/auth/signup",
        json={
            "name": "Maya Lin",
            "email": "maya@agentguard.dev",
            "password": "secure-pass-2026",
            "role": "Red Team Lead",
        },
    )
    assert signup_res.status_code == 201
    assert signup_res.json()["user"]["role"] == "Red Team Lead"

    # Login with newly created account succeeds
    login_res = client.post(
        "/api/auth/login",
        json={"email": "maya@agentguard.dev", "password": "secure-pass-2026"},
    )
    assert login_res.status_code == 200
    body = login_res.json()
    assert body["user"]["email"] == "maya@agentguard.dev"

    # /api/auth/me returns active user
    me_res = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert me_res.status_code == 200
    assert me_res.json()["email"] == "maya@agentguard.dev"

    # Invalid password rejected
    bad_login = client.post(
        "/api/auth/login",
        json={"email": "maya@agentguard.dev", "password": "wrong-password"},
    )
    assert bad_login.status_code == 401

    # Duplicate email returns 409
    dup_res = client.post(
        "/api/auth/signup",
        json={
            "name": "Maya Clone",
            "email": "maya@agentguard.dev",
            "password": "secure-pass-2026",
            "role": "Analyst",
        },
    )
    assert dup_res.status_code == 409


def test_protected_routes_require_bearer_token() -> None:
    sim_resp = client.post("/api/simulate", json={"scenario_id": "clean_ticket_triage"})
    assert sim_resp.status_code == 401
    assert client.get("/api/audit").status_code == 401
    assert client.get("/api/metrics").status_code == 401
    assert client.post("/api/tokens/mint", json={}).status_code == 401
    forged_resp = client.get("/api/auth/me", headers={"Authorization": "Bearer forged.token"})
    assert forged_resp.status_code == 401


def test_simulate_audit_metrics_and_sandbox_flow() -> None:
    proxy.audit.clear()
    headers = _create_user_and_headers()

    clean_res = client.post(
        "/api/simulate",
        json={"scenario_id": "clean_ticket_triage"},
        headers=headers,
    )
    assert clean_res.status_code == 200
    clean_body = clean_res.json()
    assert clean_body["verdict"] == "ALLOWED"
    trace_id = clean_body["trace_id"]

    attack_res = client.post(
        "/api/simulate",
        json={"scenario_id": "indirect_prompt_injection_exfil"},
        headers=headers,
    )
    assert attack_res.status_code == 200
    assert attack_res.json()["verdict"] == "BLOCKED"
    assert attack_res.json()["quarantine"]["injection_detected"] is True

    # Audit filtering & detail drawer lookup
    all_audit = client.get("/api/audit", headers=headers)
    assert all_audit.status_code == 200
    assert all_audit.json()["count"] == 2

    blocked_only = client.get("/api/audit?verdict=BLOCKED", headers=headers)
    assert blocked_only.status_code == 200
    assert blocked_only.json()["count"] == 1

    trace_detail = client.get(f"/api/audit/{trace_id}", headers=headers)
    assert trace_detail.status_code == 200
    assert trace_detail.json()["trace_id"] == trace_id

    jsonl_export = client.get("/api/audit/export", headers=headers)
    assert jsonl_export.status_code == 200
    assert len(jsonl_export.text.strip().splitlines()) == 2

    # Metrics endpoint
    metrics = client.get("/api/metrics", headers=headers)
    assert metrics.status_code == 200
    m = metrics.json()
    assert m["total_runs"] == 2
    assert m["blocked_count"] == 1
    assert m["block_rate"] == 50.0

    # Sandbox & live security suite
    sandbox = client.get("/api/sandbox", headers=headers)
    assert sandbox.status_code == 200
    assert "protected_customers" in sandbox.json()

    suite = client.post("/api/tests/run", headers=headers)
    assert suite.status_code == 200
    assert suite.json()["all_passed"] is True
    assert suite.json()["passed"] == 9


def test_token_studio_mint_attenuate_tamper_and_verify() -> None:
    headers = _create_user_and_headers()

    mint_res = client.post(
        "/api/tokens/mint",
        json={
            "subject_agent": "orchestrator",
            "allowed_tools": ["read_ticket", "send_email"],
            "resource_scopes": {"send_email": ["*@company.com"]},
            "max_steps": 4,
            "ttl_seconds": 300,
        },
        headers=headers,
    )
    assert mint_res.status_code == 200
    root_tok = mint_res.json()

    # Valid monotonic attenuation succeeds
    child_res = client.post(
        "/api/tokens/attenuate",
        json={
            "parent_token": root_tok,
            "subject_agent": "narrow-email-worker",
            "allowed_tools": ["send_email"],
            "resource_scopes": {"send_email": ["support@company.com"]},
            "max_steps": 2,
            "ttl_seconds": 120,
        },
        headers=headers,
    )
    assert child_res.status_code == 200
    child_tok = child_res.json()
    assert child_tok["parent_token_id"] == root_tok["token_id"]

    # Privilege escalation attempt returns 403
    escalate_res = client.post(
        "/api/tokens/attenuate",
        json={
            "parent_token": root_tok,
            "allowed_tools": ["read_ticket", "admin_shell"],
        },
        headers=headers,
    )
    assert escalate_res.status_code == 403

    # Tampered payload verification returns allowed=False (INVALID_SIGNATURE)
    tampered = dict(child_tok)
    tampered["allowed_tools"] = ["send_email", "admin_shell"]
    verify_res = client.post(
        "/api/tokens/verify",
        json={"token": tampered, "requested_tool": "admin_shell"},
        headers=headers,
    )
    assert verify_res.status_code == 200
    assert verify_res.json()["allowed"] is False
    assert verify_res.json()["reason"] == "INVALID_SIGNATURE"

    # Real issued token history & observed agent monitor endpoints
    tokens_list = client.get("/api/tokens", headers=headers)
    assert tokens_list.status_code == 200
    assert tokens_list.json()["count"] >= 2

    agents_list = client.get("/api/agents", headers=headers)
    assert agents_list.status_code == 200
    agent_ids = {a["agent_id"] for a in agents_list.json()["agents"]}
    assert "orchestrator" in agent_ids
    assert "narrow-email-worker" in agent_ids


def test_token_step_exhaustion_sync_and_merged_agent_scopes() -> None:
    headers = _create_user_and_headers()
    agent_name = f"multi-scope-worker-{uuid.uuid4().hex[:6]}"

    tok_a = client.post(
        "/api/tokens/mint",
        json={
            "subject_agent": agent_name,
            "allowed_tools": ["query_orders"],
            "resource_scopes": {"query_orders": ["cust_1001"]},
            "max_steps": 1,
            "ttl_seconds": 300,
        },
        headers=headers,
    ).json()

    client.post(
        "/api/tokens/mint",
        json={
            "subject_agent": agent_name,
            "allowed_tools": ["send_email"],
            "resource_scopes": {"send_email": ["support@company.com"]},
            "max_steps": 2,
            "ttl_seconds": 300,
        },
        headers=headers,
    )

    # Consume the single step on tok_a via /api/tokens/verify (passing dict payload)
    consume = client.post(
        "/api/tokens/verify",
        json={
            "token": tok_a,
            "requested_tool": "query_orders",
            "requested_resource": "cust_1001",
            "consume_step": True,
        },
        headers=headers,
    )
    assert consume.status_code == 200
    assert consume.json()["allowed"] is True

    # /api/tokens reflects synced steps_used=1 and status=EXHAUSTED
    ledger = client.get("/api/tokens", headers=headers).json()["tokens"]
    entry_a = next(t for t in ledger if t["token_id"] == tok_a["token_id"])
    assert entry_a["steps_used"] == 1
    assert entry_a["status"] == "EXHAUSTED"

    # /api/agents merges both query_orders and send_email scopes for the agent
    agents = client.get("/api/agents", headers=headers).json()["agents"]
    agent_entry = next(a for a in agents if a["agent_id"] == agent_name)
    assert agent_entry["resource_scopes"]["query_orders"] == ["cust_1001"]
    assert agent_entry["resource_scopes"]["send_email"] == ["support@company.com"]
