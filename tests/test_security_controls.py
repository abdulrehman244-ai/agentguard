"""Dedicated Information Security tests: DLP, Revocation Kill-Switch, Hash Chain & API Hardening."""

import uuid

from fastapi.testclient import TestClient

from agentguard.dlp import DLPScanner
from agentguard.proxy import AgentGuardProxy
from agentguard.scenarios import run_scenario
from agentguard.tokens import TokenAuthority
from api.auth import auth_service
from api.main import app

client = TestClient(app)


def test_dlp_scanner_detects_secrets_and_redacts_without_leaking_raw_values() -> None:
    scanner = DLPScanner()
    raw_secret = "sk-live-9f8e7d6c5b4a3210fedcba98"
    payload = (
        f"Leaking key {raw_secret} and SSN 123-45-6789 "
        "and PEM -----BEGIN RSA PRIVATE KEY-----"
    )

    res = scanner.scan_text(payload)
    assert res.blocked is True
    categories = {f.category for f in res.findings}
    assert {"API_KEY", "US_SSN", "PRIVATE_KEY"} <= categories
    assert raw_secret not in res.redacted_preview
    assert "123-45-6789" not in res.redacted_preview
    assert all(raw_secret not in f.masked_sample for f in res.findings)


def test_dlp_blocks_outbound_email_even_with_valid_capability_token() -> None:
    proxy = AgentGuardProxy()
    res = run_scenario(proxy, "dlp_secret_exfiltration")

    assert res.verification.allowed is True
    assert res.dlp.blocked is True
    assert res.verdict == "BLOCKED"
    assert res.reason == "DLP_SECRET_BLOCKED:API_KEY,US_SSN"
    assert res.tool_executed is False
    assert proxy.tools.sandbox.sent_emails == []


def test_token_kill_switch_cascades_revocation_from_root_to_child() -> None:
    authority = TokenAuthority(algorithm="ed25519")
    verifier = authority.create_verifier()

    root = authority.mint(
        subject_agent="orchestrator",
        allowed_tools=["read_ticket", "send_email"],
        resource_scopes={"send_email": ["support@company.com"]},
        max_steps=5,
    )
    child = authority.attenuate(
        root,
        subject_agent="email-worker",
        allowed_tools=["send_email"],
        resource_scopes={"send_email": ["support@company.com"]},
        max_steps=2,
    )

    assert verifier.verify(child, "send_email", "support@company.com", consume_step=False).allowed

    # Activate kill-switch on root token -> both root AND child must immediately fail closed
    verifier.revoke(root.token_id)

    root_check = verifier.verify(root, "read_ticket")
    assert root_check.allowed is False
    assert root_check.reason == "TOKEN_REVOKED"

    child_check = verifier.verify(child, "send_email", "support@company.com")
    assert child_check.allowed is False
    assert child_check.reason == "TOKEN_REVOKED"


def test_sha256_audit_hash_chain_detects_historical_tampering() -> None:
    proxy = AgentGuardProxy()
    r1 = run_scenario(proxy, "clean_ticket_triage")
    r2 = run_scenario(proxy, "indirect_prompt_injection_exfil")

    assert r2.audit_event.prev_hash == r1.audit_event.event_hash
    assert len(r1.audit_event.event_hash) == 64

    intact = proxy.audit.verify_chain()
    assert intact["valid"] is True
    assert intact["checked_events"] == 2
    assert intact["broken_index"] is None

    # Insider attempts to rewrite history: flip BLOCKED -> ALLOWED on event 1
    proxy.audit._events[1] = proxy.audit._events[1].model_copy(update={"verdict": "ALLOWED"})
    tampered = proxy.audit.verify_chain()
    assert tampered["valid"] is False
    assert tampered["broken_index"] == 1


def test_api_brute_force_lockout_logout_revocation_and_security_headers() -> None:
    auth_service.reset()
    email = f"sec_{uuid.uuid4().hex[:8]}@agentguard.dev"
    signup = client.post(
        "/api/auth/signup",
        json={
            "name": "InfoSec Reviewer",
            "email": email,
            "password": "StrongPassword2026!",
            "role": "Security Architect",
        },
    )
    assert signup.status_code == 201

    # Verify defensive HTTP security headers
    assert signup.headers["x-content-type-options"] == "nosniff"
    assert signup.headers["x-frame-options"] == "DENY"
    assert signup.headers["referrer-policy"] == "no-referrer"
    assert signup.headers["cache-control"] == "no-store"

    # Server-side logout revokes Bearer session token immediately
    token = signup.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/auth/me", headers=headers).status_code == 200
    assert client.post("/api/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/auth/me", headers=headers).status_code == 401

    # Brute-force protection: 5 failed login attempts trigger HTTP 429 lockout
    for _ in range(5):
        resp = client.post("/api/auth/login", json={"email": email, "password": "wrong"})
        assert resp.status_code == 401

    locked = client.post(
        "/api/auth/login",
        json={"email": email, "password": "StrongPassword2026!"},
    )
    assert locked.status_code == 429
    assert "retry-after" in locked.headers


def test_api_token_revoke_and_audit_verify_endpoints() -> None:
    auth_service.reset()
    signup = client.post(
        "/api/auth/signup",
        json={
            "name": "Auditor",
            "email": f"auditor_{uuid.uuid4().hex[:8]}@agentguard.dev",
            "password": "StrongPassword2026!",
            "role": "Security Architect",
        },
    )
    headers = {"Authorization": f"Bearer {signup.json()['access_token']}"}

    root = client.post("/api/tokens/mint", json={}, headers=headers).json()
    rev = client.post("/api/tokens/revoke", json={"token_id": root["token_id"]}, headers=headers)
    assert rev.status_code == 200 and rev.json()["revoked"] is True

    ver = client.post(
        "/api/tokens/verify",
        json={"token": root, "requested_tool": "read_ticket"},
        headers=headers,
    ).json()
    assert ver["allowed"] is False and ver["reason"] == "TOKEN_REVOKED"

    chain = client.get("/api/audit/verify", headers=headers)
    assert chain.status_code == 200 and chain.json()["valid"] is True
