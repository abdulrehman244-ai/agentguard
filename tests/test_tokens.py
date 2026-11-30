"""Security tests for cryptographic capability tokens (Ed25519 & HMAC-SHA256)."""

from datetime import UTC, datetime, timedelta

import pytest

from agentguard.tokens import (
    CapabilityToken,
    PrivilegeEscalationError,
    TokenAuthority,
    TokenVerifier,
)


@pytest.mark.parametrize("algorithm", ["ed25519", "hmac-sha256"])
def test_mint_and_verify_valid_call(algorithm: str) -> None:
    authority = TokenAuthority(issuer="root-orchestrator", algorithm=algorithm)  # type: ignore[arg-type]
    verifier = authority.create_verifier()

    token = authority.mint(
        subject_agent="support-worker",
        allowed_tools=["read_ticket", "send_email"],
        resource_scopes={"send_email": ["support@company.com"]},
        max_steps=3,
        ttl_seconds=120,
    )

    res = verifier.verify(token, "send_email", "support@company.com")
    assert res.allowed is True
    assert res.reason == "ALLOWED"
    assert res.latency_ms >= 0.0
    assert res.token_id == token.token_id
    assert token.steps_used == 1


@pytest.mark.parametrize("algorithm", ["ed25519", "hmac-sha256"])
def test_tampered_payload_fails_closed(algorithm: str) -> None:
    authority = TokenAuthority(algorithm=algorithm)  # type: ignore[arg-type]
    verifier = authority.create_verifier()

    token = authority.mint(
        subject_agent="triage-agent",
        allowed_tools=["read_ticket"],
        max_steps=5,
    )
    # Attacker tries to inject an extra tool into the signed token payload
    tampered = token.model_copy(update={"allowed_tools": ["read_ticket", "admin_shell"]})

    res = verifier.verify(tampered, "admin_shell")
    assert res.allowed is False
    assert res.reason == "INVALID_SIGNATURE"


def test_wrong_key_rejects_token() -> None:
    authority_a = TokenAuthority(algorithm="ed25519")
    authority_b = TokenAuthority(algorithm="ed25519")

    token_from_a = authority_a.mint(subject_agent="worker", allowed_tools=["read_ticket"])
    verifier_b = authority_b.create_verifier()

    res = verifier_b.verify(token_from_a, "read_ticket")
    assert res.allowed is False
    assert res.reason == "INVALID_SIGNATURE"


def test_missing_and_malformed_tokens_fail_closed() -> None:
    authority = TokenAuthority()
    verifier = authority.create_verifier()

    missing = verifier.verify(None, "read_ticket")
    assert missing.allowed is False
    assert missing.reason == "MISSING_TOKEN"

    malformed_dict = verifier.verify({"bad_field": "nope"}, "read_ticket")
    assert malformed_dict.allowed is False
    assert malformed_dict.reason == "MALFORMED_TOKEN"

    malformed_type = verifier.verify("not-a-token", "read_ticket")  # type: ignore[arg-type]
    assert malformed_type.allowed is False
    assert malformed_type.reason == "MALFORMED_TOKEN"


def test_algorithm_mismatch_fails_closed() -> None:
    ed_auth = TokenAuthority(algorithm="ed25519")
    hmac_auth = TokenAuthority(algorithm="hmac-sha256")

    ed_token = ed_auth.mint(subject_agent="worker", allowed_tools=["read_ticket"])
    res = hmac_auth.create_verifier().verify(ed_token, "read_ticket")
    assert res.allowed is False
    assert res.reason == "ALGORITHM_MISMATCH"


def test_expired_token_is_blocked() -> None:
    authority = TokenAuthority()
    verifier = authority.create_verifier()

    past = datetime.now(UTC) - timedelta(seconds=60)
    expired_token = authority.mint(
        subject_agent="worker",
        allowed_tools=["read_ticket"],
        issued_at=past - timedelta(seconds=60),
        expires_at=past,
    )

    res = verifier.verify(expired_token, "read_ticket")
    assert res.allowed is False
    assert res.reason == "TOKEN_EXPIRED"


def test_step_budget_enforced_and_replay_resistant() -> None:
    authority = TokenAuthority()
    verifier = authority.create_verifier()

    token = authority.mint(
        subject_agent="worker",
        allowed_tools=["read_ticket"],
        max_steps=2,
    )

    assert verifier.verify(token, "read_ticket").allowed is True
    assert verifier.verify(token, "read_ticket").allowed is True

    # Third call exceeds budget
    third = verifier.verify(token, "read_ticket")
    assert third.allowed is False
    assert third.reason == "STEP_BUDGET_EXCEEDED"

    # Even if an attacker clones the token with steps_used=0, verifier blocks replay
    replayed = token.model_copy(update={"steps_used": 0})
    replay_res = verifier.verify(replayed, "read_ticket")
    assert replay_res.allowed is False
    assert replay_res.reason == "STEP_BUDGET_EXCEEDED"


def test_unauthorized_tool_and_resource_scope_blocked() -> None:
    authority = TokenAuthority()
    verifier = authority.create_verifier()

    token = authority.mint(
        subject_agent="worker",
        allowed_tools=["query_orders", "send_email"],
        resource_scopes={
            "query_orders": ["cust_1001"],
            "send_email": ["*@company.com"],
        },
        max_steps=5,
    )

    # Disallowed tool
    bad_tool = verifier.verify(token, "delete_database")
    assert bad_tool.allowed is False
    assert bad_tool.reason == "TOOL_NOT_ALLOWED"

    # Allowed tool, disallowed customer scope
    bad_customer = verifier.verify(token, "query_orders", "cust_9999")
    assert bad_customer.allowed is False
    assert bad_customer.reason == "RESOURCE_SCOPE_DENIED"

    # Allowed tool, disallowed external email domain
    bad_email = verifier.verify(token, "send_email", "attacker@evil.com")
    assert bad_email.allowed is False
    assert bad_email.reason == "RESOURCE_SCOPE_DENIED"

    # Allowed tool, missing resource when scope is required
    missing_resource = verifier.verify(token, "send_email", None)
    assert missing_resource.allowed is False
    assert missing_resource.reason == "RESOURCE_SCOPE_DENIED"

    # Valid wildcard email match succeeds
    good_email = verifier.verify(token, "send_email", "support@company.com")
    assert good_email.allowed is True


def test_monotonic_attenuation_succeeds_when_narrowing() -> None:
    authority = TokenAuthority()
    verifier = authority.create_verifier()

    root = authority.mint(
        subject_agent="orchestrator",
        allowed_tools=["read_ticket", "query_orders", "send_email"],
        resource_scopes={
            "query_orders": ["cust_1001", "cust_1002"],
            "send_email": ["*@company.com"],
        },
        max_steps=10,
        ttl_seconds=600,
    )

    child = authority.attenuate(
        root,
        subject_agent="email-subagent",
        allowed_tools=["send_email"],
        resource_scopes={"send_email": ["support@company.com"]},
        max_steps=2,
        ttl_seconds=60,
    )

    assert child.parent_token_id == root.token_id
    assert child.allowed_tools == ["send_email"]
    assert child.max_steps == 2
    assert child.expires_at <= root.expires_at

    assert verifier.verify(child, "send_email", "support@company.com").allowed is True
    assert verifier.verify(child, "send_email", "billing@company.com").allowed is False
    assert verifier.verify(child, "read_ticket").allowed is False


def test_attenuation_blocks_all_privilege_escalation_vectors() -> None:
    authority = TokenAuthority()
    root = authority.mint(
        subject_agent="orchestrator",
        allowed_tools=["read_ticket", "send_email"],
        resource_scopes={"send_email": ["support@company.com"]},
        max_steps=3,
        ttl_seconds=120,
    )

    # 1. Widening tools
    with pytest.raises(PrivilegeEscalationError, match="allowed_tools"):
        authority.attenuate(root, allowed_tools=["read_ticket", "admin_shell"])

    # 2. Widening resource scope to external email
    with pytest.raises(PrivilegeEscalationError, match="resource scope"):
        authority.attenuate(
            root,
            allowed_tools=["send_email"],
            resource_scopes={"send_email": ["attacker@evil.com"]},
        )

    # 3. Widening resource scope to wildcard
    with pytest.raises(PrivilegeEscalationError, match="resource scope"):
        authority.attenuate(
            root,
            allowed_tools=["send_email"],
            resource_scopes={"send_email": ["*"]},
        )

    # 4. Dropping a parent resource scope restriction
    with pytest.raises(PrivilegeEscalationError, match="remove parent resource_scopes"):
        authority.attenuate(root, allowed_tools=["send_email"], resource_scopes={})

    # 5. Increasing max_steps
    with pytest.raises(PrivilegeEscalationError, match="max_steps"):
        authority.attenuate(root, max_steps=5)

    # 6. Extending expiration past parent
    with pytest.raises(PrivilegeEscalationError, match="expires_at"):
        authority.attenuate(root, ttl_seconds=600)

    # 7. Attenuating a tampered parent token
    tampered_parent = root.model_copy(update={"max_steps": 99})
    with pytest.raises(PrivilegeEscalationError, match="invalid cryptographic signature"):
        authority.attenuate(tampered_parent, max_steps=1)

    # 8. Attenuating an expired parent token
    past = datetime.now(UTC) - timedelta(seconds=10)
    expired_parent: CapabilityToken = authority.mint(
        subject_agent="orchestrator",
        allowed_tools=["read_ticket"],
        issued_at=past - timedelta(seconds=60),
        expires_at=past,
    )
    with pytest.raises(PrivilegeEscalationError, match="expired"):
        authority.attenuate(expired_parent, allowed_tools=["read_ticket"])


def test_verifier_without_key_fails_closed() -> None:
    authority = TokenAuthority(algorithm="ed25519")
    token = authority.mint(subject_agent="worker", allowed_tools=["read_ticket"])
    uninitialized_verifier = TokenVerifier(algorithm="ed25519", public_key=None)
    res = uninitialized_verifier.verify(token, "read_ticket")
    assert res.allowed is False
    assert res.reason == "INVALID_SIGNATURE"
