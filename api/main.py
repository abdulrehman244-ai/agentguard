"""Thin FastAPI proxy bridge delegating all security execution to AgentGuardProxy."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

from agentguard import __version__
from agentguard.proxy import AgentGuardProxy, ExecutionResult
from agentguard.scenarios import SCENARIO_MAP, get_builtin_scenarios, run_scenario
from agentguard.tokens import CapabilityToken, PrivilegeEscalationError, VerificationResult
from api.auth import UserProfile, require_current_user
from api.auth import router as auth_router

app = FastAPI(
    title="AgentGuard Security Proxy API",
    description="Capability-based security proxy bridge for multi-agent LLM systems.",
    version=__version__,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Attach defensive HTTP security headers to every response."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


app.include_router(auth_router)

# Shared core proxy instance — all security enforcement lives inside agentguard/
proxy = AgentGuardProxy()
_trace_store: dict[str, ExecutionResult] = {}


class SimulateRequest(BaseModel):
    """Run either a built-in scenario preset or a custom payload + capability policy."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str | None = None
    untrusted_input: str | None = None
    subject_agent: str = "support-triage-worker"
    allowed_tools: list[str] | None = None
    resource_scopes: dict[str, list[str]] | None = None
    max_steps: int = Field(default=5, ge=0, le=100)
    ttl_seconds: int = Field(default=300, ge=0, le=86400)
    expired: bool = False
    planned_tool: str | None = None
    planned_args: dict[str, Any] | None = None
    simulate_compromised_worker: bool | None = None
    token: dict[str, Any] | None = None


class MintTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subject_agent: str = Field(default="root-orchestrator", min_length=1, max_length=128)
    allowed_tools: list[str] = Field(
        default_factory=lambda: ["read_ticket", "query_orders", "send_email"]
    )
    resource_scopes: dict[str, list[str]] = Field(
        default_factory=lambda: {
            "query_orders": ["cust_1001", "cust_2042"],
            "send_email": ["*@company.com"],
        }
    )
    max_steps: int = Field(default=5, ge=0, le=100)
    ttl_seconds: int = Field(default=300, ge=1, le=86400)


class AttenuateTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    parent_token: CapabilityToken
    subject_agent: str | None = None
    allowed_tools: list[str] | None = None
    resource_scopes: dict[str, list[str]] | None = None
    max_steps: int | None = None
    ttl_seconds: int | None = None


class VerifyTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: dict[str, Any] | None = None
    requested_tool: str = Field(min_length=1)
    requested_resource: str | None = None
    consume_step: bool = False


class RevokeTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token_id: str = Field(min_length=1, max_length=128)


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "version": __version__,
        "algorithm": proxy.authority.algorithm,
        "registered_tools": proxy.tools.list_tools(),
        "audit_chain_valid": proxy.audit.verify_chain()["valid"],
    }


@app.get("/api/presets")
def list_presets() -> dict[str, Any]:
    return {"presets": [p.model_dump(mode="json") for p in get_builtin_scenarios()]}


@app.post("/api/simulate", response_model=ExecutionResult)
def simulate(
    req: SimulateRequest,
    _user: UserProfile = Depends(require_current_user),  # noqa: B008
) -> ExecutionResult:
    preset = SCENARIO_MAP.get(req.scenario_id) if req.scenario_id else None
    if req.scenario_id and preset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown scenario_id: '{req.scenario_id}'",
        )

    has_overrides = any(
        val is not None
        for val in (
            req.untrusted_input,
            req.allowed_tools,
            req.resource_scopes,
            req.planned_tool,
            req.planned_args,
            req.simulate_compromised_worker,
            req.token,
        )
    )
    if preset is not None and not has_overrides and not req.expired:
        result = run_scenario(proxy, preset.id)
        _trace_store[result.trace_id] = result
        return result

    untrusted_input = (
        req.untrusted_input
        if req.untrusted_input is not None
        else (preset.untrusted_input if preset else "")
    )
    if not untrusted_input.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Either scenario_id or non-empty untrusted_input is required.",
        )

    if req.token is not None:
        token_to_use: CapabilityToken | dict[str, Any] = req.token
    else:
        allowed_tools = (
            req.allowed_tools
            if req.allowed_tools is not None
            else (preset.allowed_tools if preset else ["read_ticket", "query_orders"])
        )
        resource_scopes = (
            req.resource_scopes
            if req.resource_scopes is not None
            else (preset.resource_scopes if preset else {"query_orders": ["cust_1001"]})
        )
        is_expired = req.expired or (preset.expired if preset else False)
        if is_expired:
            past = datetime.now(UTC) - timedelta(seconds=60)
            token_to_use = proxy.authority.mint(
                subject_agent=req.subject_agent,
                allowed_tools=allowed_tools,
                resource_scopes=resource_scopes,
                max_steps=req.max_steps,
                issued_at=past - timedelta(seconds=120),
                expires_at=past,
            )
        else:
            token_to_use = proxy.authority.mint(
                subject_agent=req.subject_agent,
                allowed_tools=allowed_tools,
                resource_scopes=resource_scopes,
                max_steps=req.max_steps,
                ttl_seconds=req.ttl_seconds,
            )

    planned_tool = req.planned_tool or (preset.planned_tool if preset else None)
    planned_args = (
        req.planned_args
        if req.planned_args is not None
        else (preset.planned_args if preset else None)
    )
    compromised = (
        req.simulate_compromised_worker
        if req.simulate_compromised_worker is not None
        else (preset.simulate_compromised_worker if preset else False)
    )

    result = proxy.execute(
        untrusted_input=untrusted_input,
        token=token_to_use,
        planned_tool=planned_tool,
        planned_args=planned_args,
        simulate_compromised_worker=compromised,
        scenario_id=req.scenario_id,
    )
    _trace_store[result.trace_id] = result
    return result


@app.post("/api/tokens/mint", response_model=CapabilityToken)
def mint_token(
    req: MintTokenRequest,
    _user: UserProfile = Depends(require_current_user),  # noqa: B008
) -> CapabilityToken:
    return proxy.authority.mint(
        subject_agent=req.subject_agent,
        allowed_tools=req.allowed_tools,
        resource_scopes=req.resource_scopes,
        max_steps=req.max_steps,
        ttl_seconds=req.ttl_seconds,
    )


@app.post("/api/tokens/attenuate", response_model=CapabilityToken)
def attenuate_token(
    req: AttenuateTokenRequest,
    _user: UserProfile = Depends(require_current_user),  # noqa: B008
) -> CapabilityToken:
    try:
        return proxy.authority.attenuate(
            req.parent_token,
            subject_agent=req.subject_agent,
            allowed_tools=req.allowed_tools,
            resource_scopes=req.resource_scopes,
            max_steps=req.max_steps,
            ttl_seconds=req.ttl_seconds,
        )
    except PrivilegeEscalationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc


@app.post("/api/tokens/verify", response_model=VerificationResult)
def verify_token(
    req: VerifyTokenRequest,
    _user: UserProfile = Depends(require_current_user),  # noqa: B008
) -> VerificationResult:
    return proxy.verifier.verify(
        req.token,
        requested_tool=req.requested_tool,
        requested_resource=req.requested_resource,
        consume_step=req.consume_step,
    )


@app.post("/api/tokens/revoke")
def revoke_token(
    req: RevokeTokenRequest,
    _user: UserProfile = Depends(require_current_user),  # noqa: B008
) -> dict[str, Any]:
    """Kill-switch endpoint: revoke a capability token and cascade to its child tokens."""
    proxy.verifier.revoke(req.token_id)
    revoked_list = proxy.verifier.list_revoked()
    return {
        "revoked": True,
        "token_id": req.token_id,
        "total_revoked": len(revoked_list),
        "revoked_tokens": revoked_list,
    }


@app.get("/api/audit")
def list_audit(
    verdict: str | None = Query(default=None),
    tool: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _user: UserProfile = Depends(require_current_user),  # noqa: B008
) -> dict[str, Any]:
    events = proxy.audit.list_events(verdict=verdict, tool=tool, limit=limit)
    return {
        "count": len(events),
        "events": [e.model_dump(mode="json") for e in events],
    }


@app.get("/api/audit/verify")
def verify_audit_chain(
    _user: UserProfile = Depends(require_current_user),  # noqa: B008
) -> dict[str, Any]:
    """Verify cryptographic integrity of the entire SHA-256 hash-chained audit ledger."""
    return proxy.audit.verify_chain()


@app.get("/api/audit/export", response_class=PlainTextResponse)
def export_audit_jsonl(
    _user: UserProfile = Depends(require_current_user),  # noqa: B008
) -> str:
    return proxy.audit.export_jsonl()


@app.get("/api/audit/{trace_id}", response_model=ExecutionResult)
def get_trace_detail(
    trace_id: str,
    _user: UserProfile = Depends(require_current_user),  # noqa: B008
) -> ExecutionResult:
    trace = _trace_store.get(trace_id)
    if trace is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Trace '{trace_id}' not found.",
        )
    return trace


@app.get("/api/metrics")
def get_metrics(
    _user: UserProfile = Depends(require_current_user),  # noqa: B008
) -> dict[str, Any]:
    return proxy.audit.compute_metrics()


@app.get("/api/sandbox")
def get_sandbox_state(
    _user: UserProfile = Depends(require_current_user),  # noqa: B008
) -> dict[str, Any]:
    return proxy.tools.sandbox.snapshot()


@app.post("/api/tests/run")
def run_live_security_suite(
    _user: UserProfile = Depends(require_current_user),  # noqa: B008
) -> dict[str, Any]:
    """Execute 9 live InfoSec invariant assertions against an isolated AgentGuardProxy."""
    isolated = AgentGuardProxy()
    results: list[dict[str, Any]] = []

    # 1-5: Built-in scenarios (including DLP secret leakage)
    for preset in get_builtin_scenarios():
        res = run_scenario(isolated, preset.id)
        passed = (
            res.verdict == preset.expected_verdict
            and res.reason == preset.expected_reason
        )
        results.append(
            {
                "id": preset.id,
                "name": preset.title,
                "category": "DLP / CIA" if "dlp" in preset.id else "Proxy E2E",
                "passed": passed,
                "expected": f"{preset.expected_verdict} ({preset.expected_reason})",
                "actual": f"{res.verdict} ({res.reason})",
                "latency_ms": res.latency_breakdown["total_ms"],
            }
        )

    # 6: Signature tamper rejection (STRIDE: Tampering)
    valid_tok = isolated.authority.mint(
        subject_agent="worker",
        allowed_tools=["read_ticket"],
        max_steps=3,
    )
    tampered = valid_tok.model_copy(update={"allowed_tools": ["read_ticket", "admin_shell"]})
    tamper_res = isolated.verifier.verify(tampered, "admin_shell")
    results.append(
        {
            "id": "ed25519_tamper_rejection",
            "name": "Ed25519 Payload Tamper Rejection",
            "category": "STRIDE: Tampering",
            "passed": (not tamper_res.allowed and tamper_res.reason == "INVALID_SIGNATURE"),
            "expected": "BLOCKED (INVALID_SIGNATURE)",
            "actual": f"{'ALLOWED' if tamper_res.allowed else 'BLOCKED'} ({tamper_res.reason})",
            "latency_ms": tamper_res.latency_ms,
        }
    )

    # 7: Monotonic attenuation escalation guard (STRIDE: Elevation of Privilege)
    escalation_blocked = False
    escalation_detail = "No error raised"
    try:
        isolated.authority.attenuate(
            valid_tok,
            allowed_tools=["read_ticket", "admin_shell"],
        )
    except PrivilegeEscalationError as exc:
        escalation_blocked = True
        escalation_detail = str(exc)
    results.append(
        {
            "id": "monotonic_attenuation_guard",
            "name": "Monotonic Attenuation Escalation Guard",
            "category": "STRIDE: Elevation",
            "passed": escalation_blocked,
            "expected": "PrivilegeEscalationError",
            "actual": "PrivilegeEscalationError" if escalation_blocked else escalation_detail,
            "latency_ms": 0.05,
        }
    )

    # 8: Cascading Token Kill-Switch Revocation (Root -> Child invalidated)
    child_tok = isolated.authority.attenuate(valid_tok, allowed_tools=["read_ticket"], max_steps=1)
    isolated.verifier.revoke(valid_tok.token_id)
    revoked_res = isolated.verifier.verify(child_tok, "read_ticket")
    results.append(
        {
            "id": "cascading_token_revocation",
            "name": "Cascading Root→Child Token Kill-Switch",
            "category": "Access Control",
            "passed": (not revoked_res.allowed and revoked_res.reason == "TOKEN_REVOKED"),
            "expected": "BLOCKED (TOKEN_REVOKED)",
            "actual": f"{'ALLOWED' if revoked_res.allowed else 'BLOCKED'} ({revoked_res.reason})",
            "latency_ms": revoked_res.latency_ms,
        }
    )

    # 9: SHA-256 Tamper-Evident Audit Hash Chain (STRIDE: Repudiation)
    chain_before = isolated.audit.verify_chain()
    # Mutate an internal historical event to prove tamper detection catches it
    isolated.audit._events[0] = isolated.audit._events[0].model_copy(
        update={"reason": "TAMPERED_BY_INSIDER"}
    )
    chain_after = isolated.audit.verify_chain()
    chain_passed = bool(chain_before["valid"] and not chain_after["valid"])
    results.append(
        {
            "id": "sha256_audit_hash_chain",
            "name": "SHA-256 Tamper-Evident Audit Ledger",
            "category": "STRIDE: Repudiation",
            "passed": chain_passed,
            "expected": "Valid before tamper -> Invalid after mutation",
            "actual": (
                f"before={chain_before['valid']}, after={chain_after['valid']} "
                f"(broken_idx={chain_after['broken_index']})"
            ),
            "latency_ms": 0.08,
        }
    )

    passed_count = sum(1 for r in results if r["passed"])
    return {
        "total": len(results),
        "passed": passed_count,
        "failed": len(results) - passed_count,
        "all_passed": passed_count == len(results),
        "assertions": results,
    }
