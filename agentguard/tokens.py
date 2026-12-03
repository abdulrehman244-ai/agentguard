"""Cryptographic capability tokens with Ed25519 / HMAC-SHA256 signing and strict attenuation.

Design invariants:
1. Fail-Closed Verification: missing, malformed, expired, tampered, over-budget,
   or out-of-scope tokens ALWAYS return VerificationResult(allowed=False, reason=...).
2. Strict Monotonic Attenuation: child tokens may only narrow allowed_tools,
   resource_scopes, max_steps, and expires_at relative to their parent token.
   Any attempt to widen privileges raises PrivilegeEscalationError.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import json
import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field, ValidationError

SigningAlgorithm = Literal["ed25519", "hmac-sha256"]


class PrivilegeEscalationError(ValueError):
    """Raised when token attenuation attempts to widen any privilege or lifetime."""


class CapabilityToken(BaseModel):
    """Cryptographically signed capability token granting scoped tool permissions."""

    model_config = ConfigDict(extra="forbid")

    token_id: str = Field(default_factory=lambda: f"tok_{uuid.uuid4().hex[:16]}")
    issuer: str = Field(min_length=1, max_length=128)
    subject_agent: str = Field(min_length=1, max_length=128)
    allowed_tools: list[str] = Field(default_factory=list)
    resource_scopes: dict[str, list[str]] = Field(default_factory=dict)
    max_steps: int = Field(ge=0)
    steps_used: int = Field(default=0, ge=0)
    issued_at: datetime
    expires_at: datetime
    parent_token_id: str | None = None
    algorithm: SigningAlgorithm = "ed25519"
    signature: str = ""

    def canonical_payload_bytes(self) -> bytes:
        """Return deterministic canonical JSON bytes of all immutable capability claims.

        Note: `steps_used` and `signature` are excluded from the signed envelope;
        step consumption is tracked monotonically by `TokenVerifier` to block replay.
        """
        sorted_scopes = {
            tool: sorted(scopes) for tool, scopes in sorted(self.resource_scopes.items())
        }
        payload = {
            "algorithm": self.algorithm,
            "allowed_tools": sorted(self.allowed_tools),
            "expires_at": _utc_isoformat(self.expires_at),
            "issued_at": _utc_isoformat(self.issued_at),
            "issuer": self.issuer,
            "max_steps": self.max_steps,
            "parent_token_id": self.parent_token_id,
            "resource_scopes": sorted_scopes,
            "subject_agent": self.subject_agent,
            "token_id": self.token_id,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class VerificationResult(BaseModel):
    """Structured fail-closed outcome of a capability token verification check."""

    model_config = ConfigDict(extra="forbid")

    allowed: bool
    reason: str
    latency_ms: float = Field(ge=0.0)
    token_id: str | None = None
    requested_tool: str | None = None
    requested_resource: str | None = None


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _utc_isoformat(dt: datetime) -> str:
    return _ensure_utc(dt).isoformat()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def _pattern_contains(parent_pattern: str, child_pattern: str) -> bool:
    """Return True if `child_pattern` is strictly equal to or narrower than `parent_pattern`."""
    if parent_pattern == child_pattern:
        return True
    if parent_pattern == "*":
        return True
    # A child wildcard cannot narrow a non-wildcard parent pattern.
    has_child_wild = any(ch in child_pattern for ch in ("*", "?", "["))
    if has_child_wild:
        # Only permit wildcard-to-wildcard narrowing when parent is a broader suffix/prefix glob.
        if parent_pattern.startswith("*") and child_pattern.endswith(parent_pattern[1:]):
            return True
        if parent_pattern.endswith("*") and child_pattern.startswith(parent_pattern[:-1]):
            return True
        return False
    return fnmatch.fnmatchcase(child_pattern, parent_pattern)


def _resource_matches_scopes(requested_resource: str, allowed_patterns: list[str]) -> bool:
    if not allowed_patterns:
        return False
    return any(fnmatch.fnmatchcase(requested_resource, pattern) for pattern in allowed_patterns)


class TokenAuthority:
    """Mints and monotonically attenuates cryptographically signed capability tokens."""

    def __init__(
        self,
        issuer: str = "agentguard-authority",
        algorithm: SigningAlgorithm = "ed25519",
        private_key: Ed25519PrivateKey | None = None,
        hmac_secret: bytes | None = None,
    ) -> None:
        self.issuer = issuer
        self.algorithm: SigningAlgorithm = algorithm

        if algorithm == "ed25519":
            self._private_key = private_key or Ed25519PrivateKey.generate()
            self._public_key: Ed25519PublicKey | None = self._private_key.public_key()
            self._hmac_secret: bytes | None = None
        elif algorithm == "hmac-sha256":
            self._private_key = None
            self._public_key = None
            self._hmac_secret = hmac_secret or secrets.token_bytes(32)
        else:
            raise ValueError(f"Unsupported signing algorithm: {algorithm}")

    @property
    def public_key(self) -> Ed25519PublicKey | None:
        """Public Ed25519 key for asymmetric verification (None in HMAC mode)."""
        return self._public_key

    def create_verifier(self) -> TokenVerifier:
        """Create a TokenVerifier paired with this authority's verification key."""
        return TokenVerifier(
            algorithm=self.algorithm,
            public_key=self._public_key,
            hmac_secret=self._hmac_secret,
        )

    def _sign_bytes(self, payload: bytes) -> str:
        if self.algorithm == "ed25519":
            assert self._private_key is not None
            return _b64url_encode(self._private_key.sign(payload))
        assert self._hmac_secret is not None
        digest = hmac.new(self._hmac_secret, payload, hashlib.sha256).digest()
        return _b64url_encode(digest)

    def _verify_signature_bytes(self, token: CapabilityToken) -> bool:
        if token.algorithm != self.algorithm or not token.signature:
            return False
        try:
            sig_bytes = _b64url_decode(token.signature)
        except Exception:
            return False
        payload = token.canonical_payload_bytes()
        if self.algorithm == "ed25519":
            assert self._public_key is not None
            try:
                self._public_key.verify(sig_bytes, payload)
                return True
            except InvalidSignature:
                return False
        assert self._hmac_secret is not None
        expected = hmac.new(self._hmac_secret, payload, hashlib.sha256).digest()
        return hmac.compare_digest(sig_bytes, expected)

    def mint(
        self,
        subject_agent: str,
        allowed_tools: list[str],
        resource_scopes: dict[str, list[str]] | None = None,
        max_steps: int = 5,
        ttl_seconds: int = 300,
        *,
        issued_at: datetime | None = None,
        expires_at: datetime | None = None,
        parent_token_id: str | None = None,
    ) -> CapabilityToken:
        """Mint and sign a new root (or explicitly parented) capability token."""
        now = _ensure_utc(issued_at) if issued_at is not None else _utc_now()
        exp = _ensure_utc(expires_at) if expires_at is not None else now + timedelta(
            seconds=ttl_seconds
        )
        dedup_tools = list(dict.fromkeys(allowed_tools))
        scopes_copy = {
            tool: list(dict.fromkeys(patterns))
            for tool, patterns in (resource_scopes or {}).items()
        }

        token = CapabilityToken(
            issuer=self.issuer,
            subject_agent=subject_agent,
            allowed_tools=dedup_tools,
            resource_scopes=scopes_copy,
            max_steps=max_steps,
            steps_used=0,
            issued_at=now,
            expires_at=exp,
            parent_token_id=parent_token_id,
            algorithm=self.algorithm,
            signature="",
        )
        signature = self._sign_bytes(token.canonical_payload_bytes())
        return token.model_copy(update={"signature": signature})

    def attenuate(
        self,
        parent_token: CapabilityToken,
        subject_agent: str | None = None,
        allowed_tools: list[str] | None = None,
        resource_scopes: dict[str, list[str]] | None = None,
        max_steps: int | None = None,
        ttl_seconds: int | None = None,
        *,
        expires_at: datetime | None = None,
        now: datetime | None = None,
    ) -> CapabilityToken:
        """Derive a strictly narrower child token from a verified parent token.

        Raises:
            PrivilegeEscalationError: If the parent token is invalid/expired or if
                any requested tool, resource scope, step budget, or expiration exceeds
                the parent's bounds.
        """
        current_time = _ensure_utc(now) if now is not None else _utc_now()

        if not self._verify_signature_bytes(parent_token):
            raise PrivilegeEscalationError(
                "Cannot attenuate a parent token with an invalid cryptographic signature."
            )

        parent_exp = _ensure_utc(parent_token.expires_at)
        if current_time >= parent_exp:
            raise PrivilegeEscalationError("Cannot attenuate an expired parent token.")

        # 1. Validate allowed_tools (must be subset of parent.allowed_tools)
        parent_tools_set = set(parent_token.allowed_tools)
        if allowed_tools is None:
            child_tools = list(parent_token.allowed_tools)
        else:
            child_tools = list(dict.fromkeys(allowed_tools))
            extra_tools = [t for t in child_tools if t not in parent_tools_set]
            if extra_tools:
                raise PrivilegeEscalationError(
                    f"Cannot widen allowed_tools beyond parent: {extra_tools}"
                )

        # 2. Validate resource_scopes (must strictly narrow or inherit parent scopes)
        if resource_scopes is None:
            child_scopes = {
                tool: list(parent_token.resource_scopes[tool])
                for tool in child_tools
                if tool in parent_token.resource_scopes
            }
        else:
            child_scopes = {}
            for tool in resource_scopes:
                if tool not in child_tools:
                    raise PrivilegeEscalationError(
                        f"Cannot grant resource_scopes for unpermitted tool '{tool}'."
                    )
            for tool in child_tools:
                if tool in parent_token.resource_scopes:
                    if tool not in resource_scopes:
                        raise PrivilegeEscalationError(
                            f"Cannot remove parent resource_scopes restriction for tool '{tool}'."
                        )
                    parent_patterns = parent_token.resource_scopes[tool]
                    requested_patterns = list(dict.fromkeys(resource_scopes[tool]))
                    for pattern in requested_patterns:
                        if not any(
                            _pattern_contains(parent_p, pattern) for parent_p in parent_patterns
                        ):
                            raise PrivilegeEscalationError(
                                f"Cannot widen resource scope for '{tool}': "
                                f"'{pattern}' is not allowed by parent scopes {parent_patterns}."
                            )
                    child_scopes[tool] = requested_patterns
                elif tool in resource_scopes:
                    # Parent had no restriction on this tool; child is adding a narrower scope.
                    child_scopes[tool] = list(dict.fromkeys(resource_scopes[tool]))

        # 3. Validate max_steps (cannot exceed parent's remaining or total step budget)
        remaining_parent_steps = max(0, parent_token.max_steps - parent_token.steps_used)
        if max_steps is None:
            child_max_steps = remaining_parent_steps
        else:
            if max_steps < 0:
                raise PrivilegeEscalationError("max_steps must be non-negative.")
            if max_steps > remaining_parent_steps:
                raise PrivilegeEscalationError(
                    f"Cannot widen max_steps ({max_steps}) beyond parent's remaining budget "
                    f"({remaining_parent_steps})."
                )
            child_max_steps = max_steps

        # 4. Validate expiration (cannot outlive parent token)
        if expires_at is not None and ttl_seconds is not None:
            raise ValueError("Specify either expires_at or ttl_seconds, not both.")
        if expires_at is not None:
            child_exp = _ensure_utc(expires_at)
        elif ttl_seconds is not None:
            child_exp = current_time + timedelta(seconds=ttl_seconds)
        else:
            child_exp = parent_exp

        if child_exp > parent_exp:
            raise PrivilegeEscalationError(
                f"Cannot extend expires_at ({child_exp.isoformat()}) past parent expiration "
                f"({parent_exp.isoformat()})."
            )

        return self.mint(
            subject_agent=subject_agent or parent_token.subject_agent,
            allowed_tools=child_tools,
            resource_scopes=child_scopes,
            max_steps=child_max_steps,
            issued_at=current_time,
            expires_at=child_exp,
            parent_token_id=parent_token.token_id,
        )


class TokenVerifier:
    """Fail-closed verifier for cryptographic capability tokens with revocation kill-switch."""

    def __init__(
        self,
        algorithm: SigningAlgorithm = "ed25519",
        public_key: Ed25519PublicKey | None = None,
        hmac_secret: bytes | None = None,
    ) -> None:
        self.algorithm: SigningAlgorithm = algorithm
        self._public_key = public_key
        self._hmac_secret = hmac_secret
        self._step_counts: dict[str, int] = {}
        self._revoked_tokens: set[str] = set()

    def revoke(self, token_id: str) -> None:
        """Immediately revoke a capability token (and any direct child referencing it)."""
        self._revoked_tokens.add(token_id)

    def is_revoked(self, token_id: str, parent_token_id: str | None = None) -> bool:
        """Return True if either the token or its parent token has been revoked."""
        if token_id in self._revoked_tokens:
            return True
        return bool(parent_token_id and parent_token_id in self._revoked_tokens)

    def list_revoked(self) -> list[str]:
        """Return sorted list of revoked token IDs for security audit visibility."""
        return sorted(self._revoked_tokens)

    def get_steps_used(self, token_id: str, fallback: int = 0) -> int:
        """Return monotonically tracked step usage for `token_id`."""
        return max(fallback, self._step_counts.get(token_id, 0))

    def _verify_signature(self, token: CapabilityToken) -> bool:
        if not token.signature:
            return False
        try:
            sig_bytes = _b64url_decode(token.signature)
        except Exception:
            return False

        payload = token.canonical_payload_bytes()
        if self.algorithm == "ed25519":
            if self._public_key is None:
                return False
            try:
                self._public_key.verify(sig_bytes, payload)
                return True
            except InvalidSignature:
                return False

        if self.algorithm == "hmac-sha256":
            if self._hmac_secret is None:
                return False
            expected = hmac.new(self._hmac_secret, payload, hashlib.sha256).digest()
            return hmac.compare_digest(sig_bytes, expected)

        return False

    def verify(
        self,
        token: CapabilityToken | dict[str, Any] | None,
        requested_tool: str,
        requested_resource: str | None = None,
        *,
        now: datetime | None = None,
        consume_step: bool = True,
    ) -> VerificationResult:
        """Verify token authenticity, validity, step budget, tool allowlist, and resource scope.

        Always fails closed and returns a structured `VerificationResult` with `latency_ms`.
        """
        start = time.perf_counter()

        def _result(
            allowed: bool,
            reason: str,
            token_id: str | None = None,
        ) -> VerificationResult:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return VerificationResult(
                allowed=allowed,
                reason=reason,
                latency_ms=round(elapsed_ms, 4),
                token_id=token_id,
                requested_tool=requested_tool,
                requested_resource=requested_resource,
            )

        if token is None:
            return _result(False, "MISSING_TOKEN")

        if isinstance(token, dict):
            try:
                parsed_token = CapabilityToken.model_validate(token)
            except ValidationError:
                return _result(False, "MALFORMED_TOKEN")
        elif isinstance(token, CapabilityToken):
            parsed_token = token
        else:
            return _result(False, "MALFORMED_TOKEN")

        if parsed_token.algorithm != self.algorithm:
            return _result(False, "ALGORITHM_MISMATCH", parsed_token.token_id)

        if not self._verify_signature(parsed_token):
            return _result(False, "INVALID_SIGNATURE", parsed_token.token_id)

        if self.is_revoked(parsed_token.token_id, parsed_token.parent_token_id):
            return _result(False, "TOKEN_REVOKED", parsed_token.token_id)

        current_time = _ensure_utc(now) if now is not None else _utc_now()
        if current_time >= _ensure_utc(parsed_token.expires_at):
            return _result(False, "TOKEN_EXPIRED", parsed_token.token_id)

        tracked_steps = self._step_counts.get(parsed_token.token_id, 0)
        effective_steps = max(parsed_token.steps_used, tracked_steps)
        if effective_steps >= parsed_token.max_steps:
            return _result(False, "STEP_BUDGET_EXCEEDED", parsed_token.token_id)

        if requested_tool not in parsed_token.allowed_tools:
            return _result(False, "TOOL_NOT_ALLOWED", parsed_token.token_id)

        if requested_tool in parsed_token.resource_scopes:
            allowed_patterns = parsed_token.resource_scopes[requested_tool]
            if not requested_resource or not _resource_matches_scopes(
                requested_resource, allowed_patterns
            ):
                return _result(False, "RESOURCE_SCOPE_DENIED", parsed_token.token_id)

        if consume_step:
            next_steps = effective_steps + 1
            self._step_counts[parsed_token.token_id] = next_steps
            parsed_token.steps_used = next_steps

        return _result(True, "ALLOWED", parsed_token.token_id)
