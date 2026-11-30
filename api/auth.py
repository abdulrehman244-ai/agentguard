"""Lightweight in-memory session authentication with scrypt password hashing and HMAC Bearer tokens.

Security Invariants:
- Passwords are NEVER stored in plaintext (hashed via `hashlib.scrypt` with random per-user salt).
- Session tokens are HMAC-SHA256 signed with expiration and verified in constant time.
- Pre-seeded with demo admin `admin@agentguard.dev` / `guard-demo-2026` (Security Architect).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

DEMO_ADMIN_EMAIL = "admin@agentguard.dev"
DEMO_ADMIN_PASSWORD = "guard-demo-2026"  # noqa: S105
DEMO_ADMIN_NAME = "Alex Vance"
DEMO_ADMIN_ROLE = "Security Architect"

_SESSION_TTL_SECONDS = 12 * 3600


class UserProfile(BaseModel):
    """Public user profile returned by authentication endpoints (no password hashes)."""

    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    email: str
    role: str


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3, max_length=160)
    password: str = Field(min_length=1, max_length=128)


class SignupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=80)
    email: str = Field(min_length=5, max_length=160)
    password: str = Field(min_length=8, max_length=128)
    role: str = Field(default="Security Engineer", min_length=2, max_length=60)


class AuthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    access_token: str
    token_type: str = "bearer"  # noqa: S105
    user: UserProfile


@dataclass
class _StoredUser:
    id: str
    name: str
    email: str
    role: str
    salt_hex: str
    password_hash_hex: str

    def to_profile(self) -> UserProfile:
        return UserProfile(id=self.id, name=self.name, email=self.email, role=self.role)


def _hash_password(password: str, salt: bytes) -> str:
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return derived.hex()


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


class AuthService:
    """Self-contained in-memory user store and HMAC-SHA256 session token authority."""

    def __init__(self, secret_key: bytes | None = None) -> None:
        env_secret = os.getenv("AGENTGUARD_SESSION_SECRET")
        if secret_key is not None:
            self._secret = secret_key
        elif env_secret:
            self._secret = env_secret.encode("utf-8")
        else:
            self._secret = secrets.token_bytes(32)
        self._users_by_email: dict[str, _StoredUser] = {}
        self._seed_demo_admin()

    def _seed_demo_admin(self) -> None:
        salt = secrets.token_bytes(16)
        self._users_by_email[DEMO_ADMIN_EMAIL.lower()] = _StoredUser(
            id="usr_demo_admin",
            name=DEMO_ADMIN_NAME,
            email=DEMO_ADMIN_EMAIL,
            role=DEMO_ADMIN_ROLE,
            salt_hex=salt.hex(),
            password_hash_hex=_hash_password(DEMO_ADMIN_PASSWORD, salt),
        )

    def create_session_token(
        self,
        user: UserProfile,
        *,
        ttl_seconds: int = _SESSION_TTL_SECONDS,
    ) -> str:
        now = int(time.time())
        payload = {
            "sub": user.id,
            "email": user.email,
            "name": user.name,
            "role": user.role,
            "iat": now,
            "exp": now + ttl_seconds,
        }
        payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload_b64 = _b64url_encode(payload_bytes)
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
        return f"{payload_b64}.{_b64url_encode(sig)}"

    def verify_session_token(self, token: str) -> UserProfile:
        parts = token.split(".")
        if len(parts) != 2:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Malformed session token.",
            )
        payload_b64, sig_b64 = parts
        expected_sig = hmac.new(
            self._secret, payload_b64.encode("ascii"), hashlib.sha256
        ).digest()
        try:
            provided_sig = _b64url_decode(sig_b64)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid session token encoding.",
            ) from exc

        if not hmac.compare_digest(provided_sig, expected_sig):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid session token signature.",
            )

        try:
            payload: dict[str, Any] = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Corrupted session token payload.",
            ) from exc

        if int(payload.get("exp", 0)) <= int(time.time()):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session token expired.",
            )

        email = str(payload.get("email", "")).lower()
        stored = self._users_by_email.get(email)
        if stored is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session user no longer exists.",
            )
        return stored.to_profile()

    def authenticate(self, email: str, password: str) -> AuthResponse:
        normalized = email.strip().lower()
        stored = self._users_by_email.get(normalized)
        if stored is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )
        candidate_hash = _hash_password(password, bytes.fromhex(stored.salt_hex))
        if not hmac.compare_digest(candidate_hash, stored.password_hash_hex):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )
        profile = stored.to_profile()
        return AuthResponse(access_token=self.create_session_token(profile), user=profile)

    def register(self, req: SignupRequest) -> AuthResponse:
        normalized = req.email.strip().lower()
        if "@" not in normalized or "." not in normalized.split("@")[-1]:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Please enter a valid email address.",
            )
        if normalized in self._users_by_email:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this email already exists.",
            )
        salt = secrets.token_bytes(16)
        user = _StoredUser(
            id=f"usr_{uuid.uuid4().hex[:12]}",
            name=req.name.strip(),
            email=normalized,
            role=req.role.strip(),
            salt_hex=salt.hex(),
            password_hash_hex=_hash_password(req.password, salt),
        )
        self._users_by_email[normalized] = user
        profile = user.to_profile()
        return AuthResponse(access_token=self.create_session_token(profile), user=profile)


auth_service = AuthService()
router = APIRouter(prefix="/api/auth", tags=["auth"])


def require_current_user(authorization: str | None = Header(default=None)) -> UserProfile:
    """FastAPI dependency enforcing valid Bearer session authentication."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer authorization header.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = authorization[7:].strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Empty Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return auth_service.verify_session_token(token)


@router.post("/login", response_model=AuthResponse)
def login(req: LoginRequest) -> AuthResponse:
    return auth_service.authenticate(req.email, req.password)


@router.post("/signup", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def signup(req: SignupRequest) -> AuthResponse:
    return auth_service.register(req)


@router.get("/me", response_model=UserProfile)
def me(current_user: UserProfile = Depends(require_current_user)) -> UserProfile:  # noqa: B008
    return current_user
