# Security Architecture & Threat Model (`SECURITY.md`)

**AgentGuard** is engineered around core **Information Security** principles: **CIA Triad** (Confidentiality, Integrity, Availability), **Least Privilege**, **Fail-Closed Design**, **Defense-in-Depth**, and **Minimal Trusted Computing Base (TCB)**.

---

## 1. Security Invariants (Enforced by Automated Tests)

1. **Minimal TCB Boundary:** `agentguard/` has **zero** imports from `api/` or `dashboard/` (statically verified via AST parsing in `tests/test_smoke.py`).
2. **Fail-Closed Capability Verification:** Missing, malformed, tampered, expired, revoked, over-budget, or out-of-scope capability tokens ALWAYS return `allowed=False` with a machine-readable reason (`agentguard/tokens.py`).
3. **Strict Monotonic Attenuation:** Sub-agents may only narrow `allowed_tools`, `resource_scopes`, `max_steps`, and `expires_at` relative to their parent token. Widening raises `PrivilegeEscalationError`.
4. **Zero-Tool Quarantine Isolation:** `QuarantineParser` holds zero tool definitions, executors, or tokens and validates all extracted data through strict Pydantic schemas (`extra="forbid"`).
5. **DLP Confidentiality Guard:** Outbound tool arguments are scanned for secrets and PII (API keys, PEM private keys, JWTs, SSNs, Luhn-validated credit cards) before execution (`agentguard/dlp.py`), masking findings so raw secrets never enter logs.
6. **Tamper-Evident Audit Hash Chain:** Every `AuditEvent` is SHA-256 hash-chained (`prev_hash` → `event_hash`) so any post-hoc log tampering breaks verification (`agentguard/audit.py`).
7. **Hardened API Authentication:** Signup-only accounts hashed with `hashlib.scrypt` + CSPRNG salt, constant-time `hmac.compare_digest` verification, brute-force `HTTP 429` lockout (5 failed logins / 60s), server-side `jti` session revocation on logout, and defensive HTTP security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).

---

## 2. STRIDE Threat Model Matrix

| STRIDE Category | Concrete Attack Vector | AgentGuard Countermeasure | Implementation & Proof |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Forged tool authorization or fake session Bearer token | Asymmetric **Ed25519** (default) / **HMAC-SHA256** capability signatures; HMAC-signed session tokens with unique `jti` | `agentguard/tokens.py`, `api/auth.py`, `tests/test_tokens.py` |
| **Tampering** | Mutating `allowed_tools` (`+admin_shell`) in a signed token or editing historical audit logs | Canonical JSON signing rejects any payload edit (`INVALID_SIGNATURE`); **SHA-256 hash-chained ledger** catches mutated audit records | `TokenVerifier.verify()`, `AuditLogger.verify_chain()`, `tests/test_security_controls.py` |
| **Repudiation** | Compromised agent or insider denying which tool call ran under which parent token | Append-only JSONL + SHA-256 hash-chained `AuditEvent` recording `trace_id`, `token_id`, `parent_token_id`, UTC timestamp, and verdict | `agentguard/audit.py`, `GET /api/audit/verify` |
| **Information Disclosure** | Indirect prompt injection exfiltrating customer DB or outbound emails leaking API keys / SSNs / credit cards | **Zero-Tool QuarantineParser** strips exfil instructions; **Resource Scopes** block external emails; **DLPScanner** blocks secrets/PII (`DLP_SECRET_BLOCKED`) | `agentguard/quarantine.py`, `agentguard/dlp.py`, `tests/test_security_controls.py` |
| **Denial of Service** | Infinite agent tool loops, token replay storms, or brute-force password guessing | Monotonic replay-resistant `max_steps` budget in `TokenVerifier`; 5-attempt / 60s **HTTP 429 login lockout** | `TokenVerifier._step_counts`, `AuthService._prune_and_check_lockout()` |
| **Elevation of Privilege** | Sub-agent widening parent scopes, extending TTL, or reusing a compromised parent token | **Monotonic Attenuation** raises `PrivilegeEscalationError`; **Cascading Kill-Switch** (`TokenVerifier.revoke`) invalidates root + all child tokens | `TokenAuthority.attenuate()`, `TokenVerifier.revoke()`, `POST /api/tokens/revoke` |

---

## 3. OWASP Top 10 for LLM Applications Coverage

| OWASP LLM Risk | How AgentGuard Mitigates It |
| :--- | :--- |
| **LLM01: Prompt Injection** | Structural data/control separation via Dual-LLM Zero-Tool `QuarantineParser` + strict Pydantic `extra="forbid"` schemas. |
| **LLM02: Sensitive Information Disclosure** | Pre-execution `DLPScanner` blocks API keys, private keys, JWTs, SSNs, and Luhn-valid credit cards; resource scopes prevent cross-customer queries. |
| **LLM06: Excessive Agency** | Capability-based least privilege: every tool call requires a signed, short-lived, step-budgeted, resource-scoped capability token. |
| **LLM08: Excessive / Unchecked Delegation** | Monotonic attenuation guarantees delegated sub-agents strictly lose privilege down the delegation tree, with cascading root revocation. |

---

## 4. CIA Triad Alignment

- **Confidentiality:** Resource-scoped customer isolation (`query_orders: ["cust_1001"]`), outbound email allowlists, `DLPScanner` secret blocking, `scrypt` password hashing, and `Cache-Control: no-store`.
- **Integrity:** Ed25519 digital signatures on capability tokens, `extra="forbid"` schema validation, and SHA-256 hash-chained tamper-evident audit logs.
- **Availability:** Deterministic offline execution (zero external LLM dependency in default mode), replay-resistant step budgets preventing runaway tool loops, and brute-force rate limiting.
