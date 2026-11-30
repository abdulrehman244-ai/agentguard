# AGENTS.md — AgentGuard Workspace Rules for Google Antigravity

Place this file at the root of your `agentguard/` project folder. Google Antigravity automatically reads `AGENTS.md` on startup to enforce directory boundaries, security invariants, test gates, and GitHub commit conventions across all agents and subagents.

## 1. Architecture & Directory Boundaries
- **`agentguard/` (Core Security SDK — 80% priority):** Pure Python 3.11+ library. Must have ZERO imports from `api/` or `dashboard/`. All cryptographic verification, quarantine parsing, schemas, mock tools, and audit logging live here.
- **`api/` (Thin HTTP Bridge & Lightweight Auth):** FastAPI wrapper (`main.py`) plus lightweight in-memory session auth (`auth.py` with seeded demo admin `admin@agentguard.dev` / `guard-demo-2026` and HMAC-signed Bearer tokens). No core security proxy logic inside route handlers — delegate proxy execution to `agentguard.proxy.AgentGuardProxy`.
- **`dashboard/` (Web UI — 20% priority):** Vite + React + TypeScript + Tailwind. Includes `AuthScreen` (Login / Create Account + One-Click Demo Login) gating 4 focused views (`Attack Playground`, `Token Studio`, `Audit & Latency`, `Test Suite`) plus 1 slide-over `TraceDrawer`. Never add billing, external OAuth, or unrelated SaaS pages.
- **`tests/` (Automated Verification):** Every new module, auth route, or security rule requires corresponding `pytest` coverage before committing.

## 2. Non-Negotiable Security Invariants
1. **Fail-Closed Verification:** Any missing, expired, malformed, tampered, or over-budget capability token MUST return `allowed=False` with an explicit machine-readable reason.
2. **Strict Attenuation Only:** `TokenAuthority.attenuate()` may ONLY narrow `allowed_tools`, `resource_scopes`, `max_steps`, or `expires_at` relative to `parent_token`. Attempting to widen any scope must raise `PrivilegeEscalationError`.
3. **Zero-Tool Quarantine:** `QuarantineParser` must NEVER receive tool definitions, tool executors, or capability tokens. It only maps untrusted text into strict Pydantic models (`extra="forbid"`).
4. **No Real External Side Effects:** Mock tools (`send_email`, `query_orders`, `read_ticket`) must never make real network calls or send real emails.
5. **Safe Demo Auth:** Hash passwords with `hashlib.scrypt` or `pbkdf2_hmac` (never store plaintext passwords) and require a valid Bearer session token on protected `/api/*` simulation routes.

## 3. Verification & Quality Commands
Run these commands in the terminal and confirm zero errors before every commit or milestone handoff:
```bash
pytest -v
ruff check agentguard api tests
```
When `dashboard/` files are modified, also run:
```bash
cd dashboard && npm run build
```

## 4. Git & GitHub Workflow Rules
- Commit after every verified milestone using Conventional Commits:
  - `chore(init): ...`
  - `feat(tokens): ...`
  - `feat(quarantine): ...`
  - `feat(proxy): ...`
  - `feat(auth): ...`
  - `feat(api): ...`
  - `feat(dashboard): ...`
  - `test(security): ...`
- Never commit `.env`, `.venv/`, `node_modules/`, `__pycache__/`, or private signing keys.
- Push to `origin` after each milestone passes all verification commands.

## 5. Mentor & Walkthrough Behavior
After completing each milestone and pushing to GitHub, pause and provide a concise **Mentor Checkpoint** (What we built, Why it stops indirect prompt injection, 30-second presentation talking point, and 1–2 files to inspect).
