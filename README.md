# AgentGuard

**AgentGuard** is an open-source, capability-based security proxy for multi-agent LLM systems. It sits between untrusted external data, LLM worker agents, and privileged tool executors to stop **indirect prompt injection**, **confused deputy attacks**, and **privilege escalation**.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-emerald.svg)](LICENSE)
[![Security: STRIDE & OWASP LLM](https://img.shields.io/badge/security-STRIDE%20%2B%20OWASP%20LLM-10B981.svg)](SECURITY.md)
[![Tests: 38 Passed](https://img.shields.io/badge/tests-38%20passed-brightgreen.svg)](#verification--quality-gates)

---

## Why AgentGuard?

Prompt-level guardrails alone fail when attackers hide instructions inside untrusted content (like support tickets, emails, or web pages). AgentGuard enforces **structural, cryptographic defense-in-depth** aligned with **STRIDE**, **CIA Triad**, and **OWASP LLM Top 10** (see full threat model in [`SECURITY.md`](SECURITY.md)):

```text
Untrusted Data (Support Tickets / Emails)
        │
        ▼
┌───────────────────────────────────────┐
│  1. Dual-LLM Quarantine Parser        │  Zero-tool isolation; strips injected imperatives
│     (agentguard/quarantine.py)        │  into strict Pydantic schemas (extra="forbid")
└──────────────────┬────────────────────┘
                   ▼
┌───────────────────────────────────────┐
│  2. Capability Token Gate             │  Ed25519 / HMAC-SHA256 tokens, monotonic attenuation,
│     (agentguard/tokens.py)            │  step budgets & cascading kill-switch revocation
└──────────────────┬────────────────────┘
                   ▼
┌───────────────────────────────────────┐
│  3. DLP Secret Guard & Safe Executor  │  Blocks leaked API keys/PEM/JWT/SSN/CC before side effects;
│     (agentguard/dlp.py, audit.py)     │  appends SHA-256 hash-chained tamper-evident audit logs
└───────────────────────────────────────┘
```

### Architecture & 80/20 Effort Split

```text
agentguard/
├── agents.md               # Antigravity workspace rules & non-negotiable security invariants
├── pyproject.toml          # Python 3.11+ package, pytest & ruff security lint config
├── agentguard/             # 80% — Core Python Security SDK (zero UI/API imports)
│   ├── tokens.py           # Ed25519 + HMAC-SHA256 capability tokens & monotonic attenuation
│   ├── schemas.py          # Strict Pydantic models (extra="forbid") & AuditEvent
│   ├── quarantine.py       # Zero-tool Dual-LLM QuarantineParser (heuristic + opt-in live LLM)
│   ├── tools.py            # Offline MockToolSandbox & pluggable ToolRegistry
│   ├── audit.py            # Append-only JSONL lineage & p95 latency telemetry
│   ├── proxy.py            # AgentGuardProxy 3-stage orchestrator
│   └── scenarios.py        # 4 built-in clean & adversarial attack presets
├── api/                    # Thin FastAPI proxy bridge & lightweight HMAC session auth
│   ├── auth.py             # scrypt password hashing + HMAC-SHA256 Bearer tokens
│   └── main.py             # /api/auth/*, /api/presets, /api/simulate, /api/tokens/*, /api/audit
├── dashboard/              # 20% — React + TypeScript + Vite + Tailwind Obsidian console
│   ├── public/assets/      # logo.png & architecture-hero.png
│   └── src/                # AuthScreen + 4 Views + TraceDrawer
└── tests/                  # 32 automated security, quarantine, proxy & API tests
```

---

## Quickstart (Core Python SDK)

AgentGuard runs **100% offline and deterministically by default** — zero external API keys or database setup required.

```bash
# 1. Clone the repository
git clone https://github.com/abdulrehman244-ai/agentguard.git
cd agentguard

# 2. Create and activate a virtual environment
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

# 3. Install AgentGuard with dev dependencies
pip install -e ".[dev]"

# 4. Run automated tests and lint checks
pytest -v
ruff check agentguard api tests
```

### Python SDK Usage Example

```python
from agentguard import AgentGuardProxy, run_scenario

proxy = AgentGuardProxy()  # Ed25519 default, 100% offline deterministic quarantine
result = run_scenario(proxy, "indirect_prompt_injection_exfil")

print(result.verdict)                         # "BLOCKED"
print(result.reason)                          # "RESOURCE_SCOPE_DENIED"
print(result.quarantine.stripped_segments)    # Stripped prompt-injection lines
print(result.latency_breakdown)               # Per-stage latency in ms
```

---

## Launch the Full Demo (API + Obsidian Dashboard)

Open two terminals from the repository root:

**Terminal 1 — FastAPI Security Proxy Bridge (`http://localhost:8000`):**
```bash
uvicorn api.main:app --port 8000
```

**Terminal 2 — Obsidian Web Console (`http://localhost:5173`):**
```bash
cd dashboard
npm install
npm run dev
```

*(Note: If port `8000` is occupied on your machine, start uvicorn on `8001` and launch Vite with `VITE_API_BASE=http://localhost:8001 npm run dev`.)*

### Account Access & Theme Mode

- **Create Account Required:** There is no pre-seeded demo account. Open **http://localhost:5173**, create an operator account (passwords are hashed locally with `hashlib.scrypt` and sessions use signed HMAC-SHA256 Bearer tokens), and sign in with your newly created credentials.
- **Light & Dark Mode:** Use the Sun / Moon toggle in the top-right of the login screen or console navbar to switch between Light and Obsidian Dark themes (`localStorage`-persisted).

---

## Verification & Quality Gates

All checks pass with zero errors:

```bash
pytest -v
ruff check agentguard api tests
cd dashboard && npm run build
```

## Milestone Roadmap & Test Status

| Milestone | Scope | Status |
| :--- | :--- | :--- |
| **Milestone 0** | Workspace Bootstrap, `pyproject.toml`, Boundary Smoke Tests & GitHub Sync | **Complete** (`2/2` tests) |
| **Milestone 1** | Cryptographic Capability Tokens (Ed25519 + HMAC-SHA256, Monotonic Attenuation) | **Complete** (`13/13` tests) |
| **Milestone 2** | Dual-LLM Quarantine Pattern & Strict Pydantic Schemas (`extra="forbid"`) | **Complete** (`6/6` tests) |
| **Milestone 3** | Mock Tool Executor, `AgentGuardProxy`, Audit Lineage & 4 Attack Scenarios | **Complete** (`6/6` tests) |
| **Milestone 4** | FastAPI Proxy Bridge & Lightweight HMAC Session Auth (`/api/auth/*`, `/api/simulate`) | **Complete** (`5/5` tests) |
| **Milestone 5** | Obsidian Dark Web Dashboard (`AuthScreen` + 4 Security Views + `TraceDrawer`) | **Complete** (`tsc` + `vite build` clean) |

## License

Released under the [MIT License](LICENSE).
