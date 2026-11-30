# AgentGuard

**AgentGuard** is an open-source, capability-based security proxy for multi-agent LLM systems. It sits between untrusted external data, LLM worker agents, and privileged tool executors to stop **indirect prompt injection**, **confused deputy attacks**, and **privilege escalation**.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-emerald.svg)](LICENSE)
[![Tests: 32 passed](https://img.shields.io/badge/tests-32%20passed-brightgreen.svg)](#verification--quality-gates)
[![Dashboard: Vite + React](https://img.shields.io/badge/dashboard-React%20%2B%20Tailwind-06B6D4.svg)](#quickstart-run-full-stack-locally)

---

## Architecture Overview

Prompt-level guardrails alone fail when attackers hide instructions inside untrusted content (like customer support tickets or emails). AgentGuard enforces **structural, cryptographic defense-in-depth**:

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
│  2. Capability Token Gate             │  Ed25519 / HMAC-SHA256 signed capability tokens;
│     (agentguard/tokens.py)            │  fail-closed verification + monotonic attenuation
└──────────────────┬────────────────────┘
                   ▼
┌───────────────────────────────────────┐
│  3. Safe Tool Executor & Audit Log    │  Offline mock tools + append-only JSONL lineage
│     (agentguard/proxy.py, audit.py)   │  and per-stage latency telemetry (ms)
└───────────────────────────────────────┘
```

### 80 / 20 Repository Layout

```text
agentguard/
├── agents.md               # Workspace boundaries & non-negotiable security invariants
├── pyproject.toml          # Python 3.11+ package, pytest & ruff configuration
├── agentguard/             # 80% — Core Python Security SDK (zero UI/API imports)
│   ├── tokens.py           # Ed25519 + HMAC-SHA256 tokens, monotonic attenuation, fail-closed verifier
│   ├── schemas.py          # Strict Pydantic schemas (TicketExtraction, OrderExtraction, AuditEvent)
│   ├── quarantine.py       # Zero-tool QuarantineParser (deterministic offline + opt-in live LLM)
│   ├── tools.py            # Offline MockToolSandbox & ToolRegistry (read_ticket, query_orders, send_email)
│   ├── audit.py            # In-memory + JSONL append-only audit lineage & p95 overhead metrics
│   ├── proxy.py            # AgentGuardProxy 3-stage orchestrator
│   └── scenarios.py        # 4 built-in clean & adversarial presets
├── api/                    # Thin FastAPI bridge & lightweight HMAC session auth
│   ├── auth.py             # scrypt-hashed in-memory user store + HMAC-SHA256 Bearer sessions
│   └── main.py             # /api/auth/*, /api/simulate, /api/tokens/*, /api/audit, /api/metrics, /api/tests/run
├── dashboard/              # 20% — Obsidian Dark React + TypeScript + Vite + Tailwind UI
│   ├── public/assets/      # AgentGuard logo & 3-stage architecture hero banner
│   └── src/components/     # AuthScreen, PlaygroundView, TokenStudioView, AuditLatencyView, TestSuiteView, TraceDrawer
└── tests/                  # Automated security, quarantine, proxy & FastAPI integration suite
```

---

## Quickstart: Run Full Stack Locally

AgentGuard runs **100% deterministically offline by default** — zero external API keys, zero database setup, and zero real outbound emails.

### 1. Install Backend & Core Python SDK
```bash
git clone https://github.com/abdulrehman244-ai/agentguard.git
cd agentguard

python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -e ".[dev]"
```

### 2. Start the FastAPI Security Proxy Bridge (`:8000`)
```bash
uvicorn api.main:app --reload --port 8000
```

### 3. Start the Obsidian Web Dashboard (`:5173`)
In a second terminal:
```bash
cd dashboard
npm install
npm run dev
```

Open **http://localhost:5173** and click **One-Click Demo Login (Admin)** (or sign in with the credentials below).

---

## Demo Login Credentials

The FastAPI auth layer (`api/auth.py`) ships with a pre-seeded in-memory admin account hashed with `hashlib.scrypt` and protected by HMAC-SHA256 Bearer session tokens:

- **Email:** `admin@agentguard.dev`
- **Password:** `guard-demo-2026`
- **Role:** `Security Architect`

You can also create new local operator accounts directly from the **Create Account** tab on the login screen.

---

## Using the Standalone Python SDK

`agentguard/` has **zero imports** from `api/` or `dashboard/` and can be embedded directly into any Python agent framework:

```python
from agentguard import AgentGuardProxy, run_scenario

proxy = AgentGuardProxy(algorithm="ed25519")
result = run_scenario(proxy, "indirect_prompt_injection_exfil")

print(result.verdict)                            # "BLOCKED"
print(result.reason)                             # "RESOURCE_SCOPE_DENIED"
print(result.quarantine.stripped_segments)       # Stripped prompt injection lines
print(result.latency_breakdown)                  # Sub-ms quarantine & Ed25519 verify timings
```

---

## Verification & Quality Gates

```bash
# Python test suite (32 automated security, quarantine, proxy & API tests)
pytest -v

# Linting + Bandit security checks
ruff check agentguard api tests

# Frontend TypeScript & production Vite bundle check
cd dashboard && npm run build
```

---

## Build Roadmap & Test Status

| Milestone | Scope | Status |
| :--- | :--- | :--- |
| **Milestone 0** | Workspace Bootstrap, `pyproject.toml`, Boundary Smoke Tests & GitHub Sync | **Complete** (`2/2` tests) |
| **Milestone 1** | Cryptographic Capability Tokens (Ed25519 + HMAC-SHA256, Monotonic Attenuation) | **Complete** (`13/13` tests) |
| **Milestone 2** | Dual-LLM Quarantine Pattern & Strict Pydantic Schemas (`extra="forbid"`) | **Complete** (`6/6` tests) |
| **Milestone 3** | Mock Tool Executor, `AgentGuardProxy`, Audit Lineage & 4 Attack Scenarios | **Complete** (`6/6` tests) |
| **Milestone 4** | FastAPI Proxy Bridge & Lightweight HMAC Session Auth (`/api/auth/*`, `/api/simulate`) | **Complete** (`5/5` tests) |
| **Milestone 5** | Obsidian Dark Web Dashboard (`AuthScreen` + 4 Security Views + `TraceDrawer`) | **Complete** (`tsc` + `vite build` verified) |

## License

Released under the [MIT License](LICENSE).
