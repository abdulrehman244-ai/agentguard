# AgentGuard

**AgentGuard** is an open-source, capability-based security proxy for multi-agent LLM systems. It sits between untrusted external data, LLM worker agents, and privileged tool executors to stop **indirect prompt injection**, **confused deputy attacks**, and **privilege escalation**.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-emerald.svg)](LICENSE)
[![Tests: Milestone 4](https://img.shields.io/badge/tests-32%20passed-brightgreen.svg)](#verification--quality-gates)

---

## Why AgentGuard?

Prompt-level guardrails alone fail when attackers hide instructions inside untrusted content (like support tickets, emails, or web pages). AgentGuard enforces **structural, cryptographic defense-in-depth**:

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
│  3. Safe Tool Executor & Audit Log    │  Mock tools + append-only JSONL token lineage
│     (agentguard/proxy.py, audit.py)   │  and per-stage latency telemetry (ms)
└───────────────────────────────────────┘
```

### Architecture & 80/20 Effort Split

```text
agentguard/
├── AGENTS.md / agents.md   # Workspace boundaries & non-negotiable security invariants
├── pyproject.toml          # Python 3.11+ package & lint/test configuration
├── agentguard/             # 80% — Core Python Security SDK (zero UI/API imports)
├── api/                    # Thin FastAPI proxy bridge & lightweight HMAC session auth
├── dashboard/              # 20% — React + TypeScript + Vite + Tailwind observability console
└── tests/                  # Automated security, quarantine, proxy & API pytest suite
```

## Quickstart

AgentGuard runs **100% offline and deterministically by default** — no external API keys or database setup required.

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

## Verification & Quality Gates

Every milestone must pass all checks with zero errors before pushing:

```bash
pytest -v
ruff check agentguard api tests
```

## Demo Login Credentials (Available from Milestone 4)

The lightweight FastAPI console ships with a pre-seeded in-memory demo account (hashed with `hashlib.scrypt`, signed HMAC-SHA256 Bearer sessions):

- **Email:** `admin@agentguard.dev`
- **Password:** `guard-demo-2026`
- **Role:** `Security Architect`

## Build Roadmap & Test Status

| Milestone | Scope | Status |
| :--- | :--- | :--- |
| **Milestone 0** | Workspace Bootstrap, `pyproject.toml`, Boundary Smoke Tests & GitHub Sync | **Complete** (`2/2` tests) |
| **Milestone 1** | Cryptographic Capability Tokens (Ed25519 + HMAC-SHA256, Monotonic Attenuation) | **Complete** (`13/13` tests) |
| **Milestone 2** | Dual-LLM Quarantine Pattern & Strict Pydantic Schemas (`extra="forbid"`) | **Complete** (`6/6` tests) |
| **Milestone 3** | Mock Tool Executor, `AgentGuardProxy`, Audit Lineage & 4 Attack Scenarios | **Complete** (`6/6` tests) |
| **Milestone 4** | FastAPI Proxy Bridge & Lightweight HMAC Session Auth (`/api/auth/*`, `/api/simulate`) | **Complete** (`5/5` tests) |
| **Milestone 5** | Obsidian Dark Web Dashboard (`AuthScreen` + 4 Security Views + `TraceDrawer`) | Planned |

## License

Released under the [MIT License](LICENSE).
