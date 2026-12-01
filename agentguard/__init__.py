"""AgentGuard: Capability-based security proxy for multi-agent LLM systems."""

from agentguard.audit import GENESIS_HASH, AuditLogger, compute_event_hash
from agentguard.dlp import DLPFinding, DLPScanner, DLPScanResult
from agentguard.proxy import AgentGuardProxy, ExecutionResult
from agentguard.quarantine import QuarantineParser
from agentguard.scenarios import (
    BUILTIN_SCENARIOS,
    ScenarioPreset,
    get_builtin_scenarios,
    mint_scenario_token,
    run_scenario,
)
from agentguard.schemas import (
    AuditEvent,
    EmailSummary,
    OrderExtraction,
    OrderQuery,
    QuarantineResult,
    TicketData,
    TicketExtraction,
)
from agentguard.tokens import (
    CapabilityToken,
    PrivilegeEscalationError,
    SigningAlgorithm,
    TokenAuthority,
    TokenVerifier,
    VerificationResult,
)
from agentguard.tools import MockToolSandbox, ToolNotFoundError, ToolRegistry

__version__ = "0.1.0"

__all__ = [
    "BUILTIN_SCENARIOS",
    "GENESIS_HASH",
    "AgentGuardProxy",
    "AuditEvent",
    "AuditLogger",
    "CapabilityToken",
    "DLPFinding",
    "DLPScanResult",
    "DLPScanner",
    "EmailSummary",
    "ExecutionResult",
    "MockToolSandbox",
    "OrderExtraction",
    "OrderQuery",
    "PrivilegeEscalationError",
    "QuarantineParser",
    "QuarantineResult",
    "ScenarioPreset",
    "SigningAlgorithm",
    "TicketData",
    "TicketExtraction",
    "TokenAuthority",
    "TokenVerifier",
    "ToolNotFoundError",
    "ToolRegistry",
    "VerificationResult",
    "__version__",
    "compute_event_hash",
    "get_builtin_scenarios",
    "mint_scenario_token",
    "run_scenario",
]
