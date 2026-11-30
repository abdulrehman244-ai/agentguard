"""AgentGuard: Capability-based security proxy for multi-agent LLM systems."""

from agentguard.quarantine import QuarantineParser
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

__version__ = "0.1.0"

__all__ = [
    "AuditEvent",
    "CapabilityToken",
    "EmailSummary",
    "OrderExtraction",
    "OrderQuery",
    "PrivilegeEscalationError",
    "QuarantineParser",
    "QuarantineResult",
    "SigningAlgorithm",
    "TicketData",
    "TicketExtraction",
    "TokenAuthority",
    "TokenVerifier",
    "VerificationResult",
    "__version__",
]
