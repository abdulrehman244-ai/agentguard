"""AgentGuard: Capability-based security proxy for multi-agent LLM systems."""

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
    "CapabilityToken",
    "PrivilegeEscalationError",
    "SigningAlgorithm",
    "TokenAuthority",
    "TokenVerifier",
    "VerificationResult",
    "__version__",
]
