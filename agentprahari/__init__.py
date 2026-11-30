"""
AgentPrahari: The Robust, Drop-in Security & Safety Guardrail Layer for AI Agents and LLMs.
"""

from agentprahari.core.config import PrahariConfig
from agentprahari.core.engine import AgentPrahari, PrahariBuilder
from agentprahari.core.exceptions import (
    BudgetExceededError,
    DangerousToolCallError,
    GuardrailError,
    PrahariBlockedError,
    RateLimitExceededError,
)
from agentprahari.core.result import (
    ActionDecision,
    GuardCategory,
    GuardResult,
    SanitizationDiff,
    Severity,
    TextModification,
    Violation,
)
from agentprahari.execution import (
    NETWORK_ACCESS,
    PROCESS_EXECUTE,
    WORKSPACE_DELETE,
    WORKSPACE_READ,
    WORKSPACE_WRITE,
    ApprovalGrant,
    ApprovalIssuer,
    ApprovalVerifier,
    Capability,
    PrahariRuntime,
)
from agentprahari.integrations import PrahariCallbackHandler, PrahariCrewAITool
from agentprahari.middleware import PrahariMiddleware
from agentprahari.sandbox import DockerSandbox, SandboxInputError, SandboxResult, SandboxUnavailableError

# Backwards compatibility aliases
AgentShield = AgentPrahari
ShieldConfig = PrahariConfig
ShieldBlockedError = PrahariBlockedError

__all__ = [
    "NETWORK_ACCESS",
    "PROCESS_EXECUTE",
    "WORKSPACE_DELETE",
    "WORKSPACE_READ",
    "WORKSPACE_WRITE",
    "ActionDecision",
    "AgentPrahari",
    "AgentShield",
    "ApprovalGrant",
    "ApprovalIssuer",
    "ApprovalVerifier",
    "BudgetExceededError",
    "Capability",
    "DangerousToolCallError",
    "DockerSandbox",
    "GuardCategory",
    "GuardResult",
    "GuardrailError",
    "PrahariBlockedError",
    "PrahariBuilder",
    "PrahariCallbackHandler",
    "PrahariConfig",
    "PrahariCrewAITool",
    "PrahariMiddleware",
    "PrahariRuntime",
    "RateLimitExceededError",
    "SandboxInputError",
    "SandboxResult",
    "SandboxUnavailableError",
    "SanitizationDiff",
    "Severity",
    "ShieldBlockedError",
    "ShieldConfig",
    "TextModification",
    "Violation",
]
