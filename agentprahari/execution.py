"""Managed tool execution with task-scoped capabilities and signed approvals.

This module ensures calls made through :class:`PrahariRuntime` cannot invoke
unregistered tools or exceed the capabilities declared by their registration.
Registered handlers are trusted application code. Python cannot constrain a
handler that uses ambient OS privileges; untrusted code and shell commands must
run behind an operating-system or container isolation backend.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import inspect
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, NoReturn, Optional

from agentprahari.core.exceptions import DangerousToolCallError
from agentprahari.core.result import ActionDecision, GuardCategory, GuardResult, Severity, Violation


@dataclass(frozen=True)
class Capability:
    """A named permission required by a tool and granted by runtime policy."""

    name: str

    def __post_init__(self) -> None:
        if not self.name or self.name.strip() != self.name:
            raise ValueError("Capability names must be non-empty and have no surrounding whitespace")


WORKSPACE_READ = Capability("workspace.read")
WORKSPACE_WRITE = Capability("workspace.write")
WORKSPACE_DELETE = Capability("workspace.delete")
PROCESS_EXECUTE = Capability("process.execute")
NETWORK_ACCESS = Capability("network.access")


@dataclass(frozen=True)
class ApprovalGrant:
    """Opaque signed approval. Do not construct one from model supplied fields."""

    token: str


class ApprovalIssuer:
    """Trusted application-side authority for creating one-time approvals."""

    def __init__(self, secret: Optional[bytes] = None) -> None:
        self._secret = secret or secrets.token_bytes(32)
        if len(self._secret) < 32:
            raise ValueError("Approval signing secret must be at least 32 bytes")

    def verifier(self, replay_store: Optional[Callable[[str, int], bool]] = None) -> "ApprovalVerifier":
        """Create a verifier for the runtime; keep the issuer in the trusted UI layer."""
        return ApprovalVerifier(self._secret, replay_store=replay_store)

    def issue(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        subject: str,
        ttl_seconds: int = 120,
    ) -> ApprovalGrant:
        if not tool_name or not subject:
            raise ValueError("tool_name and subject are required")
        if ttl_seconds < 1 or ttl_seconds > 900:
            raise ValueError("Approval lifetime must be between 1 and 900 seconds")
        payload = {
            "tool": tool_name,
            "args": _arguments_digest(arguments),
            "subject": subject,
            "exp": int(time.time()) + ttl_seconds,
            "nonce": secrets.token_urlsafe(18),
        }
        encoded = _b64encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        signature = _b64encode(hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).digest())
        return ApprovalGrant(f"{encoded}.{signature}")


class ApprovalVerifier:
    """Verifies approvals against the exact call and consumes each grant once."""

    def __init__(self, secret: bytes, replay_store: Optional[Callable[[str, int], bool]] = None) -> None:
        self._secret = secret
        self._used_nonces: Dict[str, int] = {}
        self._lock = threading.Lock()
        self._replay_store = replay_store

    def consume(self, grant: ApprovalGrant, tool_name: str, arguments: Dict[str, Any], subject: str) -> bool:
        if not isinstance(grant, ApprovalGrant) or len(grant.token) > 8192:
            return False
        try:
            encoded, signature = grant.token.split(".", 1)
            expected = _b64encode(hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).digest())
            if not hmac.compare_digest(signature, expected):
                return False
            payload = json.loads(_b64decode(encoded).decode("utf-8"))
        except (AttributeError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return False

        if (payload.get("tool") != tool_name or payload.get("args") != _arguments_digest(arguments)
                or payload.get("subject") != subject or not isinstance(payload.get("exp"), int)
                or payload["exp"] < int(time.time())):
            return False
        nonce = payload.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            return False
        if self._replay_store is not None:
            try:
                return bool(self._replay_store(nonce, payload["exp"]))
            except Exception:
                return False
        with self._lock:
            now = int(time.time())
            expired = [used_nonce for used_nonce, expiry in self._used_nonces.items() if expiry < now]
            for used_nonce in expired:
                self._used_nonces.pop(used_nonce, None)
            if nonce in self._used_nonces:
                return False
            self._used_nonces[nonce] = payload["exp"]
        return True


@dataclass(frozen=True)
class ManagedTool:
    name: str
    handler: Callable[..., Any] = field(compare=False, repr=False)
    capabilities: FrozenSet[Capability] = frozenset()
    requires_approval: bool = False


class PrahariRuntime:
    """The only dispatcher an agent should receive for managed tools.

    The runtime fails closed for unknown tools, missing capabilities, invalid
    approvals, malformed arguments, and guard failures. Tool handlers are
    trusted code and should use narrowly scoped service credentials. For
    arbitrary code, supply tools backed by an isolated worker/container.
    """

    def __init__(
        self,
        shield: Any,
        *,
        allowed_capabilities: FrozenSet[Capability] = frozenset(),
        approval_verifier: Optional[ApprovalVerifier] = None,
    ) -> None:
        self._shield = shield
        self._allowed_capabilities = frozenset(allowed_capabilities)
        self._approval_verifier = approval_verifier
        self._tools: Dict[str, ManagedTool] = {}
        self._lock = threading.RLock()
        self._sealed = False

    @property
    def tool_names(self) -> tuple[str, ...]:
        """Names the agent may request; handlers themselves are never exposed."""
        with self._lock:
            return tuple(sorted(self._tools))

    def register(
        self,
        name: str,
        handler: Callable[..., Any],
        *,
        capabilities: FrozenSet[Capability],
        requires_approval: bool = False,
    ) -> "PrahariRuntime":
        if not isinstance(name, str) or not name or name.strip() != name:
            raise ValueError("Tool name must be non-empty and have no surrounding whitespace")
        if not callable(handler):
            raise TypeError("Tool handler must be callable")
        if not isinstance(capabilities, (set, frozenset, tuple, list)) or any(
            not isinstance(capability, Capability) for capability in capabilities
        ):
            raise TypeError("capabilities must contain Capability values")
        with self._lock:
            if self._sealed:
                raise RuntimeError("Runtime is sealed; create a new runtime to change its tool policy")
            if name in self._tools:
                raise ValueError(f"Tool '{name}' is already registered")
            self._tools[name] = ManagedTool(name, handler, frozenset(capabilities), requires_approval)
        return self

    def seal(self) -> "PrahariRuntime":
        """Freeze tool registrations before exposing the dispatcher to an agent."""
        with self._lock:
            if not self._tools:
                raise RuntimeError("Cannot seal a runtime with no registered tools")
            self._sealed = True
        return self

    def execute(
        self,
        name: str,
        arguments: Dict[str, Any],
        *,
        subject: str = "default",
        approval: Optional[ApprovalGrant] = None,
    ) -> Any:
        # `subject` must come from trusted session/authentication context, never
        # from model-generated tool arguments.
        tool = self._authorize(name, arguments, subject, approval)
        return tool.handler(**arguments)

    async def execute_async(
        self,
        name: str,
        arguments: Dict[str, Any],
        *,
        subject: str = "default",
        approval: Optional[ApprovalGrant] = None,
    ) -> Any:
        tool = self._authorize(name, arguments, subject, approval)
        if inspect.iscoroutinefunction(tool.handler):
            return await tool.handler(**arguments)
        result = await asyncio.to_thread(tool.handler, **arguments)
        if inspect.isawaitable(result):
            return await result
        return result

    def _authorize(
        self,
        name: str,
        arguments: Dict[str, Any],
        subject: str,
        approval: Optional[ApprovalGrant],
    ) -> ManagedTool:
        if not isinstance(arguments, dict):
            self._deny(name, "Managed tool arguments must be a dictionary", "RUNTIME_MALFORMED_ARGUMENTS")
        # Internal control keys are never accepted from the model/tool arguments.
        if any(not isinstance(key, str) or key.startswith("_") for key in arguments):
            self._deny(name, "Managed tool arguments cannot contain non-string keys or reserved control fields",
                       "RUNTIME_RESERVED_ARGUMENT")
        with self._lock:
            sealed = self._sealed
            tool = self._tools.get(name)
        if not sealed:
            self._deny(name, "Managed runtime must be sealed before it can execute tools",
                       "RUNTIME_NOT_SEALED")
        if tool is None:
            self._deny(name, f"Unregistered tool '{name}' denied by managed runtime", "RUNTIME_UNKNOWN_TOOL")
        missing = tool.capabilities - self._allowed_capabilities
        if missing:
            names = ", ".join(sorted(capability.name for capability in missing))
            self._deny(name, f"Tool '{name}' requires capabilities not granted by policy: {names}",
                       "RUNTIME_CAPABILITY_DENIED")

        approved = False
        if tool.requires_approval:
            if (approval is None or self._approval_verifier is None
                    or not self._approval_verifier.consume(approval, name, arguments, subject)):
                self._deny(name, f"Tool '{name}' requires a valid, unused approval bound to this call",
                           "RUNTIME_APPROVAL_DENIED")
            approved = True

        result = self._shield.validate_tool_call(name, arguments)
        # The legacy HITL guard can only see user arguments. A verified runtime
        # grant is the trusted approval signal; ignore only that one legacy
        # violation, while preserving all other guard decisions.
        remaining_violations = [
            violation for violation in result.violations
            if not (approved and violation.rule_id == "TOOL_REQUIRES_HUMAN_APPROVAL")
        ]
        blocked = any(violation.severity.value in ("HIGH", "CRITICAL") for violation in remaining_violations)
        if not result.is_valid and (blocked or not approved or remaining_violations):
            reason = result.rejection_reason or f"Tool call to '{name}' blocked by AgentPrahari"
            raise DangerousToolCallError(reason, result=result)
        return tool

    def _deny(self, name: str, reason: str, rule_id: str) -> NoReturn:
        """Audit authorization failures without recording the potentially sensitive arguments."""
        result = GuardResult(
            is_valid=False,
            decision=ActionDecision.BLOCK,
            original_content={"tool": name},
            sanitized_content={"tool": name},
            violations=[Violation(
                rule_id=rule_id,
                message=reason,
                severity=Severity.CRITICAL,
                category=GuardCategory.TOOL,
                guard_name="PrahariRuntime",
            )],
            rejection_reason=reason,
            metadata={"guardrail_type": "execution_authorization", "tool_name": name},
        )
        audit = getattr(self._shield, "audit", None)
        if audit is not None:
            audit.log_event("RUNTIME_AUTHORIZATION_BLOCK", result)
        raise DangerousToolCallError(reason, result=result)


def _arguments_digest(arguments: Dict[str, Any]) -> str:
    try:
        canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("Approval arguments must be JSON serializable") from exc
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


__all__ = [
    "ApprovalGrant", "ApprovalIssuer", "ApprovalVerifier", "Capability", "ManagedTool",
    "NETWORK_ACCESS", "PROCESS_EXECUTE", "PrahariRuntime", "WORKSPACE_DELETE", "WORKSPACE_READ", "WORKSPACE_WRITE",
]
