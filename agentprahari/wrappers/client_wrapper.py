"""
AgentPrahari Drop-in Client Wrapper for OpenAI and LLM SDKs.
"""

from __future__ import annotations
import inspect
from typing import Any, Dict, TYPE_CHECKING

if TYPE_CHECKING:
    from agentprahari.core.engine import AgentPrahari


class ShieldedCompletions:
    def __init__(self, raw_completions: Any, shield: "AgentPrahari"):
        self._raw_completions = raw_completions
        self._shield = shield

    def _prepare_messages(self, kwargs: Dict[str, Any]) -> None:
        messages = kwargs.get("messages")
        if messages and isinstance(messages, list):
            guarded_messages = []
            for msg in messages:
                if isinstance(msg, dict) and "content" in msg and isinstance(msg["content"], str):
                    role = msg.get("role", "user")
                    if role == "user":
                        res = self._shield.validate_input(msg["content"])
                        res.raise_if_blocked()
                        guarded_msg = dict(msg)
                        guarded_msg["content"] = res.sanitized_content
                        guarded_messages.append(guarded_msg)
                    else:
                        guarded_messages.append(msg)
                else:
                    guarded_messages.append(msg)
            kwargs["messages"] = guarded_messages

    def _sanitize_response(self, response: Any) -> Any:
        if hasattr(response, "choices") and response.choices:
            for choice in response.choices:
                if hasattr(choice, "message") and hasattr(choice.message, "content"):
                    raw_out = choice.message.content
                    if raw_out:
                        out_res = self._shield.validate_output(raw_out)
                        out_res.raise_if_blocked()
                        choice.message.content = out_res.sanitized_content
        return response

    def create(self, *args: Any, **kwargs: Any) -> Any:
        self._prepare_messages(kwargs)

        if inspect.iscoroutinefunction(self._raw_completions.create):
            async def _async_exec():
                resp = await self._raw_completions.create(*args, **kwargs)
                return self._sanitize_response(resp)
            return _async_exec()

        response = self._raw_completions.create(*args, **kwargs)
        if inspect.iscoroutine(response):
            async def _async_wrap():
                return self._sanitize_response(await response)
            return _async_wrap()

        return self._sanitize_response(response)

    async def acreate(self, *args: Any, **kwargs: Any) -> Any:
        """Explicit asynchronous completion creation."""
        self._prepare_messages(kwargs)
        raw_func = getattr(self._raw_completions, "acreate", None) or self._raw_completions.create
        if inspect.iscoroutinefunction(raw_func):
            raw = await raw_func(*args, **kwargs)
        else:
            res = raw_func(*args, **kwargs)
            raw = await res if inspect.iscoroutine(res) else res
        return self._sanitize_response(raw)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw_completions, name)


class ShieldedChat:
    def __init__(self, raw_chat: Any, shield: "AgentPrahari"):
        self._raw_chat = raw_chat
        self._shield = shield
        self.completions = ShieldedCompletions(raw_chat.completions, shield)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw_chat, name)


class ShieldedClientProxy:
    """
    Transparent proxy wrapping OpenAI / Anthropic clients with AgentPrahari protection.
    """

    def __init__(self, client: Any, shield: "AgentPrahari"):
        self._client = client
        self._shield = shield
        if hasattr(client, "chat"):
            self.chat = ShieldedChat(client.chat, shield)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


def wrap_client(client: Any, shield: "AgentPrahari") -> ShieldedClientProxy:
    """Wraps an LLM client instance with automated AgentPrahari protection."""
    return ShieldedClientProxy(client, shield)
