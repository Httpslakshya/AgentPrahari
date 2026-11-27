"""
AgentPrahari Test Fixtures & Configuration.

Shared fixtures, factories, and helpers for the entire test suite.
"""

from __future__ import annotations

import pytest

from agentprahari import AgentPrahari, PrahariConfig
from agentprahari.core.result import ActionDecision, GuardResult, Severity


# ──────────────────────────────────────────────
# Shield Fixtures
# ──────────────────────────────────────────────


@pytest.fixture
def strict_shield() -> AgentPrahari:
    """AgentPrahari instance using the 'strict' preset."""
    return AgentPrahari.from_preset("strict")


@pytest.fixture
def moderate_shield() -> AgentPrahari:
    """AgentPrahari instance using the 'moderate' preset."""
    return AgentPrahari.from_preset("moderate")


@pytest.fixture
def code_agent_shield() -> AgentPrahari:
    """AgentPrahari instance using the 'code_agent' preset."""
    return AgentPrahari.from_preset("code_agent")


@pytest.fixture
def default_shield() -> AgentPrahari:
    """AgentPrahari instance with default config."""
    return AgentPrahari()


@pytest.fixture
def minimal_shield() -> AgentPrahari:
    """AgentPrahari with everything disabled — useful for testing individual guards."""
    cfg = PrahariConfig(
        check_prompt_injection=False,
        check_pii=False,
        check_toxicity=False,
        check_dangerous_commands=False,
        check_path_traversal=False,
        check_secret_leaks=False,
        enforce_json=False,
        check_hallucination=False,
        fail_safe_default_deny=False,
    )
    return AgentPrahari(config=cfg)


# ──────────────────────────────────────────────
# Config Fixtures
# ──────────────────────────────────────────────


@pytest.fixture
def default_config() -> PrahariConfig:
    """Default PrahariConfig instance."""
    return PrahariConfig()


# ──────────────────────────────────────────────
# Assertion Helpers
# ──────────────────────────────────────────────


def assert_blocked(result: GuardResult, rule_id_prefix: str | None = None) -> None:
    """Assert that the result is blocked, optionally checking a rule_id prefix."""
    assert not result.is_valid, f"Expected BLOCK but got {result.decision}"
    assert result.decision == ActionDecision.BLOCK
    if rule_id_prefix:
        rule_ids = [v.rule_id for v in result.violations]
        assert any(
            rid.startswith(rule_id_prefix) for rid in rule_ids
        ), f"Expected violation starting with '{rule_id_prefix}', got {rule_ids}"


def assert_allowed(result: GuardResult) -> None:
    """Assert that the result is allowed (no blocks)."""
    assert result.is_valid, f"Expected ALLOW but got {result.decision}: {result.rejection_reason}"
    assert result.decision in (ActionDecision.ALLOW, ActionDecision.SANITIZE)


def assert_sanitized(result: GuardResult) -> None:
    """Assert that the result was sanitized (modified but not blocked)."""
    assert result.is_valid, f"Expected SANITIZE but got {result.decision}: {result.rejection_reason}"
    assert result.decision == ActionDecision.SANITIZE


def assert_has_violation(result: GuardResult, rule_id: str) -> None:
    """Assert that the result contains a specific violation rule_id."""
    rule_ids = [v.rule_id for v in result.violations]
    assert rule_id in rule_ids, f"Expected violation '{rule_id}', got {rule_ids}"
