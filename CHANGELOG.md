# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Managed `PrahariRuntime` dispatcher with deny-by-default tool registration, sealed capability allowlists, and execution through registered handlers only.
- Signed, expiring, single-use approval grants bound to tool name, exact JSON arguments, and subject identity.
- Opt-in `DockerSandbox` backend for network-isolated, non-root command execution with a workspace-only bind mount and CPU, memory, process, timeout, and output limits.
- Explicit documentation separating in-process tool authorization from OS/container isolation requirements.
- Tests for sandbox policy construction, command argument validation, workspace path boundaries, and managed runtime dispatch.

## [0.2.0] - 2026-11-23

### Added
- `py.typed` PEP 561 marker for downstream type checking support.
- Full CI/CD pipeline with lint, type check, test matrix (3.9-3.13), security scan, and benchmark gate.
- `conftest.py` with shared fixtures and assertion helpers for the test suite.
- Pre-commit hooks configuration (ruff, trailing whitespace, YAML/TOML checks).
- `CHANGELOG.md` (this file).
- `[dev]` optional dependency group for development tools.
- `[tool.ruff]`, `[tool.mypy]`, `[tool.pytest.ini_options]`, and `[tool.coverage]` config in `pyproject.toml`.
- Thread-safe `LoopGuard` using `threading.Lock`.
- **Async Validation APIs**: Added `avalidate_input`, `avalidate_tool_call`, and `avalidate_output` (and `aevaluate_*` aliases) on `AgentPrahari`.
- **Async Client Wrapper**: Async support in `ShieldedCompletions` (`acreate` and automatic async coroutine support in `create`).
- **File-Based Configuration**: `PrahariConfig.from_file()` / `to_file()` supporting JSON, YAML, and TOML formats, plus `AgentPrahari.from_file()`.
- **Custom Guard Extension System**: `add_input_guard`, `add_tool_guard`, and `add_output_guard` on both `AgentPrahari` and `PrahariBuilder`.

### Fixed
- **`PathGuard`**: Added missing `import urllib.parse` — prevented `NameError` at runtime.
- **`BudgetGovernor`**: Added missing `Any` to typing imports — fixed type annotation error.
- **`BaseJudge`**: Fixed lowercase `any` → `Any` in return type annotations.

### Changed
- Bumped version to `0.2.0`.
- Minimum Python version raised from 3.8 to 3.9 (3.8 is EOL).
- Added `Typing :: Typed` classifier to `pyproject.toml`.
- Publish workflow now runs CI checks before publishing.
- Cleaned up repository: removed extracted `agentprahari-0.1.0/` directory and duplicate root-level HTML/CSS/JS files.

## [0.1.0] - 2026-11-01

### Added
- Initial release of AgentPrahari.
- Input guards: prompt injection, PII masking, toxicity filter, topic enforcement.
- Tool guards: command safety, path traversal, loop detection, schema validation & HITL.
- Output guards: secret leak detection, JSON enforcement, hallucination check.
- LLM-as-Judge and Intelligent Judgement Engine with caching.
- Governance: audit logging, budget governor, rate limiter.
- Wrappers: OpenAI client wrapper, function decorator, tool wrapper.
- Integrations: LangChain callback handler, CrewAI tool wrapper.
- Middleware: FastAPI/ASGI middleware, Flask extension.
- CLI with `check`, `check-tool`, `check-output`, `benchmark`, and `version` subcommands.
- 5 preset configurations: strict, moderate, customer_support, code_agent, financial.
- Builder pattern for fluent configuration.
