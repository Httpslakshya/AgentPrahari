# Contributing to AgentPrahari

Thank you for your interest in contributing to AgentPrahari! This document provides guidelines and instructions for contributing.

## Development Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Httpslakshya/AgentPrahari.git
   cd AgentPrahari
   ```

2. **Create a virtual environment:**
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # On Windows: .venv\Scripts\activate
   ```

3. **Install in development mode:**
   ```bash
   pip install -e ".[dev]"
   ```

4. **Install pre-commit hooks:**
   ```bash
   pre-commit install
   ```

## Running Tests

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=agentprahari --cov-report=term-missing

# Run specific test file
pytest tests/test_prompt_injection.py

# Skip slow tests
pytest -m "not slow"
```

## Code Quality

```bash
# Lint
ruff check agentprahari/ tests/

# Format
ruff format agentprahari/ tests/

# Type check
mypy agentprahari/ --ignore-missing-imports
```

## Pull Request Process

1. **Fork** the repository and create a feature branch from `main`.
2. **Write tests** for any new functionality or bug fixes.
3. **Ensure all checks pass**: `ruff check`, `ruff format --check`, `mypy`, `pytest`.
4. **Update `CHANGELOG.md`** under `[Unreleased]` with a summary of your changes.
5. **Submit a PR** with a clear title and description.

## Adding a New Guard

1. Create your guard class in the appropriate package (`input_guards/`, `output_guards/`, or `tool_guards/`).
2. Extend the corresponding base class (`BaseInputGuard`, `BaseOutputGuard`, or `BaseToolGuard`).
3. Add tests in `tests/`.
4. Document the guard's purpose and rule IDs.

## Reporting Security Vulnerabilities

Please see [SECURITY.md](SECURITY.md) for responsible disclosure instructions.

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).
