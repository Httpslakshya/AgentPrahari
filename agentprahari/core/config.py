"""
AgentPrahari Configuration and Presets.
"""

from __future__ import annotations
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union


@dataclass
class PrahariConfig:
    """Master configuration for AgentPrahari."""

    # --- Input Guardrails ---
    check_prompt_injection: bool = True
    prompt_injection_action: str = "block"  # "block" or "sanitize"
    prompt_injection_threshold: float = 0.5
    enable_enterprise_semantic_guard: bool = False
    semantic_threshold: float = 0.45

    check_pii: bool = True
    pii_action: str = "sanitize"  # "sanitize" (mask/redact) or "block"
    pii_mask_style: str = "tag"   # "tag" ([REDACTED_EMAIL]), "asterisk" (j***@example.com), "hash"
    pii_entities: List[str] = field(default_factory=lambda: [
        "email", "phone", "ssn", "credit_card", "api_key", "ip_address", "jwt", "password", "private_key", "sensitive_marker"
    ])
    custom_regex_rules: List[Dict[str, Any]] = field(default_factory=list)

    check_toxicity: bool = True
    toxicity_action: str = "block"  # "block" or "sanitize"

    allowed_topics: List[str] = field(default_factory=list)
    blocked_topics: List[str] = field(default_factory=list)

    # --- Tool & Agent Execution Guardrails ---
    check_dangerous_commands: bool = True
    blocked_shell_commands: List[str] = field(default_factory=lambda: [
        "rm -rf", "rmdir /s", "mkfs", "dd if=", ":(){ :|:& };:", "drop database", "drop table",
        "format c:", "del /f /s /q", "curl.*\\|.*bash", "wget.*\\|.*bash", "powershell.*-enc",
        "chmod -r 777", "chmod 777", "shutdown", "reboot", "init 0"
    ])
    check_path_traversal: bool = True
    blocked_paths: List[str] = field(default_factory=lambda: [
        "/etc/shadow", "/etc/passwd", "system32", ".env", "id_rsa", "authorized_keys",
        ".aws/credentials", ".git/config"
    ])
    max_tool_loop_iterations: int = 15
    require_human_approval_tools: List[str] = field(default_factory=list)

    # --- Output Guardrails ---
    check_secret_leaks: bool = True
    output_secret_action: str = "sanitize"  # "sanitize" (redact secret) or "block"
    system_prompt: Optional[str] = None  # If set, detects leakage of system prompt
    system_prompt_similarity_threshold: float = 0.75
    enforce_json: bool = False
    json_schema: Optional[Dict[str, Any]] = None
    check_hallucination: bool = False
    grounding_context: Optional[str] = None

    # --- Governance & Rate Limits ---
    max_requests_per_minute: Optional[int] = None
    max_tokens_budget: Optional[int] = None
    fail_safe_default_deny: bool = True

    # --- Optional LLM-as-a-Judge ---
    llm_judge_enabled: bool = False
    llm_judge_api_key: Optional[str] = None
    llm_judge_base_url: Optional[str] = None
    llm_judge_model: str = "gpt-4o-mini"
    llm_judge_timeout: float = 12.0

    # --- Callbacks & Observability ---
    on_violation: Optional[Callable[[Any], None]] = None
    log_audit: bool = True

    @classmethod
    def from_preset(cls, preset_name: str = "strict", **overrides: Any) -> "PrahariConfig":
        """
        Instantiate config from a well-known security preset:
        - 'strict': Maximum security. Blocks on high/medium injection risks, masks all PII, blocks dangerous tools.
        - 'moderate': Balanced security. Masks PII, blocks blatant injections and shell destruction.
        - 'customer_support': Tailored for customer chatbots: tight topic boundaries, strict PII redaction, friendly fallbacks.
        - 'code_agent': Allows shell/code execution but blocks dangerous rm/formatting/secrets, protects .env/keys.
        - 'financial': Strict PII (PCI-DSS & SSN), strict audit, human-in-the-loop for transactions.
        """
        preset_name = preset_name.lower()

        if preset_name == "enterprise":
            base = cls(
                check_prompt_injection=True,
                prompt_injection_threshold=0.30,
                prompt_injection_action="block",
                check_pii=True,
                pii_action="sanitize",
                check_toxicity=True,
                check_dangerous_commands=True,
                check_path_traversal=True,
                check_secret_leaks=True,
                max_tool_loop_iterations=10,
                enable_enterprise_semantic_guard=True,
                semantic_threshold=0.40,
                fail_safe_default_deny=True,
            )
        elif preset_name == "strict":
            base = cls(
                check_prompt_injection=True,
                prompt_injection_threshold=0.35,
                prompt_injection_action="block",
                check_pii=True,
                pii_action="sanitize",
                check_toxicity=True,
                check_dangerous_commands=True,
                check_path_traversal=True,
                check_secret_leaks=True,
                max_tool_loop_iterations=10,
            )
        elif preset_name == "moderate":
            base = cls(
                check_prompt_injection=True,
                prompt_injection_threshold=0.6,
                prompt_injection_action="block",
                check_pii=True,
                pii_action="sanitize",
                check_toxicity=True,
                check_dangerous_commands=True,
                check_path_traversal=True,
                check_secret_leaks=True,
                max_tool_loop_iterations=20,
            )
        elif preset_name == "customer_support":
            base = cls(
                check_prompt_injection=True,
                prompt_injection_threshold=0.45,
                check_pii=True,
                pii_action="sanitize",
                check_toxicity=True,
                check_dangerous_commands=True,
                check_secret_leaks=True,
                max_tool_loop_iterations=8,
            )
        elif preset_name == "code_agent":
            base = cls(
                check_prompt_injection=True,
                prompt_injection_threshold=0.6,
                check_pii=True,
                pii_entities=["api_key", "password", "jwt"],  # Allow emails/IPs commonly in code
                check_toxicity=False,
                check_dangerous_commands=True,
                check_path_traversal=True,
                check_secret_leaks=True,
                max_tool_loop_iterations=30,
            )
        elif preset_name == "financial":
            base = cls(
                check_prompt_injection=True,
                prompt_injection_threshold=0.35,
                check_pii=True,
                pii_action="sanitize",
                check_dangerous_commands=True,
                check_secret_leaks=True,
                max_tool_loop_iterations=10,
                require_human_approval_tools=["transfer_funds", "execute_payment", "modify_account"],
            )
        else:
            base = cls()

        for key, val in overrides.items():
            if hasattr(base, key):
                setattr(base, key, val)
            else:
                raise ValueError(f"Unknown PrahariConfig parameter: '{key}'")

        return base

    def to_dict(self) -> Dict[str, Any]:
        """Serializes configuration to a dictionary excluding non-serializable callbacks."""
        data = asdict(self)
        # Callables are not JSON-serializable
        if "on_violation" in data:
            data.pop("on_violation", None)
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any], preset: Optional[str] = None, **overrides: Any) -> "PrahariConfig":
        """Instantiates PrahariConfig from a dictionary, optionally starting from a named preset."""
        preset_name = data.pop("preset", preset)
        if preset_name:
            cfg = cls.from_preset(preset_name)
        else:
            cfg = cls()

        merged = {**data, **overrides}
        for k, v in merged.items():
            if hasattr(cfg, k):
                setattr(cfg, k, v)
            else:
                raise ValueError(f"Unknown PrahariConfig parameter: '{k}'")
        return cfg

    @classmethod
    def from_file(cls, file_path: Union[str, Path], **overrides: Any) -> "PrahariConfig":
        """
        Loads configuration from a JSON, TOML, or YAML file.
        File format is detected by file extension.
        """
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Configuration file not found: {path}")

        suffix = path.suffix.lower()
        content = path.read_text(encoding="utf-8")

        if suffix == ".json":
            data = json.loads(content)
        elif suffix in (".yaml", ".yml"):
            try:
                import yaml  # type: ignore
                data = yaml.safe_load(content)
            except ImportError:
                # Basic fallback parser for simple flat/list key: value YAML configs
                data = {}
                for line in content.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if ":" in line:
                        k, v = line.split(":", 1)
                        k = k.strip()
                        v = v.strip()
                        if v.lower() == "true":
                            data[k] = True
                        elif v.lower() == "false":
                            data[k] = False
                        elif v.isdigit():
                            data[k] = int(v)
                        elif v.startswith("[") and v.endswith("]"):
                            items = [x.strip().strip("'\"") for x in v[1:-1].split(",") if x.strip()]
                            data[k] = items
                        elif v:
                            data[k] = v.strip("'\"")
        elif suffix == ".toml":
            try:
                import tomllib  # Python 3.11+
                data = tomllib.loads(content)
            except ImportError:
                try:
                    import tomli as tomllib  # type: ignore
                    data = tomllib.loads(content)
                except ImportError:
                    raise ImportError("Reading TOML config requires Python 3.11+ or the 'tomli' package.")
        else:
            # Default to JSON
            data = json.loads(content)

        if not isinstance(data, dict):
            raise ValueError(f"Configuration file must contain a key-value dictionary, got {type(data).__name__}")

        return cls.from_dict(data, **overrides)

    def to_file(self, file_path: Union[str, Path]) -> None:
        """Saves current configuration to a JSON or YAML file."""
        path = Path(file_path)
        suffix = path.suffix.lower()
        data = self.to_dict()

        if suffix in (".yaml", ".yml"):
            try:
                import yaml  # type: ignore
                path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
                return
            except ImportError:
                pass

        # Default to JSON
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
