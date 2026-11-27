# Security Policy

## Reporting a Vulnerability

AgentPrahari is a **security tool** — we take vulnerabilities in our own codebase extremely seriously.

If you discover a security vulnerability (bypass, ReDoS, information leak, etc.), please report it **privately**:

1. **Do NOT open a public GitHub issue.**
2. Email the maintainers directly or use [GitHub's private security advisory feature](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability).
3. Include:
   - A description of the vulnerability and its potential impact.
   - Steps to reproduce or a proof-of-concept.
   - Your suggested fix (optional but appreciated).

We aim to acknowledge reports within **48 hours** and release a patch within **7 days** for critical issues.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.2.x   | ✅ Yes    |
| 0.1.x   | ⚠️ Best-effort |
| < 0.1   | ❌ No     |

## Scope

The following are in scope for security reports:

- **Guard bypasses**: Prompt injection, PII, toxicity, or tool guard evasion.
- **ReDoS**: Regular expressions vulnerable to catastrophic backtracking.
- **Information leaks**: Audit logs or diff output exposing secrets despite redaction.
- **Dependency vulnerabilities**: In optional or transitive dependencies.

Out of scope:
- Vulnerabilities in the user's own LLM provider or application code.
- Social engineering of the LLM Judge (this is an inherent limitation documented in the threat model).
