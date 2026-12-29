# Security Policy

## Scope

`claude-config-audit` is a read-only local static CLI that wraps the vendored `scripts/audit_agent_configs.py` engine from `seankwon816/ai-coding-agent-tips`. It uses the Python 3 standard library at runtime, makes zero network calls, never modifies scanned files, and redacts detected inline secrets in terminal and JSON output.

## Reporting a Vulnerability or False Negative

If you discover a security bug in the CLI or packaging wrapper, a bypassed detection rule, or accidentally exposed sensitive data in this repository:

1. Use [GitHub Security Advisories](https://github.com/seankwon816/claude-config-audit/security/advisories/new) to report sensitive issues privately.
2. If you cannot use GitHub Security Advisories, email `sean@sjksystems.com` with the subject `[Security] claude-config-audit` and include only minimal, redacted reproduction details.
3. For non-sensitive rule gaps or false positives, open a GitHub Issue with a minimal redacted reproducer.

Never paste real API keys, tokens, personal data, or private `.env` files into public Issues, Pull Requests, or email reports.
