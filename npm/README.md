# claude-config-audit

A zero-dependency, read-only static auditor that catches silent misconfigurations, secret leaks, and broken guardrails in Claude Code, Cursor, Codex, and MCP config files.

## Single source of truth

`claude-config-audit` bundles the canonical auditor from [seankwon816/ai-coding-agent-tips](https://github.com/seankwon816/ai-coding-agent-tips) (`scripts/audit_agent_configs.py`, commit `2f7bc54b3d606631be2cf983e351436c47db68f3`, SHA-256 `4ddf6427e5c20bc27a62fb5a840846d96769665a3032dbadbea755905356fd67`) verbatim at build time.

It runs locally via Python 3.10+ using only the standard library, makes zero network calls at runtime, and never modifies your files.

## Usage

```bash
claude-config-audit .
claude-config-audit . --json
claude-config-audit --version
```

## Statuses and exit codes

| Exit code | Status | Meaning |
| --- | --- | --- |
| `0` | `PASS` | Supported agent config files were checked, with 0 findings and 0 read/parse errors. |
| `0` | `NO_TARGETS` | 0 supported agent config target files were found in the scanned directory. |
| `1` | `FAIL` | One or more findings were detected, with 0 read/parse errors. |
| `2` | `ERROR` | Missing or non-directory path, unreadable file, invalid UTF-8, malformed JSON, or non-object JSON config. Raw secrets are redacted. |

For required CI checks, use `--json` and require `status == "PASS"` and `target_count > 0`.

## Changes since `v0.1.0`

`v0.1.0` shipped 24 static rules with exit codes `0` and `1` only. `0.2.0` syncs the 25-rule single-source engine from `seankwon816/ai-coding-agent-tips@2f7bc54`, adding `CURSOR_HOOK_FAIL_OPEN` (`.cursor/hooks.json`), `.cursor/mcp.json` checks, `NO_TARGETS` status, `ERROR` / exit code `2` on unreadable or malformed configs with secret redaction, static observation clarity, and `@latest` / wrapped `npx` detection.

Full rule notes, source provenance, and primary-doc citations live in [seankwon816/claude-config-audit](https://github.com/seankwon816/claude-config-audit) and [seankwon816/ai-coding-agent-tips](https://github.com/seankwon816/ai-coding-agent-tips).

## License

MIT. Built by the maker of [ForAgent](https://foragent.io).
