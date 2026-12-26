# claude-config-audit

A zero-dependency, read-only static auditor that catches silent misconfigurations, secret leaks, and broken guardrails in Claude Code, Codex, and MCP config files.

![claude-config-audit terminal preview](assets/terminal-preview.svg)

## Why this exists

AI coding agent config files fail quietly:
- A `PreToolUse` hook that exits with `1` instead of `2` logs an error and lets the command run anyway.
- `.claude/settings.local.json` can store plaintext keys while `.claude/` is missing from `.gitignore` or `.dockerignore`.
- `CLAUDE.local.md` can silently shadow a shared `AGENTS.md`, and `sandbox.filesystem.denyRead` rules can be bypassed by built-in `Read` unless mirrored into `permissions.deny`.
- `enableAllProjectMcpServers: true`, wildcard `permissions.allow`, and unpinned `npx` entries in `.mcp.json` remove approval boundaries without warning.

`claude-config-audit` uses only the Python 3 standard library. It makes zero network calls and never modifies your files.

## Quick start

Run immediately without installing via `uvx`:

```bash
uvx --from git+https://github.com/seankwon816/claude-config-audit claude-config-audit .
```

Or install locally with `pip`:

```bash
pip install git+https://github.com/seankwon816/claude-config-audit
claude-config-audit .
claude-config-audit . --json
```

(PyPI `uvx claude-config-audit .` and npm `npx claude-config-audit .` publishing is gated behind manual `workflow_dispatch` runs and separate release environments in `.github/workflows/`.)

Exit code is `0` on `PASS` and `1` when one or more findings are detected.

## Run automatically in CI, pre-commit, or Claude Code

### 1. GitHub Actions CI

```yaml
name: Agent Config Audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v4
      - run: uvx --from git+https://github.com/seankwon816/claude-config-audit claude-config-audit .
```

### 2. pre-commit (`.pre-commit-config.yaml`)

```yaml
repos:
  - repo: https://github.com/seankwon816/claude-config-audit
    rev: v0.1.0
    hooks:
      - id: claude-config-audit
```

### 3. Claude Code `SessionStart` hook (`.claude/settings.json`)

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "uvx --from git+https://github.com/seankwon816/claude-config-audit claude-config-audit ."
          }
        ]
      }
    ]
  }
}
```

## What the 24 built-in rules check

- **Secret and ignore leaks**: plaintext keys in `.claude/settings*.json` or `.mcp.json`, missing `.claude/` in `.gitignore` and `.dockerignore`, unblocked `.env` reads via built-in `Read`.
- **Broken guardrails and hooks**: `PreToolUse` / `Stop` hooks exiting `1` instead of `2`, `bypassPermissions` defaults, blanket wildcard `permissions.allow`, unmirrored `sandbox.filesystem.denyRead`, and `allowUnsandboxedCommands` / `excludedCommands` escape hatches.
- **MCP supply-chain hazards**: `enableAllProjectMcpServers: true`, unpinned `npx` servers in `.mcp.json`, wildcard `Skill(mcp__*)` allows, and unblocked `ReadMcpResourceTool`.
- **Context, cache, and billing traps**: `CLAUDE.local.md` shadowing `AGENTS.md`, `ANTHROPIC_API_KEY` overriding subscription logins inside `.claude/settings*.json`, invalid `promptCacheTtl` / `subagentPromptCacheTtl`, `DISABLE_PROMPT_CACHING*` flags, and out-of-range `autoCompactWindow` values.

Full source notes and primary-doc citations for each rule live in [seankwon816/ai-coding-agent-tips](https://github.com/seankwon816/ai-coding-agent-tips).

## License

MIT. Built by the maker of [ForAgent](https://foragent.io).
