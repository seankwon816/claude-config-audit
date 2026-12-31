# claude-config-audit

Install the same checker used in [sjksystems/ai-coding-agent-tips](https://github.com/sjksystems/ai-coding-agent-tips) to run repeated local checks on Claude Code, Codex, Cursor, and MCP settings.

![claude-config-audit terminal preview](assets/terminal-preview.svg)

## Version status and quick start

The current source includes **25 checks** and reports `NO_TARGETS` for an empty folder. The `v0.1.0` tag includes **24 checks** and can report `PASS` when no files were checked.

Run the current source without installing via `uvx`:

```bash
uvx --from git+https://github.com/sjksystems/claude-config-audit claude-config-audit .
```

Or install locally from the current source with `pip`:

```bash
pip install git+https://github.com/sjksystems/claude-config-audit
claude-config-audit .
claude-config-audit . --json
```

(PyPI `uvx claude-config-audit .` and npm `npx claude-config-audit .` packages are not published yet; publishing is gated behind manual `workflow_dispatch` runs and separate release environments in `.github/workflows/`.)

## Single source of truth

`claude-config-audit` is the standalone CLI packaging layer for the canonical auditor maintained in [sjksystems/ai-coding-agent-tips](https://github.com/sjksystems/ai-coding-agent-tips) (`scripts/audit_agent_configs.py`).

- **Pinned upstream commit**: `2f7bc54b3d606631be2cf983e351436c47db68f3`
- **Vendored SHA-256**: `4ddf6427e5c20bc27a62fb5a840846d96769665a3032dbadbea755905356fd67` (`51,081` bytes)
- **Offline execution**: the upstream engine is bundled verbatim at build time (`_upstream_audit.py` + `UPSTREAM_SOURCE.json`). It uses only the Python 3.10+ standard library, makes zero network calls at runtime, and never modifies your files.
- **Drift check**: `python3 scripts/sync_upstream.py --check` verifies hashes and byte-for-byte parity between the Python package and the npm wrapper.

## Why this exists

AI coding agent config files fail quietly:
- A `PreToolUse` hook that exits with `1` instead of `2` logs an error and lets the command run anyway.
- A `.cursor/hooks.json` gating hook without `"failClosed": true` fails open on crashes, timeouts, or non-zero exits other than `2`.
- `.claude/settings.local.json` can store plaintext keys while `.claude/` is missing from `.gitignore` or `.dockerignore`.
- `CLAUDE.local.md` can silently shadow a shared `AGENTS.md`, and `sandbox.filesystem.denyRead` rules can be bypassed by built-in `Read` unless mirrored into `permissions.deny`.
- `enableAllProjectMcpServers: true`, wildcard `permissions.allow`, and unpinned or mutable-tag (`@latest`) / shell-wrapped `npx` entries in `.mcp.json` or `.cursor/mcp.json` remove approval boundaries without warning.

## Statuses and exit codes

| Exit code | Status | Meaning |
| --- | --- | --- |
| `0` | `PASS` | Supported agent config files were checked, with 0 findings and 0 read/parse errors. |
| `0` | `NO_TARGETS` | 0 supported agent config target files were found in the scanned directory. |
| `1` | `FAIL` | One or more findings were detected, with 0 read/parse errors. |
| `2` | `ERROR` | Missing or non-directory path, unreadable file, invalid UTF-8, malformed JSON, or non-object JSON config. Detected raw secrets are redacted. |

For required CI gates, run with `--json` and require both `status == "PASS"` and `target_count > 0`. This tool checks selected static project files; it cannot verify effective runtime permissions, organization policies, or global gitignore rules.

## Changes since `v0.1.0`

The existing `v0.1.0` git tag remains unchanged and ships the initial **24 static rules** with exit codes `0` and `1` only.

The current `0.2.0` (unreleased) sync aligns `claude-config-audit` with `sjksystems/ai-coding-agent-tips@2f7bc54` (25 rules) and adds:
- **Rule #25 (`CURSOR_HOOK_FAIL_OPEN`)**: flags `.cursor/hooks.json` gating hooks missing `"failClosed": true`, plus `.cursor/mcp.json` checks.
- **Structured 4-state output (`PASS` / `NO_TARGETS` / `FAIL` / `ERROR`)**: unreadable files, invalid UTF-8, malformed JSON, and non-object JSON now return `ERROR` and exit code `2` (never silent `PASS`), with raw secrets redacted.
- **Expanded unpinned `npx` detection**: flags `@latest` / mutable tags and shell-wrapped `npx` invocations across `.mcp.json` and `.cursor/mcp.json`.
- **Static observation clarity**: separates static file observations from uninspected runtime/global settings and reports `target_count` and `targets_scanned`.
- **Single-source packaging**: `src/claude_config_audit/cli.py` and `npm/py/cli.py` delegate directly to the vendored verbatim `_upstream_audit.py` engine.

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
      - run: uvx --from git+https://github.com/sjksystems/claude-config-audit claude-config-audit .
```

### 2. pre-commit (`.pre-commit-config.yaml`)

```yaml
repos:
  - repo: https://github.com/sjksystems/claude-config-audit
    rev: v0.1.0 # v0.1.0 has 24 rules; update after the next release tag is published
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
            "command": "uvx --from git+https://github.com/sjksystems/claude-config-audit claude-config-audit ."
          }
        ]
      }
    ]
  }
}
```

## What the 25 built-in rules check

- **Secret and ignore leaks (6)**: plaintext keys in `.claude/settings*.json`, `.mcp.json`, or `.cursor/mcp.json`, persistent `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` inside `.claude/settings*.json`, missing `.claude/` in `.gitignore` and `.dockerignore`, and unblocked `.env` reads via built-in `Read`.
- **Permissions and sandbox guardrails (6)**: `bypassPermissions` defaults, blanket wildcard `permissions.allow`, auto-approval of all project MCP servers (`enableAllProjectMcpServers: true`), unmirrored `sandbox.filesystem.denyRead`, and `allowUnsandboxedCommands` / `excludedCommands` escape hatches.
- **MCP execution and access (4)**: unpinned, mutable-tag (`@latest`), or wrapped `npx` servers, wildcard bind addresses, wildcard `Skill(mcp__*)` allows, and unblocked `ReadMcpResourceTool`.
- **Hooks (3)**: Claude Code `PreToolUse` / `Stop` hooks exiting `1` instead of `2`, missing `onFailure: "block"` on gating hooks, and Cursor `.cursor/hooks.json` entries omitting `"failClosed": true` (`CURSOR_HOOK_FAIL_OPEN`).
- **Context, cache, and workflow traps (6)**: `CLAUDE.local.md` shadowing `AGENTS.md`, codebase-ownership prompt bloat, misplaced worktree keys, out-of-range `autoCompactWindow` values, invalid `promptCacheTtl` / `subagentPromptCacheTtl`, and lingering `DISABLE_PROMPT_CACHING*` flags.

Full source notes, rule explanations, and primary-doc citations live in [sjksystems/ai-coding-agent-tips](https://github.com/sjksystems/ai-coding-agent-tips).

## License

MIT.
