# Changelog

All notable changes to `claude-config-audit` are documented in this file.

## [Unreleased] (0.2.0)

### Added
- Vendored `seankwon816/ai-coding-agent-tips/scripts/audit_agent_configs.py` verbatim at commit `2f7bc54b3d606631be2cf983e351436c47db68f3` (SHA-256 `4ddf6427e5c20bc27a62fb5a840846d96769665a3032dbadbea755905356fd67`, 25 rules) with `UPSTREAM_SOURCE.json` provenance and offline verification script (`scripts/sync_upstream.py --check`).
- Rule #25 (`CURSOR_HOOK_FAIL_OPEN`) for `.cursor/hooks.json` entries missing `"failClosed": true`, plus `.cursor/mcp.json` checks.
- Explicit `NO_TARGETS` status (exit `0`) when no supported config files exist, and `ERROR` status (exit `2`) for unreadable files, invalid UTF-8, malformed JSON, or non-object JSON configs with raw secret redaction.
- Expanded `MCP_UNPINNED_NPX` detection for mutable tags (`@latest`, `@next`, etc.) and shell-wrapped `npx` invocations.
- Static-observation clarity fields (`no_targets`, `target_count`, `targets_scanned`, `error_count`, `errors`) matching the upstream auditor output.

### Changed
- Converted `src/claude_config_audit/cli.py` and `npm/py/cli.py` into thin packaging wrappers that delegate directly to the bundled `_upstream_audit.py` engine instead of maintaining duplicate rule logic.
- Decoupled npm (`publish-npm.yml`) and PyPI (`publish-pypi.yml`) publishing from GitHub `release: published` events. Both workflows require explicit manual `workflow_dispatch`, pre-publish upstream-sync/test/version-parity verification, and separate deployment environments (`npm-release`, `pypi-release`).

## [0.1.0] - 2026-12-02

### Added
- Initial standalone release with 24 built-in zero-dependency static audit rules for Claude Code, Codex, and MCP configuration files.
