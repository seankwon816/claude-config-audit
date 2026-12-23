# Changelog

All notable changes to `claude-config-audit` are documented in this file.

## [Unreleased]

### Planned
- Sync rule #25 (`CURSOR_HOOK_FAIL_OPEN`) from `seankwon816/ai-coding-agent-tips` (`scripts/audit_agent_configs.py`) so `.cursor/hooks.json` entries missing `"failClosed": true` are flagged.

### Changed
- Decoupled npm (`publish-npm.yml`) and PyPI (`publish-pypi.yml`) publishing from GitHub `release: published` events. Both workflows now require explicit manual `workflow_dispatch`, pre-publish test and version parity verification, and separate deployment environments (`npm-release`, `pypi-release`).

## [0.1.0] - 2026-12-02

### Added
- Initial standalone release with 24 built-in zero-dependency static audit rules for Claude Code, Codex, and MCP configuration files.
