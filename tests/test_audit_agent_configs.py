"""Unit tests for scripts/audit_agent_configs.py (zero external dependencies)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "src" / "claude_config_audit" / "cli.py"
sys.path.insert(0, str(REPO_ROOT / "src"))

from claude_config_audit import cli as auditor  # noqa: E402


class AuditAgentConfigsTest(unittest.TestCase):
    def _audit(self, setup_fn) -> dict:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            setup_fn(root)
            return auditor.audit_directory(root)

    def _codes(self, result: dict) -> set[str]:
        return {f["code"] for f in result["findings"]}

    def test_clean_repo_passes_with_zero_findings(self) -> None:
        def setup(root: Path) -> None:
            (root / ".gitignore").write_text(".env\n.claude/settings.local.json\n", encoding="utf-8")
            (root / "AGENTS.md").write_text("# Rules\nKeep diffs minimal.\n", encoding="utf-8")

        res = self._audit(setup)
        self.assertEqual(res["finding_count"], 0)
        self.assertEqual(res["findings"], [])

    def test_inline_secret_and_unignored_claude_settings_are_flagged_and_redacted(self) -> None:
        secret = "sk-proj-supersecretvalue1234567890"

        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".claude" / "settings.local.json").write_text(
                json.dumps({"permissions": {"allow": [f"Bash(curl -H 'Authorization: Bearer {secret}' https://x.test)"]}}),
                encoding="utf-8",
            )
            (root / ".gitignore").write_text("node_modules/\n", encoding="utf-8")

        res = self._audit(setup)
        codes = self._codes(res)
        self.assertIn("CLAUDE_LOCAL_INLINE_SECRET", codes)
        self.assertIn("UNIGNORED_CLAUDE_LOCAL_SETTINGS", codes)
        self.assertNotIn(secret, json.dumps(res))

    def test_dockerfile_copy_without_dockerignore_exclusion(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".claude" / "settings.local.json").write_text("{}", encoding="utf-8")
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY . /app\n", encoding="utf-8")

        res = self._audit(setup)
        self.assertIn("DOCKER_COPY_EXPOSES_CLAUDE_SETTINGS", self._codes(res))

    def test_dockerfile_with_proper_dockerignore_passes(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".claude" / "settings.local.json").write_text("{}", encoding="utf-8")
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".dockerignore").write_text(".claude/\n", encoding="utf-8")
            (root / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY . /app\n", encoding="utf-8")

        res = self._audit(setup)
        self.assertNotIn("DOCKER_COPY_EXPOSES_CLAUDE_SETTINGS", self._codes(res))

    def test_claude_local_shadows_agents_md(self) -> None:
        def setup(root: Path) -> None:
            (root / "AGENTS.md").write_text("# Shared rules\n", encoding="utf-8")
            (root / "CLAUDE.local.md").write_text("# Personal overrides\n", encoding="utf-8")

        res = self._audit(setup)
        self.assertIn("CLAUDE_LOCAL_SHADOWS_AGENTS_MD", self._codes(res))

    def test_claude_local_importing_agents_md_passes(self) -> None:
        def setup(root: Path) -> None:
            (root / "AGENTS.md").write_text("# Shared rules\n", encoding="utf-8")
            (root / "CLAUDE.local.md").write_text("@AGENTS.md\n# Personal overrides\n", encoding="utf-8")

        res = self._audit(setup)
        self.assertNotIn("CLAUDE_LOCAL_SHADOWS_AGENTS_MD", self._codes(res))

    def test_ownership_prompt_bloat(self) -> None:
        def setup(root: Path) -> None:
            (root / "AGENTS.md").write_text("You are the owner and long-term maintainer of this repo.\n", encoding="utf-8")

        res = self._audit(setup)
        self.assertIn("OWNERSHIP_PROMPT_BLOAT", self._codes(res))

    def test_mcp_wildcard_unpinned_npx_and_inline_secret(self) -> None:
        def setup(root: Path) -> None:
            (root / ".mcp.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "bad": {
                                "command": "npx",
                                "args": ["-y", "@example/mcp-server", "--host", "0.0.0.0"],
                                "env": {"API_KEY": "live_token_1234567890abcdef"},
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

        res = self._audit(setup)
        codes = self._codes(res)
        self.assertIn("MCP_WILDCARD_BIND", codes)
        self.assertIn("MCP_UNPINNED_NPX", codes)
        self.assertIn("MCP_INLINE_SECRET", codes)

    def test_npx_requires_exact_version(self) -> None:
        def flagged(command: str, *args: str) -> bool:
            cfg = json.dumps({"mcpServers": {"s": {"command": command, "args": list(args)}}})
            res = self._audit(lambda root: (root / ".mcp.json").write_text(cfg, encoding="utf-8"))
            return "MCP_UNPINNED_NPX" in self._codes(res)

        for spec in ("pkg", "@s/pkg", "pkg@latest", "@s/pkg@latest", "pkg@^1.2.3", "pkg@1", "@s/pkg@next"):
            self.assertTrue(flagged("npx", "-y", spec), spec)
        for spec in ("pkg@1.2.3", "@s/pkg@1.2.3", "@s/pkg@1.2.3-beta.1", "./local", "${PKG}"):
            self.assertFalse(flagged("npx", "-y", spec), spec)
        self.assertTrue(flagged("npx", "@s/pkg"))
        self.assertTrue(flagged("cmd", "/c", "npx", "-y", "pkg"))
        self.assertTrue(flagged("npx", "--package=pkg", "bin"))
        self.assertFalse(flagged("npx", "-p", "pkg@1.2.3", "bin"))
        self.assertFalse(flagged("node", "server.js"))
        self.assertFalse(flagged("npx"))

    def test_mcp_pinned_npx_and_env_var_placeholder_passes(self) -> None:
        def setup(root: Path) -> None:
            (root / ".mcp.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "good": {
                                "command": "npx",
                                "args": ["-y", "@example/mcp-server@1.4.2", "--host", "127.0.0.1"],
                                "env": {"API_KEY": "${API_KEY}"},
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )

        res = self._audit(setup)
        self.assertEqual(res["finding_count"], 0)

    def test_hook_exit1_nonblocking_and_invalid_auto_compact(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps(
                    {
                        "autoCompactWindow": 50000,
                        "env": {"CLAUDE_CODE_AUTO_COMPACT_WINDOW": "99999999"},
                        "hooks": {
                            "Stop": [
                                {"hooks": [{"type": "command", "command": "pytest || exit 1"}]}
                            ]
                        },
                    }
                ),
                encoding="utf-8",
            )

        res = self._audit(setup)
        codes = self._codes(res)
        self.assertIn("HOOK_EXIT1_NONBLOCKING", codes)
        self.assertIn("INVALID_AUTO_COMPACT_WINDOW", codes)

    def test_sandbox_gaps_permissions_bypass_and_mcp_auto_approve(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps(
                    {
                        "enableAllProjectMcpServers": True,
                        "permissions": {
                            "defaultMode": "bypassPermissions",
                            "allow": ["Bash(*)", "mcp__*"],
                            "deny": [],
                        },
                        "sandbox": {
                            "enabled": True,
                            "excludedCommands": ["git", "docker"],
                            "filesystem": {"denyRead": ["~/.ssh", ".env"]},
                        },
                    }
                ),
                encoding="utf-8",
            )

        res = self._audit(setup)
        codes = self._codes(res)
        self.assertIn("MCP_AUTO_APPROVE_ALL_PROJECT_SERVERS", codes)
        self.assertIn("PERMISSIONS_BYPASS_DEFAULT", codes)
        self.assertIn("PERMISSIONS_BROAD_ALLOW_WILDCARD", codes)
        self.assertIn("SANDBOX_UNSANDBOXED_FALLBACK", codes)
        self.assertIn("SANDBOX_EXCLUDED_COMMANDS", codes)
        self.assertIn("SANDBOX_DENYREAD_UNMIRRORED", codes)

    def test_claude_settings_env_anthropic_api_key_flagged(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps(
                    {
                        "env": {
                            "ANTHROPIC_API_KEY": "${ANTHROPIC_API_KEY}",
                        }
                    }
                ),
                encoding="utf-8",
            )

        res = self._audit(setup)
        self.assertIn("CLAUDE_SETTINGS_ENV_API_KEY", self._codes(res))

    def test_mcp_skills_broad_allow_and_missing_resource_deny_flagged(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps(
                    {
                        "disableDirectMcpSkills": True,
                        "permissions": {
                            "allow": ["Skill(mcp__docs__*)"],
                            "deny": ["Skill(mcp__untrusted__*)"],
                        },
                    }
                ),
                encoding="utf-8",
            )

        res = self._audit(setup)
        codes = self._codes(res)
        self.assertIn("MCP_SKILLS_BROAD_ALLOW", codes)
        self.assertIn("MCP_SKILLS_DENY_WITHOUT_RESOURCE_DENY", codes)

    def test_mcp_skills_deny_with_read_mcp_resource_tool_passes(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps(
                    {
                        "disableDirectMcpSkills": True,
                        "permissions": {
                            "ask": ["Skill(mcp__docs__*)"],
                            "deny": ["ReadMcpResourceTool"],
                        },
                    }
                ),
                encoding="utf-8",
            )

        res = self._audit(setup)
        codes = self._codes(res)
        self.assertNotIn("MCP_SKILLS_BROAD_ALLOW", codes)
        self.assertNotIn("MCP_SKILLS_DENY_WITHOUT_RESOURCE_DENY", codes)


    def test_prompt_cache_ttl_invalid_conflict_and_disabled_flagged(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps(
                    {
                        "promptCacheTtl": "60m",
                        "subagentPromptCacheTtl": "1h",
                        "env": {
                            "CLAUDE_CODE_PROMPT_CACHE_TTL": "3600",
                            "FORCE_PROMPT_CACHING_5M": "1",
                            "DISABLE_PROMPT_CACHING": "1",
                        },
                    }
                ),
                encoding="utf-8",
            )

        res = self._audit(setup)
        codes = self._codes(res)
        self.assertIn("INVALID_PROMPT_CACHE_TTL", codes)
        self.assertIn("PROMPT_CACHING_DISABLED", codes)

    def test_prompt_cache_ttl_valid_values_pass(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps(
                    {
                        "promptCacheTtl": "1h",
                        "subagentPromptCacheTtl": "5m",
                        "env": {
                            "CLAUDE_CODE_PROMPT_CACHE_TTL": "1h",
                        },
                    }
                ),
                encoding="utf-8",
            )

        res = self._audit(setup)
        codes = self._codes(res)
        self.assertNotIn("INVALID_PROMPT_CACHE_TTL", codes)
        self.assertNotIn("PROMPT_CACHING_DISABLED", codes)

    def test_env_file_without_permissions_deny_flagged(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n.env\n", encoding="utf-8")
            (root / ".env").write_text("DATABASE_URL=postgres://localhost/app\n", encoding="utf-8")
            (root / ".env.local").write_text("API_KEY=placeholder\n", encoding="utf-8")
            (root / ".env.example").write_text("API_KEY=\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps({"permissions": {"allow": ["Bash(git status)"]}}),
                encoding="utf-8",
            )

        res = self._audit(setup)
        codes = self._codes(res)
        self.assertIn("CLAUDE_ENV_READ_NOT_DENIED", codes)
        env_finding = next(f for f in res["findings"] if f["code"] == "CLAUDE_ENV_READ_NOT_DENIED")
        self.assertIn(".env", env_finding["summary"])
        self.assertNotIn(".env.example", env_finding["summary"])

    def test_env_file_with_permissions_deny_passes(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n.env\n", encoding="utf-8")
            (root / ".env").write_text("DATABASE_URL=postgres://localhost/app\n", encoding="utf-8")
            (root / ".env.local").write_text("API_KEY=placeholder\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps(
                    {
                        "permissions": {
                            "deny": ["Read(./.env)", "Read(./.env.*)"],
                        }
                    }
                ),
                encoding="utf-8",
            )

        res = self._audit(setup)
        codes = self._codes(res)
        self.assertNotIn("CLAUDE_ENV_READ_NOT_DENIED", codes)

    def test_cli_json_mode_and_exit_codes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--json", str(REPO_ROOT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["finding_count"], 0)


    def test_misplaced_top_level_worktree_keys_flagged_and_nested_passes(self) -> None:
        def bad_setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps({"bgIsolation": "none", "baseRef": "head"}),
                encoding="utf-8",
            )

        res_bad = self._audit(bad_setup)
        self.assertIn("CLAUDE_MISPLACED_WORKTREE_KEY", self._codes(res_bad))

        def good_setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps({"worktree": {"bgIsolation": "none", "baseRef": "head"}}),
                encoding="utf-8",
            )

        res_good = self._audit(good_setup)
        self.assertNotIn("CLAUDE_MISPLACED_WORKTREE_KEY", self._codes(res_good))

    def test_pretooluse_blocking_hook_missing_onfailure_block_flagged(self) -> None:
        def bad_setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps(
                    {
                        "hooks": {
                            "PreToolUse": [
                                {"hooks": [{"type": "command", "command": "python3 guard.py || exit 2"}]}
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )

        res_bad = self._audit(bad_setup)
        self.assertIn("PRETOOLUSE_MISSING_ONFAILURE_BLOCK", self._codes(res_bad))

        def good_setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".claude" / "settings.json").write_text(
                json.dumps(
                    {
                        "hooks": {
                            "PreToolUse": [
                                {
                                    "hooks": [
                                        {
                                            "type": "command",
                                            "command": "python3 guard.py || exit 2",
                                            "onFailure": "block",
                                        }
                                    ]
                                }
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )

        res_good = self._audit(good_setup)
        self.assertNotIn("PRETOOLUSE_MISSING_ONFAILURE_BLOCK", self._codes(res_good))

    def test_cursor_hooks_fail_open_flagged_and_fail_closed_passes(self) -> None:
        def bad_omitted_setup(root: Path) -> None:
            (root / ".cursor").mkdir()
            (root / ".cursor" / "hooks.json").write_text(
                json.dumps(
                    {
                        "version": 1,
                        "hooks": {
                            "beforeShellExecution": [
                                {"command": ".cursor/hooks/block-rm.sh", "timeout": 10}
                            ],
                            "beforeMCPExecution": [
                                {"command": ".cursor/hooks/check-mcp.sh", "failClosed": False}
                            ],
                            "afterFileEdit": [
                                {"command": ".cursor/hooks/log-edit.sh"}
                            ],
                        },
                    }
                ),
                encoding="utf-8",
            )

        res_bad = self._audit(bad_omitted_setup)
        fail_open_findings = [f for f in res_bad["findings"] if f["code"] == "CURSOR_HOOK_FAIL_OPEN"]
        self.assertEqual(len(fail_open_findings), 2)
        severities = sorted(f["severity"] for f in fail_open_findings)
        self.assertEqual(severities, ["HIGH", "MEDIUM"])

        def good_setup(root: Path) -> None:
            (root / ".cursor").mkdir()
            (root / ".cursor" / "hooks.json").write_text(
                json.dumps(
                    {
                        "version": 1,
                        "hooks": {
                            "beforeShellExecution": [
                                {"command": ".cursor/hooks/block-rm.sh", "timeout": 10, "failClosed": True}
                            ],
                            "beforeMCPExecution": [
                                {"command": ".cursor/hooks/check-mcp.sh", "failClosed": True}
                            ],
                            "afterFileEdit": [
                                {"command": ".cursor/hooks/log-edit.sh"}
                            ],
                        },
                    }
                ),
                encoding="utf-8",
            )

        res_good = self._audit(good_setup)
        self.assertNotIn("CURSOR_HOOK_FAIL_OPEN", self._codes(res_good))

    def test_empty_claude_dir_does_not_trigger_high_unignored_finding(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text("node_modules/\n", encoding="utf-8")

        res = self._audit(setup)
        self.assertNotIn("UNIGNORED_CLAUDE_LOCAL_SETTINGS", self._codes(res))

    def test_claude_shared_dir_without_local_settings_is_medium_with_uninspected_limits(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"allow": ["Bash(git status)"]}}), encoding="utf-8")
            (root / ".gitignore").write_text("node_modules/\n", encoding="utf-8")

        res = self._audit(setup)
        matches = [f for f in res["findings"] if f["code"] == "UNIGNORED_CLAUDE_LOCAL_SETTINGS"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["severity"], "MEDIUM")
        self.assertIn("Static observation", matches[0]["summary"])
        self.assertIn("global gitignore", matches[0]["summary"])

    def test_dockerfile_without_claude_dir_does_not_flag_claude_exposure(self) -> None:
        def setup(root: Path) -> None:
            (root / "Dockerfile").write_text("FROM python:3.12-slim\nCOPY . /app\n", encoding="utf-8")

        res = self._audit(setup)
        self.assertNotIn("DOCKER_COPY_EXPOSES_CLAUDE_SETTINGS", self._codes(res))

    def test_multistage_dockerfile_earlier_copy_is_not_high(self) -> None:
        def setup(root: Path) -> None:
            (root / ".claude").mkdir()
            (root / ".claude" / "settings.local.json").write_text("{}", encoding="utf-8")
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / "Dockerfile").write_text(
                "FROM node:20 AS builder\n"
                "WORKDIR /src\n"
                "COPY . .\n"
                "RUN npm run build\n"
                "\n"
                "FROM nginx:alpine\n"
                "COPY --from=builder /src/dist /usr/share/nginx/html\n",
                encoding="utf-8",
            )

        res = self._audit(setup)
        matches = [f for f in res["findings"] if f["code"] == "DOCKER_COPY_EXPOSES_CLAUDE_SETTINGS"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["severity"], "LOW")
        self.assertIn("unverified", matches[0]["summary"].lower())

    def test_cli_exit_code_2_and_structured_error_on_missing_or_file_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "does-not-exist"
            proc_json = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--json", str(missing)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_json.returncode, 2)
            self.assertNotIn("Traceback", proc_json.stderr)
            payload = json.loads(proc_json.stdout)
            self.assertEqual(payload["status"], "ERROR")
            self.assertEqual(payload["error"]["type"], "FileNotFoundError")

            not_a_dir = Path(td) / "plain.txt"
            not_a_dir.write_text("hello", encoding="utf-8")
            proc_file = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), str(not_a_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_file.returncode, 2)
            self.assertNotIn("Traceback", proc_file.stderr)
            self.assertIn("[ERROR]", proc_file.stderr)

    def test_empty_directory_reports_no_targets_instead_of_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            res = auditor.audit_directory(td)
            self.assertEqual(res["status"], "NO_TARGETS")
            self.assertTrue(res["no_targets"])
            self.assertEqual(res["target_count"], 0)

            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--json", td],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "NO_TARGETS")
            self.assertTrue(payload["no_targets"])
            self.assertEqual(payload["error_count"], 0)

    def test_corrupted_mcp_json_returns_error_exit_2_never_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".mcp.json").write_text("{broken json", encoding="utf-8")

            proc_json = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--json", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_json.returncode, 2, msg=proc_json.stdout + proc_json.stderr)
            self.assertNotIn("Traceback", proc_json.stderr)
            payload = json.loads(proc_json.stdout)
            self.assertEqual(payload["status"], "ERROR")
            self.assertEqual(payload["error_count"], 1)
            self.assertEqual(payload["errors"][0]["file"], ".mcp.json")
            self.assertEqual(payload["errors"][0]["type"], "JSONDecodeError")

            proc_txt = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_txt.returncode, 2)
            self.assertIn("[ERROR]", proc_txt.stderr)
            self.assertIn(".mcp.json", proc_txt.stderr)

    def test_corrupted_claude_settings_redacts_secrets_and_exits_2(self) -> None:
        raw_secret = "sk-proj-secretval1234567890abcd"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".claude").mkdir()
            (root / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            (root / ".claude" / "settings.local.json").write_text(
                f'{{"permissions": {{"allow": ["Bash(curl -H Bearer {raw_secret})"]',
                encoding="utf-8",
            )

            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--json", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn(raw_secret, proc.stdout)
            self.assertNotIn(raw_secret, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "ERROR")
            self.assertEqual(payload["error_count"], 1)
            self.assertEqual(payload["finding_count"], 1)
            self.assertEqual(payload["findings"][0]["code"], "CLAUDE_LOCAL_INLINE_SECRET")
            self.assertIn("[REDACTED]", payload["findings"][0]["summary"])

    def test_non_object_json_and_broken_cursor_hooks_return_error_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".cursor").mkdir()
            (root / ".cursor" / "hooks.json").write_text("[]", encoding="utf-8")
            (root / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"docs": {"command": "npx", "args": ["-y", "pkg@latest"]}}}),
                encoding="utf-8",
            )

            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--json", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "ERROR")
            self.assertEqual(payload["error_count"], 1)
            self.assertEqual(payload["errors"][0]["type"], "InvalidConfigStructure")
            self.assertEqual(payload["errors"][0]["file"], ".cursor/hooks.json")
            codes = {f["code"] for f in payload["findings"]}
            self.assertIn("MCP_UNPINNED_NPX", codes)

    def test_invalid_utf8_config_returns_error_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".mcp.json").write_bytes(b"\xff\xfe\x00\x00invalid-utf8")

            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--json", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "ERROR")
            self.assertEqual(payload["error_count"], 1)
            self.assertEqual(payload["errors"][0]["type"], "UnicodeDecodeError")

    def test_unreadable_file_returns_error_exit_2(self) -> None:
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("Permission checks are bypassed when running as root")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mcp = root / ".mcp.json"
            mcp.write_text('{"mcpServers": {}}', encoding="utf-8")
            os.chmod(mcp, 0o000)
            try:
                proc = subprocess.run(
                    [sys.executable, str(SCRIPT_PATH), "--json", str(root)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            finally:
                os.chmod(mcp, 0o600)
            self.assertEqual(proc.returncode, 2)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "ERROR")
            self.assertEqual(payload["error_count"], 1)
            self.assertEqual(payload["errors"][0]["file"], ".mcp.json")


if __name__ == "__main__":
    unittest.main()
