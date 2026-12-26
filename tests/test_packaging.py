from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXPECTED_UPSTREAM_COMMIT = "2f7bc54b3d606631be2cf983e351436c47db68f3"
EXPECTED_UPSTREAM_SHA256 = "4ddf6427e5c20bc27a62fb5a840846d96769665a3032dbadbea755905356fd67"


class PackagingTests(unittest.TestCase):
    def test_sync_upstream_check_script_passes(self) -> None:
        res = subprocess.run(
            [sys.executable, str(ROOT / "scripts/sync_upstream.py"), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr + res.stdout)
        self.assertIn(EXPECTED_UPSTREAM_SHA256, res.stdout)

    def test_upstream_source_provenance_matches_pinned_commit(self) -> None:
        meta = json.loads(
            (ROOT / "src/claude_config_audit/UPSTREAM_SOURCE.json").read_text(encoding="utf-8")
        )
        self.assertEqual(meta["source_repo"], "seankwon816/ai-coding-agent-tips")
        self.assertEqual(meta["source_path"], "scripts/audit_agent_configs.py")
        self.assertEqual(meta["source_commit"], EXPECTED_UPSTREAM_COMMIT)
        self.assertEqual(meta["sha256"], EXPECTED_UPSTREAM_SHA256)
        self.assertEqual(meta["byte_size"], 51081)
        self.assertEqual(meta["rule_count"], 25)

    def test_npm_bundled_files_match_python_package(self) -> None:
        for rel_src, rel_npm in (
            ("src/claude_config_audit/cli.py", "npm/py/cli.py"),
            ("src/claude_config_audit/_upstream_audit.py", "npm/py/_upstream_audit.py"),
            ("src/claude_config_audit/UPSTREAM_SOURCE.json", "npm/py/UPSTREAM_SOURCE.json"),
        ):
            self.assertEqual(
                (ROOT / rel_src).read_bytes(),
                (ROOT / rel_npm).read_bytes(),
                f"{rel_npm} must be byte-for-byte identical to {rel_src}",
            )

    def test_versions_match_across_manifests_and_cli(self) -> None:
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        py_m = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M)
        self.assertIsNotNone(py_m, "version missing from pyproject.toml")
        py_ver = py_m.group(1)

        npm_pkg = json.loads((ROOT / "npm/package.json").read_text(encoding="utf-8"))
        npm_ver = npm_pkg["version"]

        src_cli = (ROOT / "src/claude_config_audit/cli.py").read_text(encoding="utf-8")
        cli_m = re.search(r'^__version__\s*=\s*"([^"]+)"', src_cli, re.M)
        self.assertIsNotNone(cli_m, "__version__ missing from cli.py")
        cli_ver = cli_m.group(1)

        self.assertEqual(py_ver, npm_ver)
        self.assertEqual(py_ver, cli_ver)

    def test_publish_workflows_require_manual_dispatch_and_environment(self) -> None:
        for wf_name, env_name in (
            ("publish-npm.yml", "npm-release"),
            ("publish-pypi.yml", "pypi-release"),
        ):
            text = (ROOT / ".github/workflows" / wf_name).read_text(encoding="utf-8")
            self.assertNotRegex(
                text,
                r"(?m)^\s*release\s*:",
                f"{wf_name} must not auto-publish on GitHub release events",
            )
            self.assertRegex(
                text,
                r"(?m)^\s*workflow_dispatch\s*:",
                f"{wf_name} must require manual workflow_dispatch",
            )
            self.assertIn(
                f"environment: {env_name}",
                text,
                f"{wf_name} must bind publishing to deployment environment {env_name}",
            )
            self.assertIn(
                "scripts/sync_upstream.py --check",
                text,
                f"{wf_name} must verify single-source upstream sync before publishing",
            )

    def test_zero_em_en_dashes_in_docs_and_svg(self) -> None:
        for rel in ("README.md", "npm/README.md", "CHANGELOG.md", "assets/terminal-preview.svg"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"em dash found in {rel}")
            self.assertNotIn("\u2013", text, f"en dash found in {rel}")

    def test_cli_version_flag_python_and_npm(self) -> None:
        py_ver = re.search(
            r'^version\s*=\s*"([^"]+)"',
            (ROOT / "pyproject.toml").read_text(encoding="utf-8"),
            re.M,
        )
        assert py_ver is not None
        expected = py_ver.group(1)

        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        res = subprocess.run(
            [sys.executable, "-m", "claude_config_audit.cli", "--version"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn(expected, res.stdout + res.stderr)

        node = shutil.which("node")
        if node:
            npm_res = subprocess.run(
                [node, str(ROOT / "npm/bin/cli.js"), "--version"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(npm_res.returncode, 0)
            self.assertIn(expected, npm_res.stdout + npm_res.stderr)

    def test_four_states_parity_across_upstream_python_and_npm_wrappers(self) -> None:
        node = shutil.which("node")
        upstream = ROOT / "src/claude_config_audit/_upstream_audit.py"
        env_py = dict(os.environ)
        env_py["PYTHONPATH"] = str(ROOT / "src")

        def run_all(target: pathlib.Path, extra: list[str]) -> list[subprocess.CompletedProcess[str]]:
            cmds: list[tuple[list[str], dict[str, str] | None]] = [
                ([sys.executable, "-IS", str(upstream), *extra, str(target)], None),
                ([sys.executable, "-m", "claude_config_audit.cli", *extra, str(target)], env_py),
                ([sys.executable, "-IS", str(ROOT / "npm/py/cli.py"), *extra, str(target)], None),
            ]
            if node:
                cmds.append(([node, str(ROOT / "npm/bin/cli.js"), *extra, str(target)], None))
            return [
                subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
                for cmd, env in cmds
            ]

        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)

            # 1. PASS (exit 0)
            pass_dir = base / "pass_case"
            pass_dir.mkdir()
            (pass_dir / "AGENTS.md").write_text("# Rules\nKeep diffs small.\n", encoding="utf-8")
            procs = run_all(pass_dir, ["--json"])
            for proc in procs:
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout, procs[0].stdout)
                self.assertEqual(json.loads(proc.stdout)["status"], "PASS")

            # 2. NO_TARGETS (exit 0)
            empty_dir = base / "empty_case"
            empty_dir.mkdir()
            procs = run_all(empty_dir, ["--json"])
            for proc in procs:
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout, procs[0].stdout)
                payload = json.loads(proc.stdout)
                self.assertEqual(payload["status"], "NO_TARGETS")
                self.assertTrue(payload["no_targets"])
                self.assertEqual(payload["target_count"], 0)

            # 3. FAIL (exit 1) including rule #25 CURSOR_HOOK_FAIL_OPEN and @latest / wrapper npx
            fail_dir = base / "fail_case"
            (fail_dir / ".cursor").mkdir(parents=True)
            (fail_dir / ".cursor/hooks.json").write_text(
                json.dumps({"version": 1, "hooks": {"beforeShellExecution": [{"command": "check.sh"}]}}),
                encoding="utf-8",
            )
            (fail_dir / ".mcp.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "docs": {"command": "npx", "args": ["-y", "example-mcp@latest"]},
                            "wrapped": {"command": "sh", "args": ["-c", "npx -y wrapped-mcp"]},
                        }
                    }
                ),
                encoding="utf-8",
            )
            procs = run_all(fail_dir, ["--json"])
            for proc in procs:
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(proc.stdout, procs[0].stdout)
                payload = json.loads(proc.stdout)
                self.assertEqual(payload["status"], "FAIL")
                codes = {f["code"] for f in payload["findings"]}
                self.assertIn("CURSOR_HOOK_FAIL_OPEN", codes)
                self.assertIn("MCP_UNPINNED_NPX", codes)

            # 4. ERROR (exit 2) on malformed JSON with secret redaction and non-object JSON
            err_dir = base / "error_case"
            (err_dir / ".claude").mkdir(parents=True)
            (err_dir / ".cursor").mkdir(parents=True)
            (err_dir / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            secret = "sk-proj-paritysecretvalue1234567890"
            (err_dir / ".claude/settings.local.json").write_text(
                f'{{"env": {{"API_KEY": "{secret}"',
                encoding="utf-8",
            )
            (err_dir / ".cursor/hooks.json").write_text("[]", encoding="utf-8")
            procs = run_all(err_dir, ["--json"])
            for proc in procs:
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stdout, procs[0].stdout)
                self.assertNotIn(secret, proc.stdout)
                self.assertNotIn(secret, proc.stderr)
                payload = json.loads(proc.stdout)
                self.assertEqual(payload["status"], "ERROR")
                self.assertEqual(payload["error_count"], 2)


if __name__ == "__main__":
    unittest.main()
