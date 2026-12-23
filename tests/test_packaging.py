from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class PackagingTests(unittest.TestCase):
    def test_npm_bundled_cli_matches_python_package(self) -> None:
        pkg_cli = (ROOT / "src/claude_config_audit/cli.py").read_text(encoding="utf-8")
        npm_cli = (ROOT / "npm/py/cli.py").read_text(encoding="utf-8")
        self.assertEqual(pkg_cli, npm_cli)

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

    def test_zero_em_en_dashes_in_readme_and_svg(self) -> None:
        for rel in ("README.md", "CHANGELOG.md", "assets/terminal-preview.svg"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"em dash found in {rel}")
            self.assertNotIn("\u2013", text, f"en dash found in {rel}")

    def test_cli_version_flag(self) -> None:
        env = {"PYTHONPATH": str(ROOT / "src")}
        res = subprocess.run(
            [sys.executable, "-m", "claude_config_audit.cli", "--version"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(res.returncode, 0)
        self.assertIn("0.1.0", res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
