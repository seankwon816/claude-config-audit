from __future__ import annotations

import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class PackagingTests(unittest.TestCase):
    def test_npm_bundled_cli_matches_python_package(self) -> None:
        pkg_cli = (ROOT / "src/claude_config_audit/cli.py").read_text(encoding="utf-8")
        npm_cli = (ROOT / "npm/py/cli.py").read_text(encoding="utf-8")
        self.assertEqual(pkg_cli, npm_cli)

    def test_zero_em_en_dashes_in_readme_and_svg(self) -> None:
        for rel in ("README.md", "assets/terminal-preview.svg"):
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
