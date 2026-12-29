"""Prose hygiene, unpublished command guard, security policy, workflow pinning, and install smoke tests."""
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
import venv

ROOT = pathlib.Path(__file__).resolve().parents[1]

PRODUCT_RE = re.compile(
    r"\b(?:for[- ]?agent|clev[- ]?agent|giv[- ]?agent)\b|foragent\.io|clevagent\.io|givagent\.io|foragent-skills|givagent-mcp",
    re.I,
)
REMOTE_PIPE_EXEC_RE = re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:python3?|sh|bash)\b", re.I)
UNPUBLISHED_SHORT_CMD_RE = re.compile(
    r"(?:^|[\s$`(])(?:uvx\s+claude-config-audit|npx\s+(?:-y\s+)?claude-config-audit|pip3?\s+install\s+claude-config-audit)\b",
    re.M,
)
FENCED_BLOCK_RE = re.compile(r"```[^\n]*\n(.*?)```", re.S)
ACTION_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.M)
PINNED_SHA_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
EXPECTED_GIT_UVX_CMD = (
    "uvx --from git+https://github.com/seankwon816/claude-config-audit claude-config-audit ."
)


class ProseAndHygieneTests(unittest.TestCase):
    def _public_text_files(self) -> list[pathlib.Path]:
        return [
            ROOT / "README.md",
            ROOT / "npm/README.md",
            ROOT / "CHANGELOG.md",
            ROOT / "SECURITY.md",
            ROOT / "assets/terminal-preview.svg",
            ROOT / "pyproject.toml",
            ROOT / "npm/package.json",
        ]

    def test_zero_product_mentions_in_public_docs_and_metadata(self) -> None:
        for path in self._public_text_files():
            text = path.read_text(encoding="utf-8")
            match = PRODUCT_RE.search(text)
            if match is not None:
                self.fail(
                    f"Disallowed product mention {match.group(0)!r} found in {path.relative_to(ROOT)}"
                )

    def test_zero_em_en_dashes_across_docs_svg_and_workflows(self) -> None:
        paths = self._public_text_files() + sorted((ROOT / ".github/workflows").glob("*.yml"))
        for path in paths:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"em dash found in {path.relative_to(ROOT)}")
            self.assertNotIn("\u2013", text, f"en dash found in {path.relative_to(ROOT)}")

    def test_no_unsafe_remote_pipe_exec_commands(self) -> None:
        for rel in ("README.md", "npm/README.md", "SECURITY.md", "assets/terminal-preview.svg"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertIsNone(
                REMOTE_PIPE_EXEC_RE.search(text),
                f"Unsafe remote pipe-to-exec command found in {rel}",
            )

    def test_svg_and_code_blocks_do_not_advertise_unpublished_short_commands(self) -> None:
        svg_text = (ROOT / "assets/terminal-preview.svg").read_text(encoding="utf-8")
        self.assertIn(EXPECTED_GIT_UVX_CMD, svg_text)
        self.assertIsNone(
            UNPUBLISHED_SHORT_CMD_RE.search(svg_text),
            "assets/terminal-preview.svg must not advertise unpublished short registry commands",
        )

        readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
        gated = "workflow_dispatch" in readme_text
        if gated:
            for rel in ("README.md", "npm/README.md"):
                doc_text = (ROOT / rel).read_text(encoding="utf-8")
                for block in FENCED_BLOCK_RE.findall(doc_text):
                    self.assertIsNone(
                        UNPUBLISHED_SHORT_CMD_RE.search(block),
                        f"Fenced code block in {rel} advertises unpublished command: {block.strip()[:120]}",
                    )

    def test_security_policy_exists_with_private_reporting(self) -> None:
        sec_path = ROOT / "SECURITY.md"
        self.assertTrue(sec_path.is_file(), "SECURITY.md must exist at repository root")
        text = sec_path.read_text(encoding="utf-8")
        self.assertIn("security/advisories/new", text)
        self.assertIn("sean@sjksystems.com", text)
        self.assertIn("Never paste real API keys", text)

    def test_workflows_have_explicit_permissions_and_pinned_action_shas(self) -> None:
        workflows = sorted((ROOT / ".github/workflows").glob("*.yml"))
        self.assertGreaterEqual(len(workflows), 3)
        for wf in workflows:
            text = wf.read_text(encoding="utf-8")
            self.assertRegex(
                text,
                r"(?m)^permissions:\s*\n\s+contents:\s*read\b",
                f"{wf.name} must declare explicit top-level 'permissions: contents: read'",
            )
            uses = ACTION_USES_RE.findall(text)
            self.assertGreater(len(uses), 0, f"{wf.name} has no action uses entries")
            for ref in uses:
                self.assertRegex(
                    ref,
                    PINNED_SHA_RE,
                    f"{wf.name} must pin action to a 40-char commit SHA, got: {ref}",
                )
            if wf.name == "ci.yml":
                self.assertNotIn("id-token: write", text, "ci.yml must not request write OIDC permissions")

    def test_clean_isolated_install_smoke_all_four_states(self) -> None:
        """Verify an isolated installed binary handles NO_TARGETS, PASS, FAIL, and ERROR."""
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            venv_dir = base / "venv"
            uv_bin = shutil.which("uv")
            cli_bin: pathlib.Path | None = None

            if uv_bin:
                # Try offline first; if hatchling wheel is cached, installs cleanly with zero network.
                mk = subprocess.run([uv_bin, "venv", str(venv_dir)], capture_output=True, text=True)
                self.assertEqual(mk.returncode, 0, mk.stderr + mk.stdout)
                vpy = venv_dir / "bin" / "python"
                inst = subprocess.run(
                    [uv_bin, "pip", "install", "--python", str(vpy), "--no-deps", "--offline", str(ROOT)],
                    capture_output=True,
                    text=True,
                )
                if inst.returncode == 0 and (venv_dir / "bin" / "claude-config-audit").is_file():
                    cli_bin = venv_dir / "bin" / "claude-config-audit"

            if cli_bin is None:
                # Pure stdlib fallback: install package tree and console script shim into isolated venv.
                if not venv_dir.exists():
                    venv.EnvBuilder(with_pip=False).create(venv_dir)
                vpy = venv_dir / "bin" / "python"
                site_res = subprocess.run(
                    [str(vpy), "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                purelib = pathlib.Path(site_res.stdout.strip())
                shutil.copytree(ROOT / "src" / "claude_config_audit", purelib / "claude_config_audit")
                cli_bin = venv_dir / "bin" / "claude-config-audit"
                cli_bin.write_text(
                    f"#!{vpy}\nfrom claude_config_audit.cli import main\nraise SystemExit(main())\n",
                    encoding="utf-8",
                )
                cli_bin.chmod(0o755)

            clean_env = {"PATH": os.environ.get("PATH", ""), "HOME": str(base)}

            # 1. NO_TARGETS -> exit 0
            empty_dir = base / "empty"
            empty_dir.mkdir()
            r0 = subprocess.run([str(cli_bin), str(empty_dir), "--json"], capture_output=True, text=True, env=clean_env)
            self.assertEqual(r0.returncode, 0, r0.stderr + r0.stdout)
            self.assertEqual(json.loads(r0.stdout)["status"], "NO_TARGETS")

            # 2. PASS -> exit 0
            pass_dir = base / "pass"
            pass_dir.mkdir()
            (pass_dir / "AGENTS.md").write_text("# Team rules\nKeep diffs small.\n", encoding="utf-8")
            r1 = subprocess.run([str(cli_bin), str(pass_dir), "--json"], capture_output=True, text=True, env=clean_env)
            self.assertEqual(r1.returncode, 0, r1.stderr + r1.stdout)
            p1 = json.loads(r1.stdout)
            self.assertEqual(p1["status"], "PASS")
            self.assertEqual(p1["target_count"], 1)

            # 3. FAIL -> exit 1
            fail_dir = base / "fail"
            fail_dir.mkdir()
            (fail_dir / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"x": {"command": "npx", "args": ["-y", "demo@latest"]}}}),
                encoding="utf-8",
            )
            r2 = subprocess.run([str(cli_bin), str(fail_dir), "--json"], capture_output=True, text=True, env=clean_env)
            self.assertEqual(r2.returncode, 1, r2.stderr + r2.stdout)
            self.assertEqual(json.loads(r2.stdout)["status"], "FAIL")

            # 4. ERROR -> exit 2 with malformed JSON redaction
            err_dir = base / "err"
            (err_dir / ".claude").mkdir(parents=True)
            (err_dir / ".gitignore").write_text(".claude/\n", encoding="utf-8")
            sentinel = "_".join(["fixture", "redacted", "value", "0000"])
            (err_dir / ".claude/settings.local.json").write_text(
                f'{{"env": {{"DEMO_VAL": "{sentinel}"',
                encoding="utf-8",
            )
            r3 = subprocess.run([str(cli_bin), str(err_dir), "--json"], capture_output=True, text=True, env=clean_env)
            self.assertEqual(r3.returncode, 2, r3.stderr + r3.stdout)
            self.assertEqual(json.loads(r3.stdout)["status"], "ERROR")
            self.assertNotIn(sentinel, r3.stdout)
            self.assertNotIn(sentinel, r3.stderr)


if __name__ == "__main__":
    unittest.main()
