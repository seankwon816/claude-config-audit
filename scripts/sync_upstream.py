#!/usr/bin/env python3
"""Sync and verify the vendored upstream auditor from ai-coding-agent-tips.

Offline only: reads a local checkout of scripts/audit_agent_configs.py when
syncing and verifies byte-for-byte parity plus provenance hashes in --check mode.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src" / "claude_config_audit"
NPM_PY_DIR = ROOT / "npm" / "py"
NPM_PKG_PATH = ROOT / "npm" / "package.json"

SOURCE_REPO = "seankwon816/ai-coding-agent-tips"
SOURCE_PATH = "scripts/audit_agent_configs.py"
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
RULE_CODE_RE = re.compile(r'code="([A-Z0-9_]+)"')
FORBIDDEN_NETWORK_MODULES = frozenset(
    {"urllib", "http", "socket", "requests", "httpx", "aiohttp", "ftplib", "smtplib"}
)
REQUIRED_NPM_FILES = (
    "bin/cli.js",
    "py/cli.py",
    "py/_upstream_audit.py",
    "py/UPSTREAM_SOURCE.json",
    "README.md",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _extract_rule_codes(source_text: str) -> list[str]:
    return sorted(set(RULE_CODE_RE.findall(source_text)))


def _assert_no_network_imports(source_text: str, label: str) -> None:
    tree = ast.parse(source_text, filename=label)
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top in FORBIDDEN_NETWORK_MODULES:
                    found.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".", 1)[0]
            if top in FORBIDDEN_NETWORK_MODULES:
                found.append(node.module)
    if found:
        raise ValueError(f"Network module import(s) forbidden in {label}: {sorted(set(found))}")


def sync_from_source(source_file: Path, commit: str) -> dict[str, object]:
    commit = commit.strip().lower()
    if not COMMIT_RE.match(commit):
        raise ValueError(f"Expected 40-char lowercase hex commit SHA, got: {commit!r}")
    if not source_file.is_file():
        raise FileNotFoundError(f"Upstream source file not found: {source_file}")

    raw_bytes = source_file.read_bytes()
    source_text = raw_bytes.decode("utf-8")
    _assert_no_network_imports(source_text, str(source_file))

    cli_path = SRC_DIR / "cli.py"
    cli_bytes = cli_path.read_bytes()
    _assert_no_network_imports(cli_bytes.decode("utf-8"), str(cli_path))

    rule_codes = _extract_rule_codes(source_text)
    metadata: dict[str, object] = {
        "byte_size": len(raw_bytes),
        "rule_count": len(rule_codes),
        "sha256": _sha256_bytes(raw_bytes),
        "source_commit": commit,
        "source_path": SOURCE_PATH,
        "source_repo": SOURCE_REPO,
    }
    meta_bytes = (json.dumps(metadata, indent=2, sort_keys=True) + "\n").encode("utf-8")

    NPM_PY_DIR.mkdir(parents=True, exist_ok=True)
    (SRC_DIR / "_upstream_audit.py").write_bytes(raw_bytes)
    (NPM_PY_DIR / "_upstream_audit.py").write_bytes(raw_bytes)
    (NPM_PY_DIR / "cli.py").write_bytes(cli_bytes)
    (SRC_DIR / "UPSTREAM_SOURCE.json").write_bytes(meta_bytes)
    (NPM_PY_DIR / "UPSTREAM_SOURCE.json").write_bytes(meta_bytes)
    return metadata


def check_sync() -> dict[str, object]:
    meta_path = SRC_DIR / "UPSTREAM_SOURCE.json"
    engine_path = SRC_DIR / "_upstream_audit.py"
    cli_path = SRC_DIR / "cli.py"
    npm_meta_path = NPM_PY_DIR / "UPSTREAM_SOURCE.json"
    npm_engine_path = NPM_PY_DIR / "_upstream_audit.py"
    npm_cli_path = NPM_PY_DIR / "cli.py"

    for p in (meta_path, engine_path, cli_path, npm_meta_path, npm_engine_path, npm_cli_path):
        if not p.is_file():
            raise FileNotFoundError(f"Required synced artifact missing: {p.relative_to(ROOT)}")

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if meta.get("source_repo") != SOURCE_REPO or meta.get("source_path") != SOURCE_PATH:
        raise ValueError(f"Unexpected upstream provenance: {meta}")
    if not COMMIT_RE.match(str(meta.get("source_commit", ""))):
        raise ValueError(f"Invalid source_commit in UPSTREAM_SOURCE.json: {meta.get('source_commit')!r}")

    engine_bytes = engine_path.read_bytes()
    engine_text = engine_bytes.decode("utf-8")
    actual_sha = _sha256_bytes(engine_bytes)
    actual_size = len(engine_bytes)
    actual_rules = _extract_rule_codes(engine_text)

    if actual_sha != meta.get("sha256"):
        raise ValueError(f"SHA-256 mismatch: expected {meta.get('sha256')}, got {actual_sha}")
    if actual_size != meta.get("byte_size"):
        raise ValueError(f"Byte size mismatch: expected {meta.get('byte_size')}, got {actual_size}")
    if len(actual_rules) != meta.get("rule_count"):
        raise ValueError(f"Rule count mismatch: expected {meta.get('rule_count')}, got {len(actual_rules)}")

    _assert_no_network_imports(engine_text, str(engine_path.relative_to(ROOT)))
    cli_bytes = cli_path.read_bytes()
    _assert_no_network_imports(cli_bytes.decode("utf-8"), str(cli_path.relative_to(ROOT)))

    if npm_engine_path.read_bytes() != engine_bytes:
        raise ValueError("npm/py/_upstream_audit.py diverges from src/claude_config_audit/_upstream_audit.py")
    if npm_cli_path.read_bytes() != cli_bytes:
        raise ValueError("npm/py/cli.py diverges from src/claude_config_audit/cli.py")
    if npm_meta_path.read_bytes() != meta_path.read_bytes():
        raise ValueError("npm/py/UPSTREAM_SOURCE.json diverges from src/claude_config_audit/UPSTREAM_SOURCE.json")

    npm_pkg = json.loads(NPM_PKG_PATH.read_text(encoding="utf-8"))
    npm_files = set(npm_pkg.get("files", []))
    missing_files = [f for f in REQUIRED_NPM_FILES if f not in npm_files]
    if missing_files:
        raise ValueError(f"npm/package.json files list missing required entries: {missing_files}")

    return meta


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Sync or verify the vendored upstream auditor from ai-coding-agent-tips."
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Verify vendored engine parity and hashes offline")
    mode.add_argument("--source", type=Path, help="Local path to ai-coding-agent-tips/scripts/audit_agent_configs.py")
    ap.add_argument("--commit", help="Pinned 40-char git commit SHA of the upstream file (required with --source)")
    args = ap.parse_args(argv)

    try:
        if args.check:
            meta = check_sync()
            print(
                f"OK: vendored upstream engine matches {meta['source_repo']}@{str(meta['source_commit'])[:12]} "
                f"(sha256={meta['sha256']}, bytes={meta['byte_size']}, rules={meta['rule_count']})"
            )
            return 0
        if not args.commit:
            ap.error("--commit is required when using --source")
        meta = sync_from_source(args.source, args.commit)
        check_sync()
        print(
            f"SYNCED: {meta['source_repo']}@{str(meta['source_commit'])[:12]} "
            f"(sha256={meta['sha256']}, bytes={meta['byte_size']}, rules={meta['rule_count']})"
        )
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
