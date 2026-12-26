#!/usr/bin/env python3
"""Thin CLI wrapper delegating all audit logic to the vendored upstream engine.

The single source of truth for all rules, statuses, JSON output, and exit codes
is seankwon816/ai-coding-agent-tips (scripts/audit_agent_configs.py), bundled
offline at build time as _upstream_audit.py with provenance in UPSTREAM_SOURCE.json.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import sys
from types import ModuleType

__version__ = "0.2.0"


def _load_upstream_engine() -> ModuleType:
    if __package__:
        from . import _upstream_audit as mod

        return mod
    engine_path = Path(__file__).resolve().with_name("_upstream_audit.py")
    spec = importlib.util.spec_from_file_location("_upstream_audit", engine_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load bundled upstream auditor at {engine_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("_upstream_audit", mod)
    spec.loader.exec_module(mod)
    return mod


def _load_upstream_source() -> dict[str, object]:
    meta_path = Path(__file__).resolve().with_name("UPSTREAM_SOURCE.json")
    return json.loads(meta_path.read_text(encoding="utf-8"))


_engine = _load_upstream_engine()
UPSTREAM_SOURCE: dict[str, object] = _load_upstream_source()

Finding = _engine.Finding
ScanError = _engine.ScanError
audit_directory = _engine.audit_directory

__all__ = ["Finding", "ScanError", "UPSTREAM_SOURCE", "__version__", "audit_directory", "main"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="claude-config-audit",
        description=(
            "Zero-dependency local auditor for Claude Code, Cursor, Codex, and MCP config files. "
            "Exit 0 = PASS or NO_TARGETS, 1 = FAIL (findings), 2 = ERROR (unreadable/malformed config)."
        ),
    )
    ap.add_argument("path", nargs="?", default=".", help="Project root directory to scan (default: .)")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    forwarded: list[str] = []
    if args.json:
        forwarded.append("--json")
    forwarded.extend(["--", args.path])
    return int(_engine.main(forwarded))


if __name__ == "__main__":
    raise SystemExit(main())
