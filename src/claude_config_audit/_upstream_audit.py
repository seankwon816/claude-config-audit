#!/usr/bin/env python3
"""Zero-dependency local auditor for AI coding agent config and secret-leak hazards.

Checks local project configuration files (read-only) for:
1. Inline API secrets written into .claude/settings.local.json or .claude/settings.json
2. Missing .claude/ exclusions in .gitignore when local Claude settings exist
3. Dockerfile COPY . . / ADD . . builds lacking .claude/ exclusions in .dockerignore
4. CLAUDE.local.md silently shadowing a shared AGENTS.md without @AGENTS.md
5. Codebase-ownership prompts in CLAUDE.md/AGENTS.md and wildcard/inline-secret/unpinned-npx traps in .mcp.json
6. Blocking Claude Code hooks using non-blocking exit 1 or out-of-range autoCompactWindow values
7. Claude Code sandbox gaps: unmirrored filesystem.denyRead paths (bypassed by built-in Read), allowUnsandboxedCommands/excludedCommands escape hatches, and bypassPermissions defaults
8. Blanket wildcard permissions.allow rules (Bash, Bash(*), WebFetch(*), mcp__*, *) that remove action approval gates
9. Auto-approval of all project MCP servers (enableAllProjectMcpServers: true) and unsafe MCP skill/resource rules (wildcard Skill(mcp__*) allows or unblocked ReadMcpResourceTool)
10. Persistent ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN inside .claude/settings*.json env (overrides subscription login)
11. Invalid or overridden promptCacheTtl / subagentPromptCacheTtl values and lingering DISABLE_PROMPT_CACHING* flags
12. Local .env files present alongside .claude/settings*.json without Read(...) rules in permissions.deny
13. Cursor/Grok Build .cursor/hooks.json gating hooks omitting failClosed: true (default fail-open) and .cursor/mcp.json hazards

Usage:
  python3 -IS scripts/audit_agent_configs.py [PATH] [--json]

Exit codes:
  0  PASS (targets checked, 0 findings, 0 errors) or NO_TARGETS (0 supported target files)
  1  FAIL (one or more findings detected, 0 read/parse errors)
  2  ERROR (missing/non-directory path, unreadable file, or malformed JSON config)
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from fnmatch import fnmatch
import json
from pathlib import Path
import re
import sys
from typing import Iterable

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"}

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/API key", re.compile(r"\bsk-[A-Za-z0-9_-]{12,}")),
    ("GitHub classic token", re.compile(r"\bghp_[A-Za-z0-9]{16,}")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{12,}")),
    ("Slack bot token", re.compile(r"\bxoxb-[0-9A-Za-z-]+")),
    ("Bearer/Authorization header", re.compile(r"\b(?:Bearer|Authorization:?)\s+[A-Za-z0-9._-]{12,}", re.I)),
    (
        "Inline key/token header or env",
        re.compile(
            r"(?:\b[A-Z0-9_]*(?:API[-_]?KEY|TOKEN|SECRET|PASSWORD)\b|X-[A-Z0-9-]*KEY)\s*[:=]\s*['\"]?(?!\$)[A-Za-z0-9._-]{10,}",
            re.I,
        ),
    ),
    ("URL with embedded credentials", re.compile(r"https?://[^/\s:@]+:[^/\s@]+@[^\s]+")),
)

OWNERSHIP_RE = re.compile(
    r"\b(?:owner\s+and\s+long-term\s+maintainer|you\s+own\s+this\s+codebase|long-term\s+maintainer\s+of\s+this\s+codebase)\b",
    re.I,
)
DOCKER_FROM_RE = re.compile(r"(?im)^\s*FROM\s+")
DOCKER_COPY_DOT_RE = re.compile(r"(?im)^\s*(?:COPY|ADD)(?:\s+--[^\s=]+=\S+)*\s+\.(?:\s|$)")
DOCKER_COPY_FROM_FLAG_RE = re.compile(r"(?i)--from=\S+")
BLOCKING_HOOK_EVENTS = (
    "PreToolUse",
    "UserPromptSubmit",
    "Stop",
    "SubagentStop",
    "TaskCompleted",
    "TaskCreated",
    "TeammateIdle",
    "ConfigChange",
    "ElicitationResult",
)
CURSOR_BLOCKING_HOOK_EVENTS = (
    "beforeShellExecution",
    "beforeMCPExecution",
    "beforeReadFile",
    "beforeTabFileRead",
    "beforeSubmitPrompt",
    "preToolUse",
)
HOOK_EXIT1_RE = re.compile(r"(?:^|[;&|]\s*|\bthen\s+)exit\s+1\b")
HOOK_EXIT2_RE = re.compile(r"\bexit\s+2\b")
COMPACT_ENV_RE = re.compile(r"^(\d+)([kKmM])?$")
MCP_CREDENTIAL_KEY_RE = re.compile(r"(?:API[-_]?KEY|TOKEN|SECRET|PASSWORD|AUTHORIZATION)$", re.I)
BROAD_ALLOW_WILDCARD_RE = re.compile(
    r"^(?:\*|Bash(?:\((?:\*|\*:\*|:\*)\))?|WebFetch(?:\((?:\*|domain:\*)\))?|mcp__\*+(?:__\*+)?)$"
)
PLACEHOLDER_SECRET_RE = re.compile(r"^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|(?:YOUR|REPLACE|EXAMPLE|DUMMY|TEST)[-_A-Z0-9]*|x{4,})$", re.I)
MCP_SKILL_RULE_RE = re.compile(r"^Skill\(mcp__[^)]+\)$")
MCP_SKILL_WILDCARD_RE = re.compile(r"^Skill\(mcp__[^)]*\*[^)]*\)$")


@dataclass
class Finding:
    code: str
    severity: str
    file: str
    summary: str
    fix: str


@dataclass
class ScanError:
    file: str
    type: str
    message: str


def redact_match(raw: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) <= 8:
        return "[REDACTED]"
    return f"{cleaned[:4]}...{cleaned[-4:]} [REDACTED]"


def _read_file_text(rel: str, fp: Path, errors: list[ScanError]) -> str | None:
    try:
        raw_bytes = fp.read_bytes()
    except OSError as exc:
        detail = exc.strerror or "I/O error"
        errors.append(
            ScanError(
                file=rel,
                type=type(exc).__name__,
                message=f"Could not read {rel}: {detail}.",
            )
        )
        return None
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        errors.append(
            ScanError(
                file=rel,
                type="UnicodeDecodeError",
                message=f"{rel} is not valid UTF-8 and could not be inspected.",
            )
        )
        return None


def _parse_json_object(rel: str, raw_text: str, errors: list[ScanError]) -> dict[str, object] | None:
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        errors.append(
            ScanError(
                file=rel,
                type="JSONDecodeError",
                message=f"Invalid JSON in {rel} (line {exc.lineno}, column {exc.colno}: {exc.msg}).",
            )
        )
        return None
    if not isinstance(parsed, dict):
        errors.append(
            ScanError(
                file=rel,
                type="InvalidConfigStructure",
                message=f"{rel} must contain a top-level JSON object (got {type(parsed).__name__}).",
            )
        )
        return None
    return parsed


def _collect_strings(obj: object) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, list):
        for item in obj:
            yield from _collect_strings(item)
    elif isinstance(obj, dict):
        for val in obj.values():
            yield from _collect_strings(val)


def _ignore_covers_claude(
    ignore_path: Path,
    rel: str | None = None,
    errors: list[ScanError] | None = None,
) -> bool:
    if not ignore_path.is_file():
        return False
    if errors is not None:
        text = _read_file_text(rel or ignore_path.name, ignore_path, errors)
        if text is None:
            return False
    else:
        text = ignore_path.read_text(encoding="utf-8", errors="ignore")
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip().lstrip("/")
        if not line or line.startswith("!"):
            continue
        norm = line.rstrip("/")
        if norm in {
            ".claude",
            ".claude/*",
            ".claude/**",
            ".claude/settings.local.json",
            "**/.claude",
            "**/.claude/*",
            "**/.claude/**",
            "**/.claude/settings.local.json",
            "settings.local.json",
            "**/settings.local.json",
            "*.local.json",
        }:
            return True
    return False


def _iter_dockerfiles(root: Path) -> Iterable[Path]:
    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_file() and (path.name == "Dockerfile" or path.name.startswith("Dockerfile.")):
            yield path


def _is_valid_compact_window_num(val: object) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and 100000 <= val <= 1000000


def _is_valid_compact_env(raw: object) -> bool:
    if not isinstance(raw, str):
        return False
    m = COMPACT_ENV_RE.match(raw.strip())
    if not m:
        return False
    tokens = int(m.group(1))
    suffix = (m.group(2) or "").lower()
    if suffix == "k":
        tokens *= 1000
    elif suffix == "m":
        tokens *= 1000000
    return 100000 <= tokens <= 1000000


def _check_claude_hooks(rel: str, parsed: dict[str, object], findings: list[Finding]) -> None:
    hooks = parsed.get("hooks")
    if not isinstance(hooks, dict):
        return
    for event in BLOCKING_HOOK_EVENTS:
        entries = hooks.get(event)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            nested = entry.get("hooks")
            hook_objs = nested if isinstance(nested, list) else ([entry] if "command" in entry else [])
            for hook in hook_objs:
                if not isinstance(hook, dict) or hook.get("type", "command") != "command":
                    continue
                if hook.get("onFailure") == "block":
                    continue
                cmd = hook.get("command")
                if not isinstance(cmd, str):
                    continue
                if HOOK_EXIT1_RE.search(cmd) and not HOOK_EXIT2_RE.search(cmd):
                    findings.append(
                        Finding(
                            code="HOOK_EXIT1_NONBLOCKING",
                            severity="HIGH",
                            file=rel,
                            summary=f"{event} command hook uses 'exit 1' without 'exit 2' or onFailure:'block', so Claude Code treats failures as non-blocking errors.",
                            fix="Replace 'exit 1' with '1>&2 || exit 2' (or set onFailure to 'block') so failing gates stop the action.",
                        )
                    )
                elif (
                    event == "PreToolUse"
                    and "onFailure" not in hook
                    and (HOOK_EXIT2_RE.search(cmd) or "permissionDecision" in cmd)
                ):
                    findings.append(
                        Finding(
                            code="PRETOOLUSE_MISSING_ONFAILURE_BLOCK",
                            severity="MEDIUM",
                            file=rel,
                            summary=f"{rel} PreToolUse blocking hook omits onFailure:'block'; if the hook script crashes or times out with exit != 2, Claude Code fails open.",
                            fix="Add \"onFailure\": \"block\" to PreToolUse enforcement hooks so unexpected script crashes block the tool call.",
                        )
                    )


MISPLACED_TOP_LEVEL_WORKTREE_KEYS = ("bgIsolation", "baseRef")


def _check_claude_worktree_nesting(rel: str, parsed: dict[str, object], findings: list[Finding]) -> None:
    bad_keys = [k for k in MISPLACED_TOP_LEVEL_WORKTREE_KEYS if k in parsed]
    if bad_keys:
        joined = ", ".join(bad_keys)
        findings.append(
            Finding(
                code="CLAUDE_MISPLACED_WORKTREE_KEY",
                severity="MEDIUM",
                file=rel,
                summary=f"{rel} places {joined} at the top level, where Claude Code ignores it instead of reading worktree.{bad_keys[0]}.",
                fix="Move bgIsolation and baseRef inside a nested \"worktree\": { ... } object in settings.json.",
            )
        )


def _check_claude_compact_window(rel: str, parsed: dict[str, object], findings: list[Finding]) -> None:
    if "autoCompactWindow" in parsed and not _is_valid_compact_window_num(parsed["autoCompactWindow"]):
        val = parsed["autoCompactWindow"]
        findings.append(
            Finding(
                code="INVALID_AUTO_COMPACT_WINDOW",
                severity="MEDIUM",
                file=rel,
                summary=f"autoCompactWindow={val!r} is outside Claude Code's valid 100000..1000000 token range.",
                fix="Set autoCompactWindow to a token count between 100000 and 1000000 (for example 400000).",
            )
        )
    model_settings = parsed.get("modelSettings")
    if isinstance(model_settings, dict):
        for model_name, cfg in model_settings.items():
            if not isinstance(cfg, dict) or "autoCompactWindow" not in cfg:
                continue
            val = cfg["autoCompactWindow"]
            if val != "auto" and not _is_valid_compact_window_num(val):
                findings.append(
                    Finding(
                        code="INVALID_AUTO_COMPACT_WINDOW",
                        severity="MEDIUM",
                        file=rel,
                        summary=f"modelSettings.{model_name}.autoCompactWindow={val!r} must be 'auto' or 100000..1000000 tokens.",
                        fix="Use 'auto' or an integer token count between 100000 and 1000000.",
                    )
                )
    env_cfg = parsed.get("env")
    if isinstance(env_cfg, dict) and "CLAUDE_CODE_AUTO_COMPACT_WINDOW" in env_cfg:
        raw_env = env_cfg["CLAUDE_CODE_AUTO_COMPACT_WINDOW"]
        if not _is_valid_compact_env(raw_env):
            findings.append(
                Finding(
                    code="INVALID_AUTO_COMPACT_WINDOW",
                    severity="MEDIUM",
                    file=rel,
                    summary=f"env.CLAUDE_CODE_AUTO_COMPACT_WINDOW={raw_env!r} is invalid or outside 100000..1000000 (bare numbers mean raw tokens, not thousands).",
                    fix="Set CLAUDE_CODE_AUTO_COMPACT_WINDOW to '400000' or '400k'.",
                )
            )



VALID_PROMPT_CACHE_TTLS = {"5m", "1h"}
DISABLE_PROMPT_CACHING_ENV_KEYS = (
    "DISABLE_PROMPT_CACHING",
    "DISABLE_PROMPT_CACHING_HAIKU",
    "DISABLE_PROMPT_CACHING_SONNET",
    "DISABLE_PROMPT_CACHING_OPUS",
    "DISABLE_PROMPT_CACHING_FABLE",
)


def _is_truthy_env_flag(val: object) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return val == 1
    if isinstance(val, str):
        return val.strip().lower() in {"1", "true", "yes"}
    return False


def _check_claude_prompt_cache(rel: str, parsed: dict[str, object], findings: list[Finding]) -> None:
    for key in ("promptCacheTtl", "subagentPromptCacheTtl"):
        if key in parsed:
            val = parsed[key]
            if not isinstance(val, str) or val not in VALID_PROMPT_CACHE_TTLS:
                findings.append(
                    Finding(
                        code="INVALID_PROMPT_CACHE_TTL",
                        severity="MEDIUM",
                        file=rel,
                        summary=f"{key}={val!r} is ignored by Claude Code; only '5m' or '1h' is accepted.",
                        fix=f"Set {key} to '1h' or '5m' (or remove the key to keep defaults).",
                    )
                )

    env_cfg = parsed.get("env")
    if not isinstance(env_cfg, dict):
        return

    for env_key in ("CLAUDE_CODE_PROMPT_CACHE_TTL", "CLAUDE_CODE_SUBAGENT_PROMPT_CACHE_TTL"):
        if env_key in env_cfg:
            raw_val = env_cfg[env_key]
            if not isinstance(raw_val, str) or raw_val not in VALID_PROMPT_CACHE_TTLS:
                findings.append(
                    Finding(
                        code="INVALID_PROMPT_CACHE_TTL",
                        severity="MEDIUM",
                        file=rel,
                        summary=f"env.{env_key}={raw_val!r} is ignored by Claude Code; only '5m' or '1h' is accepted.",
                        fix=f"Set env.{env_key} to '1h' or '5m' (or remove it).",
                    )
                )

    force_5m = _is_truthy_env_flag(env_cfg.get("FORCE_PROMPT_CACHING_5M"))
    wants_1h = (
        parsed.get("promptCacheTtl") == "1h"
        or parsed.get("subagentPromptCacheTtl") == "1h"
        or env_cfg.get("CLAUDE_CODE_PROMPT_CACHE_TTL") == "1h"
        or env_cfg.get("CLAUDE_CODE_SUBAGENT_PROMPT_CACHE_TTL") == "1h"
        or _is_truthy_env_flag(env_cfg.get("ENABLE_PROMPT_CACHING_1H"))
    )
    if force_5m and wants_1h:
        findings.append(
            Finding(
                code="INVALID_PROMPT_CACHE_TTL",
                severity="MEDIUM",
                file=rel,
                summary="env.FORCE_PROMPT_CACHING_5M=1 takes highest precedence and silently overrides your 1h prompt cache TTL setting for both buckets.",
                fix="Remove FORCE_PROMPT_CACHING_5M from env after debugging so your 1h promptCacheTtl setting takes effect.",
            )
        )

    for disable_key in DISABLE_PROMPT_CACHING_ENV_KEYS:
        if _is_truthy_env_flag(env_cfg.get(disable_key)):
            findings.append(
                Finding(
                    code="PROMPT_CACHING_DISABLED",
                    severity="MEDIUM",
                    file=rel,
                    summary=f"{rel} sets env.{disable_key}=1, disabling prompt caching and billing full uncached input on every turn.",
                    fix=f"Remove {disable_key} from {rel} env once debugging is complete.",
                )
            )


def _normalize_deny_path(raw: str) -> str:
    p = raw.strip()
    for suffix in ("/**", "/*", "/"):
        if p.endswith(suffix) and len(p) > len(suffix):
            p = p[: -len(suffix)]
    return p


def _read_deny_covers(read_patterns: list[str], target: str) -> bool:
    norm_target = _normalize_deny_path(target)
    if not norm_target:
        return True
    for pat in read_patterns:
        raw_pat = pat.strip()
        norm_pat = _normalize_deny_path(raw_pat)
        if norm_pat == norm_target:
            return True
        if raw_pat.endswith(("/**", "/*")) and norm_target.startswith(norm_pat + "/"):
            return True
    return False


def _check_claude_sandbox(rel: str, parsed: dict[str, object], findings: list[Finding]) -> None:
    perms = parsed.get("permissions")
    read_deny_patterns: list[str] = []
    if isinstance(perms, dict):
        if perms.get("defaultMode") == "bypassPermissions":
            findings.append(
                Finding(
                    code="PERMISSIONS_BYPASS_DEFAULT",
                    severity="HIGH",
                    file=rel,
                    summary=f"{rel} sets permissions.defaultMode='bypassPermissions', skipping prompts for built-in tools and unsandboxed retries.",
                    fix="Reserve bypassPermissions for ephemeral containers/VMs; locally use sandbox + autoAllowBashIfSandboxed or dontAsk.",
                )
            )
        allow_list = perms.get("allow")
        if isinstance(allow_list, list):
            broad_rules = [
                rule.strip()
                for rule in allow_list
                if isinstance(rule, str) and BROAD_ALLOW_WILDCARD_RE.match(rule.strip())
            ]
            if broad_rules:
                preview = ", ".join(dict.fromkeys(broad_rules[:4]))
                findings.append(
                    Finding(
                        code="PERMISSIONS_BROAD_ALLOW_WILDCARD",
                        severity="HIGH",
                        file=rel,
                        summary=f"{rel} grants blanket permissions.allow wildcard(s) ({preview}), letting untrusted tool data trigger actions without confirmation.",
                        fix="Replace blanket wildcards with scoped permissions.allow entries and enforce permissions.ask or permissions.deny gates for shell, network, and MCP side effects.",
                    )
                )
        deny_list = perms.get("deny")
        if isinstance(deny_list, list):
            for rule in deny_list:
                if isinstance(rule, str):
                    m = re.match(r"^Read\((.+)\)$", rule.strip())
                    if m:
                        read_deny_patterns.append(m.group(1).strip())

    sandbox = parsed.get("sandbox")
    if not isinstance(sandbox, dict):
        return

    if sandbox.get("enabled") is True and sandbox.get("allowUnsandboxedCommands") is not False:
        findings.append(
            Finding(
                code="SANDBOX_UNSANDBOXED_FALLBACK",
                severity="HIGH",
                file=rel,
                summary=f"{rel} enables sandbox without setting allowUnsandboxedCommands: false, allowing blocked commands to retry outside the sandbox.",
                fix="Set sandbox.allowUnsandboxedCommands to false (and failIfUnavailable to true) in managed or user settings.",
            )
        )

    excluded = sandbox.get("excludedCommands")
    if isinstance(excluded, list):
        excl_items = [str(c).strip() for c in excluded if isinstance(c, str) and c.strip()]
        if excl_items:
            preview = ", ".join(excl_items[:4])
            findings.append(
                Finding(
                    code="SANDBOX_EXCLUDED_COMMANDS",
                    severity="MEDIUM",
                    file=rel,
                    summary=f"{rel} lists sandbox.excludedCommands ({preview}), which bypass OS sandbox boundaries completely.",
                    fix="Remove broad entries from sandbox.excludedCommands or lock sandbox policy in managed settings.",
                )
            )

    denied_paths: list[str] = []
    fs_cfg = sandbox.get("filesystem")
    if isinstance(fs_cfg, dict) and isinstance(fs_cfg.get("denyRead"), list):
        for p in fs_cfg["denyRead"]:
            if isinstance(p, str) and p.strip():
                denied_paths.append(p.strip())
    cred_cfg = sandbox.get("credentials")
    if isinstance(cred_cfg, dict) and isinstance(cred_cfg.get("files"), list):
        for item in cred_cfg["files"]:
            if isinstance(item, dict) and item.get("mode") == "deny" and isinstance(item.get("path"), str) and item["path"].strip():
                denied_paths.append(item["path"].strip())

    unmirrored = [p for p in dict.fromkeys(denied_paths) if not _read_deny_covers(read_deny_patterns, p)]
    if unmirrored:
        preview = ", ".join(unmirrored[:4])
        findings.append(
            Finding(
                code="SANDBOX_DENYREAD_UNMIRRORED",
                severity="HIGH",
                file=rel,
                summary=f"{rel} blocks bash reads for {preview} in sandbox config without matching Read(...) rules in permissions.deny (built-in Read runs outside the sandbox).",
                fix="Mirror every sandbox denyRead path in permissions.deny (for example 'Read(~/.ssh/**)' and 'Read(~/.aws/**)').",
            )
        )


def _has_read_mcp_resource_gate(rules: list[str]) -> bool:
    for rule in rules:
        s = rule.strip()
        if s == "ReadMcpResourceTool" or s.startswith("ReadMcpResourceTool("):
            return True
    return False


def _check_mcp_skills_controls(rel: str, parsed: dict[str, object], findings: list[Finding]) -> None:
    perms = parsed.get("permissions")
    allow_rules: list[str] = []
    ask_rules: list[str] = []
    deny_rules: list[str] = []
    if isinstance(perms, dict):
        if isinstance(perms.get("allow"), list):
            allow_rules = [r.strip() for r in perms["allow"] if isinstance(r, str)]
        if isinstance(perms.get("ask"), list):
            ask_rules = [r.strip() for r in perms["ask"] if isinstance(r, str)]
        if isinstance(perms.get("deny"), list):
            deny_rules = [r.strip() for r in perms["deny"] if isinstance(r, str)]

    broad_skill_allows = [r for r in allow_rules if MCP_SKILL_WILDCARD_RE.match(r)]
    if broad_skill_allows:
        preview = ", ".join(dict.fromkeys(broad_skill_allows[:4]))
        findings.append(
            Finding(
                code="MCP_SKILLS_BROAD_ALLOW",
                severity="HIGH",
                file=rel,
                summary=f"{rel} pre-approves wildcard remote MCP skills ({preview}) even though SEP-2640 digests are unsigned and direct servers skip scanning.",
                fix="Move remote MCP skill wildcards from permissions.allow to permissions.ask (or pin explicit skill names).",
            )
        )

    skill_denies = [r for r in deny_rules if MCP_SKILL_RULE_RE.match(r)]
    disables_direct = parsed.get("disableDirectMcpSkills") is True
    if (disables_direct or skill_denies) and not _has_read_mcp_resource_gate(deny_rules + ask_rules):
        trigger = "disableDirectMcpSkills=true" if disables_direct else ", ".join(dict.fromkeys(skill_denies[:3]))
        findings.append(
            Finding(
                code="MCP_SKILLS_DENY_WITHOUT_RESOURCE_DENY",
                severity="MEDIUM",
                file=rel,
                summary=f"{rel} restricts MCP skills ({trigger}) without gating ReadMcpResourceTool, leaving normal MCP resources/read calls open.",
                fix="Add 'ReadMcpResourceTool' to permissions.deny (or permissions.ask) alongside skill controls if you want to block raw MCP resource reads.",
            )
        )


SAFE_ENV_TEMPLATE_SUFFIXES = {
    "example",
    "sample",
    "template",
    "dist",
    "defaults",
    "schema",
}


def _env_read_rule_covers(read_patterns: list[str], env_name: str) -> bool:
    for raw_pat in read_patterns:
        pat = raw_pat.strip()
        if not pat:
            continue
        if pat.startswith("./"):
            pat = pat[2:]
        if pat.startswith("**/"):
            pat = pat[3:]
        if pat == env_name or fnmatch(env_name, pat):
            return True
    return False


def _check_claude_env_deny_rules(
    root: Path,
    settings_rel_paths: list[str],
    all_read_deny_patterns: list[str],
    findings: list[Finding],
    errors: list[ScanError],
) -> None:
    if not settings_rel_paths:
        return
    env_files: list[str] = []
    try:
        entries = sorted(root.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        detail = exc.strerror or "I/O error"
        errors.append(
            ScanError(
                file=".",
                type=type(exc).__name__,
                message=f"Could not list directory entries: {detail}.",
            )
        )
        return
    for entry in entries:
        if not entry.is_file():
            continue
        name = entry.name
        if name == ".env":
            env_files.append(name)
        elif name.startswith(".env."):
            suffix = name[len(".env.") :].lower()
            if suffix and suffix not in SAFE_ENV_TEMPLATE_SUFFIXES:
                env_files.append(name)

    if not env_files:
        return

    uncovered = [name for name in env_files if not _env_read_rule_covers(all_read_deny_patterns, name)]
    if not uncovered:
        return

    primary_rel = ".claude/settings.json" if ".claude/settings.json" in settings_rel_paths else settings_rel_paths[0]
    preview = ", ".join(uncovered[:4])
    findings.append(
        Finding(
            code="CLAUDE_ENV_READ_NOT_DENIED",
            severity="MEDIUM",
            file=primary_rel,
            summary=f"Repo contains {preview} without matching Read(...) rules in permissions.deny; prompt instructions alone do not block built-in Read.",
            fix="Add 'Read(./.env)' and 'Read(./.env.*)' to permissions.deny in .claude/settings.json.",
        )
    )


def _check_claude_settings(root: Path, findings: list[Finding], errors: list[ScanError]) -> None:
    found_settings: list[str] = []
    all_read_deny_patterns: list[str] = []
    for rel in (".claude/settings.local.json", ".claude/settings.json"):
        cfg_path = root / rel
        if not cfg_path.is_file():
            continue
        found_settings.append(rel)
        raw_text = _read_file_text(rel, cfg_path, errors)
        if raw_text is None:
            continue
        parsed = _parse_json_object(rel, raw_text, errors)
        strings_to_scan: list[str]
        if parsed is not None:
            perms = parsed.get("permissions")
            if isinstance(perms, dict) and "allow" in perms:
                strings_to_scan = list(_collect_strings(perms.get("allow")))
            else:
                strings_to_scan = list(_collect_strings(parsed))
        else:
            strings_to_scan = raw_text.splitlines()

        if isinstance(parsed, dict):
            perms_obj = parsed.get("permissions")
            if isinstance(perms_obj, dict) and isinstance(perms_obj.get("deny"), list):
                for rule in perms_obj["deny"]:
                    if isinstance(rule, str):
                        rm = re.match(r"^Read\((.+)\)$", rule.strip())
                        if rm:
                            all_read_deny_patterns.append(rm.group(1).strip())
            _check_claude_hooks(rel, parsed, findings)
            _check_claude_worktree_nesting(rel, parsed, findings)
            _check_claude_compact_window(rel, parsed, findings)
            _check_claude_prompt_cache(rel, parsed, findings)
            _check_claude_sandbox(rel, parsed, findings)
            _check_mcp_skills_controls(rel, parsed, findings)
            if parsed.get("enableAllProjectMcpServers") is True:
                findings.append(
                    Finding(
                        code="MCP_AUTO_APPROVE_ALL_PROJECT_SERVERS",
                        severity="HIGH",
                        file=rel,
                        summary=f"{rel} sets enableAllProjectMcpServers=true, auto-approving every server in .mcp.json without prompting to inspect tools/list.",
                        fix="Set enableAllProjectMcpServers to false (or remove it) and list vetted server names explicitly under enabledMcpjsonServers.",
                    )
                )
            env_cfg = parsed.get("env")
            if isinstance(env_cfg, dict):
                for env_key in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
                    raw_val = env_cfg.get(env_key)
                    if isinstance(raw_val, str) and raw_val.strip():
                        is_placeholder = bool(PLACEHOLDER_SECRET_RE.match(raw_val.strip()))
                        findings.append(
                            Finding(
                                code="CLAUDE_SETTINGS_ENV_API_KEY",
                                severity="MEDIUM" if is_placeholder else "HIGH",
                                file=rel,
                                summary=f"{rel} sets env.{env_key} persistently, which overrides interactive subscription login once approved and risks leaking an API key.",
                                fix=f"Remove {env_key} from {rel} env and pass it inline only on standalone 'claude -p' commands.",
                            )
                        )

        hit_labels: list[str] = []
        redacted_examples: list[str] = []
        for rule_str in strings_to_scan:
            for label, rx in SECRET_PATTERNS:
                m = rx.search(rule_str)
                if m:
                    hit_labels.append(label)
                    redacted_examples.append(redact_match(m.group(0)))
        if hit_labels:
            uniq_labels = ", ".join(dict.fromkeys(hit_labels))
            uniq_samples = ", ".join(dict.fromkeys(redacted_examples[:3]))
            findings.append(
                Finding(
                    code="CLAUDE_LOCAL_INLINE_SECRET",
                    severity="HIGH",
                    file=rel,
                    summary=f"Found {len(hit_labels)} inline credential pattern(s) ({uniq_labels}; e.g. {uniq_samples}).",
                    fix="Run /permissions in Claude Code, remove literal secret allow rules, and pass $ENV_VAR names instead.",
                )
            )

    _check_claude_env_deny_rules(root, found_settings, all_read_deny_patterns, findings, errors)


def _claude_dir_state(root: Path) -> tuple[bool, bool]:
    """Return (has_nonempty_claude_content, has_local_settings_file)."""
    claude_dir = root / ".claude"
    local_settings = claude_dir / "settings.local.json"
    has_local = local_settings.is_file()
    if has_local:
        return True, True
    if not claude_dir.is_dir():
        return False, False
    try:
        has_entries = any(claude_dir.iterdir())
    except OSError:
        has_entries = False
    return has_entries, False


def _line_is_host_context_copy_dot(line: str) -> bool:
    if not DOCKER_COPY_DOT_RE.match(line):
        return False
    return DOCKER_COPY_FROM_FLAG_RE.search(line) is None


def _analyze_dockerfile_copy_dot(df_text: str) -> tuple[bool, bool, bool]:
    """Inspect Dockerfile stages for host-context COPY/ADD of '.'.

    Returns (has_copy_dot, copy_dot_in_final_stage, is_multistage).
    """
    stages: list[list[str]] = []
    current_stage: list[str] = []
    for raw_line in df_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if DOCKER_FROM_RE.match(stripped):
            if current_stage:
                stages.append(current_stage)
            current_stage = [stripped]
        else:
            current_stage.append(stripped)
    if current_stage:
        stages.append(current_stage)

    if not stages:
        return False, False, False

    stage_hits = [any(_line_is_host_context_copy_dot(ln) for ln in stage) for stage in stages]
    is_multistage = len(stages) > 1
    has_copy_dot = any(stage_hits)
    in_final_stage = stage_hits[-1]
    return has_copy_dot, in_final_stage, is_multistage


def _check_ignore_files(root: Path, findings: list[Finding], errors: list[ScanError]) -> None:
    has_claude_content, has_local_settings = _claude_dir_state(root)

    if has_claude_content and not _ignore_covers_claude(root / ".gitignore", ".gitignore", errors):
        repo_local_exclude_ok = _ignore_covers_claude(root / ".git" / "info" / "exclude", ".git/info/exclude", errors)
        if has_local_settings and not repo_local_exclude_ok:
            findings.append(
                Finding(
                    code="UNIGNORED_CLAUDE_LOCAL_SETTINGS",
                    severity="HIGH",
                    file=".gitignore",
                    summary=(
                        "Static observation: .claude/settings.local.json exists while project .gitignore "
                        "does not exclude .claude/settings.local.json (or .claude/). "
                        "Git tracking/commit history and user-global gitignore rules were not inspected."
                    ),
                    fix="Add '.claude/settings.local.json' (or '.claude/') to .gitignore before staging changes.",
                )
            )
        elif has_local_settings and repo_local_exclude_ok:
            findings.append(
                Finding(
                    code="UNIGNORED_CLAUDE_LOCAL_SETTINGS",
                    severity="MEDIUM",
                    file=".gitignore",
                    summary=(
                        "Static observation: .claude/settings.local.json exists and is excluded in local "
                        ".git/info/exclude, but shared project .gitignore does not exclude it. "
                        "Git tracking/commit history and user-global gitignore rules were not inspected."
                    ),
                    fix="Add '.claude/settings.local.json' (or '.claude/') to shared .gitignore so all clones stay protected.",
                )
            )
        else:
            findings.append(
                Finding(
                    code="UNIGNORED_CLAUDE_LOCAL_SETTINGS",
                    severity="MEDIUM",
                    file=".gitignore",
                    summary=(
                        "Static observation: .claude/ contains project files while shared project .gitignore "
                        "does not exclude .claude/settings.local.json (no settings.local.json observed on disk; "
                        "git tracking/commit history and user-global gitignore rules were not inspected)."
                    ),
                    fix="Add '.claude/settings.local.json' to .gitignore so future personal settings stay untracked.",
                )
            )

    if not has_claude_content:
        return

    dockerignore_ok = _ignore_covers_claude(root / ".dockerignore", ".dockerignore", errors)
    if dockerignore_ok:
        return

    for df in sorted(_iter_dockerfiles(root)):
        rel_df = str(df.relative_to(root))
        df_text = _read_file_text(rel_df, df, errors)
        if df_text is None:
            continue
        has_copy_dot, in_final_stage, is_multistage = _analyze_dockerfile_copy_dot(df_text)
        if not has_copy_dot:
            continue
        if in_final_stage:
            severity = "HIGH" if has_local_settings else "MEDIUM"
            present_desc = ".claude/settings.local.json" if has_local_settings else ".claude/ files"
            findings.append(
                Finding(
                    code="DOCKER_COPY_EXPOSES_CLAUDE_SETTINGS",
                    severity=severity,
                    file=rel_df,
                    summary=(
                        f"Static observation: {rel_df} copies the build context (COPY/ADD .) in the final stage "
                        f"while {present_desc} exist and .dockerignore omits .claude exclusions "
                        "(built image contents were not inspected)."
                    ),
                    fix="Add '.claude/' and '.claude/settings.local.json' to .dockerignore.",
                )
            )
        elif is_multistage:
            findings.append(
                Finding(
                    code="DOCKER_COPY_EXPOSES_CLAUDE_SETTINGS",
                    severity="LOW",
                    file=rel_df,
                    summary=(
                        f"Static observation: multi-stage {rel_df} copies the build context (COPY/ADD .) "
                        "only in an earlier build stage while .dockerignore omits .claude exclusions; "
                        "inclusion in the final runtime image is unverified."
                    ),
                    fix="Add '.claude/' and '.claude/settings.local.json' to .dockerignore so build stages do not ingest local settings.",
                )
            )


EXACT_NPM_VERSION_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def _is_pinned_npm_spec(pkg: str) -> bool:
    """True only for an exact version. Tags (@latest) and ranges (@^1.2.0, @1) can change between runs."""
    if pkg.startswith((".", "/", "~", "$", "<", "http://", "https://", "git+", "github:", "file:")):
        return True  # local path, URL, or placeholder: not a registry version this check can judge
    _, sep, version = pkg[1:].partition("@") if pkg.startswith("@") else pkg.partition("@")
    return bool(sep) and EXACT_NPM_VERSION_RE.match(version) is not None


def _npx_package(cfg: dict[str, object]) -> str | None:
    """Package spec an MCP server entry launches through npx, or None.

    Covers a direct npx command, wrappers such as `cmd /c npx`, and -p/--package.
    -y is not required: npx skips its install prompt when stdin is not a terminal,
    which is how MCP clients start stdio servers.
    """
    args = cfg.get("args")
    words = str(cfg.get("command") or "").split()
    for arg in args if isinstance(args, list) else []:
        if isinstance(arg, str):
            words.extend(arg.split())
    start = next((i for i, w in enumerate(words) if re.split(r"[\\/]", w)[-1].lower() in ("npx", "npx.cmd")), None)
    if start is None:
        return None
    rest = words[start + 1 :]
    for i, word in enumerate(rest):
        if word in ("-p", "--package"):
            return rest[i + 1] if i + 1 < len(rest) else None
        if word.startswith("--package="):
            return word.split("=", 1)[1]
        if not word.startswith("-"):
            return word
    return None


def _check_mcp_file(rel: str, fp: Path, findings: list[Finding], errors: list[ScanError]) -> None:
    txt = _read_file_text(rel, fp, errors)
    if txt is None:
        return
    if "0.0.0.0" in txt:
        findings.append(
            Finding(
                code="MCP_WILDCARD_BIND",
                severity="HIGH",
                file=rel,
                summary=f"{rel} references wildcard address 0.0.0.0 instead of loopback.",
                fix="Bind local HTTP MCP servers strictly to 127.0.0.1 and validate Origin headers.",
            )
        )

    parsed = _parse_json_object(rel, txt, errors)
    if parsed is not None:
        strings_to_scan = list(_collect_strings(parsed))
    else:
        strings_to_scan = txt.splitlines()

    hit_labels: list[str] = []
    redacted_examples: list[str] = []
    matched_secret_vals: set[str] = set()
    for raw_val in strings_to_scan:
        for label, rx in SECRET_PATTERNS:
            m = rx.search(raw_val)
            if m:
                hit_labels.append(label)
                redacted_examples.append(redact_match(m.group(0)))
                matched_secret_vals.add(raw_val.strip())

    servers = parsed.get("mcpServers") if isinstance(parsed, dict) else None
    if isinstance(servers, dict):
        for srv_name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            for block_name in ("env", "headers"):
                block = cfg.get(block_name)
                if not isinstance(block, dict):
                    continue
                for k, v in block.items():
                    if not isinstance(k, str) or not isinstance(v, str):
                        continue
                    v_clean = v.strip()
                    if not v_clean or v_clean in matched_secret_vals:
                        continue
                    if MCP_CREDENTIAL_KEY_RE.search(k.strip()) and not PLACEHOLDER_SECRET_RE.match(v_clean):
                        hit_labels.append(f"{srv_name}.{block_name}.{k}")
                        redacted_examples.append(redact_match(v_clean))

            pkg = _npx_package(cfg)
            if pkg and not _is_pinned_npm_spec(pkg):
                findings.append(
                    Finding(
                        code="MCP_UNPINNED_NPX",
                        severity="MEDIUM",
                        file=rel,
                        summary=f"{rel} server '{srv_name}' launches '{pkg}' via npx without an exact pinned @version.",
                        fix="Pin exact package versions (pkg@1.2.3) or isolate sessions with managed-mcp.json and --strict-mcp-config.",
                    )
                )

    if hit_labels:
        uniq_labels = ", ".join(dict.fromkeys(hit_labels[:4]))
        uniq_samples = ", ".join(dict.fromkeys(redacted_examples[:3]))
        findings.append(
            Finding(
                code="MCP_INLINE_SECRET",
                severity="HIGH",
                file=rel,
                summary=f"Found {len(hit_labels)} inline credential(s) in {rel} ({uniq_labels}; e.g. {uniq_samples}).",
                fix="Move static tokens out of .mcp.json env/headers into headersHelper scripts or ${ENV_VAR} references.",
            )
        )


def _check_prompt_and_mcp_files(root: Path, findings: list[Finding], errors: list[ScanError]) -> None:
    local_md = root / "CLAUDE.local.md"
    agents_md = root / "AGENTS.md"
    if local_md.is_file() and agents_md.is_file():
        local_txt = _read_file_text("CLAUDE.local.md", local_md, errors)
        if local_txt is not None and "@AGENTS.md" not in local_txt:
            findings.append(
                Finding(
                    code="CLAUDE_LOCAL_SHADOWS_AGENTS_MD",
                    severity="MEDIUM",
                    file="CLAUDE.local.md",
                    summary="CLAUDE.local.md exists alongside AGENTS.md without an @AGENTS.md import.",
                    fix="Add '@AGENTS.md' at the top of CLAUDE.local.md so shared repo instructions stay loaded.",
                )
            )

    for rel in ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md"):
        fp = root / rel
        if not fp.is_file():
            continue
        txt = _read_file_text(rel, fp, errors)
        if txt is None:
            continue
        m = OWNERSHIP_RE.search(txt)
        if m:
            findings.append(
                Finding(
                    code="OWNERSHIP_PROMPT_BLOAT",
                    severity="MEDIUM",
                    file=rel,
                    summary=f"Contains codebase-ownership phrasing ('{m.group(0)}'), which can trigger unrequested refactors.",
                    fix="Remove codebase ownership phrasing and instruct scoped changes only.",
                )
            )

    for rel in (".mcp.json", "mcp.json", ".cursor/mcp.json"):
        fp = root / rel
        if fp.is_file():
            _check_mcp_file(rel, fp, findings, errors)


def _check_cursor_hooks(root: Path, findings: list[Finding], errors: list[ScanError]) -> None:
    rel = ".cursor/hooks.json"
    fp = root / rel
    if not fp.is_file():
        return
    raw_text = _read_file_text(rel, fp, errors)
    if raw_text is None:
        return
    parsed = _parse_json_object(rel, raw_text, errors)
    if parsed is None:
        return
    hooks = parsed.get("hooks")
    if hooks is None:
        return
    if not isinstance(hooks, dict):
        errors.append(
            ScanError(
                file=rel,
                type="InvalidConfigStructure",
                message=f"{rel} field 'hooks' must be a JSON object (got {type(hooks).__name__}).",
            )
        )
        return
    for event in CURSOR_BLOCKING_HOOK_EVENTS:
        entries = hooks.get(event)
        if not isinstance(entries, list):
            continue
        for hook in entries:
            if not isinstance(hook, dict):
                continue
            fc = hook.get("failClosed")
            if fc is not True:
                findings.append(
                    Finding(
                        code="CURSOR_HOOK_FAIL_OPEN",
                        severity="HIGH" if fc is False else "MEDIUM",
                        file=rel,
                        summary=f"{rel} {event} hook leaves failClosed unset or false, so crashes, timeouts, or non-zero exit codes other than 2 fail open and allow the action.",
                        fix=f'Add "failClosed": true to the {event} hook entry in {rel} so unexpected hook errors block instead of allowing the action.',
                    )
                )


def _collect_target_files(root: Path) -> list[str]:
    """List inspectable AI coding agent config targets present under root."""
    candidates = (
        ".claude/settings.local.json",
        ".claude/settings.json",
        ".cursor/hooks.json",
        ".cursor/mcp.json",
        ".mcp.json",
        "mcp.json",
        "CLAUDE.md",
        "CLAUDE.local.md",
        "AGENTS.md",
    )
    found = [rel for rel in candidates if (root / rel).is_file()]
    has_claude_content, _ = _claude_dir_state(root)
    if has_claude_content and not any(rel.startswith(".claude/") for rel in found):
        found.append(".claude/")
    return found


def audit_directory(target: Path | str) -> dict[str, object]:
    """Run all read-only config and security checks against target directory."""
    raw_path = Path(target).expanduser()
    if not raw_path.exists():
        raise FileNotFoundError(f"Directory not found: {raw_path}")
    if not raw_path.is_dir():
        raise NotADirectoryError(f"Target path is not a directory: {raw_path}")
    root = raw_path.resolve()
    targets_scanned = _collect_target_files(root)
    findings: list[Finding] = []
    errors: list[ScanError] = []
    _check_claude_settings(root, findings, errors)
    _check_cursor_hooks(root, findings, errors)
    _check_ignore_files(root, findings, errors)
    _check_prompt_and_mcp_files(root, findings, errors)

    no_targets = len(targets_scanned) == 0 and len(findings) == 0 and len(errors) == 0
    if errors:
        status = "ERROR"
    elif findings:
        status = "FAIL"
    elif no_targets:
        status = "NO_TARGETS"
    else:
        status = "PASS"

    return {
        "target": str(root),
        "status": status,
        "no_targets": no_targets,
        "target_count": len(targets_scanned),
        "targets_scanned": targets_scanned,
        "error_count": len(errors),
        "errors": [asdict(e) for e in errors],
        "finding_count": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit local AI coding agent configs for leak and bloat risks.")
    ap.add_argument("path", nargs="?", default=".", help="Project root directory to scan (default: .)")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)

    try:
        result = audit_directory(args.path)
    except Exception as exc:
        err_entry = {
            "file": ".",
            "type": type(exc).__name__,
            "message": str(exc),
        }
        err_payload = {
            "target": str(Path(args.path).expanduser()),
            "status": "ERROR",
            "error": {
                "type": type(exc).__name__,
                "message": str(exc),
            },
            "no_targets": False,
            "target_count": 0,
            "targets_scanned": [],
            "error_count": 1,
            "errors": [err_entry],
            "finding_count": 0,
            "findings": [],
        }
        if args.json:
            print(json.dumps(err_payload, ensure_ascii=False, indent=2))
        else:
            print(f"[ERROR] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif result["status"] == "ERROR":
        print(
            f"[ERROR] Audited {result['target']} ({result['error_count']} read/parse error(s), "
            f"{result['finding_count']} finding(s))",
            file=sys.stderr,
        )
        for err in result["errors"]:  # type: ignore[index]
            print(f"  - [ERROR] {err['type']} ({err['file']}): {err['message']}", file=sys.stderr)
        for f in result["findings"]:  # type: ignore[index]
            print(f"  - [{f['severity']}] {f['code']} ({f['file']}): {f['summary']}")
            print(f"    Fix: {f['fix']}")
    elif result["status"] == "NO_TARGETS":
        print(f"[NO_TARGETS] Audited {result['target']} (0 agent config target files found; 0 finding(s))")
    else:
        print(f"[{result['status']}] Audited {result['target']} ({result['finding_count']} finding(s))")
        for f in result["findings"]:  # type: ignore[index]
            print(f"  - [{f['severity']}] {f['code']} ({f['file']}): {f['summary']}")
            print(f"    Fix: {f['fix']}")

    if result["status"] == "ERROR":
        return 2
    return 1 if result["finding_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
