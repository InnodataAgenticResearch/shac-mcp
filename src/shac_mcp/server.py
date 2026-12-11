# Copyright 2026 Innodata Agentic Research
# SPDX-License-Identifier: Apache-2.0
"""
Native Shac MCP (Model Context Protocol) Stdio Server (`shac-mcp`).

Exposes 8 tools over JSON-RPC 2.0 newline-delimited stdio (`2024-11-05`):
1. `shac_list_rules`: Parse `shac.star` and `checks/*.star` to inventory all registered
   checks, docstrings, source files, and unit-test parity in `checks/*_test.star`.
2. `shac_check`: Run `shac check` and `shac test`, parsing per-check status, durations,
   and finding diagnostics into structured JSON.
3. `shac_test`: Run `shac test` directly with `--only`/`--skip`/`--var` and scoped `*_test.star`
   paths for fast Starlark check-authoring TDD loops.
4. `shac_fix`: Run converged `shac fix` (formatters + fixers + remaining findings) and return diff.
5. `shac_converge`: Stage agent-proposed file edits and span replacements in an isolated copy and
   run a bounded multi-pass `shac fix` + `shac fmt` + diff-scoped `shac check` convergence loop
   with `affected_lines` mapping before promoting converged results to the working tree.
6. `shac_author_rule`: Self-author a new Starlark policy rule gated by the Monotonic
   Authority Invariant and ephemeral sandbox TDD verification (`testing.run`).
7. `shac_sync_docs`: Synchronize or drift-check marker-delimited runtime capability maps in
   `AGENTS.md` and architecture/design docs against live Starlark checks and `shac.textproto`.
8. `shac_binary_cutover`: Execute the 5-stage transactional Nix binary cutover harness
   with shadow contract probing, watchdog verification, and automatic rollback.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import unicodedata
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, TextIO

from shac_mcp import __version__
from shac_mcp.author import (
    CommandRunner,
    author_shac_rule,
    resolve_shac_bin,
)
from shac_mcp.cutover import (
    DEFAULT_COMMAND_TIMEOUT,
    HealthProber,
    make_command_runner,
    run_binary_cutover,
)

MCP_PROTOCOL_VERSION = "2024-11-05"

_FUNC_WITH_DOC_RE = re.compile(
    r'^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*ctx\b[^)]*\)\s*:[ \t]*(?:\n[ \t]+"""([^"]*)""")?',
    re.MULTILINE,
)
_TEST_FN_RE = re.compile(r"^\s*def\s+(test_[A-Za-z0-9_]+)\s*\(", re.MULTILINE)
_CHECK_STATUS_LINE_RE = re.compile(
    r"^-\s+([A-Za-z0-9_./:-]+)\s+\("
    r"(passed|success|failed|error|warning|notice|all good|\d+\s+findings?\s+to\s+fix)"
    r"(?:\s+in\s+([^)]+))?\)"
)
_FINDING_PREFIX_RE = re.compile(r"^\[([A-Za-z0-9_.-]+)/(error|warning|notice)\]\s+(.*)$")
_FINDING_LOCATION_RE = re.compile(
    r"^(Commit\s+[0-9a-fA-F]+|[^:\s()]+)"
    r"(?:\((\d+)\)|(?::(\d+))?(?::(\d+))?)"
    r":\s*(.*)$"
)
_VALID_LEVELS = frozenset({"notice", "warning", "error"})
_SARIF_LEVEL_MAP: dict[str, str] = {
    "note": "notice",
    "warning": "warning",
    "error": "error",
}
_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
RUNTIME_MAP_BEGIN_MARKER = "<!-- BEGIN SHAC_RUNTIME_MAP -->"
RUNTIME_MAP_END_MARKER = "<!-- END SHAC_RUNTIME_MAP -->"
_RUNTIME_MAP_SECTION_RE = re.compile(
    re.escape(RUNTIME_MAP_BEGIN_MARKER) + r".*?" + re.escape(RUNTIME_MAP_END_MARKER),
    re.DOTALL,
)
_TEXTPROTO_MIN_VER_RE = re.compile(r'^\s*min_shac_version\s*:\s*"([^"]+)"', re.MULTILINE)
_TEXTPROTO_ALLOW_NET_RE = re.compile(r"^\s*allow_network\s*:\s*(true|false)\b", re.MULTILINE)
_TEXTPROTO_BLOCK_RE = re.compile(r"\b(vars|passthrough_env)\s*:\s*\[(.*?)\]", re.DOTALL)
_TEXTPROTO_NAME_RE = re.compile(r'\bname\s*:\s*"([^"]+)"')
_DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_PROTECTED_CONVERGE_EXACT = frozenset({"shac.star", "shac.textproto"})
_PROTECTED_CONVERGE_TOPS = frozenset({"checks", ".git", ".github"})

TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "shac_list_rules",
        "description": (
            "List all Starlark policy and tool checks defined in shac.star and checks/*.star, "
            "including docstrings, source files, and unit-test coverage in checks/*_test.star."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_dir": {
                    "type": "string",
                    "description": "Path to repository root containing shac.star (default: '.').",
                },
            },
        },
    },
    {
        "name": "shac_check",
        "description": (
            "Execute `shac check` (and optionally `shac test`) and return structured check "
            "results, timings, and finding diagnostics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_dir": {
                    "type": "string",
                    "description": "Path to repository root containing shac.star (default: '.').",
                },
                "all_files": {
                    "type": "boolean",
                    "description": (
                        "Pass --all to check every tracked file (default: false — checks "
                        "affected files only; combinable with directory `paths`)."
                    ),
                },
                "no_untracked": {
                    "type": "boolean",
                    "description": (
                        "Pass --no-untracked to ignore untracked scratch files in git checkouts."
                    ),
                },
                "diff_base": {
                    "type": "string",
                    "description": (
                        "Optional git revision passed as --diff-base=<rev> instead of "
                        "auto-detected upstream."
                    ),
                },
                "fail_level": {
                    "type": "string",
                    "enum": ["notice", "warning", "error"],
                    "description": (
                        "Minimum finding level that causes `shac check` to fail (default: 'error')."
                    ),
                },
                "only": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Allowlist of check names or '*' glob patterns to run.",
                },
                "skip": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Denylist of check names or '*' glob patterns to skip.",
                },
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional relative file or directory paths to analyze.",
                },
                "run_tests": {
                    "type": "boolean",
                    "description": "Also run `shac test` on checks/*_test.star (default: true).",
                },
                "vars": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": (
                        "Optional runtime variable overrides passed as `--var=key=value` "
                        "(variables must be declared in shac.textproto, e.g. automated_pr=true)."
                    ),
                },
            },
        },
    },
    {
        "name": "shac_test",
        "description": (
            "Execute `shac test` directly via `--json-output` with optional `--only`/`--skip` "
            "globs, `--var` overrides, and scoped `checks/*_test.star` paths for fast "
            "Starlark check-authoring TDD."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_dir": {
                    "type": "string",
                    "description": "Path to repository root containing shac.star (default: '.').",
                },
                "only": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Allowlist of test names or '*' glob patterns to run.",
                },
                "skip": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Denylist of test names or '*' glob patterns to skip.",
                },
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional relative `*_test.star` file or directory paths.",
                },
                "vars": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": (
                        "Optional runtime variable overrides passed as `--var=key=value`."
                    ),
                },
                "quiet": {
                    "type": "boolean",
                    "description": "Pass --quiet to suppress passing test completion lines.",
                },
            },
        },
    },
    {
        "name": "shac_fix",
        "description": (
            "Run converged `shac fix` (formatters first, then auto-fixes, reporting remaining "
            "findings) and return structured diagnostics plus `git diff --stat`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_dir": {
                    "type": "string",
                    "description": "Path to repository root containing shac.star (default: '.').",
                },
                "all_files": {
                    "type": "boolean",
                    "description": "Pass --all to format and fix all non-ignored files.",
                },
                "no_untracked": {
                    "type": "boolean",
                    "description": "Pass --no-untracked to ignore untracked files.",
                },
                "diff_base": {
                    "type": "string",
                    "description": (
                        "Optional git revision passed as --diff-base=<rev> instead of "
                        "auto-detected upstream."
                    ),
                },
                "fail_level": {
                    "type": "string",
                    "enum": ["notice", "warning", "error"],
                    "description": (
                        "Minimum level of remaining findings that causes `shac fix` to fail "
                        "(default: 'error')."
                    ),
                },
                "fix_level": {
                    "type": "string",
                    "enum": ["notice", "warning", "error"],
                    "description": "Minimum finding level to auto-fix (default: 'notice').",
                },
                "exit_zero": {
                    "type": "boolean",
                    "description": (
                        "Pass --exit-zero to succeed even when unfixable findings remain."
                    ),
                },
                "only": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Allowlist of check names or '*' glob patterns to run.",
                },
                "skip": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Denylist of check names or '*' glob patterns to skip.",
                },
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional relative file or directory paths to format and fix.",
                },
                "vars": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": (
                        "Optional runtime variable overrides passed as `--var=key=value` "
                        "(variables must be declared in shac.textproto)."
                    ),
                },
            },
        },
    },
    {
        "name": "shac_author_rule",
        "description": (
            "Author and register a new Starlark policy check in checks/policy.star with "
            "Monotonic Authority protection and mandatory ephemeral sandbox TDD verification "
            "against positive_fixtures (must fail) and negative_fixtures (must pass)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_dir": {"type": "string"},
                "rule_name": {
                    "type": "string",
                    "description": "Snake_case function name for the new check.",
                },
                "docstring": {
                    "type": "string",
                    "description": "One-line explanation of the incident this rule prevents.",
                },
                "starlark_body": {
                    "type": "string",
                    "description": (
                        "Complete Starlark function `def <rule_name>(ctx): ...` calling "
                        "`ctx.emit.finding(...)` (use `meta.affected_lines()` / `ctx.io.stat()`, "
                        "never removed `.new_lines()`)."
                    ),
                },
                "positive_fixtures": {
                    "type": "object",
                    "description": "Map of filepath -> content that MUST trigger >=1 finding.",
                },
                "negative_fixtures": {
                    "type": "object",
                    "description": "Map of filepath -> content that MUST produce 0 findings.",
                },
                "target_file": {
                    "type": "string",
                    "description": "Target .star file relative to repo_dir.",
                },
                "test_file": {
                    "type": "string",
                    "description": "Target _test.star file relative to repo_dir.",
                },
            },
            "required": [
                "rule_name",
                "docstring",
                "starlark_body",
                "positive_fixtures",
                "negative_fixtures",
            ],
        },
    },
    {
        "name": "shac_sync_docs",
        "description": (
            "Synchronize (or drift-check with `check_only: true`) marker-delimited runtime "
            "capability maps in `AGENTS.md` and optional design/architecture Markdown docs "
            "from live `shac.textproto`, `shac.star`, `checks/*.star`, and `checks/*_test.star`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_dir": {
                    "type": "string",
                    "description": "Path to repository root containing shac.star (default: '.').",
                },
                "agents_file": {
                    "type": "string",
                    "description": (
                        "Relative Markdown path for agent instructions (default: 'AGENTS.md')."
                    ),
                },
                "design_file": {
                    "type": "string",
                    "description": (
                        "Optional relative Markdown path "
                        "(e.g. 'docs/ARCHITECTURE.md' or 'doc/design.md')."
                    ),
                },
                "check_only": {
                    "type": "boolean",
                    "description": (
                        "Verify docs match live runtime capabilities without writing files."
                    ),
                },
            },
        },
    },
    {
        "name": "shac_converge",
        "description": (
            "Stage agent-proposed file edits and/or 1-indexed span replacements in an isolated "
            "workspace copy, run a bounded multi-pass `shac fix` + `shac fmt` + diff-scoped "
            "`shac check` convergence loop with `ctx.scm.affected_lines()` diff mapping, and "
            "promote files to the live working tree only after deterministic convergence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_dir": {
                    "type": "string",
                    "description": "Path to repository root containing shac.star (default: '.').",
                },
                "proposed_files": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": (
                        "Optional mapping of relative file paths to full proposed file contents "
                        "staged prior to running `shac fix` and formatters."
                    ),
                },
                "replacements": {
                    "type": "array",
                    "description": (
                        "Optional 1-indexed span replacements applied deterministically via "
                        "`applyReplacements` semantics (`start_line=0` replaces the whole file; "
                        "`end_col=0` spans through end-of-line)."
                    ),
                    "items": {
                        "type": "object",
                        "properties": {
                            "file": {"type": "string"},
                            "start_line": {"type": "integer"},
                            "start_col": {"type": "integer"},
                            "end_line": {"type": "integer"},
                            "end_col": {"type": "integer"},
                            "replacement": {"type": "string"},
                            "check": {"type": "string"},
                        },
                        "required": ["file", "replacement"],
                    },
                },
                "max_passes": {
                    "type": "integer",
                    "description": "Maximum fix/fmt/check passes to execute (1..10, default: 3).",
                },
                "apply_to_working_tree": {
                    "type": "boolean",
                    "description": (
                        "Promote converged files into the live working tree (default: true; "
                        "set false for dry-run staging preview)."
                    ),
                },
                "commit_partial": {
                    "type": "boolean",
                    "description": (
                        "Promote partially fixed files even when unfixable findings remain "
                        "(default: false — live working tree stays untouched on failure)."
                    ),
                },
                "all_files": {"type": "boolean"},
                "no_untracked": {"type": "boolean"},
                "diff_base": {"type": "string"},
                "fail_level": {
                    "type": "string",
                    "enum": ["notice", "warning", "error"],
                },
                "fix_level": {
                    "type": "string",
                    "enum": ["notice", "warning", "error"],
                },
                "only": {"type": "array", "items": {"type": "string"}},
                "skip": {"type": "array", "items": {"type": "string"}},
                "paths": {"type": "array", "items": {"type": "string"}},
                "vars": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
            },
        },
    },
    {
        "name": "shac_binary_cutover",
        "description": (
            "Run the 5-stage Shac-gated transactional Nix binary cutover harness "
            "(nix build --no-link -> shadow binary contract probe -> atomic Nix profile flip "
            "-> post-cutover watchdog with automatic rollback -> SHA-256 cutover_receipt.json)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_dir": {"type": "string"},
                "flake_ref": {
                    "type": "string",
                    "description": "Nix flake output ref to build and cut over.",
                },
                "binary_name": {
                    "type": "string",
                    "description": "Executable name under $CANDIDATE/bin/ to verify.",
                },
                "systemd_unit": {
                    "type": "string",
                    "description": "Optional systemd unit to restart and monitor.",
                },
                "user_service": {
                    "type": "boolean",
                    "description": "Whether systemd_unit is a --user service (default: true).",
                },
                "health_url": {
                    "type": "string",
                    "description": "Optional HTTP health endpoint for Stage 4 watchdog.",
                },
                "smoke_arg": {
                    "type": "string",
                    "description": "CLI flag for Stage 2 binary probe (default: '--help').",
                },
                "watchdog_probes": {
                    "type": "integer",
                    "description": "Number of post-cutover watchdog health probes (default: 2).",
                },
                "receipt_out": {
                    "type": "string",
                    "description": "Optional file path to persist the JSON cutover receipt.",
                },
            },
            "required": ["flake_ref", "binary_name"],
        },
    },
)


def list_shac_rules(repo_root: Path) -> dict[str, Any]:
    """Inventory all Starlark check functions and their test coverage across `repo_root`."""
    star_files: list[Path] = []
    test_files: list[Path] = []
    root_star = repo_root / "shac.star"
    if root_star.is_file():
        star_files.append(root_star)
    checks_dir = repo_root / "checks"
    if checks_dir.is_dir():
        for p in sorted(checks_dir.glob("*.star")):
            if p.name.endswith("_test.star"):
                test_files.append(p)
            else:
                star_files.append(p)

    all_tests: set[str] = set()
    for tf in test_files:
        text = tf.read_text(encoding="utf-8")
        for m in _TEST_FN_RE.finditer(text):
            all_tests.add(m.group(1))

    rules: list[dict[str, Any]] = []
    for sf in star_files:
        rel_path = str(sf.relative_to(repo_root))
        text = sf.read_text(encoding="utf-8")
        for m in _FUNC_WITH_DOC_RE.finditer(text):
            fn_name = m.group(1)
            raw_doc = (m.group(2) or "").strip()
            clean_name = fn_name.lstrip("_")
            matched_tests = sorted(t for t in all_tests if clean_name in t or fn_name in t)
            rules.append(
                {
                    "name": fn_name,
                    "file": rel_path,
                    "docstring": " ".join(raw_doc.split()),
                    "has_unit_test": len(matched_tests) > 0,
                    "unit_tests": matched_tests,
                }
            )

    tested_count = sum(1 for r in rules if r["has_unit_test"])
    return {
        "repo_dir": str(repo_root),
        "rule_count": len(rules),
        "tested_rule_count": tested_count,
        "rules": rules,
    }


def parse_shac_output(raw_output: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse `shac check` / `shac fix` / `shac test` output into `(check_summaries, findings)`."""
    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        m_status = _CHECK_STATUS_LINE_RE.match(line)
        if m_status:
            raw_status = m_status.group(2)
            if raw_status == "all good":
                norm_status = "success"
            elif raw_status.endswith("to fix"):
                norm_status = "fixed"
            else:
                norm_status = raw_status
            checks.append(
                {
                    "name": m_status.group(1),
                    "status": norm_status,
                    "duration": m_status.group(3) or "",
                }
            )
            continue
        m_prefix = _FINDING_PREFIX_RE.match(line)
        if m_prefix:
            rest = m_prefix.group(3)
            m_loc = _FINDING_LOCATION_RE.match(rest)
            if m_loc:
                raw_line_num = m_loc.group(2) or m_loc.group(3)
                raw_col_num = m_loc.group(4)
                filepath = m_loc.group(1)
                line_num = int(raw_line_num) if raw_line_num else 0
                col_num = int(raw_col_num) if raw_col_num else 0
                message = m_loc.group(5).strip()
            else:
                filepath = ""
                line_num = 0
                col_num = 0
                message = rest.strip()
            findings.append(
                {
                    "check": m_prefix.group(1),
                    "level": m_prefix.group(2),
                    "filepath": filepath,
                    "line": line_num,
                    "col": col_num,
                    "message": message,
                }
            )
    return checks, findings


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _as_nonneg_int(value: Any) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return 0


def _format_duration_nanos(nanos: int) -> str:
    if nanos <= 0:
        return "0s"
    if nanos >= 1_000_000:
        return f"{round(nanos / 1_000_000)}ms"
    return f"{max(1, round(nanos / 1_000))}µs"


def parse_sarif_findings(raw_sarif: str) -> list[dict[str, Any]]:
    """Parse `shac check` / `shac fix` `--json-output` SARIF v2.1.0 into finding dicts."""
    try:
        doc = json.loads(raw_sarif)
    except json.JSONDecodeError:
        return []
    findings: list[dict[str, Any]] = []
    for run_item in _as_list(_as_dict(doc).get("runs")):
        run = _as_dict(run_item)
        driver = _as_dict(_as_dict(run.get("tool")).get("driver"))
        check_name = str(driver.get("name") or "")
        for res_item in _as_list(run.get("results")):
            res = _as_dict(res_item)
            if not res:
                continue
            raw_level = str(res.get("level") or "error")
            level = _SARIF_LEVEL_MAP.get(raw_level, "error")
            message = str(_as_dict(res.get("message")).get("text") or "")
            locations = _as_list(res.get("locations"))
            first_loc = _as_dict(locations[0]) if locations else {}
            phys = _as_dict(first_loc.get("physicalLocation"))
            filepath = str(_as_dict(phys.get("artifactLocation")).get("uri") or "")
            region = _as_dict(phys.get("region"))
            line_num = _as_nonneg_int(region.get("startLine"))
            col_num = _as_nonneg_int(region.get("startColumn"))
            end_line = _as_nonneg_int(region.get("endLine"))
            end_col = _as_nonneg_int(region.get("endColumn"))
            replacements: list[str] = []
            for fix_item in _as_list(res.get("fixes")):
                for change_item in _as_list(_as_dict(fix_item).get("artifactChanges")):
                    for repl_item in _as_list(_as_dict(change_item).get("replacements")):
                        text = _as_dict(_as_dict(repl_item).get("insertedContent")).get("text")
                        if isinstance(text, str):
                            replacements.append(text)
            entry: dict[str, Any] = {
                "check": check_name,
                "level": level,
                "filepath": filepath,
                "line": line_num,
                "col": col_num,
                "message": message,
            }
            if end_line > 0:
                entry["end_line"] = end_line
            if end_col > 0:
                entry["end_col"] = end_col
            if replacements:
                entry["replacements"] = replacements
            findings.append(entry)
    return findings


def parse_test_json(raw_json: str) -> list[dict[str, Any]]:
    """Parse `shac test --json-output` results into structured test summaries."""
    try:
        items = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    if not isinstance(items, list):
        return []
    summaries: list[dict[str, Any]] = []
    for raw_item in items:
        item = _as_dict(raw_item)
        if not item:
            continue
        raw_name = str(item.get("name") or "")
        file_val = str(item.get("file") or "")
        full_name = (
            f"{file_val}:{raw_name}"
            if file_val and raw_name and not raw_name.startswith(f"{file_val}:")
            else (raw_name or file_val)
        )
        nanos = _as_nonneg_int(item.get("duration_nanos"))
        raw_status = str(item.get("status") or "").upper()
        status = "passed" if raw_status == "PASS" else "failed"
        entry: dict[str, Any] = {
            "name": full_name,
            "file": file_val,
            "status": status,
            "duration": _format_duration_nanos(nanos),
            "duration_nanos": nanos,
        }
        error_msg = str(item.get("error") or "")
        if error_msg:
            entry["error"] = error_msg
        backtrace = str(item.get("backtrace") or "")
        if backtrace:
            entry["backtrace"] = backtrace
        prints = [p for p in _as_list(item.get("prints")) if isinstance(p, str)]
        if prints:
            entry["prints"] = prints
        summaries.append(entry)
    return summaries


def _validate_filter_patterns(
    patterns: Sequence[str],
    *,
    label: str,
) -> tuple[bool, list[str], str]:
    """Validate `--only` / `--skip` check names or `*` glob patterns."""
    cleaned: list[str] = []
    for item in patterns:
        val = item.strip()
        if not val or val.startswith("-") or "," in val or any(ch.isspace() for ch in val):
            return (
                False,
                [],
                (
                    f"Invalid {label} pattern '{item}': "
                    "must be non-empty without whitespace, commas, or leading '-'."
                ),
            )
        cleaned.append(val)
    return True, cleaned, "ok"


def _validate_scoped_paths(
    repo_root: Path,
    paths: Sequence[str],
) -> tuple[bool, list[str], str]:
    """Validate relative file or directory arguments confined within `repo_root`."""
    resolved_root = repo_root.resolve()
    cleaned: list[str] = []
    for raw in paths:
        val = raw.strip()
        candidate = Path(val)
        if not val or val.startswith("-") or candidate.is_absolute() or ".." in candidate.parts:
            return (
                False,
                [],
                f"Invalid path '{raw}': must be a relative repo path without '..' or leading '-'.",
            )
        try:
            resolved_candidate = (resolved_root / candidate).resolve()
        except (OSError, ValueError):
            return (
                False,
                [],
                f"Invalid path '{raw}': malformed or unresolvable filesystem path.",
            )
        if not resolved_candidate.is_relative_to(resolved_root):
            return (
                False,
                [],
                f"Invalid path '{raw}': escapes repository root via symlink.",
            )
        cleaned.append(candidate.as_posix())
    return True, cleaned, "ok"


def _validate_vars_map(
    vars_map: Mapping[str, str] | None,
) -> tuple[bool, list[str], str]:
    """Validate `--var=key=value` overrides against CLI flag or newline/NUL injection."""
    if not vars_map:
        return True, [], "ok"
    flags: list[str] = []
    for key, value in sorted(vars_map.items()):
        if not _VAR_NAME_RE.match(key) or "\x00" in value or "\n" in value or "\r" in value:
            return (
                False,
                [],
                (
                    f"Invalid vars entry '{key}': key must match [A-Za-z_][A-Za-z0-9_]* "
                    "and value must be single-line without NUL bytes."
                ),
            )
        flags.append(f"--var={key}={value}")
    return True, flags, "ok"


def _validate_diff_base(diff_base: str) -> tuple[bool, str, str]:
    """Validate `--diff-base` git revision against CLI flag or control-character injection."""
    if not diff_base:
        return True, "", "ok"
    if diff_base.startswith("-") or any(
        ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in diff_base
    ):
        return (
            False,
            "",
            (
                f"Invalid diff_base '{diff_base}': "
                "must be a single git revision without whitespace, control chars, or leading '-'."
            ),
        )
    return True, diff_base, "ok"


def _build_shac_command(
    *,
    shac_bin: str,
    subcommand: str,
    repo_root: Path,
    json_output: Path,
    all_files: bool = False,
    no_untracked: bool = False,
    diff_base: str = "",
    fail_level: str = "",
    fix_level: str = "",
    exit_zero: bool = False,
    only: Sequence[str] = (),
    skip: Sequence[str] = (),
    paths: Sequence[str] = (),
    vars: Mapping[str, str] | None = None,
) -> tuple[bool, list[str], str]:
    """Validate CLI options and build a safe `shac <subcommand>` argument vector."""
    if fail_level and fail_level not in _VALID_LEVELS:
        return (
            False,
            [],
            f"Invalid fail_level '{fail_level}': expected one of notice, warning, error.",
        )
    if fix_level and fix_level not in _VALID_LEVELS:
        return (
            False,
            [],
            f"Invalid fix_level '{fix_level}': expected one of notice, warning, error.",
        )
    diff_ok, clean_diff_base, diff_err = _validate_diff_base(diff_base)
    if not diff_ok:
        return False, [], diff_err
    only_ok, clean_only, only_err = _validate_filter_patterns(only, label="only")
    if not only_ok:
        return False, [], only_err
    skip_ok, clean_skip, skip_err = _validate_filter_patterns(skip, label="skip")
    if not skip_ok:
        return False, [], skip_err
    vars_ok, var_flags, vars_err = _validate_vars_map(vars)
    if not vars_ok:
        return False, [], vars_err
    paths_ok, clean_paths, paths_err = _validate_scoped_paths(repo_root, paths)
    if not paths_ok:
        return False, [], paths_err

    cmd = [shac_bin, subcommand, f"--json-output={json_output}"]
    if all_files:
        cmd.append("--all")
    if no_untracked:
        cmd.append("--no-untracked")
    if clean_diff_base:
        cmd.append(f"--diff-base={clean_diff_base}")
    if fail_level:
        cmd.append(f"--fail-level={fail_level}")
    if fix_level:
        cmd.append(f"--fix-level={fix_level}")
    if exit_zero:
        cmd.append("--exit-zero")
    cmd.extend(f"--only={pat}" for pat in clean_only)
    cmd.extend(f"--skip={pat}" for pat in clean_skip)
    cmd.extend(var_flags)
    if clean_paths:
        cmd.extend(["--", *clean_paths])
    return True, cmd, "ok"


def run_shac_check(
    repo_root: Path,
    runner: CommandRunner,
    *,
    all_files: bool = False,
    no_untracked: bool = False,
    diff_base: str = "",
    fail_level: str = "",
    only: Sequence[str] = (),
    skip: Sequence[str] = (),
    paths: Sequence[str] = (),
    vars: Mapping[str, str] | None = None,
    run_tests: bool = True,
    shac_bin: str | None = None,
) -> dict[str, Any]:
    """Run `shac check` (and optionally `shac test`) and return structured diagnostics."""
    active_shac = shac_bin or resolve_shac_bin()
    with tempfile.TemporaryDirectory(prefix="shac-mcp-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        sarif_path = tmp_root / "check.sarif"
        cmd_ok, check_cmd, cmd_err = _build_shac_command(
            shac_bin=active_shac,
            subcommand="check",
            repo_root=repo_root,
            json_output=sarif_path,
            all_files=all_files,
            no_untracked=no_untracked,
            diff_base=diff_base,
            fail_level=fail_level,
            only=only,
            skip=skip,
            paths=paths,
            vars=vars,
        )
        if not cmd_ok:
            return {"ok": False, "error": cmd_err}

        check_res = runner(check_cmd, repo_root)
        combined_check = f"{check_res.stdout}\n{check_res.stderr}"
        checks, text_findings = parse_shac_output(combined_check)
        findings = (
            parse_sarif_findings(sarif_path.read_text(encoding="utf-8"))
            if sarif_path.is_file()
            else text_findings
        )

        tests_ok = True
        test_summaries: list[dict[str, Any]] = []
        stderr_parts: list[str] = []
        if check_res.stderr.strip():
            stderr_parts.append(check_res.stderr.strip())
        if run_tests:
            test_json_path = tmp_root / "test.json"
            test_res = runner(
                [active_shac, "test", f"--json-output={test_json_path}"],
                repo_root,
            )
            tests_ok = test_res.returncode == 0
            if test_json_path.is_file():
                test_summaries = parse_test_json(test_json_path.read_text(encoding="utf-8"))
            else:
                test_summaries, _ = parse_shac_output(f"{test_res.stdout}\n{test_res.stderr}")
            if test_res.stderr.strip():
                stderr_parts.append(test_res.stderr.strip())

    ok = (check_res.returncode == 0) and tests_ok
    return {
        "ok": ok,
        "check_returncode": check_res.returncode,
        "tests_passed": tests_ok,
        "checks": checks,
        "findings": findings,
        "tests": test_summaries,
        "stderr": "\n".join(stderr_parts),
    }


def run_shac_fix(
    repo_root: Path,
    runner: CommandRunner,
    *,
    all_files: bool = False,
    no_untracked: bool = False,
    diff_base: str = "",
    fail_level: str = "",
    fix_level: str = "",
    exit_zero: bool = False,
    only: Sequence[str] = (),
    skip: Sequence[str] = (),
    paths: Sequence[str] = (),
    vars: Mapping[str, str] | None = None,
    shac_bin: str | None = None,
) -> dict[str, Any]:
    """Run converged `shac fix` (formatters + fixers) and capture diagnostics + `git diff`."""
    active_shac = shac_bin or resolve_shac_bin()
    with tempfile.TemporaryDirectory(prefix="shac-mcp-") as tmp_dir:
        sarif_path = Path(tmp_dir) / "fix.sarif"
        cmd_ok, fix_cmd, cmd_err = _build_shac_command(
            shac_bin=active_shac,
            subcommand="fix",
            repo_root=repo_root,
            json_output=sarif_path,
            all_files=all_files,
            no_untracked=no_untracked,
            diff_base=diff_base,
            fail_level=fail_level,
            fix_level=fix_level,
            exit_zero=exit_zero,
            only=only,
            skip=skip,
            paths=paths,
            vars=vars,
        )
        if not cmd_ok:
            return {"ok": False, "error": cmd_err}

        fix_res = runner(fix_cmd, repo_root)
        checks, text_findings = parse_shac_output(f"{fix_res.stdout}\n{fix_res.stderr}")
        findings = (
            parse_sarif_findings(sarif_path.read_text(encoding="utf-8"))
            if sarif_path.is_file()
            else text_findings
        )
    diff_res = runner(["git", "diff", "--stat"], repo_root)
    return {
        "ok": fix_res.returncode == 0,
        "fmt_returncode": fix_res.returncode,
        "fix_returncode": fix_res.returncode,
        "checks": checks,
        "findings": findings,
        "git_diff_stat": diff_res.stdout.strip(),
        "stderr": fix_res.stderr.strip(),
    }


def _build_shac_test_command(
    *,
    shac_bin: str,
    repo_root: Path,
    json_output: Path,
    only: Sequence[str] = (),
    skip: Sequence[str] = (),
    paths: Sequence[str] = (),
    vars: Mapping[str, str] | None = None,
    quiet: bool = False,
) -> tuple[bool, list[str], str]:
    """Validate CLI options and build a safe `shac test` argument vector."""
    only_ok, clean_only, only_err = _validate_filter_patterns(only, label="only")
    if not only_ok:
        return False, [], only_err
    skip_ok, clean_skip, skip_err = _validate_filter_patterns(skip, label="skip")
    if not skip_ok:
        return False, [], skip_err
    vars_ok, var_flags, vars_err = _validate_vars_map(vars)
    if not vars_ok:
        return False, [], vars_err
    paths_ok, clean_paths, paths_err = _validate_scoped_paths(repo_root, paths)
    if not paths_ok:
        return False, [], paths_err

    cmd = [shac_bin, "test", f"--json-output={json_output}"]
    if quiet:
        cmd.append("--quiet")
    cmd.extend(f"--only={pat}" for pat in clean_only)
    cmd.extend(f"--skip={pat}" for pat in clean_skip)
    cmd.extend(var_flags)
    if clean_paths:
        cmd.extend(["--", *clean_paths])
    return True, cmd, "ok"


def run_shac_test(
    repo_root: Path,
    runner: CommandRunner,
    *,
    only: Sequence[str] = (),
    skip: Sequence[str] = (),
    paths: Sequence[str] = (),
    vars: Mapping[str, str] | None = None,
    quiet: bool = False,
    shac_bin: str | None = None,
) -> dict[str, Any]:
    """Execute `shac test` with optional filtering and return structured JSON test results."""
    active_shac = shac_bin or resolve_shac_bin()
    with tempfile.TemporaryDirectory(prefix="shac-mcp-") as tmp_dir:
        test_json_path = Path(tmp_dir) / "test.json"
        cmd_ok, test_cmd, cmd_err = _build_shac_test_command(
            shac_bin=active_shac,
            repo_root=repo_root,
            json_output=test_json_path,
            only=only,
            skip=skip,
            paths=paths,
            vars=vars,
            quiet=quiet,
        )
        if not cmd_ok:
            return {"ok": False, "error": cmd_err}

        test_res = runner(test_cmd, repo_root)
        if test_json_path.is_file():
            test_summaries = parse_test_json(test_json_path.read_text(encoding="utf-8"))
        else:
            test_summaries, _ = parse_shac_output(f"{test_res.stdout}\n{test_res.stderr}")

    tests_ok = test_res.returncode == 0
    failed_count = sum(1 for item in test_summaries if item.get("status") != "passed")
    return {
        "ok": tests_ok,
        "test_returncode": test_res.returncode,
        "tests_passed": tests_ok,
        "test_count": len(test_summaries),
        "failed_count": failed_count,
        "tests": test_summaries,
        "stderr": test_res.stderr.strip(),
    }


def _parse_span_int(
    raw: Any,
    *,
    field: str,
    default: int,
    min_val: int,
) -> tuple[bool, int, str]:
    if raw is None:
        return True, default, "ok"
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < min_val:
        return False, 0, f"Invalid {field}: expected integer >= {min_val}."
    return True, raw, "ok"


def apply_span_replacements(
    content: str,
    edits: Sequence[Mapping[str, Any]],
) -> tuple[bool, str, str]:
    """Apply 1-indexed span replacements using `shac` `applyReplacements` ordering & tie-breaks."""
    if not edits:
        return True, content, "ok"

    lines = content.splitlines(keepends=True)
    line_starts: list[int] = []
    line_body_lens: list[int] = []
    offset = 0
    for ln in lines:
        line_starts.append(offset)
        line_body_lens.append(len(ln.rstrip("\r\n")))
        offset += len(ln)

    norm_edits: list[tuple[int, int, int, str, str]] = []
    for edit in edits:
        repl = edit.get("replacement")
        if not isinstance(repl, str):
            return False, "", "Invalid replacement: expected string."
        raw_check = edit.get("check", "agent")
        if not isinstance(raw_check, str):
            return False, "", "Invalid check: expected string."
        ok_sl, start_line, err_sl = _parse_span_int(
            edit.get("start_line"),
            field="start_line",
            default=0,
            min_val=0,
        )
        if not ok_sl:
            return False, "", err_sl
        if start_line == 0:
            norm_edits.append((0, 0, len(content), raw_check, repl))
            continue
        if start_line > len(lines):
            return (
                False,
                "",
                f"Invalid start_line {start_line}: out of range for {len(lines)}-line file.",
            )
        ok_sc, start_col, err_sc = _parse_span_int(
            edit.get("start_col"),
            field="start_col",
            default=1,
            min_val=1,
        )
        if not ok_sc:
            return False, "", err_sc
        ok_el, end_line, err_el = _parse_span_int(
            edit.get("end_line"),
            field="end_line",
            default=start_line,
            min_val=1,
        )
        if not ok_el:
            return False, "", err_el
        ok_ec, end_col, err_ec = _parse_span_int(
            edit.get("end_col"),
            field="end_col",
            default=0,
            min_val=0,
        )
        if not ok_ec:
            return False, "", err_ec
        if end_line > len(lines):
            return (
                False,
                "",
                f"Invalid end_line {end_line}: out of range for {len(lines)}-line file.",
            )
        if start_col > line_body_lens[start_line - 1] + 1:
            return (
                False,
                "",
                f"Invalid start_col {start_col}: out of range on line {start_line}.",
            )
        start_off = line_starts[start_line - 1] + (start_col - 1)
        if end_col == 0:
            end_off = line_starts[end_line - 1] + len(lines[end_line - 1])
        else:
            if end_col > len(lines[end_line - 1]) + 1:
                return (
                    False,
                    "",
                    f"Invalid end_col {end_col}: out of range on line {end_line}.",
                )
            end_off = line_starts[end_line - 1] + (end_col - 1)
        if end_off < start_off:
            return False, "", "Invalid span: end position precedes start position."
        norm_edits.append((1, start_off, end_off, raw_check, repl))

    norm_edits.sort()
    accepted: list[tuple[int, int, str]] = []
    for _kind, s_off, e_off, _chk, repl in norm_edits:
        if accepted:
            prev_s, prev_e, prev_r = accepted[-1]
            if (s_off, e_off, repl) == (prev_s, prev_e, prev_r):
                continue
            if s_off < prev_e or (s_off == prev_s and e_off == prev_e):
                return False, "", "Conflicting overlapping replacements detected."
        accepted.append((s_off, e_off, repl))

    chunks: list[str] = []
    cursor = 0
    for s_off, e_off, repl in accepted:
        chunks.append(content[cursor:s_off])
        chunks.append(repl)
        cursor = e_off
    chunks.append(content[cursor:])
    return True, "".join(chunks), "ok"


def parse_affected_lines_diff(diff_text: str) -> dict[str, list[dict[str, Any]]]:
    """Parse unified `git diff -U0` output into `{filepath: [{'line': int, 'content': str}]}`."""
    affected: dict[str, list[dict[str, Any]]] = {}
    current_file = ""
    next_line: int | None = None
    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ "):
            header_path = raw_line[4:].strip()
            next_line = None
            if header_path == "/dev/null":
                current_file = ""
            else:
                current_file = header_path[2:] if header_path.startswith("b/") else header_path
        elif raw_line.startswith("@@ "):
            m_hunk = _DIFF_HUNK_RE.match(raw_line)
            if m_hunk and current_file:
                count = int(m_hunk.group(2)) if m_hunk.group(2) is not None else 1
                next_line = int(m_hunk.group(1)) if count > 0 else None
            else:
                next_line = None
        elif next_line is not None and raw_line.startswith("+"):
            affected.setdefault(current_file, []).append(
                {"line": next_line, "content": raw_line[1:]}
            )
            next_line += 1
    return affected


def _validate_converge_target_path(repo_root: Path, raw_path: str) -> tuple[bool, str, str]:
    """Validate an agent-proposed converge file path against traversal, symlinks, & policy locks."""
    val = raw_path.strip()
    if (
        not val
        or val.startswith("-")
        or any(unicodedata.category(ch).startswith("C") for ch in val)
    ):
        return False, "", f"Invalid converge path '{raw_path}': non-empty printable path required."
    candidate = Path(val)
    if candidate.is_absolute() or ".." in candidate.parts:
        return False, "", f"Invalid converge path '{raw_path}': must be confined to repo_dir."
    cur = repo_root
    for part in candidate.parts:
        cur = cur / part
        if cur.is_symlink():
            return (
                False,
                "",
                f"Authority violation: converge path '{raw_path}' traverses or targets a symlink.",
            )
    rel_posix = candidate.as_posix()
    if rel_posix in _PROTECTED_CONVERGE_EXACT or candidate.parts[0] in _PROTECTED_CONVERGE_TOPS:
        return (
            False,
            "",
            (
                f"Authority violation: '{rel_posix}' is a protected policy, git, or workflow "
                "path (use shac_author_rule to add tested Starlark checks)."
            ),
        )
    if (repo_root / candidate).is_dir():
        return False, "", f"Invalid converge path '{rel_posix}': target is an existing directory."
    return True, rel_posix, "ok"


def _snapshot_workspace_files(root: Path) -> dict[str, bytes]:
    snap: dict[str, bytes] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d != ".git" and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if not fpath.is_symlink():
                snap[fpath.relative_to(root).as_posix()] = fpath.read_bytes()
    return snap


def run_shac_converge(
    repo_root: Path,
    runner: CommandRunner,
    *,
    proposed_files: Mapping[str, str] | None = None,
    replacements: Sequence[Mapping[str, Any]] | None = None,
    max_passes: int = 3,
    apply_to_working_tree: bool = True,
    commit_partial: bool = False,
    all_files: bool = False,
    no_untracked: bool = False,
    diff_base: str = "",
    fail_level: str = "",
    fix_level: str = "",
    only: Sequence[str] = (),
    skip: Sequence[str] = (),
    paths: Sequence[str] = (),
    vars: Mapping[str, str] | None = None,
    shac_bin: str | None = None,
) -> dict[str, Any]:
    """Stage edits & run a multi-pass `shac fix` + `shac fmt` + `shac check` convergence loop."""
    if (
        isinstance(max_passes, bool)
        or not isinstance(max_passes, int)
        or not (1 <= max_passes <= 10)
    ):
        return {"ok": False, "error": "Invalid max_passes: expected integer between 1 and 10."}

    norm_proposed: dict[str, str] = {}
    for raw_rel, content in (proposed_files or {}).items():
        p_ok, clean_rel, p_err = _validate_converge_target_path(repo_root, raw_rel)
        if not p_ok:
            return {"ok": False, "error": p_err}
        norm_proposed[clean_rel] = content

    grouped_repls: dict[str, list[Mapping[str, Any]]] = {}
    for item in replacements or ():
        raw_file = item.get("file")
        if not isinstance(raw_file, str):
            return {"ok": False, "error": "Invalid replacement entry: 'file' must be a string."}
        r_ok, clean_rel, r_err = _validate_converge_target_path(repo_root, raw_file)
        if not r_ok:
            return {"ok": False, "error": r_err}
        if clean_rel not in norm_proposed and not (repo_root / clean_rel).is_file():
            return {
                "ok": False,
                "error": f"Replacement target '{clean_rel}' does not exist in repository.",
            }
        grouped_repls.setdefault(clean_rel, []).append(item)

    active_shac = shac_bin or resolve_shac_bin()
    probe_ok, _probe_cmd, probe_err = _build_shac_command(
        shac_bin=active_shac,
        subcommand="fix",
        repo_root=repo_root,
        json_output=repo_root / "probe.sarif",
        all_files=all_files,
        no_untracked=no_untracked,
        diff_base=diff_base,
        fail_level=fail_level,
        fix_level=fix_level,
        only=only,
        skip=skip,
        paths=paths,
        vars=vars,
    )
    if not probe_ok:
        return {"ok": False, "error": probe_err}

    before_live = _snapshot_workspace_files(repo_root)

    with tempfile.TemporaryDirectory(prefix="shac-mcp-converge-") as tmp_dir:
        tmp_base = Path(tmp_dir)
        stage_root = tmp_base / "stage"
        shutil.copytree(repo_root, stage_root, symlinks=True)

        for rel_path, new_text in sorted(norm_proposed.items()):
            staged_file = stage_root / rel_path
            staged_file.parent.mkdir(parents=True, exist_ok=True)
            staged_file.write_text(new_text, encoding="utf-8")

        for rel_path, file_edits in sorted(grouped_repls.items()):
            staged_file = stage_root / rel_path
            cur_text = staged_file.read_text(encoding="utf-8")
            ap_ok, updated_text, ap_err = apply_span_replacements(cur_text, file_edits)
            if not ap_ok:
                return {"ok": False, "error": f"{rel_path}: {ap_err}"}
            staged_file.write_text(updated_text, encoding="utf-8")

        effective_paths = (
            list(paths)
            if paths
            else (
                sorted(set(norm_proposed) | set(grouped_repls))
                if (norm_proposed or grouped_repls) and not all_files
                else []
            )
        )

        passes: list[dict[str, Any]] = []
        final_checks: list[dict[str, Any]] = []
        final_findings: list[dict[str, Any]] = []
        stderr_parts: list[str] = []
        converged = False

        for pass_idx in range(1, max_passes + 1):
            pre_pass = _snapshot_workspace_files(stage_root)
            fix_sarif = tmp_base / f"fix_{pass_idx}.sarif"
            check_sarif = tmp_base / f"check_{pass_idx}.sarif"

            _, fix_cmd, _ = _build_shac_command(
                shac_bin=active_shac,
                subcommand="fix",
                repo_root=stage_root,
                json_output=fix_sarif,
                all_files=all_files,
                no_untracked=no_untracked,
                diff_base=diff_base,
                fail_level=fail_level,
                fix_level=fix_level,
                only=only,
                skip=skip,
                paths=effective_paths,
                vars=vars,
            )
            fix_res = runner(fix_cmd, stage_root)

            fmt_cmd = [active_shac, "fmt"]
            if all_files:
                fmt_cmd.append("--all")
            if effective_paths:
                fmt_cmd.extend(["--", *effective_paths])
            fmt_res = runner(fmt_cmd, stage_root)
            fmt_combined = f"{fmt_res.stdout}\n{fmt_res.stderr}".strip()
            fmt_ok = fmt_res.returncode == 0 or "no checks to run" in fmt_combined.lower()
            if not fmt_ok and fmt_combined:
                stderr_parts.append(fmt_combined)

            _, check_cmd, _ = _build_shac_command(
                shac_bin=active_shac,
                subcommand="check",
                repo_root=stage_root,
                json_output=check_sarif,
                all_files=all_files,
                no_untracked=no_untracked,
                diff_base=diff_base,
                fail_level=fail_level,
                only=only,
                skip=skip,
                paths=effective_paths,
                vars=vars,
            )
            check_res = runner(check_cmd, stage_root)
            if check_res.stderr.strip():
                stderr_parts.append(check_res.stderr.strip())

            final_checks, text_findings = parse_shac_output(
                f"{check_res.stdout}\n{check_res.stderr}"
            )
            final_findings = (
                parse_sarif_findings(check_sarif.read_text(encoding="utf-8"))
                if check_sarif.is_file()
                else text_findings
            )

            post_pass = _snapshot_workspace_files(stage_root)
            changed_in_pass = sorted(
                k
                for k in (pre_pass.keys() | post_pass.keys())
                if pre_pass.get(k) != post_pass.get(k)
            )
            passes.append(
                {
                    "pass": pass_idx,
                    "fix_returncode": fix_res.returncode,
                    "fmt_returncode": 0 if fmt_ok else fmt_res.returncode,
                    "check_returncode": check_res.returncode,
                    "finding_count": len(final_findings),
                    "files_changed": changed_in_pass,
                }
            )

            if check_res.returncode == 0 and fmt_ok:
                converged = True
                break
            if not changed_in_pass:
                break

        diff_target = diff_base.strip() if diff_base.strip() else "HEAD"
        diff_res = runner(["git", "diff", "-U0", diff_target], stage_root)
        if diff_res.returncode != 0 and not diff_base.strip():
            diff_res = runner(["git", "diff", "-U0"], stage_root)
        affected_lines = parse_affected_lines_diff(diff_res.stdout)
        affected_sets: dict[str, set[int]] = {
            fp: {int(row["line"]) for row in rows} for fp, rows in affected_lines.items()
        }
        for finding in final_findings:
            fp = str(finding.get("filepath") or "")
            ln = int(finding.get("line") or 0)
            finding["on_affected_line"] = bool(fp and ln > 0 and ln in affected_sets.get(fp, set()))

        final_stage = _snapshot_workspace_files(stage_root)
        changed_files = sorted(
            k
            for k in (before_live.keys() | final_stage.keys())
            if before_live.get(k) != final_stage.get(k)
        )
        promoted = False
        if apply_to_working_tree and (converged or commit_partial):
            for rel_path in changed_files:
                dest = repo_root / rel_path
                if rel_path in final_stage:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(final_stage[rel_path])
                else:
                    dest.unlink(missing_ok=True)
            promoted = True

    return {
        "ok": converged,
        "converged": converged,
        "applied_to_working_tree": promoted,
        "passes_run": len(passes),
        "max_passes": max_passes,
        "changed_files": changed_files,
        "affected_lines": affected_lines,
        "passes": passes,
        "checks": final_checks,
        "findings": final_findings,
        "stderr": "\n".join(stderr_parts),
    }


def parse_shac_textproto(repo_root: Path) -> dict[str, Any]:
    """Extract runtime configuration metadata from `shac.textproto` when present."""
    cfg_path = repo_root / "shac.textproto"
    if not cfg_path.is_file():
        return {
            "present": False,
            "min_shac_version": "",
            "allow_network": False,
            "vars": [],
            "passthrough_env": [],
        }
    text = cfg_path.read_text(encoding="utf-8")
    m_ver = _TEXTPROTO_MIN_VER_RE.search(text)
    m_net = _TEXTPROTO_ALLOW_NET_RE.search(text)
    blocks: dict[str, list[str]] = {"vars": [], "passthrough_env": []}
    for m_blk in _TEXTPROTO_BLOCK_RE.finditer(text):
        kind = m_blk.group(1)
        blocks[kind].extend(_TEXTPROTO_NAME_RE.findall(m_blk.group(2)))
    return {
        "present": True,
        "min_shac_version": m_ver.group(1) if m_ver else "",
        "allow_network": bool(m_net and m_net.group(1) == "true"),
        "vars": sorted(set(blocks["vars"])),
        "passthrough_env": sorted(set(blocks["passthrough_env"])),
    }


def _escape_table_cell(text: str) -> str:
    parts = text.replace("|", "\\|").split("`")
    for idx in range(0, len(parts), 2):
        parts[idx] = parts[idx].replace("__", "\\_\\_")
    return "`".join(parts)


def render_runtime_map_markdown(repo_root: Path) -> tuple[str, dict[str, Any]]:
    """Render a deterministic, markdownlint-clean runtime capability map block."""
    cfg = parse_shac_textproto(repo_root)
    inventory = list_shac_rules(repo_root)
    min_ver = cfg["min_shac_version"] or "unspecified"
    net_str = "true" if cfg["allow_network"] else "false"
    vars_str = ", ".join(f"`{v}`" for v in cfg["vars"]) if cfg["vars"] else "none"
    env_str = (
        ", ".join(f"`{e}`" for e in cfg["passthrough_env"]) if cfg["passthrough_env"] else "none"
    )
    rules: list[dict[str, Any]] = inventory["rules"]
    if rules:
        rows = ["| Check | Source | Tested | Summary |", "| --- | --- | --- | --- |"]
        for rule in rules:
            tested = "yes" if rule["has_unit_test"] else "no"
            summary = _escape_table_cell(str(rule["docstring"]) or "—")
            rows.append(f"| `{rule['name']}` | `{rule['file']}` | {tested} | {summary} |")
        rules_section = "\n".join(rows)
    else:
        rules_section = "_No Starlark checks registered._"

    block = (
        f"{RUNTIME_MAP_BEGIN_MARKER}\n\n"
        "## Runtime Capability Map\n\n"
        f"- **Minimum `shac` version (`shac.textproto`):** `{min_ver}` "
        f"(`allow_network: {net_str}`)\n"
        f"- **Declared runtime `vars`:** {vars_str}\n"
        f"- **Passthrough environment:** {env_str}\n"
        f"- **Registered Starlark checks:** {inventory['rule_count']} total "
        f"({inventory['tested_rule_count']} unit-tested in `checks/*_test.star`)\n\n"
        f"{rules_section}\n\n"
        f"{RUNTIME_MAP_END_MARKER}"
    )
    snapshot: dict[str, Any] = {
        "textproto": cfg,
        "rule_count": inventory["rule_count"],
        "tested_rule_count": inventory["tested_rule_count"],
    }
    return block, snapshot


def _apply_runtime_map_block(existing_text: str, block: str) -> str:
    if _RUNTIME_MAP_SECTION_RE.search(existing_text):
        return _RUNTIME_MAP_SECTION_RE.sub(lambda _m: block, existing_text).rstrip() + "\n"
    stripped = existing_text.rstrip()
    if not stripped:
        return f"{block}\n"
    return f"{stripped}\n\n{block}\n"


def _validate_markdown_doc_path(
    repo_root: Path,
    raw_path: str,
    *,
    label: str,
) -> tuple[bool, Path, str, str]:
    """Validate a repo-confined relative `.md` file path (blocking symlink or policy escapes)."""
    resolved_root = repo_root.resolve()
    val = raw_path.strip()
    candidate = Path(val)
    if (
        not val
        or val.startswith("-")
        or candidate.is_absolute()
        or ".." in candidate.parts
        or candidate.suffix.lower() != ".md"
        or candidate.parts[0].startswith(".git")
    ):
        return (
            False,
            resolved_root,
            "",
            (
                f"Invalid {label} '{raw_path}': must be a relative '.md' path inside the "
                "repository (outside .git/.github and without '..' or leading '-')."
            ),
        )
    try:
        resolved_target = (resolved_root / candidate).resolve()
    except (OSError, ValueError):
        return (
            False,
            resolved_root,
            "",
            f"Invalid {label} '{raw_path}': malformed or unresolvable filesystem path.",
        )
    if not resolved_target.is_relative_to(resolved_root):
        return (
            False,
            resolved_target,
            "",
            f"Authority violation: {label} '{raw_path}' escapes repository root via symlink.",
        )
    resolved_rel = resolved_target.relative_to(resolved_root)
    if resolved_target.suffix.lower() != ".md" or resolved_rel.parts[0].startswith(".git"):
        return (
            False,
            resolved_target,
            "",
            (
                f"Authority violation: {label} '{raw_path}' resolves to non-Markdown or "
                f"protected path '{resolved_rel.as_posix()}'."
            ),
        )
    return True, resolved_target, resolved_rel.as_posix(), "ok"


def sync_runtime_docs(
    repo_root: Path,
    *,
    agents_file: str = "AGENTS.md",
    design_file: str = "",
    check_only: bool = False,
) -> dict[str, Any]:
    """Synchronize (or drift-check) marker-delimited runtime capability maps in Markdown docs."""
    targets: list[tuple[Path, str]] = []
    ag_ok, ag_path, ag_rel, ag_err = _validate_markdown_doc_path(
        repo_root,
        agents_file,
        label="agents_file",
    )
    if not ag_ok:
        return {"ok": False, "error": ag_err}
    targets.append((ag_path, ag_rel))

    if design_file.strip():
        ds_ok, ds_path, ds_rel, ds_err = _validate_markdown_doc_path(
            repo_root,
            design_file,
            label="design_file",
        )
        if not ds_ok:
            return {"ok": False, "error": ds_err}
        if ds_path != ag_path:
            targets.append((ds_path, ds_rel))

    block, snapshot = render_runtime_map_markdown(repo_root)
    updated_files: list[str] = []
    unchanged_files: list[str] = []
    drifted_files: list[str] = []

    for path_obj, rel_posix in targets:
        existing = path_obj.read_text(encoding="utf-8") if path_obj.is_file() else ""
        rendered = _apply_runtime_map_block(existing, block)
        if existing == rendered and path_obj.is_file():
            unchanged_files.append(rel_posix)
        elif check_only:
            drifted_files.append(rel_posix)
        else:
            path_obj.parent.mkdir(parents=True, exist_ok=True)
            path_obj.write_text(rendered, encoding="utf-8")
            updated_files.append(rel_posix)

    drifted = len(drifted_files) > 0
    return {
        "ok": not drifted,
        "check_only": check_only,
        "drifted": drifted,
        "updated_files": updated_files,
        "unchanged_files": unchanged_files,
        "drifted_files": drifted_files,
        "runtime": snapshot,
    }


def list_tool_definitions(*, enable_cutover: bool = False) -> list[dict[str, Any]]:
    """Return advertised MCP tool definitions (`shac_binary_cutover` is opt-in)."""
    if enable_cutover:
        return list(TOOL_DEFINITIONS)
    return [t for t in TOOL_DEFINITIONS if t["name"] != "shac_binary_cutover"]


def _extract_str_arg(arguments: dict[str, Any], key: str) -> tuple[bool, str, str]:
    raw = arguments.get(key)
    if raw is None:
        return True, "", "ok"
    if not isinstance(raw, str):
        return False, "", f"Invalid {key}: expected string."
    return True, raw.strip(), "ok"


def _extract_str_list_arg(arguments: dict[str, Any], key: str) -> tuple[bool, list[str], str]:
    raw = arguments.get(key)
    if raw is None:
        return True, [], "ok"
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        return False, [], f"Invalid {key}: expected list of strings."
    return True, list(raw), "ok"


def _extract_str_dict_arg(arguments: dict[str, Any], key: str) -> tuple[bool, dict[str, str], str]:
    raw = arguments.get(key)
    if raw is None:
        return True, {}, "ok"
    if not isinstance(raw, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in raw.items()
    ):
        return False, {}, f"Invalid {key}: expected mapping of string keys to string values."
    return True, dict(raw), "ok"


def _parse_common_cli_args(arguments: dict[str, Any]) -> tuple[bool, dict[str, Any], str]:
    diff_ok, diff_base, diff_err = _extract_str_arg(arguments, "diff_base")
    if not diff_ok:
        return False, {}, diff_err
    lvl_ok, fail_level, lvl_err = _extract_str_arg(arguments, "fail_level")
    if not lvl_ok:
        return False, {}, lvl_err
    only_ok, only_list, only_err = _extract_str_list_arg(arguments, "only")
    if not only_ok:
        return False, {}, only_err
    skip_ok, skip_list, skip_err = _extract_str_list_arg(arguments, "skip")
    if not skip_ok:
        return False, {}, skip_err
    paths_ok, paths_list, paths_err = _extract_str_list_arg(arguments, "paths")
    if not paths_ok:
        return False, {}, paths_err
    vars_ok, vars_map, vars_err = _extract_str_dict_arg(arguments, "vars")
    if not vars_ok:
        return False, {}, vars_err
    return (
        True,
        {
            "all_files": bool(arguments.get("all_files", False)),
            "no_untracked": bool(arguments.get("no_untracked", False)),
            "diff_base": diff_base,
            "fail_level": fail_level,
            "only": only_list,
            "skip": skip_list,
            "paths": paths_list,
            "vars": vars_map,
        },
        "ok",
    )


def _resolve_confined_path(
    raw_path: str,
    *,
    allowed_root: Path | None,
    label: str,
    base_dir: Path | None = None,
) -> tuple[bool, Path, str]:
    """Resolve `raw_path` and verify it stays inside `allowed_root` when confinement is enabled."""
    anchor = base_dir if base_dir is not None else (allowed_root or Path.cwd())
    cleaned = raw_path.strip()
    try:
        candidate = Path(cleaned) if cleaned else anchor
        if not candidate.is_absolute():
            candidate = anchor / candidate
        resolved = candidate.resolve()
    except (OSError, ValueError):
        return (
            False,
            anchor.resolve(),
            f"Invalid {label} '{raw_path}': malformed or unresolvable filesystem path.",
        )
    if allowed_root is not None:
        resolved_allowed = allowed_root.resolve()
        if not resolved.is_relative_to(resolved_allowed):
            return (
                False,
                resolved,
                (
                    f"Authority violation: {label} '{raw_path}' resolves outside "
                    f"allowed root '{resolved_allowed}'."
                ),
            )
    return True, resolved, "ok"


def _parse_bool_env(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}


def _resolve_command_timeout(cli_timeout: float | None) -> float:
    if cli_timeout is not None:
        if cli_timeout <= 0:
            raise ValueError(f"--command-timeout must be > 0, got {cli_timeout}")
        return cli_timeout
    raw_env = os.environ.get("SHAC_MCP_COMMAND_TIMEOUT", "").strip()
    if raw_env:
        val = float(raw_env)
        if val <= 0:
            raise ValueError(f"SHAC_MCP_COMMAND_TIMEOUT must be > 0, got {raw_env!r}")
        return val
    return DEFAULT_COMMAND_TIMEOUT


def dispatch_tool_call(
    name: str,
    arguments: dict[str, Any],
    runner: CommandRunner,
    *,
    shac_bin: str | None = None,
    health_prober: HealthProber | None = None,
    enable_cutover: bool = False,
    allowed_root: Path | None = None,
    allow_exec_rules: bool = False,
) -> tuple[bool, dict[str, Any]]:
    """Dispatch one `shac-mcp` tool call and return `(is_error, payload)`."""
    if name not in {t["name"] for t in TOOL_DEFINITIONS}:
        return True, {"error": f"Unknown shac-mcp tool: {name}"}

    repo_ok, repo_root, repo_err = _resolve_confined_path(
        str(arguments.get("repo_dir") or ""),
        allowed_root=allowed_root,
        label="repo_dir",
    )
    if not repo_ok:
        return True, {"ok": False, "error": repo_err}

    if name == "shac_list_rules":
        return False, list_shac_rules(repo_root)

    if name == "shac_check":
        common_ok, common_opts, common_err = _parse_common_cli_args(arguments)
        if not common_ok:
            return True, {"ok": False, "error": common_err}
        run_tests = bool(arguments.get("run_tests", True))
        res = run_shac_check(
            repo_root,
            runner,
            **common_opts,
            run_tests=run_tests,
            shac_bin=shac_bin,
        )
        return not bool(res["ok"]), res

    if name == "shac_test":
        only_ok, only_list, only_err = _extract_str_list_arg(arguments, "only")
        if not only_ok:
            return True, {"ok": False, "error": only_err}
        skip_ok, skip_list, skip_err = _extract_str_list_arg(arguments, "skip")
        if not skip_ok:
            return True, {"ok": False, "error": skip_err}
        paths_ok, paths_list, paths_err = _extract_str_list_arg(arguments, "paths")
        if not paths_ok:
            return True, {"ok": False, "error": paths_err}
        vars_ok, vars_map, vars_err = _extract_str_dict_arg(arguments, "vars")
        if not vars_ok:
            return True, {"ok": False, "error": vars_err}
        res = run_shac_test(
            repo_root,
            runner,
            only=only_list,
            skip=skip_list,
            paths=paths_list,
            vars=vars_map,
            quiet=bool(arguments.get("quiet", False)),
            shac_bin=shac_bin,
        )
        return not bool(res["ok"]), res

    if name == "shac_fix":
        common_ok, common_opts, common_err = _parse_common_cli_args(arguments)
        if not common_ok:
            return True, {"ok": False, "error": common_err}
        fix_ok, fix_level, fix_err = _extract_str_arg(arguments, "fix_level")
        if not fix_ok:
            return True, {"ok": False, "error": fix_err}
        res = run_shac_fix(
            repo_root,
            runner,
            **common_opts,
            fix_level=fix_level,
            exit_zero=bool(arguments.get("exit_zero", False)),
            shac_bin=shac_bin,
        )
        return not bool(res["ok"]), res

    if name == "shac_author_rule":
        raw_pos = arguments.get("positive_fixtures")
        raw_neg = arguments.get("negative_fixtures")
        pos_map: dict[str, str] = (
            {str(k): str(v) for k, v in raw_pos.items()} if isinstance(raw_pos, dict) else {}
        )
        neg_map: dict[str, str] = (
            {str(k): str(v) for k, v in raw_neg.items()} if isinstance(raw_neg, dict) else {}
        )
        res = author_shac_rule(
            repo_root=repo_root,
            rule_name=str(arguments.get("rule_name") or ""),
            docstring=str(arguments.get("docstring") or ""),
            starlark_body=str(arguments.get("starlark_body") or ""),
            positive_fixtures=pos_map,
            negative_fixtures=neg_map,
            runner=runner,
            target_file=str(arguments.get("target_file") or "checks/policy.star"),
            test_file=str(arguments.get("test_file") or "checks/policy_test.star"),
            shac_bin=shac_bin,
            allow_exec_rules=allow_exec_rules,
        )
        return not bool(res["ok"]), res

    if name == "shac_sync_docs":
        ag_ok, raw_agents, ag_err = _extract_str_arg(arguments, "agents_file")
        if not ag_ok:
            return True, {"ok": False, "error": ag_err}
        ds_ok, raw_design, ds_err = _extract_str_arg(arguments, "design_file")
        if not ds_ok:
            return True, {"ok": False, "error": ds_err}
        res = sync_runtime_docs(
            repo_root,
            agents_file=raw_agents or "AGENTS.md",
            design_file=raw_design,
            check_only=bool(arguments.get("check_only", False)),
        )
        return not bool(res["ok"]), res

    if name == "shac_converge":
        common_ok, common_opts, common_err = _parse_common_cli_args(arguments)
        if not common_ok:
            return True, {"ok": False, "error": common_err}
        fix_ok, fix_level, fix_err = _extract_str_arg(arguments, "fix_level")
        if not fix_ok:
            return True, {"ok": False, "error": fix_err}
        prop_ok, prop_map, prop_err = _extract_str_dict_arg(arguments, "proposed_files")
        if not prop_ok:
            return True, {"ok": False, "error": prop_err}
        raw_repls = arguments.get("replacements")
        if raw_repls is None:
            repl_list: list[dict[str, Any]] = []
        elif isinstance(raw_repls, list) and all(isinstance(x, dict) for x in raw_repls):
            repl_list = list(raw_repls)
        else:
            return True, {"ok": False, "error": "Invalid replacements: expected list of objects."}
        raw_max = arguments.get("max_passes", 3)
        if isinstance(raw_max, bool) or not isinstance(raw_max, int):
            return True, {"ok": False, "error": "Invalid max_passes: expected integer."}
        res = run_shac_converge(
            repo_root,
            runner,
            proposed_files=prop_map,
            replacements=repl_list,
            max_passes=raw_max,
            apply_to_working_tree=bool(arguments.get("apply_to_working_tree", True)),
            commit_partial=bool(arguments.get("commit_partial", False)),
            **common_opts,
            fix_level=fix_level,
            shac_bin=shac_bin,
        )
        return not bool(res["ok"]), res

    if not enable_cutover:
        return True, {
            "error": (
                "shac_binary_cutover is disabled by default. "
                "Start shac-mcp with --enable-cutover or SHAC_MCP_ENABLE_CUTOVER=1."
            )
        }
    raw_probes = arguments.get("watchdog_probes", 2)
    if isinstance(raw_probes, bool) or not isinstance(raw_probes, int):
        return True, {"error": "Invalid watchdog_probes: expected integer."}
    receipt_arg = str(arguments.get("receipt_out") or "").strip()
    receipt_path: Path | None = None
    if receipt_arg:
        rcpt_ok, resolved_rcpt, rcpt_err = _resolve_confined_path(
            receipt_arg,
            allowed_root=allowed_root,
            label="receipt_out",
            base_dir=repo_root,
        )
        if not rcpt_ok:
            return True, {"ok": False, "error": rcpt_err}
        receipt_path = resolved_rcpt
    res = run_binary_cutover(
        repo_root=repo_root,
        flake_ref=str(arguments.get("flake_ref") or ""),
        binary_name=str(arguments.get("binary_name") or ""),
        runner=runner,
        systemd_unit=str(arguments.get("systemd_unit") or ""),
        user_service=bool(arguments.get("user_service", True)),
        health_url=str(arguments.get("health_url") or ""),
        smoke_arg=str(arguments.get("smoke_arg") or "--help"),
        watchdog_probes=raw_probes,
        shac_bin=shac_bin,
        health_prober=health_prober,
        receipt_out=receipt_path,
    )
    return not bool(res["ok"]), res


def handle_mcp_message(
    msg: dict[str, Any],
    runner: CommandRunner,
    *,
    shac_bin: str | None = None,
    health_prober: HealthProber | None = None,
    enable_cutover: bool = False,
    allowed_root: Path | None = None,
    allow_exec_rules: bool = False,
) -> dict[str, Any] | None:
    """Handle one JSON-RPC 2.0 MCP message; returns None for notifications without an `id`."""
    method = msg.get("method")
    msg_id = msg.get("id")

    if msg_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "shac-mcp", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"tools": list_tool_definitions(enable_cutover=enable_cutover)},
        }

    if method == "tools/call":
        raw_params = msg.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }
        tool_name = str(params.get("name") or "")
        raw_args = params.get("arguments")
        if raw_args is None:
            args: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            args = dict(raw_args)
        else:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": -32602,
                    "message": "Invalid params: arguments must be an object",
                },
            }
        is_error, data = dispatch_tool_call(
            tool_name,
            args,
            runner,
            shac_bin=shac_bin,
            health_prober=health_prober,
            enable_cutover=enable_cutover,
            allowed_root=allowed_root,
            allow_exec_rules=allow_exec_rules,
        )
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                "isError": is_error,
            },
        }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(
    stdin: TextIO,
    stdout: TextIO,
    runner: CommandRunner,
    *,
    shac_bin: str | None = None,
    health_prober: HealthProber | None = None,
    enable_cutover: bool = False,
    allowed_root: Path | None = None,
    allow_exec_rules: bool = False,
) -> int:
    """Read newline-delimited JSON-RPC 2.0 MCP messages from `stdin` and write responses."""
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            stdout.write(json.dumps(err_resp) + "\n")
            stdout.flush()
            continue
        if not isinstance(msg, dict):
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            }
            stdout.write(json.dumps(err_resp) + "\n")
            stdout.flush()
            continue
        resp = handle_mcp_message(
            msg,
            runner,
            shac_bin=shac_bin,
            health_prober=health_prober,
            enable_cutover=enable_cutover,
            allowed_root=allowed_root,
            allow_exec_rules=allow_exec_rules,
        )
        if resp is not None:
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shac-mcp",
        description=(
            "Stdio MCP server exposing Shac inspection, "
            "self-authoring policy ratchet, and optional Nix binary cutover."
        ),
    )
    parser.add_argument(
        "--shac-bin",
        default="",
        help="Explicit path to shac executable (defaults to $SHAC_BIN or 'shac').",
    )
    parser.add_argument(
        "--enable-cutover",
        action="store_true",
        default=False,
        help=(
            "Opt-in to expose the shac_binary_cutover Nix/systemd tool "
            "(also enabled via SHAC_MCP_ENABLE_CUTOVER=1)."
        ),
    )
    parser.add_argument(
        "--root",
        default="",
        help=(
            "Allowed workspace root confining repo_dir and receipt_out "
            "(defaults to $SHAC_MCP_ROOT or startup cwd)."
        ),
    )
    parser.add_argument(
        "--allow-any-repo-dir",
        action="store_true",
        default=False,
        help=(
            "Disable --root confinement and allow arbitrary repo_dir/receipt_out paths "
            "(also enabled via SHAC_MCP_ALLOW_ANY_REPO_DIR=1)."
        ),
    )
    parser.add_argument(
        "--allow-exec-rules",
        action="store_true",
        default=False,
        help=(
            "Permit shac_author_rule to author offline ctx.os.exec(...) rules "
            "(also enabled via SHAC_MCP_ALLOW_EXEC_RULES=1; allow_network=True remains blocked)."
        ),
    )
    parser.add_argument(
        "--command-timeout",
        type=float,
        default=None,
        help=("Hard subprocess timeout in seconds (defaults to $SHAC_MCP_COMMAND_TIMEOUT or 120)."),
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    runner: CommandRunner | None = None,
    health_prober: HealthProber | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    active_shac = args.shac_bin.strip() or resolve_shac_bin()
    timeout_s = _resolve_command_timeout(args.command_timeout)
    active_runner = runner or make_command_runner(timeout=timeout_s)
    enable_cutover = bool(args.enable_cutover) or _parse_bool_env("SHAC_MCP_ENABLE_CUTOVER")
    allow_any_repo_dir = bool(args.allow_any_repo_dir) or _parse_bool_env(
        "SHAC_MCP_ALLOW_ANY_REPO_DIR"
    )
    allow_exec_rules = bool(args.allow_exec_rules) or _parse_bool_env("SHAC_MCP_ALLOW_EXEC_RULES")
    root_arg = args.root.strip() or os.environ.get("SHAC_MCP_ROOT", "").strip()
    allowed_root: Path | None = (
        None
        if allow_any_repo_dir
        else (Path(root_arg).resolve() if root_arg else Path.cwd().resolve())
    )
    return serve_stdio(
        stdin or sys.stdin,
        stdout or sys.stdout,
        active_runner,
        shac_bin=active_shac,
        health_prober=health_prober,
        enable_cutover=enable_cutover,
        allowed_root=allowed_root,
        allow_exec_rules=allow_exec_rules,
    )


if __name__ == "__main__":  # pragma: no cover - script entrypoint
    raise SystemExit(main())
