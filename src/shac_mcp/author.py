# Copyright 2026 Innodata Agentic Research
# SPDX-License-Identifier: Apache-2.0
"""
Self-Authoring Incident-to-Policy Ratchet Engine (`shac_author_rule`).

Enforces two invariants before any Starlark check can be added to a repository:
1. **Monotonic Authority Guard:** An agent may add new checks to tighten repository
   or runtime guards, but may never overwrite, delete, or weaken existing rules
   or relax `shac.textproto` (`allow_network: false`).
2. **Ephemeral Sandbox TDD Verification:** Every proposed rule must pass `shac test`
   inside an isolated scratch directory against `positive_fixtures` (must emit >=1
   error finding) and `negative_fixtures` (must emit 0 findings) via `testing.run`,
   and must pass `shac check --all` against the live repository before landing.
"""

from __future__ import annotations

import ast
import contextlib
import os
import re
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_RULE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
_TARGET_PATH_RE = re.compile(r"^(?:shac\.star|checks/[A-Za-z0-9][A-Za-z0-9_.-]{0,120}\.star)$")
_TEST_PATH_RE = re.compile(r"^checks/[A-Za-z0-9][A-Za-z0-9_.-]{0,120}_test\.star$")
_DEF_NAME_RE = re.compile(r"^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.MULTILINE)
_REGISTER_CALL_RE = re.compile(
    r"shac\.register_check\(\s*(?:shac\.check\(\s*)?([A-Za-z_][A-Za-z0-9_]*)"
)
_FORBIDDEN_NETWORK_RE = re.compile(r"allow_network\s*:\s*true", re.IGNORECASE)


@dataclass(frozen=True)
class CommandResult:
    """Result of executing a subprocess command."""

    returncode: int
    stdout: str
    stderr: str


CommandRunner = Callable[[list[str], Path], CommandResult]


def resolve_shac_bin(env: Mapping[str, str] | None = None) -> str:
    """Resolve the `shac` binary path from `SHAC_BIN` or default to `shac`."""
    active_env = env if env is not None else os.environ
    val = active_env.get("SHAC_BIN", "").strip()
    return val if val else "shac"


def discover_existing_rule_names(repo_root: Path) -> set[str]:
    """Scan `shac.star` and `checks/*.star` (excluding `*_test.star`) for checks."""
    names: set[str] = set()
    candidates: list[Path] = []
    root_star = repo_root / "shac.star"
    if root_star.is_file():
        candidates.append(root_star)
    checks_dir = repo_root / "checks"
    if checks_dir.is_dir():
        for p in sorted(checks_dir.glob("*.star")):
            if not p.name.endswith("_test.star"):
                candidates.append(p)
    for star_file in candidates:
        text = star_file.read_text(encoding="utf-8")
        for m in _DEF_NAME_RE.finditer(text):
            fn_name = m.group(1)
            if not fn_name.startswith("register_"):
                names.add(fn_name)
        for m in _REGISTER_CALL_RE.finditer(text):
            names.add(m.group(1))
    return names


def _validate_star_path(
    repo_root: Path,
    rel_path: str,
    *,
    label: str,
    is_test: bool,
) -> tuple[bool, str]:
    """Verify `rel_path` is a safe repo-confined `.star` path (no traversal or symlink escape)."""
    clean = Path(rel_path)
    if not rel_path.strip() or clean.is_absolute() or ".." in clean.parts:
        return (
            False,
            f"Authority violation: {label} '{rel_path}' must be a relative repo path.",
        )

    posix_rel = clean.as_posix()
    if is_test:
        if clean.name == "shac.textproto" or not clean.name.endswith("_test.star"):
            return (
                False,
                (
                    f"Authority violation: {label} '{rel_path}' "
                    "must end with _test.star (shac.textproto is immutable)."
                ),
            )
        if not _TEST_PATH_RE.match(posix_rel):
            return (
                False,
                f"Authority violation: {label} '{rel_path}' must match checks/<name>_test.star.",
            )
    else:
        if clean.name == "shac.textproto" or not clean.name.endswith(".star"):
            return (
                False,
                (
                    f"Authority violation: {label} '{rel_path}' "
                    "must be .star (shac.textproto is immutable)."
                ),
            )
        if clean.name.endswith("_test.star") or not _TARGET_PATH_RE.match(posix_rel):
            return (
                False,
                (
                    f"Authority violation: {label} '{rel_path}' "
                    "must be shac.star or checks/<name>.star."
                ),
            )

    resolved_root = repo_root.resolve()
    resolved_path = (resolved_root / clean).resolve()
    if not resolved_path.is_relative_to(resolved_root):
        return (
            False,
            f"Authority violation: {label} '{rel_path}' escapes repository root via symlink.",
        )
    resolved_rel = resolved_path.relative_to(resolved_root).as_posix()
    pattern = _TEST_PATH_RE if is_test else _TARGET_PATH_RE
    if not pattern.match(resolved_rel) or (not is_test and resolved_rel.endswith("_test.star")):
        return (
            False,
            (
                f"Authority violation: {label} '{rel_path}' "
                f"resolves to disallowed path '{resolved_rel}'."
            ),
        )
    return True, "ok"


def _has_emit_finding_call(tree: ast.AST) -> bool:
    """Return True if `tree` contains a real `ctx.emit.finding(...)` call node."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "finding"
            and isinstance(func.value, ast.Attribute)
            and func.value.attr == "emit"
            and isinstance(func.value.value, ast.Name)
            and func.value.value.id == "ctx"
        ):
            return True
    return False


def _has_removed_new_lines_call(tree: ast.AST) -> bool:
    """Return True if `tree` calls `.new_lines(...)` (removed in shac 0.1.62+)."""
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "new_lines"
        for node in ast.walk(tree)
    )


def _is_ctx_os_attr(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "os"
        and isinstance(node.value, ast.Name)
        and node.value.id == "ctx"
    )


def _is_ctx_os_exec_attr(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == "exec" and _is_ctx_os_attr(node.value)


def _validate_exec_and_network_ast(
    tree: ast.AST,
    *,
    allow_exec_rules: bool,
) -> tuple[bool, str]:
    """Enforce AST-level `ctx.os`, `getattr`, and `allow_network` guards."""
    allowed_ctx_os_nodes: set[int] = set()

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
        ):
            return (
                False,
                "Authority violation: getattr(...) is forbidden in authored Starlark rules.",
            )

        if isinstance(node, ast.Call) and _is_ctx_os_exec_attr(node.func):
            if not allow_exec_rules:
                return (
                    False,
                    (
                        "Authority violation: ctx.os.exec(...) is forbidden by default. "
                        "Start shac-mcp with --allow-exec-rules or SHAC_MCP_ALLOW_EXEC_RULES=1 "
                        "to permit offline exec rules."
                    ),
                )
            assert isinstance(node.func, ast.Attribute)
            allowed_ctx_os_nodes.add(id(node.func.value))

            if len(node.args) >= 5 or any(isinstance(a, ast.Starred) for a in node.args):
                return (
                    False,
                    (
                        "Authority violation: ctx.os.exec(...) may not pass positional argument "
                        "index 4 (allow_network) or starred *args."
                    ),
                )
            for kw in node.keywords:
                if kw.arg is None:
                    return (
                        False,
                        "Authority violation: ctx.os.exec(...) may not use **kwargs unpacking.",
                    )
                if kw.arg == "allow_network" and not (
                    isinstance(kw.value, ast.Constant) and kw.value.value is False
                ):
                    return (
                        False,
                        (
                            "Authority violation: ctx.os.exec(...) allow_network must be omitted "
                            "or literally False."
                        ),
                    )

    for node in ast.walk(tree):
        if _is_ctx_os_attr(node) and id(node) not in allowed_ctx_os_nodes:
            return (
                False,
                (
                    "Authority violation: direct ctx.os access is forbidden "
                    "(only offline ctx.os.exec(...) is permitted with --allow-exec-rules)."
                ),
            )

    return True, "ok"


def validate_monotonic_authority(
    *,
    repo_root: Path,
    rule_name: str,
    starlark_body: str,
    target_file: str,
    test_file: str = "checks/policy_test.star",
    allow_exec_rules: bool = False,
) -> tuple[bool, str]:
    """
    Verify the proposed rule satisfies the Monotonic Authority Invariant:
    - `rule_name` is a valid snake_case identifier.
    - `target_file` is `shac.star` or `checks/<name>.star` (never `shac.textproto` or symlink out).
    - `test_file` is `checks/<name>_test.star` (never `shac.textproto` or symlink out).
    - `rule_name` and all top-level functions in `starlark_body` do not collide with existing
      checks or reserved `register_*` entrypoints.
    - `starlark_body` parses as top-level function definitions containing `def <rule_name>(ctx):`
      and an actual `ctx.emit.finding(...)` call without forbidden network tokens.
    """
    if not _RULE_NAME_RE.match(rule_name):
        return (
            False,
            f"Invalid rule_name '{rule_name}': must match ^[a-z][a-z0-9_]{{2,63}}$.",
        )

    target_ok, target_msg = _validate_star_path(
        repo_root, target_file, label="target_file", is_test=False
    )
    if not target_ok:
        return False, target_msg

    test_ok, test_msg = _validate_star_path(repo_root, test_file, label="test_file", is_test=True)
    if not test_ok:
        return False, test_msg

    existing = discover_existing_rule_names(repo_root)
    if rule_name in existing:
        return (
            False,
            (
                f"Authority violation: rule '{rule_name}' already exists. "
                "Monotonic policy ratcheting forbids overwriting or weakening existing checks."
            ),
        )

    if _FORBIDDEN_NETWORK_RE.search(starlark_body):
        return (
            False,
            "Authority violation: starlark_body contains forbidden token 'allow_network: true'.",
        )

    try:
        tree = ast.parse(starlark_body)
    except (SyntaxError, ValueError) as exc:
        detail = exc.msg if isinstance(exc, SyntaxError) else str(exc)
        return False, f"Invalid Starlark syntax in starlark_body: {detail}."

    seen_defs: set[str] = set()
    target_def: ast.FunctionDef | None = None
    for stmt in tree.body:
        if not isinstance(stmt, ast.FunctionDef):
            return (
                False,
                "Authority violation: starlark_body may only contain top-level function "
                "definitions.",
            )
        if stmt.name.startswith("register_"):
            return (
                False,
                f"Authority violation: starlark_body may not define '{stmt.name}' "
                "(register_* is reserved).",
            )
        if stmt.name in existing:
            return (
                False,
                (
                    f"Authority violation: starlark_body redefines existing rule '{stmt.name}'. "
                    "Monotonic policy ratcheting forbids overwriting or weakening existing checks."
                ),
            )
        if stmt.name in seen_defs:
            return (
                False,
                f"Invalid starlark_body: duplicate function definition '{stmt.name}'.",
            )
        seen_defs.add(stmt.name)
        if stmt.name == rule_name:
            target_def = stmt

    if (
        target_def is None
        or len(target_def.args.args) != 1
        or target_def.args.args[0].arg != "ctx"
        or target_def.args.vararg is not None
        or target_def.args.kwarg is not None
        or target_def.args.kwonlyargs
    ):
        return (
            False,
            f"starlark_body must define `def {rule_name}(ctx):`.",
        )

    if not _has_emit_finding_call(tree):
        return (
            False,
            "starlark_body must emit findings via `ctx.emit.finding(...)`.",
        )

    if _has_removed_new_lines_call(tree):
        return (
            False,
            (
                "Invalid starlark_body: .new_lines() was removed in shac 0.1.62+; "
                "use .affected_lines() or .affected_lines(changed_only = True)."
            ),
        )

    exec_ok, exec_msg = _validate_exec_and_network_ast(
        tree,
        allow_exec_rules=allow_exec_rules,
    )
    if not exec_ok:
        return False, exec_msg

    return True, "ok"


def render_sandbox_test_star(
    *,
    rule_name: str,
    positive_fixtures: Mapping[str, str],
    negative_fixtures: Mapping[str, str],
) -> str:
    """Render a deterministic Starlark `rule_test.star` file for `shac test` verification."""
    pos_entries = ",\n            ".join(
        f"{repr(str(k))}: {repr(str(v))}" for k, v in sorted(positive_fixtures.items())
    )
    neg_entries = ",\n            ".join(
        f"{repr(str(k))}: {repr(str(v))}" for k, v in sorted(negative_fixtures.items())
    )
    return (
        f'load("//checks/candidate.star", "{rule_name}")\n\n'
        f"def test_{rule_name}_flags_violations():\n"
        f"    res = testing.run(\n"
        f"        {rule_name},\n"
        f"        files = {{\n"
        f"            {pos_entries}\n"
        f"        }},\n"
        f"    )\n"
        f"    asserts.eq(len(res.findings) > 0, True)\n\n"
        f"def test_{rule_name}_clean_passes():\n"
        f"    res = testing.run(\n"
        f"        {rule_name},\n"
        f"        files = {{\n"
        f"            {neg_entries}\n"
        f"        }},\n"
        f"    )\n"
        f"    asserts.eq(res.findings, ())\n"
    )


def _inject_rule_into_policy_source(source_text: str, rule_name: str, starlark_body: str) -> str:
    """Insert `starlark_body` and register `rule_name` in `register_*_checks()`."""
    clean_body = starlark_body.strip()
    list_pattern = re.compile(
        r"(def\s+register_[a-z0-9_]*checks\s*\(\s*\)\s*:\s*\n\s*for\s+impl\s+in\s+\[\n)"
        r"([\s\S]*?)"
        r"(\n\s*\]\s*:\s*\n\s*shac\.register_check\(\s*impl\s*\))"
    )
    m = list_pattern.search(source_text)
    if m:
        prefix = source_text[: m.start()].rstrip()
        reg_head = m.group(1)
        items_block = m.group(2).rstrip()
        if not items_block.endswith(","):
            items_block += ","
        reg_tail = m.group(3)
        suffix = source_text[m.end() :]
        return (
            f"{prefix}\n\n\n{clean_body}\n\n\n"
            f"{reg_head}{items_block}\n        {rule_name},{reg_tail}{suffix}"
        )

    reg_fn_pattern = re.compile(r"(def\s+register_[a-z0-9_]*checks\s*\(\s*\)\s*:)")
    m_fn = reg_fn_pattern.search(source_text)
    if m_fn:
        prefix = source_text[: m_fn.start()].rstrip()
        tail = source_text[m_fn.start() :].rstrip()
        return f"{prefix}\n\n\n{clean_body}\n\n\n{tail}\n    shac.register_check({rule_name})\n"

    return f"{source_text.rstrip()}\n\n\n{clean_body}\n\nshac.register_check({rule_name})\n"


def _append_unit_test_to_test_source(
    test_source: str,
    *,
    target_file: str,
    rule_name: str,
    positive_fixtures: Mapping[str, str],
    negative_fixtures: Mapping[str, str],
) -> str:
    """Append `test_<rule_name>` to `checks/*_test.star` and update `load(...)`."""
    load_target = f"//{target_file.lstrip('/')}"
    load_pattern = re.compile(rf'(load\(\s*"{re.escape(load_target)}"\s*,)([\s\S]*?)(\))')
    updated = test_source
    m = load_pattern.search(updated)
    if m and f'"{rule_name}"' not in m.group(2):
        inner = m.group(2).rstrip()
        if "\n" in inner:
            if not inner.endswith(","):
                inner += ","
            new_load = f'{m.group(1)}{inner}\n    "{rule_name}",\n{m.group(3)}'
        else:
            new_load = f'{m.group(1)}{inner}, "{rule_name}"{m.group(3)}'
        updated = updated[: m.start()] + new_load + updated[m.end() :]
    elif not m:
        updated = f'load("{load_target}", "{rule_name}")\n' + updated

    pos_entries = ",\n            ".join(
        f"{repr(str(k))}: {repr(str(v))}" for k, v in sorted(positive_fixtures.items())
    )
    neg_entries = ",\n            ".join(
        f"{repr(str(k))}: {repr(str(v))}" for k, v in sorted(negative_fixtures.items())
    )
    test_fn = (
        f"def test_{rule_name}():\n"
        f'    """{rule_name} flags violations and passes clean fixtures."""\n'
        f"    bad = testing.run(\n"
        f"        {rule_name},\n"
        f"        files = {{\n"
        f"            {pos_entries}\n"
        f"        }},\n"
        f"    )\n"
        f"    asserts.eq(len(bad.findings) > 0, True)\n"
        f"    clean = testing.run(\n"
        f"        {rule_name},\n"
        f"        files = {{\n"
        f"            {neg_entries}\n"
        f"        }},\n"
        f"    )\n"
        f"    asserts.eq(clean.findings, ())\n"
    )
    return f"{updated.rstrip()}\n\n\n{test_fn}"


def _collect_missing_parent_dirs(repo_root: Path, file_path: Path) -> list[Path]:
    """Return nonexistent parent directories between `file_path` and `repo_root` (deepest first)."""
    resolved_root = repo_root.resolve()
    missing: list[Path] = []
    cur = file_path.parent
    while cur != resolved_root and cur != repo_root and not cur.exists():
        missing.append(cur)
        parent = cur.parent
        if parent == cur:  # pragma: no cover - filesystem root guard
            break
        cur = parent
    return missing


def _remove_empty_dirs(dirs: list[Path]) -> None:
    """Remove directories in deepest-first order if they exist and are empty."""
    seen: set[Path] = set()
    for d in sorted(dirs, key=lambda p: len(p.parts), reverse=True):
        if d in seen or not d.is_dir():
            continue
        seen.add(d)
        with contextlib.suppress(OSError):
            d.rmdir()


def author_shac_rule(
    *,
    repo_root: Path,
    rule_name: str,
    docstring: str,
    starlark_body: str,
    positive_fixtures: Mapping[str, str],
    negative_fixtures: Mapping[str, str],
    runner: CommandRunner,
    target_file: str = "checks/policy.star",
    test_file: str = "checks/policy_test.star",
    shac_bin: str | None = None,
    allow_exec_rules: bool = False,
) -> dict[str, Any]:
    """
    Validate, sandbox-test (`shac test`), live-verify (`shac check --all`), and
    atomically register a new Starlark policy check and unit test.
    """
    active_shac = shac_bin or resolve_shac_bin()
    if not positive_fixtures or not negative_fixtures:
        return {
            "ok": False,
            "stage": "validation",
            "error": (
                "Both positive_fixtures (must trigger finding) and "
                "negative_fixtures (must pass cleanly) are required."
            ),
        }

    normalized_body = starlark_body.strip()
    safe_doc = " ".join(docstring.replace('"""', "'''").split()).rstrip("\\")
    if safe_doc and '"""' not in normalized_body:
        header = f"def {rule_name}(ctx):"
        if normalized_body.startswith(header):
            rest = normalized_body[len(header) :]
            normalized_body = f'{header}\n    """{safe_doc}"""{rest}'

    valid, reason = validate_monotonic_authority(
        repo_root=repo_root,
        rule_name=rule_name,
        starlark_body=normalized_body,
        target_file=target_file,
        test_file=test_file,
        allow_exec_rules=allow_exec_rules,
    )
    if not valid:
        return {
            "ok": False,
            "stage": "authority_guard",
            "error": reason,
        }

    # Stage 1: Ephemeral Sandbox TDD Proof
    with tempfile.TemporaryDirectory(prefix="shac-mcp-sandbox-") as tmp_str:
        sandbox = Path(tmp_str)
        (sandbox / "checks").mkdir(parents=True, exist_ok=True)
        textproto_src = repo_root / "shac.textproto"
        textproto_content = (
            textproto_src.read_text(encoding="utf-8")
            if textproto_src.is_file()
            else 'min_shac_version: "0.1.0"\nallow_network: false\n'
        )
        (sandbox / "shac.textproto").write_text(textproto_content, encoding="utf-8")
        (sandbox / "shac.star").write_text(
            f'load("//checks/candidate.star", "{rule_name}")\nshac.register_check({rule_name})\n',
            encoding="utf-8",
        )
        (sandbox / "checks" / "candidate.star").write_text(normalized_body + "\n", encoding="utf-8")
        test_star = render_sandbox_test_star(
            rule_name=rule_name,
            positive_fixtures=positive_fixtures,
            negative_fixtures=negative_fixtures,
        )
        (sandbox / "checks" / "candidate_test.star").write_text(test_star, encoding="utf-8")

        sandbox_res = runner([active_shac, "test"], sandbox)
        if sandbox_res.returncode != 0:
            return {
                "ok": False,
                "stage": "sandbox_tdd",
                "error": "Candidate rule failed ephemeral sandbox TDD verification (`shac test`).",
                "stdout": sandbox_res.stdout,
                "stderr": sandbox_res.stderr,
            }

    # Stage 2: Atomic Write with Surgical Byte/Dir Rollback on Live Repo Failure
    target_path = repo_root / target_file
    test_path = repo_root / test_file
    created_dirs = _collect_missing_parent_dirs(repo_root, target_path)
    created_dirs.extend(_collect_missing_parent_dirs(repo_root, test_path))
    target_path.parent.mkdir(parents=True, exist_ok=True)
    test_path.parent.mkdir(parents=True, exist_ok=True)

    target_existed = target_path.is_file()
    test_existed = test_path.is_file()
    orig_target_bytes = target_path.read_bytes() if target_existed else b""
    orig_test_bytes = test_path.read_bytes() if test_existed else b""
    orig_target = orig_target_bytes.decode("utf-8") if target_existed else ""
    orig_test = orig_test_bytes.decode("utf-8") if test_existed else ""

    new_target = _inject_rule_into_policy_source(orig_target, rule_name, normalized_body)
    new_test = _append_unit_test_to_test_source(
        orig_test,
        target_file=target_file,
        rule_name=rule_name,
        positive_fixtures=positive_fixtures,
        negative_fixtures=negative_fixtures,
    )

    target_path.write_text(new_target, encoding="utf-8")
    test_path.write_text(new_test, encoding="utf-8")

    def _rollback() -> None:
        if target_existed:
            target_path.write_bytes(orig_target_bytes)
        else:
            target_path.unlink(missing_ok=True)
        if test_existed:
            test_path.write_bytes(orig_test_bytes)
        else:
            test_path.unlink(missing_ok=True)
        _remove_empty_dirs(created_dirs)

    fmt_res = runner([active_shac, "fmt", target_file, test_file], repo_root)
    if fmt_res.returncode != 0 and "no checks to run" not in fmt_res.stderr.lower():
        _rollback()
        return {
            "ok": False,
            "stage": "live_repo_gate",
            "error": (
                "Rule passed sandbox TDD but failed targeted `shac fmt`; changes rolled back."
            ),
            "fmt_stdout": fmt_res.stdout,
            "fmt_stderr": fmt_res.stderr,
        }

    repo_test_res = runner([active_shac, "test"], repo_root)
    repo_check_res = runner([active_shac, "check", "--all"], repo_root)

    if repo_test_res.returncode != 0 or repo_check_res.returncode != 0:
        _rollback()
        return {
            "ok": False,
            "stage": "live_repo_gate",
            "error": (
                "Rule passed sandbox TDD but failed live repository "
                "`shac test` or `shac check --all`; changes rolled back."
            ),
            "test_stdout": repo_test_res.stdout,
            "test_stderr": repo_test_res.stderr,
            "check_stdout": repo_check_res.stdout,
            "check_stderr": repo_check_res.stderr,
        }

    return {
        "ok": True,
        "rule_name": rule_name,
        "target_file": target_file,
        "test_file": test_file,
        "sandbox_tdd_passed": True,
        "live_repo_passed": True,
    }
