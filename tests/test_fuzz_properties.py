# Copyright 2026 Innodata Agentic Research
# SPDX-License-Identifier: Apache-2.0
"""Deterministic property-based fuzz tests (`hypothesis`) for `shac_mcp`."""

from __future__ import annotations

import io
import tempfile
from pathlib import Path

from hypothesis import given, seed, settings
from hypothesis import strategies as st

from shac_mcp.author import CommandResult, validate_monotonic_authority
from shac_mcp.cutover import validate_health_url
from shac_mcp.server import (
    _resolve_confined_path,
    dispatch_tool_call,
    parse_sarif_findings,
    parse_shac_output,
    parse_test_json,
    serve_stdio,
)


@seed(2026112901)
@settings(database=None, max_examples=50, deadline=None)
@given(raw=st.text(max_size=500))
def test_fuzz_parse_shac_output_never_raises(raw: str) -> None:
    checks, findings = parse_shac_output(raw)
    assert isinstance(checks, list)
    assert isinstance(findings, list)


@seed(2026112902)
@settings(database=None, max_examples=50, deadline=None)
@given(candidate=st.text(max_size=200))
def test_fuzz_validate_health_url_rejects_non_http_schemes(candidate: str) -> None:
    ok, reason = validate_health_url(candidate)
    assert isinstance(ok, bool)
    assert isinstance(reason, str)
    stripped = candidate.strip()
    if ok:
        assert stripped.startswith(("http://", "https://"))


@seed(2026112903)
@settings(database=None, max_examples=50, deadline=None)
@given(
    rule_name=st.text(max_size=40),
    target_file=st.text(max_size=60),
    test_file=st.text(max_size=60),
    starlark_body=st.text(max_size=200),
)
def test_fuzz_validate_monotonic_authority_invariants(
    rule_name: str,
    target_file: str,
    test_file: str,
    starlark_body: str,
) -> None:
    repo = Path(".")
    ok, reason = validate_monotonic_authority(
        repo_root=repo,
        rule_name=rule_name,
        starlark_body=starlark_body,
        target_file=target_file,
        test_file=test_file,
    )
    assert isinstance(ok, bool)
    assert isinstance(reason, str)
    assert not ok or (".." not in target_file and ".." not in test_file)


@seed(2026112904)
@settings(database=None, max_examples=50, deadline=None)
@given(lines=st.lists(st.text(max_size=150), max_size=10))
def test_fuzz_serve_stdio_arbitrary_frames(lines: list[str]) -> None:
    payload = "\n".join(lines) + "\n"
    out = io.StringIO()
    rc = serve_stdio(
        io.StringIO(payload),
        out,
        lambda cmd, cwd: CommandResult(0, "", ""),
    )
    assert rc == 0


@seed(2026120701)
@settings(database=None, max_examples=50, deadline=None)
@given(vars_map=st.dictionaries(st.text(max_size=24), st.text(max_size=40), max_size=4))
def test_fuzz_vars_override_never_injects_flags(vars_map: dict[str, str]) -> None:
    recorded: list[list[str]] = []

    def capture(cmd: list[str], cwd: Path) -> CommandResult:
        recorded.append(cmd)
        return CommandResult(0, "", "")

    is_err, res = dispatch_tool_call(
        "shac_check",
        {"run_tests": False, "vars": vars_map},
        capture,
        shac_bin="shac",
    )
    if not is_err:
        assert res["ok"] is True
        assert recorded[0][2].startswith("--json-output=")
        for arg in recorded[0][3:]:
            assert arg.startswith("--var=")
            assert "\n" not in arg and "\r" not in arg and "\x00" not in arg


@seed(2026120802)
@settings(database=None, max_examples=50, deadline=None)
@given(raw=st.text(max_size=400), diff_base=st.text(max_size=48))
def test_fuzz_sarif_test_json_and_diff_base_invariants(raw: str, diff_base: str) -> None:
    assert isinstance(parse_sarif_findings(raw), list)
    assert isinstance(parse_test_json(raw), list)

    recorded: list[list[str]] = []

    def capture(cmd: list[str], cwd: Path) -> CommandResult:
        recorded.append(cmd)
        return CommandResult(0, "", "")

    is_err, res = dispatch_tool_call(
        "shac_check",
        {"run_tests": False, "diff_base": diff_base},
        capture,
        shac_bin="shac",
    )
    if not is_err:
        assert res["ok"] is True
        assert recorded[0][2].startswith("--json-output=")
        for arg in recorded[0][3:]:
            assert arg.startswith("--diff-base=")
            val = arg.split("=", 1)[1]
            assert not val.startswith("-")
            assert not any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in val)


@seed(2026120801)
@settings(database=None, max_examples=50, deadline=None)
@given(raw_path=st.text(max_size=120))
def test_fuzz_root_confinement_never_escapes(raw_path: str) -> None:
    root = Path(".").resolve()
    ok, resolved, err = _resolve_confined_path(raw_path, allowed_root=root, label="repo_dir")
    assert isinstance(ok, bool)
    assert isinstance(err, str)
    if ok:
        assert resolved.is_relative_to(root)


@seed(2026121001)
@settings(database=None, max_examples=50, deadline=None)
@given(
    only_pat=st.text(max_size=24),
    doc_path=st.text(max_size=48),
)
def test_fuzz_shac_test_and_sync_docs_never_escape_or_inject(
    only_pat: str,
    doc_path: str,
) -> None:
    recorded: list[list[str]] = []

    def capture(cmd: list[str], cwd: Path) -> CommandResult:
        recorded.append(cmd)
        return CommandResult(0, "", "")

    err_t, res_t = dispatch_tool_call(
        "shac_test",
        {"only": [only_pat]},
        capture,
        shac_bin="shac",
    )
    if not err_t:
        assert res_t["ok"] is True
        assert recorded[0][2].startswith("--json-output=")
        for arg in recorded[0][3:]:
            assert arg.startswith("--only=")
            val = arg.split("=", 1)[1]
            assert val and not val.startswith("-") and "," not in val

    err_d, res_d = dispatch_tool_call(
        "shac_sync_docs",
        {"agents_file": doc_path, "check_only": True},
        capture,
    )
    assert isinstance(err_d, bool)
    assert isinstance(res_d, dict)

    with tempfile.TemporaryDirectory() as fuzz_repo:
        err_c, res_c = dispatch_tool_call(
            "shac_converge",
            {
                "repo_dir": fuzz_repo,
                "proposed_files": {doc_path: "x\n"},
                "apply_to_working_tree": False,
            },
            capture,
            shac_bin="shac",
        )
        assert isinstance(err_c, bool)
        assert isinstance(res_c, dict)
