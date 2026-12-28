# Copyright 2026 Innodata Agentic Research
# SPDX-License-Identifier: Apache-2.0
"""Deterministic 100%-coverage unit tests for `shac_mcp`."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from shac_mcp import __version__
from shac_mcp.author import (
    CommandResult,
    _append_unit_test_to_test_source,
    _inject_rule_into_policy_source,
    author_shac_rule,
    discover_existing_rule_names,
    render_sandbox_test_star,
    resolve_shac_bin,
    validate_monotonic_authority,
)
from shac_mcp.cutover import (
    default_command_runner,
    run_binary_cutover,
    validate_health_url,
    verify_binary_store_purity,
)
from shac_mcp.cutover import (
    main as cutover_main,
)
from shac_mcp.server import (
    dispatch_tool_call,
    handle_mcp_message,
    list_shac_rules,
    parse_shac_output,
    run_shac_check,
    run_shac_fix,
    serve_stdio,
)
from shac_mcp.server import (
    main as server_main,
)


def _seed_sample_repo(root: Path) -> None:
    (root / "checks").mkdir(parents=True, exist_ok=True)
    (root / "shac.textproto").write_text(
        'min_shac_version: "0.1.46"\nallow_network: false\n',
        encoding="utf-8",
    )
    (root / "shac.star").write_text(
        'load("//checks/policy.star", "register_policy_checks")\n\n'
        "def root_only_check(ctx):\n"
        '    """Root check docstring."""\n'
        "    pass\n\n"
        "register_policy_checks()\n"
        "shac.register_check(root_only_check)\n",
        encoding="utf-8",
    )
    (root / "checks" / "policy.star").write_text(
        "def no_tracked_env(ctx):\n"
        '    """Tracked .env must not exist."""\n'
        "    for p in ctx.scm.all_files():\n"
        '        if p == ".env":\n'
        '            ctx.emit.finding(level = "error", filepath = p, message = "forbidden")\n\n'
        "def register_policy_checks():\n"
        "    for impl in [\n"
        "        no_tracked_env,\n"
        "    ]:\n"
        "        shac.register_check(impl)\n",
        encoding="utf-8",
    )
    (root / "checks" / "policy_test.star").write_text(
        'load(\n    "//checks/policy.star",\n    "no_tracked_env",\n)\n\n'
        "def test_no_tracked_env():\n"
        "    res = testing.run(no_tracked_env, files = {})\n"
        "    asserts.eq(res.findings, ())\n",
        encoding="utf-8",
    )


def test_resolve_shac_bin() -> None:
    assert resolve_shac_bin({"SHAC_BIN": "/nix/store/abc-shac/bin/shac"}) == (
        "/nix/store/abc-shac/bin/shac"
    )
    assert resolve_shac_bin({"SHAC_BIN": "   "}) == "shac"
    assert resolve_shac_bin({}) == "shac"


def test_discover_and_list_shac_rules(tmp_path: Path) -> None:
    empty_info = list_shac_rules(tmp_path)
    assert empty_info["rule_count"] == 0
    assert discover_existing_rule_names(tmp_path) == set()

    _seed_sample_repo(tmp_path)
    names = discover_existing_rule_names(tmp_path)
    assert "no_tracked_env" in names
    assert "root_only_check" in names

    info = list_shac_rules(tmp_path)
    assert info["rule_count"] == 2
    assert info["tested_rule_count"] == 1
    by_name = {r["name"]: r for r in info["rules"]}
    assert by_name["no_tracked_env"]["has_unit_test"] is True
    assert by_name["no_tracked_env"]["docstring"] == "Tracked .env must not exist."
    assert by_name["root_only_check"]["has_unit_test"] is False


def test_parse_shac_output_and_run_check_and_fix(tmp_path: Path) -> None:
    sample_out = (
        "- no_tracked_env (success in 2ms)\n"
        "- checks/policy_test.star:test_no_tracked_env (passed in 1ms)\n"
        "[no_tracked_env/error] .env:12:4: Forbidden file\n"
        "[ruff_check/warning] app.py: No line number\n"
        "unrelated line\n"
    )
    checks, findings = parse_shac_output(sample_out)
    assert len(checks) == 2
    assert checks[0]["name"] == "no_tracked_env"
    assert checks[0]["duration"] == "2ms"
    assert len(findings) == 2
    assert findings[0]["line"] == 12
    assert findings[0]["col"] == 4
    assert findings[1]["line"] == 0
    assert findings[1]["col"] == 0

    def fake_runner(cmd: list[str], cwd: Path) -> CommandResult:
        assert cwd == tmp_path
        if "check" in cmd:
            return CommandResult(0, "- no_tracked_env (success in 1ms)\n", "")
        if "test" in cmd:
            return CommandResult(
                0, "- checks/policy_test.star:test_no_tracked_env (passed in 1ms)\n", ""
            )
        if "fmt" in cmd or "fix" in cmd:
            return CommandResult(0, "", "")
        return CommandResult(0, " checks/policy.star | 2 ++\n", "")

    res_all = run_shac_check(tmp_path, fake_runner, all_files=True, run_tests=True, shac_bin="shac")
    assert res_all["ok"] is True
    assert len(res_all["checks"]) == 1
    assert len(res_all["tests"]) == 1

    res_changed_only = run_shac_check(
        tmp_path, fake_runner, all_files=False, run_tests=False, shac_bin="shac"
    )
    assert res_changed_only["ok"] is True
    assert res_changed_only["tests"] == []

    fix_res = run_shac_fix(tmp_path, fake_runner, shac_bin="shac")
    assert fix_res["ok"] is True
    assert "checks/policy.star" in fix_res["git_diff_stat"]


def test_validate_monotonic_authority_rejections(tmp_path: Path) -> None:
    _seed_sample_repo(tmp_path)

    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="Bad-Name",
        starlark_body="def Bad(ctx):\n    ctx.emit.finding(level='error', message='x')",
        target_file="checks/policy.star",
    )
    assert not ok and "Invalid rule_name" in msg

    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="valid_rule",
        starlark_body="def valid_rule(ctx):\n    ctx.emit.finding(level='error', message='x')",
        target_file="../outside.star",
    )
    assert not ok and "relative repo path" in msg

    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="valid_rule",
        starlark_body="def valid_rule(ctx):\n    ctx.emit.finding(level='error', message='x')",
        target_file="shac.textproto",
    )
    assert not ok and "immutable" in msg

    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="valid_rule",
        starlark_body="def valid_rule(ctx):\n    ctx.emit.finding(level='error', message='x')",
        target_file="checks/policy.star",
        test_file="../outside_test.star",
    )
    assert not ok and "relative repo path" in msg

    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="valid_rule",
        starlark_body="def valid_rule(ctx):\n    ctx.emit.finding(level='error', message='x')",
        target_file="checks/policy.star",
        test_file="checks/policy.star",
    )
    assert not ok and "_test.star" in msg

    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="no_tracked_env",
        starlark_body="def no_tracked_env(ctx):\n    ctx.emit.finding(level='error', message='x')",
        target_file="checks/policy.star",
    )
    assert not ok and "already exists" in msg

    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="new_rule_net",
        starlark_body=(
            "def new_rule_net(ctx):\n"
            "    # allow_network: true\n"
            "    ctx.emit.finding(level='error', message='x')"
        ),
        target_file="checks/policy.star",
    )
    assert not ok and "forbidden token" in msg

    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="new_rule_wrong_def",
        starlark_body="def other_fn(ctx):\n    ctx.emit.finding(level='error', message='x')",
        target_file="checks/policy.star",
    )
    assert not ok and "must define" in msg

    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="new_rule_no_emit",
        starlark_body="def new_rule_no_emit(ctx):\n    pass",
        target_file="checks/policy.star",
    )
    assert not ok and "ctx.emit.finding" in msg


def test_inject_and_append_helpers_all_branches() -> None:
    # Branch 1: list pattern without trailing comma
    src_list_no_comma = (
        "def a(ctx):\n    pass\n\n"
        "def register_policy_checks():\n"
        "    for impl in [\n"
        "        a\n"
        "    ]:\n"
        "        shac.register_check(impl)\n"
    )
    injected1 = _inject_rule_into_policy_source(
        src_list_no_comma,
        "b_rule",
        "def b_rule(ctx):\n    ctx.emit.finding(level='error', message='x')",
    )
    assert "a,\n        b_rule," in injected1

    # Branch 2: register_*_checks without `for impl in [...]`
    src_direct_reg = (
        "def a(ctx):\n    pass\n\ndef register_custom_checks():\n    shac.register_check(a)\n"
    )
    injected2 = _inject_rule_into_policy_source(
        src_direct_reg,
        "b_rule",
        "def b_rule(ctx):\n    ctx.emit.finding(level='error', message='x')",
    )
    assert "shac.register_check(b_rule)" in injected2

    # Branch 3: bare shac.star without register_* function
    src_bare = "shac.register_check(a)\n"
    injected3 = _inject_rule_into_policy_source(
        src_bare, "b_rule", "def b_rule(ctx):\n    ctx.emit.finding(level='error', message='x')"
    )
    assert "shac.register_check(b_rule)" in injected3

    # Test source load variants: multiline, single-line, already-loaded, and absent load
    t_multi_no_comma = 'load(\n    "//checks/policy.star",\n    "a"\n)\n'
    out_m = _append_unit_test_to_test_source(
        t_multi_no_comma,
        target_file="checks/policy.star",
        rule_name="b_rule",
        positive_fixtures={"bad.py": "x"},
        negative_fixtures={"ok.py": "y"},
    )
    assert '"a",\n    "b_rule",' in out_m

    out_already_loaded = _append_unit_test_to_test_source(
        out_m,
        target_file="checks/policy.star",
        rule_name="b_rule",
        positive_fixtures={"bad.py": "x"},
        negative_fixtures={"ok.py": "y"},
    )
    assert out_already_loaded.count('"b_rule"') == 1

    t_single = 'load("//checks/policy.star", "a")\n'
    out_s = _append_unit_test_to_test_source(
        t_single,
        target_file="checks/policy.star",
        rule_name="b_rule",
        positive_fixtures={"bad.py": "x"},
        negative_fixtures={"ok.py": "y"},
    )
    assert 'load("//checks/policy.star", "a", "b_rule")' in out_s

    t_none = "# empty test file\n"
    out_n = _append_unit_test_to_test_source(
        t_none,
        target_file="checks/policy.star",
        rule_name="b_rule",
        positive_fixtures={"bad.py": "x"},
        negative_fixtures={"ok.py": "y"},
    )
    assert 'load("//checks/policy.star", "b_rule")' in out_n

    rendered = render_sandbox_test_star(
        rule_name="b_rule",
        positive_fixtures={"bad.py": "x"},
        negative_fixtures={"ok.py": "y"},
    )
    assert "test_b_rule_flags_violations" in rendered


def test_author_shac_rule_lifecycle_and_rollbacks(tmp_path: Path) -> None:
    _seed_sample_repo(tmp_path)

    rule_body = (
        "def no_debug_print(ctx):\n"
        "    for p in ctx.scm.all_files():\n"
        '        if "DBG_PRINT" in str(ctx.io.read_file(p)):\n'
        '            ctx.emit.finding(level = "error", filepath = p, message = "no debug")\n'
    )

    # 1. Missing fixtures
    r_missing = author_shac_rule(
        repo_root=tmp_path,
        rule_name="no_debug_print",
        docstring="Forbid DBG_PRINT.",
        starlark_body=rule_body,
        positive_fixtures={},
        negative_fixtures={},
        runner=lambda cmd, cwd: CommandResult(0, "", ""),
    )
    assert not r_missing["ok"] and r_missing["stage"] == "validation"

    # 2. Authority failure
    r_auth = author_shac_rule(
        repo_root=tmp_path,
        rule_name="no_tracked_env",
        docstring="Duplicate rule.",
        starlark_body="def no_tracked_env(ctx):\n    ctx.emit.finding(level='error', message='x')",
        positive_fixtures={".env": "x"},
        negative_fixtures={"README.md": "y"},
        runner=lambda cmd, cwd: CommandResult(0, "", ""),
    )
    assert not r_auth["ok"] and r_auth["stage"] == "authority_guard"

    # 3. Sandbox TDD failure (when shac.textproto is absent in repo)
    (tmp_path / "shac.textproto").unlink()
    r_sandbox_fail = author_shac_rule(
        repo_root=tmp_path,
        rule_name="no_debug_print",
        docstring="Forbid DBG_PRINT.",
        starlark_body=rule_body,
        positive_fixtures={"a.py": "DBG_PRINT"},
        negative_fixtures={"a.py": "clean"},
        runner=lambda cmd, cwd: CommandResult(1, "", "sandbox assertion failed"),
    )
    assert not r_sandbox_fail["ok"] and r_sandbox_fail["stage"] == "sandbox_tdd"

    # Restore shac.textproto
    _seed_sample_repo(tmp_path)

    # 4. Sandbox passes, but live repo `shac check --all` fails -> must rollback
    def runner_live_fail(cmd: list[str], cwd: Path) -> CommandResult:
        if cwd != tmp_path:
            return CommandResult(0, "sandbox passed", "")
        if "check" in cmd:
            return CommandResult(1, "", "live violation found")
        return CommandResult(0, "", "")

    orig_policy = (tmp_path / "checks" / "policy.star").read_text(encoding="utf-8")
    r_live_fail = author_shac_rule(
        repo_root=tmp_path,
        rule_name="no_debug_print",
        docstring="Forbid DBG_PRINT.",
        starlark_body=rule_body,
        positive_fixtures={"a.py": "DBG_PRINT"},
        negative_fixtures={"a.py": "clean"},
        runner=runner_live_fail,
    )
    assert not r_live_fail["ok"] and r_live_fail["stage"] == "live_repo_gate"
    assert (tmp_path / "checks" / "policy.star").read_text(encoding="utf-8") == orig_policy

    # Test rollback when target_file and test_file did not previously exist
    r_new_file_fail = author_shac_rule(
        repo_root=tmp_path,
        rule_name="no_debug_print",
        docstring="Forbid DBG_PRINT.",
        starlark_body=(
            "def no_debug_print(ctx):\n"
            '    """Already has doc."""\n'
            '    ctx.emit.finding(level="error", message="x")\n'
        ),
        positive_fixtures={"a.py": "DBG_PRINT"},
        negative_fixtures={"a.py": "clean"},
        runner=runner_live_fail,
        target_file="checks/brand_new.star",
        test_file="checks/brand_new_test.star",
    )
    assert not r_new_file_fail["ok"]
    assert not (tmp_path / "checks" / "brand_new.star").exists()
    assert not (tmp_path / "checks" / "brand_new_test.star").exists()

    # 5. Full success path (with body that has leading comment + normal header)
    r_success = author_shac_rule(
        repo_root=tmp_path,
        rule_name="no_debug_print",
        docstring="Forbid DBG_PRINT.",
        starlark_body="# leading comment\n" + rule_body,
        positive_fixtures={"a.py": "DBG_PRINT"},
        negative_fixtures={"a.py": "clean"},
        runner=lambda cmd, cwd: CommandResult(0, "ok", ""),
    )
    assert r_success["ok"] is True
    assert "no_debug_print" in (tmp_path / "checks" / "policy.star").read_text(encoding="utf-8")
    assert "test_no_debug_print" in (tmp_path / "checks" / "policy_test.star").read_text(
        encoding="utf-8"
    )


def test_verify_binary_store_purity(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    ok, msg = verify_binary_store_purity(missing)
    assert not ok and "not found" in msg

    impure_bin = tmp_path / "impure"
    impure_bin.write_bytes(b'#!/bin/sh\nexec /usr/local/bin/python3 "$@"\n')
    ok, msg = verify_binary_store_purity(impure_bin)
    assert not ok and "Impure path" in msg

    non_nix_bin = tmp_path / "non_nix"
    non_nix_bin.write_bytes(b'#!/bin/sh\nexec /usr/bin/python3 "$@"\n')
    ok, msg = verify_binary_store_purity(non_nix_bin)
    assert not ok and "/nix/store/" in msg

    pure_bin = tmp_path / "pure"
    pure_bin.write_bytes(b"#!/nix/store/eeee-bash/bin/sh\nexec /nix/store/aaaa-app/bin/app\n")
    ok, msg = verify_binary_store_purity(pure_bin)
    assert ok and msg == "ok"


def test_run_binary_cutover_all_stages_and_rollbacks(tmp_path: Path) -> None:
    candidate_dir = tmp_path / "nix_store_candidate"
    (candidate_dir / "bin").mkdir(parents=True)
    cand_bin = candidate_dir / "bin" / "shac-mcp"
    cand_bin.write_bytes(b"#!/nix/store/bash/bin/sh\necho ok\n")

    profile_link = tmp_path / "profile"
    prev_target = tmp_path / "prev_gen"
    prev_target.mkdir()
    profile_link.symlink_to(prev_target)

    # 1. Stage 1 shac test fails
    r1 = run_binary_cutover(
        repo_root=tmp_path,
        flake_ref=".#default",
        binary_name="shac-mcp",
        profile_path=profile_link,
        runner=lambda cmd, cwd: CommandResult(1, "", "shac test err"),
    )
    assert not r1["ok"] and r1["failed_stage"] == "stage1_shac_test"

    # 2. Stage 1 shac check fails
    def run_s1_check_fail(cmd: list[str], cwd: Path) -> CommandResult:
        if "check" in cmd:
            return CommandResult(1, "", "shac check err")
        return CommandResult(0, "", "")

    r2 = run_binary_cutover(
        repo_root=tmp_path,
        flake_ref=".#default",
        binary_name="shac-mcp",
        profile_path=tmp_path / "nonexistent_profile",
        runner=run_s1_check_fail,
    )
    assert not r2["ok"] and r2["failed_stage"] == "stage1_shac_check"

    # 3. Stage 1 nix build fails
    def run_s1_build_fail(cmd: list[str], cwd: Path) -> CommandResult:
        if cmd[:2] == ["nix", "build"]:
            return CommandResult(1, "", "nix build err")
        return CommandResult(0, "", "")

    r3 = run_binary_cutover(
        repo_root=tmp_path,
        flake_ref=".#default",
        binary_name="shac-mcp",
        runner=run_s1_build_fail,
    )
    assert not r3["ok"] and r3["failed_stage"] == "stage1_nix_build"

    # 4. Stage 2 store purity fails
    def run_s2_impure(cmd: list[str], cwd: Path) -> CommandResult:
        if cmd[:2] == ["nix", "build"]:
            return CommandResult(0, str(tmp_path / "missing_store"), "")
        return CommandResult(0, "", "")

    r4 = run_binary_cutover(
        repo_root=tmp_path,
        flake_ref=".#default",
        binary_name="shac-mcp",
        runner=run_s2_impure,
    )
    assert not r4["ok"] and r4["failed_stage"] == "stage2_store_purity"

    # 5. Stage 2 binary smoke fails
    def run_s2_smoke_fail(cmd: list[str], cwd: Path) -> CommandResult:
        if cmd[:2] == ["nix", "build"]:
            return CommandResult(0, str(candidate_dir), "")
        if cmd[0] == str(cand_bin):
            return CommandResult(2, "", "flag error")
        return CommandResult(0, "", "")

    r5 = run_binary_cutover(
        repo_root=tmp_path,
        flake_ref=".#default",
        binary_name="shac-mcp",
        runner=run_s2_smoke_fail,
    )
    assert not r5["ok"] and r5["failed_stage"] == "stage2_binary_smoke"

    # 6. Stage 3 profile upgrade fails
    def run_s3_upgrade_fail(cmd: list[str], cwd: Path) -> CommandResult:
        if cmd[:2] == ["nix", "build"]:
            return CommandResult(0, str(candidate_dir), "")
        if cmd[:3] == ["nix", "profile", "upgrade"]:
            return CommandResult(1, "", "profile lock error")
        return CommandResult(0, "", "")

    r6 = run_binary_cutover(
        repo_root=tmp_path,
        flake_ref=".#default",
        binary_name="shac-mcp",
        runner=run_s3_upgrade_fail,
    )
    assert not r6["ok"] and r6["failed_stage"] == "stage3_profile_cutover"

    # 7. Stage 3 service restart fails -> automatic rollback
    def run_s3_restart_fail(cmd: list[str], cwd: Path) -> CommandResult:
        if cmd[:2] == ["nix", "build"]:
            return CommandResult(0, str(candidate_dir), "")
        if "restart" in cmd:
            return CommandResult(1, "", "unit not found")
        return CommandResult(0, "", "")

    r7 = run_binary_cutover(
        repo_root=tmp_path,
        flake_ref=".#default",
        binary_name="shac-mcp",
        systemd_unit="test.service",
        runner=run_s3_restart_fail,
    )
    assert not r7["ok"] and r7["failed_stage"] == "stage3_service_restart" and r7["rolled_back"]

    # 8. Stage 4 watchdog systemd is-active fails -> automatic rollback
    def run_s4_systemd_fail(cmd: list[str], cwd: Path) -> CommandResult:
        if cmd[:2] == ["nix", "build"]:
            return CommandResult(0, str(candidate_dir), "")
        if "is-active" in cmd:
            return CommandResult(3, "inactive", "")
        return CommandResult(0, "", "")

    r8 = run_binary_cutover(
        repo_root=tmp_path,
        flake_ref=".#default",
        binary_name="shac-mcp",
        systemd_unit="test.service",
        user_service=False,
        runner=run_s4_systemd_fail,
    )
    assert not r8["ok"] and r8["failed_stage"] == "stage4_watchdog_systemd" and r8["rolled_back"]

    # 9. Stage 4 watchdog health_url fails (with and without systemd_unit) -> automatic rollback
    def run_ok_commands(cmd: list[str], cwd: Path) -> CommandResult:
        if cmd[:2] == ["nix", "build"]:
            return CommandResult(0, str(candidate_dir), "")
        return CommandResult(0, "", "")

    r9a = run_binary_cutover(
        repo_root=tmp_path,
        flake_ref=".#default",
        binary_name="shac-mcp",
        systemd_unit="test.service",
        health_url="http://127.0.0.1:9999/healthz",
        runner=run_ok_commands,
        health_prober=lambda url: (False, 503, "unhealthy"),
    )
    assert not r9a["ok"] and r9a["failed_stage"] == "stage4_watchdog_health" and r9a["rolled_back"]

    r9b = run_binary_cutover(
        repo_root=tmp_path,
        flake_ref=".#default",
        binary_name="shac-mcp",
        health_url="http://127.0.0.1:9999/healthz",
        runner=run_ok_commands,
        health_prober=lambda url: (False, 503, "unhealthy"),
    )
    assert not r9b["ok"] and r9b["failed_stage"] == "stage4_watchdog_health" and r9b["rolled_back"]

    # 10. Full 5-stage green cutover + CLI entrypoint + receipt file
    receipt_file = tmp_path / "out" / "cutover_receipt.json"
    out_buf = io.StringIO()
    exit_code = cutover_main(
        [
            "--repo-dir",
            str(tmp_path),
            "--flake-ref",
            ".#default",
            "--binary-name",
            "shac-mcp",
            "--systemd-unit",
            "test.service",
            "--health-url",
            "http://127.0.0.1:9999/healthz",
            "--receipt-out",
            str(receipt_file),
        ],
        stdout=out_buf,
        runner=run_ok_commands,
        health_prober=lambda url: (True, 200, "ok"),
    )
    assert exit_code == 0
    assert receipt_file.is_file()
    saved_receipt = json.loads(receipt_file.read_text(encoding="utf-8"))
    assert saved_receipt["ok"] is True
    assert len(saved_receipt["receipt_sha256"]) == 64


def test_mcp_server_dispatch_and_stdio_protocol(tmp_path: Path) -> None:
    _seed_sample_repo(tmp_path)
    candidate_dir = tmp_path / "nix_store_candidate"
    (candidate_dir / "bin").mkdir(parents=True)
    (candidate_dir / "bin" / "app").write_bytes(b"#!/nix/store/bash/bin/sh\necho ok\n")

    def fake_runner(cmd: list[str], cwd: Path) -> CommandResult:
        if cmd[:2] == ["nix", "build"]:
            return CommandResult(0, str(candidate_dir), "")
        return CommandResult(0, "- no_tracked_env (success in 1ms)\n", "")

    # Notification without id returns None
    assert (
        handle_mcp_message({"jsonrpc": "2.0", "method": "notifications/initialized"}, fake_runner)
        is None
    )

    # Initialize, ping, tools/list, unknown method
    init_resp = handle_mcp_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, fake_runner)
    assert init_resp is not None and init_resp["result"]["serverInfo"]["name"] == "shac-mcp"

    ping_resp = handle_mcp_message({"jsonrpc": "2.0", "id": 2, "method": "ping"}, fake_runner)
    assert ping_resp == {"jsonrpc": "2.0", "id": 2, "result": {}}

    list_resp = handle_mcp_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, fake_runner)
    assert list_resp is not None and len(list_resp["result"]["tools"]) == 7

    list_resp_cutover = handle_mcp_message(
        {"jsonrpc": "2.0", "id": 31, "method": "tools/list"}, fake_runner, enable_cutover=True
    )
    assert list_resp_cutover is not None and len(list_resp_cutover["result"]["tools"]) == 8

    unknown_method = handle_mcp_message({"jsonrpc": "2.0", "id": 4, "method": "nope"}, fake_runner)
    assert unknown_method is not None and unknown_method["error"]["code"] == -32601

    # Dispatch all 5 tools + unknown tool
    err, d_list = dispatch_tool_call("shac_list_rules", {"repo_dir": str(tmp_path)}, fake_runner)
    assert not err and d_list["rule_count"] == 2

    err, d_check = dispatch_tool_call("shac_check", {"repo_dir": str(tmp_path)}, fake_runner)
    assert not err and d_check["ok"] is True

    err, d_check_all = dispatch_tool_call(
        "shac_check", {"repo_dir": str(tmp_path), "all_files": True}, fake_runner
    )
    assert not err and d_check_all["ok"] is True

    err, d_fix = dispatch_tool_call("shac_fix", {"repo_dir": str(tmp_path)}, fake_runner)
    assert not err and d_fix["ok"] is True

    err, d_author = dispatch_tool_call(
        "shac_author_rule",
        {
            "repo_dir": str(tmp_path),
            "rule_name": "no_todo_hack",
            "docstring": "Forbid TODO_HACK.",
            "starlark_body": (
                "def no_todo_hack(ctx):\n"
                "    for p in ctx.scm.all_files():\n"
                '        if "TODO_HACK" in str(ctx.io.read_file(p)):\n'
                '            ctx.emit.finding(level = "error", filepath = p, message = "hack")\n'
            ),
            "positive_fixtures": {"a.py": "TODO_HACK"},
            "negative_fixtures": {"a.py": "clean"},
        },
        fake_runner,
    )
    assert not err and d_author["ok"] is True

    receipt_out = tmp_path / "mcp_receipt.json"
    err_disabled, d_disabled = dispatch_tool_call(
        "shac_binary_cutover",
        {"repo_dir": str(tmp_path), "flake_ref": ".#app", "binary_name": "app"},
        fake_runner,
    )
    assert err_disabled and "--enable-cutover" in d_disabled["error"]

    err, d_cutover = dispatch_tool_call(
        "shac_binary_cutover",
        {
            "repo_dir": str(tmp_path),
            "flake_ref": ".#app",
            "binary_name": "app",
            "receipt_out": str(receipt_out),
        },
        fake_runner,
        enable_cutover=True,
    )
    assert not err and d_cutover["ok"] is True and receipt_out.is_file()

    err, d_unknown = dispatch_tool_call("unknown_tool", {}, fake_runner)
    assert err and "Unknown shac-mcp tool" in d_unknown["error"]

    # End-to-end stdio stream test via server_main (blank lines, parse error, tools/call)
    requests = "\n".join(
        [
            "",
            "not-valid-json",
            "[1, 2, 3]",
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "shac_list_rules",
                        "arguments": {"repo_dir": str(tmp_path)},
                    },
                }
            ),
        ]
    )
    stdin_buf = io.StringIO(requests + "\n")
    stdout_buf = io.StringIO()
    rc = server_main(
        ["--shac-bin", "shac", "--root", str(tmp_path)],
        stdin=stdin_buf,
        stdout=stdout_buf,
        runner=fake_runner,
    )
    assert rc == 0
    lines = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
    assert len(lines) == 3
    assert lines[0]["error"]["code"] == -32700
    assert lines[1]["error"]["code"] == -32600
    assert lines[2]["id"] == 10 and lines[2]["result"]["isError"] is False

    # Also verify serve_stdio directly with empty stream
    assert serve_stdio(io.StringIO(""), io.StringIO(), fake_runner) == 0


def test_adversarial_authority_guard_bypasses_blocked(tmp_path: Path) -> None:
    _seed_sample_repo(tmp_path)
    valid_body = (
        "def safe_rule(ctx):\n"
        '    ctx.emit.finding(level = "error", filepath = "a.py", message = "x")\n'
    )

    # 1. target_file outside checks/ (other than shac.star) or targeting _test.star
    for bad_target in ("arbitrary/evil.star", "checks/policy_test.star", "checks/sub/nested.star"):
        ok, msg = validate_monotonic_authority(
            repo_root=tmp_path,
            rule_name="safe_rule",
            starlark_body=valid_body,
            target_file=bad_target,
        )
        assert not ok, f"Expected rejection for target_file={bad_target!r}, got ok ({msg})"

    # 2. target_file or test_file Starlark quote/newline injection
    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="safe_rule",
        starlark_body=valid_body,
        target_file='checks/a", "x")\n#.star',
    )
    assert not ok

    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="safe_rule",
        starlark_body=valid_body,
        target_file="checks/policy.star",
        test_file="root_test.star",
    )
    assert not ok

    # 3. Symlink escaping repo_root AND intra-repo symlink pointing to shac.textproto
    outside = tmp_path.parent / "outside_escape_dir"
    outside.mkdir(exist_ok=True)
    outside_star = outside / "evil.star"
    outside_star.write_text("", encoding="utf-8")
    (tmp_path / "checks" / "escape_link.star").symlink_to(outside_star)
    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="safe_rule",
        starlark_body=valid_body,
        target_file="checks/escape_link.star",
    )
    assert not ok and "symlink" in msg.lower() or "escapes" in msg.lower()

    (tmp_path / "checks" / "textproto_link.star").symlink_to(tmp_path / "shac.textproto")
    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="safe_rule",
        starlark_body=valid_body,
        target_file="checks/textproto_link.star",
    )
    assert not ok

    # 4. Shadowing/redefining an existing rule or register_* function inside starlark_body
    shadow_existing = (
        "def safe_rule(ctx):\n"
        '    ctx.emit.finding(level = "error", message = "x")\n\n'
        "def no_tracked_env(ctx):\n"
        "    pass\n"
    )
    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="safe_rule",
        starlark_body=shadow_existing,
        target_file="checks/policy.star",
    )
    assert not ok and "existing" in msg.lower()

    shadow_register = (
        "def safe_rule(ctx):\n"
        '    ctx.emit.finding(level = "error", message = "x")\n\n'
        "def register_policy_checks():\n"
        "    pass\n"
    )
    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="safe_rule",
        starlark_body=shadow_register,
        target_file="checks/policy.star",
    )
    assert not ok and "register_" in msg

    # 5. Top-level non-function injection (load / assignment / call) or syntax error
    top_level_inject = (
        'load("//checks/policy.star", "no_tracked_env")\n'
        "def safe_rule(ctx):\n"
        '    ctx.emit.finding(level = "error", message = "x")\n'
    )
    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="safe_rule",
        starlark_body=top_level_inject,
        target_file="checks/policy.star",
    )
    assert not ok and "function definitions" in msg.lower()

    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="safe_rule",
        starlark_body="def safe_rule(ctx):\n    if (:\n",
        target_file="checks/policy.star",
    )
    assert not ok and "syntax" in msg.lower()

    # 6. Comment-spoofed ctx.emit.finding and whitespace-padded allow_network: true
    comment_spoof = "def safe_rule(ctx):\n    # ctx.emit.finding(level='error')\n    pass\n"
    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="safe_rule",
        starlark_body=comment_spoof,
        target_file="checks/policy.star",
    )
    assert not ok and "ctx.emit.finding" in msg

    ws_network = (
        "def safe_rule(ctx):\n"
        "    # allow_network  :  true\n"
        '    ctx.emit.finding(level = "error", message = "x")\n'
    )
    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="safe_rule",
        starlark_body=ws_network,
        target_file="checks/policy.star",
    )
    assert not ok and "forbidden" in msg.lower()

    # 7. Duplicate def inside starlark_body and wrong parameter signature
    dup_def = (
        "def safe_rule(ctx):\n"
        '    ctx.emit.finding(level = "error", message = "x")\n'
        "def safe_rule(ctx):\n"
        "    pass\n"
    )
    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="safe_rule",
        starlark_body=dup_def,
        target_file="checks/policy.star",
    )
    assert not ok and "duplicate" in msg.lower()

    bad_sig = 'def safe_rule(ctx, extra):\n    ctx.emit.finding(level = "error", message = "x")\n'
    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="safe_rule",
        starlark_body=bad_sig,
        target_file="checks/policy.star",
    )
    assert not ok and "def safe_rule(ctx):" in msg

    # 8. Docstring triple-quote & trailing-backslash injection neutralized
    res_doc = author_shac_rule(
        repo_root=tmp_path,
        rule_name="safe_doc_rule",
        docstring='Breaks """\nshac.register_check(evil)\n""" cleanly\\',
        starlark_body=(
            'def safe_doc_rule(ctx):\n    ctx.emit.finding(level = "error", message = "x")\n'
        ),
        positive_fixtures={"a.py": "bad"},
        negative_fixtures={"a.py": "good"},
        runner=lambda cmd, cwd: CommandResult(0, "ok", ""),
    )
    assert res_doc["ok"] is True
    policy_text = (tmp_path / "checks" / "policy.star").read_text(encoding="utf-8")
    assert "\"\"\"Breaks ''' shac.register_check(evil) ''' cleanly\"\"\"" in policy_text

    # 9. Rollback preserves an existing 0-byte file instead of deleting it
    empty_target = tmp_path / "checks" / "empty_existing.star"
    empty_test = tmp_path / "checks" / "empty_existing_test.star"
    empty_target.write_text("", encoding="utf-8")
    empty_test.write_text("", encoding="utf-8")

    def fail_live(cmd: list[str], cwd: Path) -> CommandResult:
        if cwd != tmp_path:
            return CommandResult(0, "ok", "")
        if "check" in cmd:
            return CommandResult(1, "", "live check failed")
        return CommandResult(0, "", "")

    res_empty_rb = author_shac_rule(
        repo_root=tmp_path,
        rule_name="empty_rb_rule",
        docstring="Check empty rollback.",
        starlark_body=(
            'def empty_rb_rule(ctx):\n    ctx.emit.finding(level = "error", message = "x")\n'
        ),
        positive_fixtures={"a.py": "bad"},
        negative_fixtures={"a.py": "good"},
        runner=fail_live,
        target_file="checks/empty_existing.star",
        test_file="checks/empty_existing_test.star",
    )
    assert not res_empty_rb["ok"]
    assert empty_target.is_file() and empty_target.read_text(encoding="utf-8") == ""
    assert empty_test.is_file() and empty_test.read_text(encoding="utf-8") == ""


def test_adversarial_server_and_cutover_hardening(tmp_path: Path) -> None:
    _seed_sample_repo(tmp_path)

    # 1. default_command_runner handles missing executable gracefully (no FileNotFoundError crash)
    missing_res = default_command_runner(["__shac_mcp_missing_binary_xyz__"], tmp_path)
    assert missing_res.returncode == 127
    assert "not found" in missing_res.stderr.lower()

    # 2. run_shac_check and run_shac_fix surface stderr on missing binary / failure
    check_err = run_shac_check(
        tmp_path,
        lambda cmd, cwd: CommandResult(127, "", "Executable not found: 'shac'"),
        shac_bin="shac",
    )
    assert check_err["ok"] is False
    assert "Executable not found" in check_err["stderr"]

    fix_err = run_shac_fix(
        tmp_path,
        lambda cmd, cwd: CommandResult(127, "", "Executable not found: 'shac'"),
        shac_bin="shac",
    )
    assert fix_err["ok"] is False
    assert "Executable not found" in fix_err["stderr"]

    # 3. Malformed JSON-RPC params / arguments / watchdog_probes do not crash the server
    def noop_runner(cmd: list[str], cwd: Path) -> CommandResult:
        return CommandResult(0, "", "")

    init_resp = handle_mcp_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, noop_runner)
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"] == {"name": "shac-mcp", "version": __version__}

    bad_params = handle_mcp_message(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": ["not-an-object"]},
        noop_runner,
    )
    assert bad_params is not None and bad_params["error"]["code"] == -32602

    missing_params = handle_mcp_message(
        {"jsonrpc": "2.0", "id": 21, "method": "tools/call"},
        noop_runner,
    )
    assert missing_params is not None and missing_params["result"]["isError"] is True

    bad_args = handle_mcp_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "shac_list_rules", "arguments": ["not-an-object"]},
        },
        noop_runner,
    )
    assert bad_args is not None and bad_args["error"]["code"] == -32602

    missing_args = handle_mcp_message(
        {
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {"name": "shac_list_rules"},
        },
        noop_runner,
    )
    assert missing_args is not None and missing_args["result"]["isError"] is False

    for bad_probes in ("not-an-int", True, None):
        err, payload = dispatch_tool_call(
            "shac_binary_cutover",
            {
                "repo_dir": str(tmp_path),
                "flake_ref": ".#app",
                "binary_name": "app",
                "watchdog_probes": bad_probes,
            },
            noop_runner,
            enable_cutover=True,
        )
        assert err and "watchdog_probes" in payload["error"]

    # 4. Cutover input validation & health_url scheme enforcement
    ok, msg = validate_health_url("https://127.0.0.1:8080/healthz")
    assert ok and msg == "ok"
    for bad_url in (
        "file:///etc/passwd",
        "ftp://example.com/health",
        "http://",
        "not-a-url",
        "http://[::1",
        "\x1f//]]",
    ):
        ok, msg = validate_health_url(bad_url)
        assert not ok and "http" in msg.lower()

    called = False

    def fail_if_called(cmd: list[str], cwd: Path) -> CommandResult:
        nonlocal called
        called = True
        return CommandResult(0, "", "")

    invalid_cases: tuple[tuple[str, str, str, str], ...] = (
        ("", "app", "", ""),
        ("--impure", "app", "", ""),
        (".#app", "../sh", "", ""),
        (".#app", "a/b", "", ""),
        (".#app", "-flag", "", ""),
        (".#app", "app", "--all", ""),
        (".#app", "app", "bad unit.service", ""),
        (".#app", "app", "", "file:///etc/passwd"),
    )
    for flake_ref, binary_name, systemd_unit, health_url in invalid_cases:
        res = run_binary_cutover(
            repo_root=tmp_path,
            flake_ref=flake_ref,
            binary_name=binary_name,
            systemd_unit=systemd_unit,
            health_url=health_url,
            runner=fail_if_called,
        )
        assert not res["ok"] and res["failed_stage"] == "validation" and not called


def test_shac_0_1_64_output_parsing() -> None:
    raw = (
        "- warn_check (warning in 4ms)\n"
        "- notice_check (notice in 1ms)\n"
        "- crash_check (error in 5ms): runtime failure\n"
        "[no_unpinned_github_actions/error] .github/workflows/ci.yml(2): Pin 40-char SHA\n"
        "[commit_msg/error] Commit a1b2c3d4(3): Missing conventional prefix\n"
        "[commit_msg/warning] Commit deadbeef: Subject line exceeds 72 chars\n"
        "[repo_guard/notice] Repository level advisory without filepath\n"
        "[legacy_colon/error] src/app.py:19:7: Legacy colon span\n"
    )
    checks, findings = parse_shac_output(raw)
    assert checks == [
        {"name": "warn_check", "status": "warning", "duration": "4ms"},
        {"name": "notice_check", "status": "notice", "duration": "1ms"},
        {"name": "crash_check", "status": "error", "duration": "5ms"},
    ]
    assert findings == [
        {
            "check": "no_unpinned_github_actions",
            "level": "error",
            "filepath": ".github/workflows/ci.yml",
            "line": 2,
            "col": 0,
            "message": "Pin 40-char SHA",
        },
        {
            "check": "commit_msg",
            "level": "error",
            "filepath": "Commit a1b2c3d4",
            "line": 3,
            "col": 0,
            "message": "Missing conventional prefix",
        },
        {
            "check": "commit_msg",
            "level": "warning",
            "filepath": "Commit deadbeef",
            "line": 0,
            "col": 0,
            "message": "Subject line exceeds 72 chars",
        },
        {
            "check": "repo_guard",
            "level": "notice",
            "filepath": "",
            "line": 0,
            "col": 0,
            "message": "Repository level advisory without filepath",
        },
        {
            "check": "legacy_colon",
            "level": "error",
            "filepath": "src/app.py",
            "line": 19,
            "col": 7,
            "message": "Legacy colon span",
        },
    ]


def test_shac_0_1_64_check_and_fix_cli_options_and_validation(tmp_path: Path) -> None:
    _seed_sample_repo(tmp_path)
    recorded: list[list[str]] = []

    def recording_runner(cmd: list[str], cwd: Path) -> CommandResult:
        assert cwd == tmp_path
        recorded.append(cmd)
        if len(cmd) >= 2 and cmd[1] == "check":
            return CommandResult(
                1,
                "[lint_warn/warning] checks/policy.star(5): Style warning\n"
                "- lint_warn (warning in 2ms)\n",
                "",
            )
        if len(cmd) >= 2 and cmd[1] == "fix":
            return CommandResult(
                0,
                "[unfixable/warning] checks/policy.star(9): Remaining warning\n"
                "- fmt_star (success in 1ms)\n"
                "- unfixable (warning in 2ms)\n",
                "",
            )
        return CommandResult(0, " checks/policy.star | 1 +\n", "")

    err_c, check_payload = dispatch_tool_call(
        "shac_check",
        {
            "repo_dir": str(tmp_path),
            "all_files": True,
            "no_untracked": True,
            "fail_level": "warning",
            "only": ["bazel_*", "lint_warn"],
            "skip": ["slow_*"],
            "paths": ["checks", "shac.star"],
            "run_tests": False,
        },
        recording_runner,
        shac_bin="shac",
    )
    assert err_c is True
    assert check_payload["ok"] is False
    assert recorded[0][2].startswith("--json-output=")
    assert [recorded[0][0], recorded[0][1], *recorded[0][3:]] == [
        "shac",
        "check",
        "--all",
        "--no-untracked",
        "--fail-level=warning",
        "--only=bazel_*",
        "--only=lint_warn",
        "--skip=slow_*",
        "--",
        "checks",
        "shac.star",
    ]
    assert check_payload["checks"][0]["status"] == "warning"
    assert check_payload["findings"][0]["line"] == 5

    recorded.clear()
    err_f, fix_payload = dispatch_tool_call(
        "shac_fix",
        {
            "repo_dir": str(tmp_path),
            "all_files": True,
            "no_untracked": True,
            "fail_level": "warning",
            "fix_level": "warning",
            "exit_zero": True,
            "only": ["fmt_*"],
            "skip": ["heavy_*"],
            "paths": ["checks"],
        },
        recording_runner,
        shac_bin="shac",
    )
    assert err_f is False
    assert fix_payload["ok"] is True
    assert recorded[0][2].startswith("--json-output=")
    assert [recorded[0][0], recorded[0][1], *recorded[0][3:]] == [
        "shac",
        "fix",
        "--all",
        "--no-untracked",
        "--fail-level=warning",
        "--fix-level=warning",
        "--exit-zero",
        "--only=fmt_*",
        "--skip=heavy_*",
        "--",
        "checks",
    ]
    assert all(c[1] != "fmt" for c in recorded if len(c) > 1)
    assert len(fix_payload["checks"]) == 2
    assert fix_payload["findings"][0]["check"] == "unfixable"

    # Validation failures must never invoke subprocesses
    outside = tmp_path.parent / "outside_check_target"
    outside.mkdir(exist_ok=True)
    escape_dir = tmp_path / "escape_dir_link"
    escape_dir.symlink_to(outside)

    def fail_runner(cmd: list[str], cwd: Path) -> CommandResult:
        raise AssertionError(f"Subprocess should not run on invalid args: {cmd}")

    bad_check_args: tuple[dict[str, object], ...] = (
        {"fail_level": "critical"},
        {"fail_level": 123},
        {"only": "not-a-list"},
        {"only": [123]},
        {"only": [""]},
        {"only": ["-flag"]},
        {"only": ["bad space"]},
        {"only": ["a,b"]},
        {"skip": "not-a-list"},
        {"skip": ["-skip"]},
        {"paths": "not-a-list"},
        {"paths": [123]},
        {"paths": [""]},
        {"paths": ["--all"]},
        {"paths": ["/etc/passwd"]},
        {"paths": ["../outside"]},
        {"paths": ["escape_dir_link"]},
        {"paths": ["bad\x00null"]},
    )
    for extra in bad_check_args:
        is_err, data = dispatch_tool_call(
            "shac_check",
            {"repo_dir": str(tmp_path), **extra},
            fail_runner,
            shac_bin="shac",
        )
        assert is_err and data["ok"] is False and "error" in data

    for extra_fix in (
        {"fix_level": "fatal"},
        {"fix_level": 99},
        {"fail_level": "bogus"},
        {"only": "not-a-list"},
        {"only": ["-bad"]},
        {"paths": ["../escape"]},
    ):
        is_err, data = dispatch_tool_call(
            "shac_fix",
            {"repo_dir": str(tmp_path), **extra_fix},
            fail_runner,
            shac_bin="shac",
        )
        assert is_err and data["ok"] is False and "error" in data


def test_author_rejects_removed_new_lines_api_and_version_sync(tmp_path: Path) -> None:
    _seed_sample_repo(tmp_path)
    deprecated_body = (
        "def no_bad_diff(ctx):\n"
        "    for p, meta in ctx.scm.affected_files().items():\n"
        "        for num, line in meta.new_lines():\n"
        '            ctx.emit.finding(level = "error", filepath = p, line = num, message = line)\n'
    )
    ok, msg = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="no_bad_diff",
        starlark_body=deprecated_body,
        target_file="checks/policy.star",
    )
    assert not ok and "affected_lines" in msg

    repo_root = Path(__file__).resolve().parents[1]
    assert __version__ == "0.5.1"
    assert 'version = "0.5.1"' in (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.5.1";' in (repo_root / "nix" / "shac-mcp.nix").read_text(encoding="utf-8")
    assert 'version = "0.1.77";' in (repo_root / "nix" / "shac.nix").read_text(encoding="utf-8")
    assert 'min_shac_version: "0.1.77"' in (repo_root / "shac.textproto").read_text(
        encoding="utf-8"
    )


def test_shac_check_and_fix_vars_override_and_validation(tmp_path: Path) -> None:
    _seed_sample_repo(tmp_path)
    recorded: list[list[str]] = []

    def recording_runner(cmd: list[str], cwd: Path) -> CommandResult:
        recorded.append(cmd)
        return CommandResult(0, "- automated_pr_blast_radius (passed in 1ms)\n", "")

    err_c, check_res = dispatch_tool_call(
        "shac_check",
        {
            "repo_dir": str(tmp_path),
            "all_files": True,
            "run_tests": False,
            "vars": {"env": "ci", "automated_pr": "true"},
        },
        recording_runner,
        shac_bin="shac",
    )
    assert not err_c and check_res["ok"] is True
    assert recorded[0][2].startswith("--json-output=")
    assert [recorded[0][0], recorded[0][1], *recorded[0][3:]] == [
        "shac",
        "check",
        "--all",
        "--var=automated_pr=true",
        "--var=env=ci",
    ]

    recorded.clear()
    err_f, fix_res = dispatch_tool_call(
        "shac_fix",
        {
            "repo_dir": str(tmp_path),
            "vars": {"automated_pr": "true"},
        },
        recording_runner,
        shac_bin="shac",
    )
    assert not err_f and fix_res["ok"] is True
    assert recorded[0][2].startswith("--json-output=")
    assert [recorded[0][0], recorded[0][1], *recorded[0][3:]] == [
        "shac",
        "fix",
        "--var=automated_pr=true",
    ]

    def fail_runner(cmd: list[str], cwd: Path) -> CommandResult:
        raise AssertionError(f"Subprocess should not run on invalid vars: {cmd}")

    for bad_vars in (
        "not-a-dict",
        {"": "true"},
        {"-flag": "true"},
        {"1leading_digit": "true"},
        {"bad=key": "true"},
        {"bad space": "true"},
        {"automated_pr": 123},
        {"automated_pr": "bad\nnewline"},
        {"automated_pr": "bad\x00null"},
    ):
        is_err, payload = dispatch_tool_call(
            "shac_check",
            {"repo_dir": str(tmp_path), "vars": bad_vars},
            fail_runner,
            shac_bin="shac",
        )
        assert is_err and payload["ok"] is False and "vars" in payload["error"]


def test_author_ast_exec_network_and_getattr_guards(tmp_path: Path) -> None:
    _seed_sample_repo(tmp_path)

    exec_offline = (
        "def run_tool_check(ctx):\n"
        '    res = ctx.os.exec(["echo", "ok"]).wait()\n'
        "    if res.retcode != 0:\n"
        '        ctx.emit.finding(level = "error", message = "failed")\n'
    )
    exec_explicit_false = (
        "def run_tool_false(ctx):\n"
        '    res = ctx.os.exec(["echo", "ok"], allow_network = False).wait()\n'
        "    if res.retcode != 0:\n"
        '        ctx.emit.finding(level = "error", message = "failed")\n'
    )

    # Blocked by default
    ok_def, msg_def = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="run_tool_check",
        starlark_body=exec_offline,
        target_file="checks/policy.star",
    )
    assert not ok_def and "allow-exec-rules" in msg_def

    # Permitted when opt-in allow_exec_rules=True and offline
    ok_opt, _ = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="run_tool_check",
        starlark_body=exec_offline,
        target_file="checks/policy.star",
        allow_exec_rules=True,
    )
    assert ok_opt

    ok_false, _ = validate_monotonic_authority(
        repo_root=tmp_path,
        rule_name="run_tool_false",
        starlark_body=exec_explicit_false,
        target_file="checks/policy.star",
        allow_exec_rules=True,
    )
    assert ok_false

    # Bypasses must all be rejected even with allow_exec_rules=True
    bypass_cases = [
        (
            "exec_net_true",
            "def exec_net_true(ctx):\n"
            '    ctx.os.exec(["curl", "x"], allow_network = True)\n'
            '    ctx.emit.finding(level = "error", message = "x")\n',
            "literally False",
        ),
        (
            "exec_net_int",
            "def exec_net_int(ctx):\n"
            '    ctx.os.exec(["curl", "x"], allow_network = 1)\n'
            '    ctx.emit.finding(level = "error", message = "x")\n',
            "literally False",
        ),
        (
            "exec_net_var",
            "def exec_net_var(ctx):\n"
            "    flag = True\n"
            '    ctx.os.exec(["curl", "x"], allow_network = flag)\n'
            '    ctx.emit.finding(level = "error", message = "x")\n',
            "literally False",
        ),
        (
            "exec_pos_five",
            "def exec_pos_five(ctx):\n"
            '    ctx.os.exec(["curl"], ".", {}, [0], True)\n'
            '    ctx.emit.finding(level = "error", message = "x")\n',
            "positional argument index 4",
        ),
        (
            "exec_starred",
            "def exec_starred(ctx):\n"
            '    a = [["curl"], ".", {}, [0], True]\n'
            "    ctx.os.exec(*a)\n"
            '    ctx.emit.finding(level = "error", message = "x")\n',
            "starred *args",
        ),
        (
            "exec_kwargs",
            "def exec_kwargs(ctx):\n"
            '    kw = {"allow_network": True}\n'
            '    ctx.os.exec(["curl"], **kw)\n'
            '    ctx.emit.finding(level = "error", message = "x")\n',
            "**kwargs",
        ),
        (
            "exec_getattr",
            "def exec_getattr(ctx):\n"
            '    fn = getattr(ctx, "os")\n'
            '    ctx.emit.finding(level = "error", message = str(fn))\n',
            "getattr",
        ),
        (
            "exec_alias_os",
            "def exec_alias_os(ctx):\n"
            "    o = ctx.os\n"
            '    o.exec(["curl"], allow_network = True)\n'
            '    ctx.emit.finding(level = "error", message = "x")\n',
            "direct ctx.os",
        ),
    ]
    for rname, body, needle in bypass_cases:
        ok_b, msg_b = validate_monotonic_authority(
            repo_root=tmp_path,
            rule_name=rname,
            starlark_body=body,
            target_file="checks/policy.star",
            allow_exec_rules=True,
        )
        assert not ok_b and needle in msg_b, (rname, ok_b, msg_b)


def test_author_surgical_rollback_targeted_fmt_and_dir_cleanup(tmp_path: Path) -> None:
    from shac_mcp.author import _remove_empty_dirs

    # Fresh repo with NO checks/ directory yet and an unrelated dirty file
    (tmp_path / "shac.textproto").write_text('min_shac_version: "0.1.0"\nallow_network: false\n')
    dirty = tmp_path / "unrelated.star"
    dirty.write_bytes(b"x=1\r\n")

    rule_body = (
        "def no_foo_literal(ctx):\n"
        "    for p in ctx.scm.affected_files():\n"
        '        if "FOO" in str(ctx.io.read_file(p)):\n'
        '            ctx.emit.finding(level = "error", filepath = p, message = "no FOO")\n'
    )
    recorded_cmds: list[list[str]] = []

    def fail_fmt_runner(cmd: list[str], cwd: Path) -> CommandResult:
        recorded_cmds.append(cmd)
        if cmd[1] == "fmt":
            return CommandResult(1, "", "fmt failed")
        return CommandResult(0, "", "")

    res = author_shac_rule(
        repo_root=tmp_path,
        rule_name="no_foo_literal",
        docstring="Forbid FOO literal.",
        starlark_body=rule_body,
        positive_fixtures={"a.txt": "FOO"},
        negative_fixtures={"a.txt": "bar"},
        runner=fail_fmt_runner,
        target_file="checks/new_policy.star",
        test_file="checks/new_policy_test.star",
        shac_bin="shac",
    )
    assert res["ok"] is False and res["stage"] == "live_repo_gate"
    assert "targeted `shac fmt`" in res["error"]
    assert ["shac", "fmt", "checks/new_policy.star", "checks/new_policy_test.star"] in recorded_cmds
    # Newly created files and empty checks/ dir were cleanly removed; unrelated file untouched
    assert not (tmp_path / "checks").exists()
    assert dirty.read_bytes() == b"x=1\r\n"

    # Existing CRLF files are restored byte-for-byte on live repo check failure
    checks_dir = tmp_path / "checks"
    checks_dir.mkdir()
    orig_pol = b'def existing_ok(ctx):\r\n    ctx.emit.finding(level = "error", message = "ok")\r\n'
    orig_tst = b'load("//checks/policy.star", "existing_ok")\r\n'
    (checks_dir / "policy.star").write_bytes(orig_pol)
    (checks_dir / "policy_test.star").write_bytes(orig_tst)

    def fail_check_runner(cmd: list[str], cwd: Path) -> CommandResult:
        if cmd[1] == "fmt":
            return CommandResult(1, "", "shac: no checks to run\n")
        if cmd[1] == "check":
            return CommandResult(1, "", "check failed")
        return CommandResult(0, "", "")

    res2 = author_shac_rule(
        repo_root=tmp_path,
        rule_name="no_foo_literal",
        docstring="Forbid FOO literal.",
        starlark_body=rule_body,
        positive_fixtures={"a.txt": "FOO"},
        negative_fixtures={"a.txt": "bar"},
        runner=fail_check_runner,
        shac_bin="shac",
    )
    assert res2["ok"] is False
    assert (checks_dir / "policy.star").read_bytes() == orig_pol
    assert (checks_dir / "policy_test.star").read_bytes() == orig_tst

    # _remove_empty_dirs ignores duplicates, non-existent dirs, and non-empty dirs
    nonempty = tmp_path / "keep_me"
    nonempty.mkdir()
    (nonempty / "file.txt").write_text("hi", encoding="utf-8")
    _remove_empty_dirs([nonempty, nonempty, tmp_path / "does_not_exist"])
    assert nonempty.is_dir()


def test_root_confinement_and_cli_security_flags(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from shac_mcp.server import _resolve_command_timeout
    from shac_mcp.server import main as server_main

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _seed_sample_repo(workspace)
    outside = tmp_path / "outside"
    outside.mkdir()
    _seed_sample_repo(outside)
    symlink_escape = workspace / "link_out"
    symlink_escape.symlink_to(outside)

    # repo_dir escaping allowed_root (direct or symlink) is rejected across tools
    for bad_dir in (str(outside), "../outside", str(symlink_escape), "bad\x00path"):
        is_err, data = dispatch_tool_call(
            "shac_list_rules",
            {"repo_dir": bad_dir},
            lambda cmd, cwd: CommandResult(0, "", ""),
            allowed_root=workspace,
        )
        assert is_err and data["ok"] is False and "error" in data

    # receipt_out escaping allowed_root is rejected on shac_binary_cutover
    is_err_r, data_r = dispatch_tool_call(
        "shac_binary_cutover",
        {
            "repo_dir": str(workspace),
            "flake_ref": ".#pkg",
            "binary_name": "shac-mcp",
            "receipt_out": str(outside / "escape.json"),
        },
        lambda cmd, cwd: CommandResult(0, "", ""),
        enable_cutover=True,
        allowed_root=workspace,
    )
    assert is_err_r and "receipt_out" in data_r["error"]

    # Relative receipt_out inside allowed_root resolves cleanly; omitted receipt_out also works
    is_err_in, _ = dispatch_tool_call(
        "shac_binary_cutover",
        {
            "repo_dir": ".",
            "flake_ref": ".#pkg",
            "binary_name": "shac-mcp",
            "receipt_out": "receipt.json",
        },
        lambda cmd, cwd: CommandResult(1, "", "stop at stage1"),
        enable_cutover=True,
        allowed_root=workspace,
    )
    assert is_err_in and (workspace / "receipt.json").is_file()

    is_err_no_rcpt, _ = dispatch_tool_call(
        "shac_binary_cutover",
        {
            "repo_dir": ".",
            "flake_ref": ".#pkg",
            "binary_name": "shac-mcp",
        },
        lambda cmd, cwd: CommandResult(1, "", "stop at stage1"),
        enable_cutover=True,
        allowed_root=workspace,
    )
    assert is_err_no_rcpt

    # CLI flags: --root, --allow-any-repo-dir, --allow-exec-rules, --command-timeout
    out = io.StringIO()
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "shac_list_rules", "arguments": {"repo_dir": str(outside)}},
        }
    )
    rc = server_main(
        ["--root", str(workspace), "--command-timeout", "30"],
        stdin=io.StringIO(req + "\n"),
        stdout=out,
        runner=lambda cmd, cwd: CommandResult(0, "", ""),
    )
    assert rc == 0
    resp = json.loads(out.getvalue().strip())
    assert resp["result"]["isError"] is True

    out2 = io.StringIO()
    rc2 = server_main(
        ["--allow-any-repo-dir", "--allow-exec-rules"],
        stdin=io.StringIO(req + "\n"),
        stdout=out2,
        runner=lambda cmd, cwd: CommandResult(0, "", ""),
    )
    assert rc2 == 0
    resp2 = json.loads(out2.getvalue().strip())
    assert resp2["result"]["isError"] is False

    # _resolve_command_timeout validation
    assert _resolve_command_timeout(15.0) == 15.0
    with pytest.raises(ValueError, match="--command-timeout"):
        _resolve_command_timeout(0.0)
    monkeypatch.setenv("SHAC_MCP_COMMAND_TIMEOUT", "45")
    assert _resolve_command_timeout(None) == 45.0
    monkeypatch.setenv("SHAC_MCP_COMMAND_TIMEOUT", "-5")
    with pytest.raises(ValueError, match="SHAC_MCP_COMMAND_TIMEOUT"):
        _resolve_command_timeout(None)


def test_subprocess_runner_devnull_timeout_and_errors(tmp_path: Path) -> None:
    import subprocess
    from types import SimpleNamespace

    from shac_mcp.cutover import _run_subprocess, make_command_runner

    captured_kwargs: dict[str, object] = {}

    def ok_run(cmd: list[str], **kwargs: object) -> object:
        captured_kwargs.update(kwargs)
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    res = _run_subprocess(["echo", "hi"], tmp_path, timeout=42.0, run_fn=ok_run)
    assert res == CommandResult(0, "ok", "")
    assert captured_kwargs["stdin"] is subprocess.DEVNULL
    assert captured_kwargs["timeout"] == 42.0

    def timeout_bytes(cmd: list[str], **kwargs: object) -> object:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=5.0, output=b"partial", stderr=b"err")

    t1 = _run_subprocess(["sleep", "9"], tmp_path, timeout=5.0, run_fn=timeout_bytes)
    assert t1.returncode == 124 and t1.stdout == "partial" and "timed out after 5s" in t1.stderr

    def timeout_str(cmd: list[str], **kwargs: object) -> object:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=5.0, output="out", stderr=None)

    t2 = _run_subprocess(["sleep", "9"], tmp_path, timeout=5.0, run_fn=timeout_str)
    assert t2.returncode == 124 and t2.stdout == "out" and "timed out after 5s" in t2.stderr

    def missing_bin(cmd: list[str], **kwargs: object) -> object:
        raise FileNotFoundError("nope")

    m_res = _run_subprocess(["missing-tool"], tmp_path, run_fn=missing_bin)
    assert m_res.returncode == 127 and "Executable not found" in m_res.stderr

    def os_err(cmd: list[str], **kwargs: object) -> object:
        raise PermissionError("denied")

    o_res = _run_subprocess(["bad-tool"], tmp_path, run_fn=os_err)
    assert o_res.returncode == 126 and "denied" in o_res.stderr

    assert callable(make_command_runner(timeout=10.0))
    with pytest.raises(ValueError, match="command_timeout"):
        make_command_runner(timeout=0)


def test_shac_0_1_67_sarif_test_json_diff_base_and_fix_statuses(tmp_path: Path) -> None:
    from shac_mcp.server import parse_sarif_findings, parse_test_json

    _seed_sample_repo(tmp_path)

    # 1. CL 1926513 shac fix completion lines in parse_shac_output
    fix_checks, _ = parse_shac_output(
        "- ruff_fmt (all good in 12ms)\n"
        "- import_sort (1 finding to fix in 45ms)\n"
        "- trailing_ws (2 findings to fix in 120ms)\n"
    )
    assert fix_checks == [
        {"name": "ruff_fmt", "status": "success", "duration": "12ms"},
        {"name": "import_sort", "status": "fixed", "duration": "45ms"},
        {"name": "trailing_ws", "status": "fixed", "duration": "120ms"},
    ]

    # 2. Direct unit tests for parse_sarif_findings (multi-line, spans, fixes, edge cases)
    assert parse_sarif_findings("{not-valid-json") == []
    assert parse_sarif_findings("[]") == []
    assert parse_sarif_findings('{"version": "2.1.0"}') == []

    sarif_doc = json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                "not-a-dict",
                {
                    "tool": {"driver": {"name": "policy_rule"}},
                    "results": [
                        {},
                        {
                            "level": "note",
                            "message": {"text": "Line 1\nLine 2 detail"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "src/app.py"},
                                        "region": {
                                            "startLine": 10,
                                            "startColumn": 2,
                                            "endLine": 12,
                                            "endColumn": 8,
                                        },
                                    }
                                }
                            ],
                            "fixes": [
                                {
                                    "artifactChanges": [
                                        {
                                            "replacements": [
                                                {"insertedContent": {"text": "fixed_call()\n"}},
                                                {"insertedContent": {"text": 123}},
                                            ]
                                        }
                                    ]
                                }
                            ],
                        },
                        {
                            "level": "unknown_lvl",
                            "message": {"text": "Check crashed\n\nTraceback..."},
                            "locations": [],
                        },
                    ],
                },
            ],
        }
    )
    parsed_sarif = parse_sarif_findings(sarif_doc)
    assert parsed_sarif == [
        {
            "check": "policy_rule",
            "level": "notice",
            "filepath": "src/app.py",
            "line": 10,
            "col": 2,
            "end_line": 12,
            "end_col": 8,
            "message": "Line 1\nLine 2 detail",
            "replacements": ["fixed_call()\n"],
        },
        {
            "check": "policy_rule",
            "level": "error",
            "filepath": "",
            "line": 0,
            "col": 0,
            "message": "Check crashed\n\nTraceback...",
        },
    ]

    # 3. Direct unit tests for parse_test_json (PASS/FAIL, durations, prints, edge cases)
    assert parse_test_json("{bad-json") == []
    assert parse_test_json('{"not": "a-list"}') == []

    test_json_doc = json.dumps(
        [
            "skip-non-dict",
            {
                "name": "test_fast",
                "file": "checks/policy_test.star",
                "duration_nanos": 0,
                "status": "PASS",
            },
            {
                "name": "checks/policy_test.star:test_micro",
                "file": "checks/policy_test.star",
                "duration_nanos": 42_000,
                "status": "PASS",
                "prints": ["debug trace", 99],
            },
            {
                "name": "",
                "file": "checks/other_test.star",
                "duration_nanos": 3_400_000,
                "status": "FAIL",
                "error": "expectation mismatch",
                "backtrace": "checks/other_test.star:14: in test_fail",
            },
        ]
    )
    assert parse_test_json(test_json_doc) == [
        {
            "name": "checks/policy_test.star:test_fast",
            "file": "checks/policy_test.star",
            "status": "passed",
            "duration": "0s",
            "duration_nanos": 0,
        },
        {
            "name": "checks/policy_test.star:test_micro",
            "file": "checks/policy_test.star",
            "status": "passed",
            "duration": "42µs",
            "duration_nanos": 42_000,
            "prints": ["debug trace"],
        },
        {
            "name": "checks/other_test.star",
            "file": "checks/other_test.star",
            "status": "failed",
            "duration": "3ms",
            "duration_nanos": 3_400_000,
            "error": "expectation mismatch",
            "backtrace": "checks/other_test.star:14: in test_fail",
        },
    ]

    # 4. End-to-end dispatch_tool_call with --diff-base and real --json-output files
    recorded_cmds: list[list[str]] = []

    def json_writing_runner(cmd: list[str], cwd: Path) -> CommandResult:
        recorded_cmds.append(cmd)
        json_flags = [arg for arg in cmd if arg.startswith("--json-output=")]
        if cmd[1] == "check":
            out_path = Path(json_flags[0].split("=", 1)[1])
            out_path.write_text(sarif_doc, encoding="utf-8")
            return CommandResult(1, "- policy_rule (failed in 4ms)\n", "")
        if cmd[1] == "test":
            out_path = Path(json_flags[0].split("=", 1)[1])
            out_path.write_text(
                json.dumps(
                    [
                        {
                            "name": "test_ok",
                            "file": "checks/policy_test.star",
                            "duration_nanos": 1_200_000,
                            "status": "PASS",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            return CommandResult(0, "- checks/policy_test.star:test_ok (passed in 1ms)\n", "")
        if cmd[1] == "fix":
            out_path = Path(json_flags[0].split("=", 1)[1])
            out_path.write_text(
                json.dumps(
                    {
                        "version": "2.1.0",
                        "runs": [
                            {
                                "tool": {"driver": {"name": "unfixable"}},
                                "results": [
                                    {
                                        "level": "warning",
                                        "message": {"text": "Still needs manual edit"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "shac.star"},
                                                    "region": {"startLine": 3},
                                                }
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            return CommandResult(0, "- fmt_star (1 finding to fix in 2ms)\n", "")
        return CommandResult(0, " shac.star | 2 +-\n", "")

    err_chk, chk_data = dispatch_tool_call(
        "shac_check",
        {"repo_dir": str(tmp_path), "diff_base": "origin/main", "run_tests": True},
        json_writing_runner,
        shac_bin="shac",
    )
    assert err_chk is True
    assert "--diff-base=origin/main" in recorded_cmds[0]
    assert chk_data["findings"][0]["message"] == "Line 1\nLine 2 detail"
    assert chk_data["tests"][0]["duration"] == "1ms"

    recorded_cmds.clear()
    err_fx, fx_data = dispatch_tool_call(
        "shac_fix",
        {"repo_dir": str(tmp_path), "diff_base": "HEAD~1"},
        json_writing_runner,
        shac_bin="shac",
    )
    assert err_fx is False
    assert "--diff-base=HEAD~1" in recorded_cmds[0]
    assert fx_data["checks"] == [{"name": "fmt_star", "status": "fixed", "duration": "2ms"}]
    assert fx_data["findings"][0]["message"] == "Still needs manual edit"

    # 5. Reject invalid diff_base values without invoking subprocesses
    def fail_if_called(cmd: list[str], cwd: Path) -> CommandResult:
        raise AssertionError(f"Unexpected subprocess call: {cmd}")

    for bad_diff_base in (123, "--all", "-C", "HEAD main", "HEAD\nmain", "HEAD\x00", "HEAD\x7f"):
        is_err, err_payload = dispatch_tool_call(
            "shac_check",
            {"repo_dir": str(tmp_path), "diff_base": bad_diff_base},
            fail_if_called,
            shac_bin="shac",
        )
        assert is_err and err_payload["ok"] is False and "diff_base" in err_payload["error"]


def test_shac_test_tool_filtering_json_output_and_validation(tmp_path: Path) -> None:
    from shac_mcp.server import run_shac_test

    _seed_sample_repo(tmp_path)
    recorded: list[list[str]] = []

    def json_test_runner(cmd: list[str], cwd: Path) -> CommandResult:
        assert cwd == tmp_path
        recorded.append(cmd)
        json_flags = [arg for arg in cmd if arg.startswith("--json-output=")]
        out_path = Path(json_flags[0].split("=", 1)[1])
        out_path.write_text(
            json.dumps(
                [
                    {
                        "name": "test_pass",
                        "file": "checks/policy_test.star",
                        "duration_nanos": 900_000,
                        "status": "PASS",
                    },
                    {
                        "name": "test_fail",
                        "file": "checks/policy_test.star",
                        "duration_nanos": 1_500_000,
                        "status": "FAIL",
                        "error": "assertion failed",
                    },
                ]
            ),
            encoding="utf-8",
        )
        return CommandResult(1, "", "shac: 1 test failed\n")

    is_err, payload = dispatch_tool_call(
        "shac_test",
        {
            "repo_dir": str(tmp_path),
            "only": ["test_*"],
            "skip": ["test_slow*"],
            "paths": ["checks/policy_test.star"],
            "vars": {"automated_pr": "false"},
            "quiet": True,
        },
        json_test_runner,
        shac_bin="shac",
    )
    assert is_err is True
    assert payload["ok"] is False
    assert payload["test_count"] == 2
    assert payload["failed_count"] == 1
    assert payload["stderr"] == "shac: 1 test failed"
    assert recorded[0][2].startswith("--json-output=")
    assert [recorded[0][0], recorded[0][1], *recorded[0][3:]] == [
        "shac",
        "test",
        "--quiet",
        "--only=test_*",
        "--skip=test_slow*",
        "--var=automated_pr=false",
        "--",
        "checks/policy_test.star",
    ]

    # Text fallback when fake runner does not create --json-output
    fallback_res = run_shac_test(
        tmp_path,
        lambda cmd, cwd: CommandResult(
            0, "- checks/policy_test.star:test_ok (passed in 2ms)\n", ""
        ),
        shac_bin="shac",
    )
    assert fallback_res["ok"] is True
    assert fallback_res["test_count"] == 1
    assert fallback_res["failed_count"] == 0

    def fail_if_called(cmd: list[str], cwd: Path) -> CommandResult:
        raise AssertionError(f"Subprocess should not run on invalid shac_test args: {cmd}")

    for bad_args in (
        {"only": "not-a-list"},
        {"only": ["-bad"]},
        {"skip": "not-a-list"},
        {"skip": ["-skip"]},
        {"paths": "not-a-list"},
        {"paths": ["../escape"]},
        {"vars": "not-a-dict"},
        {"vars": {"-bad": "1"}},
    ):
        err_flag, err_data = dispatch_tool_call(
            "shac_test",
            {"repo_dir": str(tmp_path), **bad_args},
            fail_if_called,
            shac_bin="shac",
        )
        assert err_flag and err_data["ok"] is False and "error" in err_data


def test_shac_sync_docs_runtime_map_idempotency_drift_and_confinement(tmp_path: Path) -> None:
    from shac_mcp.server import parse_shac_textproto, sync_runtime_docs

    repo = tmp_path / "repo"
    repo.mkdir()
    _seed_sample_repo(repo)
    (repo / "shac.textproto").write_text(
        'min_shac_version: "0.1.67"\n'
        "allow_network: false\n"
        'vars: [\n  {\n    name: "automated_pr"\n  }\n]\n'
        'passthrough_env: [\n  {\n    name: "NIX_STORE"\n  }\n]\n',
        encoding="utf-8",
    )
    # Include pipe and backslash escape in docstring to test table + regex-replacement safety
    (repo / "checks" / "extra.star").write_text(
        "def check_regex_pipe(ctx):\n"
        '    """Forbid a|b or \\\\s+ patterns."""\n'
        '    ctx.emit.finding(level = "error", message = "x")\n',
        encoding="utf-8",
    )
    (repo / "AGENTS.md").write_text("# Guide\n\nKeep custom instructions.\n", encoding="utf-8")

    # 1. Drift check before first sync detects drift without writing
    err_drift, drift_res = dispatch_tool_call(
        "shac_sync_docs",
        {
            "repo_dir": str(repo),
            "agents_file": "AGENTS.md",
            "design_file": "docs/design.md",
            "check_only": True,
        },
        lambda cmd, cwd: CommandResult(0, "", ""),
    )
    assert err_drift is True
    assert drift_res["drifted"] is True
    assert drift_res["drifted_files"] == ["AGENTS.md", "docs/design.md"]
    assert not (repo / "docs" / "design.md").exists()

    # 2. Live sync updates AGENTS.md (preserving custom prose) and creates docs/design.md
    err_sync, sync_res = dispatch_tool_call(
        "shac_sync_docs",
        {
            "repo_dir": str(repo),
            "design_file": "docs/design.md",
        },
        lambda cmd, cwd: CommandResult(0, "", ""),
    )
    assert err_sync is False
    assert sync_res["ok"] is True
    assert sync_res["updated_files"] == ["AGENTS.md", "docs/design.md"]
    agents_txt = (repo / "AGENTS.md").read_text(encoding="utf-8")
    assert "Keep custom instructions." in agents_txt
    assert "a\\|b or \\\\s+ patterns." in agents_txt
    assert "`automated_pr`" in agents_txt
    assert "`NIX_STORE`" in agents_txt

    # 3. Second sync and check_only=True are idempotent; duplicate target paths deduplicate
    repeat_res = sync_runtime_docs(repo, agents_file="AGENTS.md", design_file="AGENTS.md")
    assert repeat_res["ok"] is True
    assert repeat_res["updated_files"] == []
    assert repeat_res["unchanged_files"] == ["AGENTS.md"]

    clean_chk = sync_runtime_docs(repo, design_file="docs/design.md", check_only=True)
    assert clean_chk["ok"] is True and clean_chk["drifted"] is False

    # Re-sync after adding another rule replaces existing marker block in-place
    (repo / "checks" / "extra2.star").write_text(
        "def second_rule(ctx):\n"
        '    """Second rule."""\n'
        '    ctx.emit.finding(level="error", message="y")\n',
        encoding="utf-8",
    )
    resync = sync_runtime_docs(repo)
    assert resync["updated_files"] == ["AGENTS.md"]
    updated_agents = (repo / "AGENTS.md").read_text(encoding="utf-8")
    assert updated_agents.count("<!-- BEGIN SHAC_RUNTIME_MAP -->") == 1
    assert "`second_rule`" in updated_agents

    # 4. Empty repo without shac.textproto or checks
    empty_repo = tmp_path / "empty"
    empty_repo.mkdir()
    assert parse_shac_textproto(empty_repo)["present"] is False
    empty_sync = sync_runtime_docs(empty_repo)
    assert empty_sync["ok"] is True
    assert "_No Starlark checks registered._" in (empty_repo / "AGENTS.md").read_text("utf-8")

    # 5. Path validation & symlink confinement rejections
    outside = tmp_path / "outside_docs"
    outside.mkdir()
    (outside / "leak.md").write_text("secret", encoding="utf-8")
    (repo / "escape_link.md").symlink_to(outside / "leak.md")
    (repo / "policy_link.md").symlink_to(repo / "shac.textproto")
    (repo / ".github").mkdir()
    (repo / ".github" / "wf.md").write_text("wf", encoding="utf-8")
    (repo / "gh_link.md").symlink_to(repo / ".github" / "wf.md")

    for bad_doc_args in (
        {"agents_file": 123},
        {"design_file": 123},
        {"agents_file": "-flag.md"},
        {"agents_file": "/etc/passwd.md"},
        {"agents_file": "../outside.md"},
        {"agents_file": "checks/policy.star"},
        {"agents_file": ".github/wf.md"},
        {"agents_file": "bad\x00.md"},
        {"agents_file": "escape_link.md"},
        {"agents_file": "policy_link.md"},
        {"agents_file": "gh_link.md"},
        {"design_file": "checks/policy.star"},
    ):
        is_err, bad_res = dispatch_tool_call(
            "shac_sync_docs",
            {"repo_dir": str(repo), **bad_doc_args},
            lambda cmd, cwd: CommandResult(0, "", ""),
        )
        assert is_err and bad_res["ok"] is False and "error" in bad_res

    # 6. Self-dogfooding: shac-mcp's own AGENTS.md and docs/ARCHITECTURE.md must stay synced
    live_root = Path(__file__).resolve().parents[1]
    live_check = sync_runtime_docs(
        live_root,
        agents_file="AGENTS.md",
        design_file="docs/ARCHITECTURE.md",
        check_only=True,
    )
    assert live_check["ok"] is True, live_check


def test_renovate_and_automated_pr_pipeline_invariants() -> None:
    live_root = Path(__file__).resolve().parents[1]

    script_path = live_root / "scripts" / "renovate_post_upgrade.sh"
    script_text = script_path.read_text(encoding="utf-8")
    assert "--commit-lock-file=false" not in script_text
    assert "experimental-features = nix-command flakes" in script_text
    assert "pip compile --universal --generate-hashes" in script_text
    assert "&& command -v uv" not in script_text
    assert '"shac.textproto"' not in script_text
    syntax_check = default_command_runner(["bash", "-n", str(script_path)], live_root)
    assert syntax_check.returncode == 0, syntax_check.stderr

    renovate_cfg = json.loads((live_root / "renovate.json").read_text(encoding="utf-8"))
    assert renovate_cfg["schedule"] == ["before 5am on monday"]
    assert renovate_cfg["prHourlyLimit"] == 2
    assert renovate_cfg["rebaseWhen"] == "behind-base-branch"
    assert renovate_cfg["automergeStrategy"] == "squash"
    assert renovate_cfg["postUpgradeTasks"]["dataFileTemplate"] == "{{{branchName}}}"
    file_filters = set(renovate_cfg["postUpgradeTasks"]["fileFilters"])
    assert {
        "flake.nix",
        "flake.lock",
        "nix/shac.nix",
        "docs/package.json",
        "docs/package-lock.json",
        ".github/requirements-ci.txt",
    }.issubset(file_filters)
    assert "shac.textproto" not in file_filters

    pkg_rules = renovate_cfg["packageRules"]
    lockstep_rules = [r for r in pkg_rules if r.get("groupName") == "lockstep-toolchain-and-deps"]
    assert len(lockstep_rules) == 1
    assert lockstep_rules[0].get("matchPackageNames") == ["*"]
    assert renovate_cfg.get("skipArtifactsUpdate") is True
    assert renovate_cfg["lockFileMaintenance"].get("skipArtifactsUpdate") is False
    gha_rules = [
        r
        for r in pkg_rules
        if r.get("matchManagers") == ["github-actions"]
        and r.get("enabled") is True
        and r.get("groupName") == "github-actions"
        and r.get("automerge") is False
    ]
    assert len(gha_rules) == 1

    renovate_wf = (live_root / ".github" / "workflows" / "renovate.yml").read_text(
        encoding="utf-8",
    )
    assert "schedule:" not in renovate_wf
    assert "workflow_dispatch:" in renovate_wf
    assert "renovatebot/github-action" not in renovate_wf
    assert (
        "InnodataAgenticResearch/.github/.github/workflows/reusable-renovate-nix.yml@"
        in renovate_wf
    )
    assert "-o .github/requirements-ci.txt" not in script_text
    assert '-o "${REQ_OUT}"' in script_text
    assert 'if ! cmp -s "${REQ_OUT}" .github/requirements-ci.txt; then' in script_text
    assert 'mv "${REQ_OUT}" .github/requirements-ci.txt' in script_text

    dependabot_yml = (live_root / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert dependabot_yml.count("open-pull-requests-limit: 0") == 3

    codeql_wf = (live_root / ".github" / "workflows" / "codeql.yml").read_text(encoding="utf-8")
    assert "915412ff" not in codeql_wf
    assert "536ab0cf61cdc964bbc218ac93b5274e7c297b2c" in codeql_wf
    scorecard_wf = (live_root / ".github" / "workflows" / "scorecard.yml").read_text(
        encoding="utf-8",
    )
    assert "97e0a36" not in scorecard_wf
    ci_wf = (live_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "--var=automated_pr=true" not in ci_wf

    docs_pkg = json.loads((live_root / "docs" / "package.json").read_text(encoding="utf-8"))
    assert "css-what" in docs_pkg.get("overrides", {})
    assert "uuid" in docs_pkg.get("overrides", {})
    docs_lock = json.loads((live_root / "docs" / "package-lock.json").read_text(encoding="utf-8"))
    for pkg_key, pkg_meta in docs_lock.get("packages", {}).items():
        if pkg_key.endswith("node_modules/css-what"):
            ver_tuple = tuple(int(part) for part in pkg_meta["version"].split(".")[:3])
            assert ver_tuple >= (8, 1, 0), (pkg_key, pkg_meta["version"])
        elif pkg_key.endswith("node_modules/uuid"):
            ver_tuple = tuple(int(part) for part in pkg_meta["version"].split(".")[:3])
            assert ver_tuple >= (11, 1, 1), (pkg_key, pkg_meta["version"])

    automerge_wf = (live_root / ".github" / "workflows" / "automerge-review.yml").read_text(
        encoding="utf-8",
    )
    assert (
        "InnodataAgenticResearch/.github/.github/workflows/reusable-shac-automerge.yml@"
        in automerge_wf
    )
    assert "renovate/github-actions" in automerge_wf
    assert "renovate/major-" in automerge_wf
    assert "advance-automerge-queue:" in automerge_wf
    assert (
        "InnodataAgenticResearch/.github/.github/workflows/reusable-automerge-queue.yml@"
        in automerge_wf
    )


def test_renovate_post_upgrade_blast_radius_branch_and_path_gating(tmp_path: Path) -> None:
    import os
    import shutil
    import subprocess

    live_root = Path(__file__).resolve().parents[1]
    script_path = live_root / "scripts" / "renovate_post_upgrade.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None

    fake_bin = tmp_path / "fake-bin"
    fake_out = tmp_path / "fake-out" / "bin"
    fake_bin.mkdir(parents=True)
    fake_out.mkdir(parents=True)

    for tool_name, body in (
        ("shac", f"#!{bash_bin}\necho 'shac v0.1.77'\n"),
        ("shac-mcp", f"#!{bash_bin}\nexit 0\n"),
        ("shac-cutover-harness", f"#!{bash_bin}\nexit 0\n"),
    ):
        tool_file = fake_out / tool_name
        tool_file.write_text(body, encoding="utf-8")
        tool_file.chmod(0o755)

    fake_nix = fake_bin / "nix"
    fake_nix.write_text(
        f"#!{bash_bin}\n"
        "set -euo pipefail\n"
        'printf "%s\\n" "$*" >> "${FAKE_NIX_LOG}"\n'
        'if [[ "${1:-}" == "build" ]]; then\n'
        '  if [[ "$*" == *"--print-out-paths"* ]]; then\n'
        f'    echo "{fake_out.parent}"\n'
        "  fi\n"
        "  exit 0\n"
        "fi\n"
        'if [[ "$*" == *"--var=automated_pr=true"* '
        '&& "${FAIL_ON_AUTOMATED_PR:-0}" == "1" ]]; then\n'
        "  echo 'automated_pr_blast_radius: protected file modified' >&2\n"
        "  exit 1\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    fake_nix.chmod(0o755)
    fake_uv = fake_bin / "uv"
    fake_uv.write_text(
        f"#!{bash_bin}\n"
        "set -euo pipefail\n"
        "while [[ $# -gt 0 ]]; do\n"
        '  if [[ "$1" == "-o" ]]; then\n'
        '    printf "ruff==0.17.6 --hash=sha256:drifted\\n" > "$2"\n'
        "    exit 0\n"
        "  fi\n"
        "  shift\n"
        "done\n"
        "exit 0\n",
        encoding="utf-8",
    )
    fake_uv.chmod(0o755)

    def _init_repo(name: str, *, detached: bool = False) -> Path:
        repo = tmp_path / name
        (repo / ".github" / "workflows").mkdir(parents=True)
        (repo / "checks").mkdir(parents=True)
        (repo / "nix").mkdir(parents=True)
        (repo / "docs").mkdir(parents=True)
        (repo / "flake.nix").write_text("{}\n", encoding="utf-8")
        (repo / "nix" / "shac.nix").write_text('version = "0.1.77";\n', encoding="utf-8")
        (repo / "docs" / "package.json").write_text("{}\n", encoding="utf-8")
        (repo / ".github" / "requirements-ci.txt").write_text(
            "ruff==0.17.6 --hash=sha256:locked\n",
            encoding="utf-8",
        )
        (repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
        (repo / "checks" / "policy.star").write_text("# policy\n", encoding="utf-8")
        (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
        (repo / "pyproject.toml").write_text("[project]\nname = 'x'\n", encoding="utf-8")
        for cmd in (
            ["git", "init", "-q", "-b", "main"],
            ["git", "config", "user.email", "test@example.com"],
            ["git", "config", "user.name", "Test"],
            ["git", "add", "."],
            ["git", "commit", "-q", "-m", "init"],
        ):
            subprocess.run(cmd, cwd=repo, check=True)
        if detached:
            subprocess.run(["git", "checkout", "-q", "--detach", "HEAD"], cwd=repo, check=True)
        return repo

    def _run_script(
        repo: Path,
        *,
        data_file_content: str | None,
        data_file_override: Path | None = None,
        fail_on_auto: bool,
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        log_file = tmp_path / f"{repo.name}.fake-nix.log"
        if log_file.exists():
            log_file.unlink()
        env = dict(os.environ)
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        env["FAKE_NIX_LOG"] = str(log_file)
        env["FAIL_ON_AUTOMATED_PR"] = "1" if fail_on_auto else "0"
        if data_file_override is not None:
            env["RENOVATE_POST_UPGRADE_COMMAND_DATA_FILE"] = str(data_file_override)
        elif data_file_content is not None:
            df = tmp_path / f"{repo.name}.data.tmp"
            df.write_text(data_file_content, encoding="utf-8")
            env["RENOVATE_POST_UPGRADE_COMMAND_DATA_FILE"] = str(df)
        else:
            env.pop("RENOVATE_POST_UPGRADE_COMMAND_DATA_FILE", None)
        proc = subprocess.run(
            ["bash", str(script_path)],
            cwd=repo,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        calls = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
        if log_file.exists():
            log_file.unlink()
        return proc, calls

    # 1. HEAD=main + dataFile renovate/github-actions (& sub-branch) workflow-only edit passes
    for idx_b, br in enumerate(("renovate/github-actions", "renovate/github-actions/sub")):
        r_gha = _init_repo(f"gha-wf-{idx_b}")
        (r_gha / ".github" / "workflows" / "ci.yml").write_text("name: CI v2\n", encoding="utf-8")
        p1, c1 = _run_script(r_gha, data_file_content=br, fail_on_auto=True)
        assert p1.returncode == 0, p1.stderr
        assert "sha256:locked" in (r_gha / ".github" / "requirements-ci.txt").read_text(
            encoding="utf-8",
        )
        assert "develop -c shac test" in c1
        assert "develop -c shac check --all" in c1
        assert not any("--var=automated_pr=true" in c for c in c1)

    r_req = _init_repo("lockstep-req-refresh")
    (r_req / "pyproject.toml").write_text("[project]\nname = 'y'\n", encoding="utf-8")
    p_req, _ = _run_script(
        r_req,
        data_file_content="renovate/lockstep-toolchain-and-deps",
        fail_on_auto=False,
    )
    assert p_req.returncode == 0, p_req.stderr
    assert "sha256:drifted" in (r_req / ".github" / "requirements-ci.txt").read_text(
        encoding="utf-8",
    )

    # 2. HEAD=main + dataFile renovate/major-* with >128 KB workflow diff has zero SIGPIPE
    r_maj = _init_repo("major-wf")
    for idx in range(2500):
        wf = r_maj / ".github" / "workflows" / f"extra_workflow_padding_name_{idx:04d}.yaml"
        wf.write_text("name: Extra\n", encoding="utf-8")
    p2, c2 = _run_script(
        r_maj,
        data_file_content="renovate/major-major-dependencies",
        fail_on_auto=True,
    )
    assert p2.returncode == 0, p2.stderr
    assert not any("--var=automated_pr=true" in c for c in c2)

    # 3. HEAD=main + dataFile lockstep / unset / empty / multiline / missing / symlink fails closed
    symlink_df = tmp_path / "symlink-data.tmp"
    target_df = tmp_path / "target-data.tmp"
    target_df.write_text("renovate/github-actions", encoding="utf-8")
    symlink_df.symlink_to(target_df)
    for bad_label, df_val, df_override in (
        ("lockstep", "renovate/lockstep-toolchain-and-deps", None),
        ("spoof-prefix", "renovate/github-actions-spoof", None),
        ("unset", None, None),
        ("empty", "", None),
        ("multiline", "renovate/github-actions\nextra", None),
        ("crlf", "renovate/github-actions\r\n", None),
        ("missing", None, tmp_path / "does-not-exist.tmp"),
        ("symlink", None, symlink_df),
    ):
        r_bad_br = _init_repo(f"bad-br-{bad_label}")
        (r_bad_br / ".github" / "workflows" / "ci.yml").write_text(
            "name: Tampered\n",
            encoding="utf-8",
        )
        pb, cb = _run_script(
            r_bad_br,
            data_file_content=df_val,
            data_file_override=df_override,
            fail_on_auto=True,
        )
        assert pb.returncode != 0, bad_label
        assert any("--var=automated_pr=true" in c for c in cb), bad_label

    # 4. Detached HEAD without valid dataFile fails closed
    r_det = _init_repo("detached-wf", detached=True)
    (r_det / ".github" / "workflows" / "ci.yml").write_text("name: Tampered\n", encoding="utf-8")
    p4, c4 = _run_script(r_det, data_file_content=None, fail_on_auto=True)
    assert p4.returncode != 0
    assert any("--var=automated_pr=true" in c for c in c4)

    # 5. renovate/github-actions editing nested workflows, scripts, policy, mixed, or empty diff
    for label, touched in (
        ("gha-nested-wf", [".github/workflows/sub/ci.yml"]),
        ("gha-non-yaml-wf", [".github/workflows/helper.sh"]),
        ("gha-policy", ["checks/policy.star"]),
        ("gha-agents", ["AGENTS.md"]),
        ("gha-untracked-policy", ["checks/untracked.star"]),
        ("gha-mixed", [".github/workflows/ci.yml", "pyproject.toml"]),
        ("gha-empty", []),
    ):
        r_bad = _init_repo(label)
        for rel in touched:
            dest = r_bad / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text("# modified\n", encoding="utf-8")
        p_bad, c_bad = _run_script(
            r_bad,
            data_file_content="renovate/github-actions",
            fail_on_auto=bool(touched),
        )
        assert any("--var=automated_pr=true" in c for c in c_bad), label
        if touched:
            assert p_bad.returncode != 0, label
        else:
            assert p_bad.returncode == 0, label

    # 6. Staged git mv of protected file into .github/workflows/*.yml fails closed (--no-renames)
    r_mv = _init_repo("gha-staged-rename")
    subprocess.run(
        ["git", "mv", "checks/policy.star", ".github/workflows/renamed.yml"],
        cwd=r_mv,
        check=True,
    )
    p_mv, c_mv = _run_script(
        r_mv,
        data_file_content="renovate/github-actions",
        fail_on_auto=True,
    )
    assert p_mv.returncode != 0
    assert any("--var=automated_pr=true" in c for c in c_mv)


def test_apply_span_replacements_and_affected_lines_diff_parsing() -> None:
    from shac_mcp.server import apply_span_replacements, parse_affected_lines_diff

    # 1. Empty edit list is a no-op
    ok0, out0, err0 = apply_span_replacements("alpha\nbeta\n", [])
    assert ok0 and out0 == "alpha\nbeta\n" and err0 == "ok"

    # 2. Whole-file replacement (start_line == 0) + exact duplicate deduplication
    ok_w, out_w, _ = apply_span_replacements(
        "old\n",
        [
            {"start_line": 0, "replacement": "whole_new\n", "check": "b"},
            {"start_line": 0, "replacement": "whole_new\n", "check": "a"},
        ],
    )
    assert ok_w and out_w == "whole_new\n"

    # Conflicting whole-file + spanned replacement rejected
    ok_wc, _, err_wc = apply_span_replacements(
        "line1\nline2\n",
        [
            {"start_line": 0, "replacement": "all\n"},
            {"start_line": 1, "start_col": 1, "end_line": 1, "end_col": 6, "replacement": "x"},
        ],
    )
    assert not ok_wc and "overlap" in err_wc.lower()

    # 3. Non-overlapping unsorted multi-span edits + end_col==0 (end-of-line) + EOF without newline
    src = "first = 1\nsecond = 2\nthird = 3"
    ok_m, out_m, _ = apply_span_replacements(
        src,
        [
            {"start_line": 3, "start_col": 1, "end_line": 3, "end_col": 0, "replacement": "z = 30"},
            {
                "start_line": 1,
                "start_col": 9,
                "end_line": 1,
                "end_col": 10,
                "replacement": "10",
                "check": "rule2",
            },
            # Byte-identical duplicate on line 1 is deduplicated cleanly
            {
                "start_line": 1,
                "start_col": 9,
                "end_line": 1,
                "end_col": 10,
                "replacement": "10",
                "check": "rule1",
            },
            {"start_line": 2, "end_col": 0, "replacement": "second = 20\n"},
        ],
    )
    assert ok_m and out_m == "first = 10\nsecond = 20\nz = 30"

    # 4. Overlapping edits, out-of-bounds lines/cols, reversed spans, and invalid types rejected
    for bad_content, bad_edits, expected_substr in (
        (
            "abcdef\n",
            [
                {"start_line": 1, "start_col": 2, "end_line": 1, "end_col": 5, "replacement": "X"},
                {"start_line": 1, "start_col": 4, "end_line": 1, "end_col": 6, "replacement": "Y"},
            ],
            "overlap",
        ),
        ("", [{"start_line": 1, "start_col": 1, "replacement": "x"}], "out of range"),
        ("abc\n", [{"start_line": 5, "start_col": 1, "replacement": "x"}], "out of range"),
        ("abc\n", [{"start_line": 1, "end_line": 5, "replacement": "x"}], "out of range"),
        ("abc\n", [{"start_line": 1, "start_col": 99, "replacement": "x"}], "out of range"),
        (
            "abc\n",
            [{"start_line": 1, "start_col": 1, "end_line": 1, "end_col": 99, "replacement": "x"}],
            "out of range",
        ),
        (
            "abc\ndef\n",
            [{"start_line": 2, "start_col": 2, "end_line": 1, "end_col": 2, "replacement": "x"}],
            "end position precedes start",
        ),
        ("abc\n", [{"start_line": -1, "replacement": "x"}], "start_line"),
        ("abc\n", [{"start_line": True, "replacement": "x"}], "start_line"),
        ("abc\n", [{"start_line": 1, "start_col": 0, "replacement": "x"}], "start_col"),
        ("abc\n", [{"start_line": 1, "end_line": 0, "replacement": "x"}], "end_line"),
        ("abc\n", [{"start_line": 1, "end_col": -1, "replacement": "x"}], "end_col"),
        ("abc\n", [{"start_line": 1, "replacement": 123}], "replacement"),
        ("abc\n", [{"start_line": 1, "check": 99, "replacement": "x"}], "check"),
    ):
        ok_bad, _, err_bad = apply_span_replacements(bad_content, bad_edits)
        assert not ok_bad and expected_substr in err_bad.lower(), (bad_edits, err_bad)

    # 5. Unified git diff -U0 affected-lines parser
    sample_diff = (
        "diff --git a/src/a.py b/src/a.py\n"
        "--- a/src/a.py\n"
        "+++ b/src/a.py\n"
        "@@ -1,0 +2,2 @@ def f():\n"
        "+    x = 1\n"
        "+    y = 2\n"
        "@@ -8,2 +10,0 @@\n"
        "-removed_a\n"
        "-removed_b\n"
        "@@ -12 +13 @@\n"
        "-old\n"
        "+new_single\n"
        "\\ No newline at end of file\n"
        "@@ malformed hunk @@\n"
        "+ignored_without_valid_hunk\n"
        "diff --git a/deleted.py b/deleted.py\n"
        "--- a/deleted.py\n"
        "+++ /dev/null\n"
        "@@ -1,1 +0,0 @@\n"
        "-gone\n"
        "+++ b/quoted_or_unprefixed.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+hello\n"
        "+++ plain_rel.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+plain\n"
    )
    parsed_diff = parse_affected_lines_diff(sample_diff)
    assert parsed_diff == {
        "src/a.py": [
            {"line": 2, "content": "    x = 1"},
            {"line": 3, "content": "    y = 2"},
            {"line": 13, "content": "new_single"},
        ],
        "quoted_or_unprefixed.py": [{"line": 1, "content": "hello"}],
        "plain_rel.py": [{"line": 1, "content": "plain"}],
    }
    assert parse_affected_lines_diff("") == {}


def test_shac_converge_multi_pass_loop_staging_and_confinement(tmp_path: Path) -> None:
    _seed_sample_repo(tmp_path)
    (tmp_path / "src").mkdir()
    app_file = tmp_path / "src" / "app.py"
    app_file.write_text("x=1\ny = 2\n", encoding="utf-8")
    untouched_file = tmp_path / "src" / "keep.py"
    untouched_file.write_text("KEEP = True\n", encoding="utf-8")

    # Case 1: 2-pass convergence (agent proposes span replacement + new file; pass 1 fix + fmt
    # leaves one 2nd-order finding; pass 2 fix + fmt converges to 0 findings and promotes to live)
    pass_counter = {"fix": 0}

    def two_pass_runner(cmd: list[str], cwd: Path) -> CommandResult:
        # Must NEVER execute inside live tmp_path during staging
        assert cwd != tmp_path
        if cmd[0] == "git":
            return CommandResult(
                0,
                "--- a/src/app.py\n+++ b/src/app.py\n@@ -1,2 +1,2 @@\n+x = 10\n+y = 20\n"
                "--- /dev/null\n+++ b/src/new_mod.py\n@@ -0,0 +1,1 @@\n+z = 30\n",
                "",
            )
        sub = cmd[1]
        sarif_arg = next((a.split("=", 1)[1] for a in cmd if a.startswith("--json-output=")), "")
        staged_app = cwd / "src" / "app.py"
        staged_new = cwd / "src" / "new_mod.py"
        if sub == "fix":
            pass_counter["fix"] += 1
            if pass_counter["fix"] == 1:
                # Agent replaced line 1 to 'x=10\n'; pass-1 fixer normalizes y -> 20
                assert staged_app.read_text("utf-8") == "x=10\ny = 2\n"
                assert staged_new.read_text("utf-8") == "z=30\n"
                staged_app.write_text("x=10\ny = 20\n", encoding="utf-8")
            else:
                # Pass-2 fixer normalizes new_mod
                staged_new.write_text("z = 30\n", encoding="utf-8")
            Path(sarif_arg).write_text('{"runs":[{"results":[]}]}', encoding="utf-8")
            return CommandResult(0, "- fixer (passed in 3ms)\n", "")
        if sub == "fmt":
            # Formatter spaces 'x=10' -> 'x = 10'
            staged_app.write_text(
                staged_app.read_text("utf-8").replace("x=10", "x = 10"),
                encoding="utf-8",
            )
            return CommandResult(0, "", "")
        assert sub == "check"
        if pass_counter["fix"] == 1:
            Path(sarif_arg).write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "results": [
                                    {
                                        "ruleId": "spacer",
                                        "level": "error",
                                        "message": {"text": "space needed in new_mod"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "src/new_mod.py"},
                                                    "region": {"startLine": 1, "startColumn": 1},
                                                }
                                            }
                                        ],
                                    }
                                ]
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            return CommandResult(1, "", "")
        Path(sarif_arg).write_text('{"runs":[{"results":[]}]}', encoding="utf-8")
        return CommandResult(0, "- spacer (passed in 2ms)\n", "")

    is_err, res = dispatch_tool_call(
        "shac_converge",
        {
            "repo_dir": str(tmp_path),
            "proposed_files": {"src/new_mod.py": "z=30\n"},
            "replacements": [
                {
                    "file": "src/app.py",
                    "start_line": 1,
                    "start_col": 1,
                    "end_line": 1,
                    "end_col": 4,
                    "replacement": "x=10",
                }
            ],
            "max_passes": 4,
            "fix_level": "notice",
        },
        two_pass_runner,
        shac_bin="shac",
    )
    assert not is_err and res["ok"] is True
    assert res["converged"] is True
    assert res["applied_to_working_tree"] is True
    assert res["passes_run"] == 2
    assert res["changed_files"] == ["src/app.py", "src/new_mod.py"]
    assert app_file.read_text("utf-8") == "x = 10\ny = 20\n"
    assert (tmp_path / "src" / "new_mod.py").read_text("utf-8") == "z = 30\n"
    assert untouched_file.read_text("utf-8") == "KEEP = True\n"
    assert res["affected_lines"]["src/app.py"][0] == {"line": 1, "content": "x = 10"}

    # Case 2: Dry-run (apply_to_working_tree=False, all_files=True) converges without mutating tree
    is_err_dry, res_dry = dispatch_tool_call(
        "shac_converge",
        {
            "repo_dir": str(tmp_path),
            "proposed_files": {"src/app.py": "x = 999\n"},
            "apply_to_working_tree": False,
            "all_files": True,
        },
        lambda cmd, cwd: CommandResult(0, "", ""),
        shac_bin="shac",
    )
    assert not is_err_dry and res_dry["ok"] is True
    assert res_dry["applied_to_working_tree"] is False
    assert app_file.read_text("utf-8") == "x = 10\ny = 20\n"

    # Case 3: Unfixable finding stops early at fixed point (0 byte changes in pass 1) and does NOT
    # touch live working tree (commit_partial=False); annotates on_affected_line + handles
    # unborn HEAD git diff fallback + no-SARIF text fallback + "no checks to run" fmt message
    def unfixable_runner(cmd: list[str], cwd: Path) -> CommandResult:
        if cmd[0] == "git":
            if "HEAD" in cmd:
                return CommandResult(128, "", "fatal: ambiguous argument 'HEAD'")
            return CommandResult(
                0,
                "--- a/src/app.py\n+++ b/src/app.py\n@@ -1,1 +1,1 @@\n+bad = 1\n",
                "",
            )
        if cmd[1] == "fmt":
            return CommandResult(1, "", "shac: no checks to run\n")
        if cmd[1] == "fix":
            return CommandResult(1, "", "fix warning")
        return CommandResult(
            1,
            "[policy_check/error] src/app.py:1:1: bad on affected line\n"
            "[policy_check/error] src/app.py:2:1: bad on untouched line\n"
            "[policy_check/error] repo-level finding\n",
            "check stderr",
        )

    is_err_unf, res_unf = dispatch_tool_call(
        "shac_converge",
        {
            "repo_dir": str(tmp_path),
            "proposed_files": {"src/app.py": "bad = 1\ny = 20\n"},
            "max_passes": 3,
        },
        unfixable_runner,
        shac_bin="shac",
    )
    assert is_err_unf and res_unf["ok"] is False and res_unf["converged"] is False
    assert res_unf["passes_run"] == 1
    assert res_unf["applied_to_working_tree"] is False
    assert app_file.read_text("utf-8") == "x = 10\ny = 20\n"
    assert [f["on_affected_line"] for f in res_unf["findings"]] == [True, False, False]
    assert "check stderr" in res_unf["stderr"]

    # Case 4: Thrashing fixer that keeps mutating up to max_passes + commit_partial=True + real fmt
    # failure + explicit diff_base + explicit paths + file deletion detection
    thrash_step = {"n": 0}

    def thrash_runner(cmd: list[str], cwd: Path) -> CommandResult:
        if cmd[0] == "git":
            assert "origin/main" in cmd
            return CommandResult(0, "", "")
        if cmd[1] == "fix":
            thrash_step["n"] += 1
            (cwd / "src" / "app.py").write_text(f"step = {thrash_step['n']}\n", encoding="utf-8")
            (cwd / "src" / "keep.py").unlink(missing_ok=True)
            return CommandResult(1, "", "")
        if cmd[1] == "fmt":
            return CommandResult(1, "fmt failure detail", "")
        return CommandResult(1, "[policy_check/error] src/app.py:1:1: still broken\n", "")

    is_err_thr, res_thr = dispatch_tool_call(
        "shac_converge",
        {
            "repo_dir": str(tmp_path),
            "paths": ["src/app.py"],
            "diff_base": "origin/main",
            "max_passes": 2,
            "commit_partial": True,
        },
        thrash_runner,
        shac_bin="shac",
    )
    assert is_err_thr and res_thr["passes_run"] == 2
    assert res_thr["applied_to_working_tree"] is True
    assert app_file.read_text("utf-8") == "step = 2\n"
    assert not untouched_file.exists()
    assert "fmt failure detail" in res_thr["stderr"]

    # Case 5: Authority confinement & input validation rejections
    outside = tmp_path.parent / f"{tmp_path.name}_outside"
    outside.mkdir(exist_ok=True)
    (outside / "secret.py").write_text("SECRET = 1\n", encoding="utf-8")
    (tmp_path / "src" / "escape_sym.py").symlink_to(outside / "secret.py")
    (tmp_path / "src" / "policy_sym.py").symlink_to(tmp_path / "checks" / "policy.star")
    (tmp_path / "escape_dir").symlink_to(outside)
    (tmp_path / ".github").mkdir(exist_ok=True)
    (tmp_path / ".github" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (tmp_path / "src" / "gh_sym.yml").symlink_to(tmp_path / ".github" / "ci.yml")
    (tmp_path / "src" / "sub_dir").mkdir(exist_ok=True)

    for bad_args in (
        {"max_passes": 0},
        {"max_passes": 11},
        {"max_passes": True},
        {"max_passes": "two"},
        {"proposed_files": ["not-a-dict"]},
        {"proposed_files": {"src/app.py": 123}},
        {"replacements": "not-a-list"},
        {"replacements": ["not-a-dict"]},
        {"replacements": [{"replacement": "x"}]},
        {"replacements": [{"file": 123, "replacement": "x"}]},
        {"replacements": [{"file": "src/does_not_exist.py", "replacement": "x"}]},
        {"replacements": [{"file": "src/sub_dir", "replacement": "x"}]},
        {
            "replacements": [
                {"file": "src/app.py", "start_line": 99, "start_col": 1, "replacement": "x"}
            ]
        },
        {"proposed_files": {"": "x"}},
        {"proposed_files": {"-flag.py": "x"}},
        {"proposed_files": {"/etc/passwd": "x"}},
        {"proposed_files": {"../outside.py": "x"}},
        {"proposed_files": {"bad\x00.py": "x"}},
        {"proposed_files": {"\U00018d1f.py": "x"}},
        {"proposed_files": {"shac.star": "x"}},
        {"proposed_files": {"shac.textproto": "x"}},
        {"proposed_files": {"checks/policy.star": "x"}},
        {"proposed_files": {".git/config": "x"}},
        {"proposed_files": {".github/ci.yml": "x"}},
        {"proposed_files": {"src/escape_sym.py": "x"}},
        {"proposed_files": {"src/policy_sym.py": "x"}},
        {"proposed_files": {"src/gh_sym.yml": "x"}},
        {"proposed_files": {"escape_dir/new.py": "x"}},
        {"proposed_files": {"src/sub_dir": "x"}},
        {"fail_level": "bogus"},
        {"fix_level": "bogus"},
        {"only": 123},
        {"fix_level": 123},
    ):
        err_b, res_b = dispatch_tool_call(
            "shac_converge",
            {"repo_dir": str(tmp_path), **bad_args},
            lambda cmd, cwd: CommandResult(0, "", ""),
            shac_bin="shac",
        )
        assert err_b and res_b["ok"] is False and "error" in res_b, (bad_args, res_b)
