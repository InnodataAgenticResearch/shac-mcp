# Copyright 2026 Innodata Agentic Research
# SPDX-License-Identifier: Apache-2.0
"""Hermetic end-to-end starter-repo verification executed by `just check` and `nix flake check`."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from shac_mcp.author import author_shac_rule
from shac_mcp.cutover import default_command_runner
from shac_mcp.server import run_shac_converge


def run_e2e_starter(repo_root: Path | None = None) -> None:
    """Copy `examples/starter` into a temp git repo and verify author + converge end-to-end."""
    base = repo_root if repo_root is not None else Path(__file__).resolve().parents[1]
    starter_src = base / "examples" / "starter"
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "starter"
        shutil.copytree(starter_src, repo)
        default_command_runner(["git", "init", "-q"], repo)
        default_command_runner(["git", "config", "user.email", "ci@example.com"], repo)
        default_command_runner(["git", "config", "user.name", "CI"], repo)
        default_command_runner(["git", "commit", "--allow-empty", "-q", "-m", "root"], repo)
        default_command_runner(["git", "add", "-A"], repo)
        default_command_runner(["git", "commit", "-q", "-m", "init"], repo)

        t_res = default_command_runner(["shac", "test"], repo)
        if t_res.returncode != 0:
            raise RuntimeError(f"Starter shac test failed: {t_res}")

        res = author_shac_rule(
            repo_root=repo,
            rule_name="no_debug_pdb",
            docstring="Forbid breakpoint() or pdb.set_trace() in source files.",
            starlark_body=(
                "def no_debug_pdb(ctx):\n"
                "    for p in ctx.scm.affected_files():\n"
                '        if p.endswith("_test.star") or p == "checks/policy.star":\n'
                "            continue\n"
                '        if "pdb.set_trace()" in str(ctx.io.read_file(p)):\n'
                "            ctx.emit.finding(\n"
                '                level = "error", filepath = p, message = "remove pdb"\n'
                "            )\n"
            ),
            positive_fixtures={"app.py": "import pdb; pdb.set_trace()\n"},
            negative_fixtures={"app.py": 'print("ok")\n'},
            runner=default_command_runner,
        )
        if res.get("ok") is not True:
            raise RuntimeError(f"Starter author_shac_rule E2E failed: {res}")

        # Verify shac_converge keeps live working tree untouched when violation remains
        bad_conv = run_shac_converge(
            repo,
            default_command_runner,
            proposed_files={"app.py": "import pdb; pdb.set_trace()\n"},
        )
        if bad_conv.get("ok") is not False or (repo / "app.py").exists():
            raise RuntimeError(f"Expected unconverged proposal not to mutate tree: {bad_conv}")

        good_conv = run_shac_converge(
            repo,
            default_command_runner,
            proposed_files={"app.py": 'print("clean")\n'},
        )
        if good_conv.get("ok") is not True or not (repo / "app.py").is_file():
            raise RuntimeError(f"Starter run_shac_converge E2E failed: {good_conv}")


if __name__ == "__main__":
    run_e2e_starter()
