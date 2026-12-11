#!/usr/bin/python3
# Copyright 2026 Innodata Agentic Research
# SPDX-License-Identifier: Apache-2.0
"""Atheris ClusterFuzzLite target for shac-mcp parsers and authority guards."""

import io
import sys
from pathlib import Path

import atheris

with atheris.instrument_imports():
    from shac_mcp.author import CommandResult, validate_monotonic_authority
    from shac_mcp.cutover import validate_health_url
    from shac_mcp.server import (
        dispatch_tool_call,
        parse_sarif_findings,
        parse_shac_output,
        parse_test_json,
        serve_stdio,
    )


def _noop_runner(cmd: list[str], cwd: Path) -> CommandResult:
    return CommandResult(0, "", "")


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    text = fdp.ConsumeUnicodeNoSurrogates(256)
    parse_shac_output(text)
    parse_sarif_findings(text)
    parse_test_json(text)
    validate_health_url(text)
    validate_monotonic_authority(
        repo_root=Path("."),
        rule_name=fdp.ConsumeUnicodeNoSurrogates(32),
        starlark_body=text,
        target_file=fdp.ConsumeUnicodeNoSurrogates(32),
        test_file=fdp.ConsumeUnicodeNoSurrogates(32),
    )
    dispatch_tool_call(
        "shac_check",
        {
            "diff_base": fdp.ConsumeUnicodeNoSurrogates(24),
            "fail_level": fdp.ConsumeUnicodeNoSurrogates(16),
            "only": [fdp.ConsumeUnicodeNoSurrogates(24)],
            "paths": [fdp.ConsumeUnicodeNoSurrogates(32)],
            "vars": {fdp.ConsumeUnicodeNoSurrogates(16): fdp.ConsumeUnicodeNoSurrogates(24)},
            "run_tests": False,
        },
        _noop_runner,
    )
    dispatch_tool_call(
        "shac_test",
        {
            "only": [fdp.ConsumeUnicodeNoSurrogates(24)],
            "paths": [fdp.ConsumeUnicodeNoSurrogates(32)],
        },
        _noop_runner,
    )
    dispatch_tool_call(
        "shac_sync_docs",
        {
            "agents_file": fdp.ConsumeUnicodeNoSurrogates(32),
            "check_only": True,
        },
        _noop_runner,
    )
    serve_stdio(
        io.StringIO(text + "\n"),
        io.StringIO(),
        _noop_runner,
    )


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
