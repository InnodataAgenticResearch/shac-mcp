"""Unit tests for root dogfooding checks in `checks/policy.star` (`shac test`)."""

load(
    "//checks/policy.star",
    "no_hermes_md",
    "no_shell_true",
    "no_unexplained_pragma_or_disable",
    "no_unittest_mock_in_tests",
    "no_unpinned_github_actions",
    "semver_version_sync",
    "spdx_license_headers",
)

def test_no_unpinned_github_actions():
    bad = testing.run(no_unpinned_github_actions, files = {
        ".github/workflows/ci.yml": "steps:\n  - uses: actions/checkout@v4\n",
    })
    asserts.eq(len(bad.findings), 1)

    good = testing.run(no_unpinned_github_actions, files = {
        ".github/workflows/ci.yml": (
            "steps:\n" +
            "  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n" +
            "  - uses: ./local-action\n"
        ),
    })
    asserts.eq(good.findings, ())

def test_no_unittest_mock_in_tests():
    bad = testing.run(no_unittest_mock_in_tests, files = {
        "tests/test_x.py": "from unittest.mock import MagicMock\n",
    })
    asserts.eq(len(bad.findings), 1)

    good = testing.run(no_unittest_mock_in_tests, files = {
        "tests/test_x.py": "from pathlib import Path\n",
    })
    asserts.eq(good.findings, ())

def test_no_unexplained_pragma_or_disable():
    bad = testing.run(no_unexplained_pragma_or_disable, files = {
        "src/a.py": "if False:  # pragma: no cover\n    pass\n",
    })
    asserts.eq(len(bad.findings), 1)

    good = testing.run(no_unexplained_pragma_or_disable, files = {
        "src/a.py": "if __name__ == '__main__':  # pragma: no cover - script entrypoint\n    pass\n",
    })
    asserts.eq(good.findings, ())

def test_no_shell_true():
    bad = testing.run(no_shell_true, files = {
        "src/a.py": "subprocess.run(cmd, shell=True)\n",
    })
    asserts.eq(len(bad.findings), 1)

    good = testing.run(no_shell_true, files = {
        "src/a.py": "subprocess.run(cmd, check=False)\n",
    })
    asserts.eq(good.findings, ())

def test_spdx_license_headers():
    bad = testing.run(spdx_license_headers, files = {
        "src/a.py": "x = 1\n",
    })
    asserts.eq(len(bad.findings), 1)

    good = testing.run(spdx_license_headers, files = {
        "src/a.py": "# Copyright 2026 Innodata Agentic Research\n# SPDX-License-Identifier: Apache-2.0\nx = 1\n",
    })
    asserts.eq(good.findings, ())

def test_no_hermes_md():
    bad = testing.run(no_hermes_md, files = {
        "HERMES.md": "x\n",
    })
    asserts.eq(len(bad.findings), 1)

    good = testing.run(no_hermes_md, files = {
        "AGENTS.md": "ok\n",
    })
    asserts.eq(good.findings, ())

def test_semver_version_sync():
    bad_semver = testing.run(semver_version_sync, files = {
        "pyproject.toml": 'version = "v0.1"\n',
        "src/shac_mcp/__init__.py": '__version__ = "v0.1"\n',
        "nix/shac-mcp.nix": '  version = "v0.1";\n',
    })
    asserts.eq(len(bad_semver.findings), 1)

    bad_drift = testing.run(semver_version_sync, files = {
        "pyproject.toml": 'version = "0.2.0"\n',
        "src/shac_mcp/__init__.py": '__version__ = "0.1.0"\n',
        "nix/shac-mcp.nix": '  version = "0.1.0";\n',
    })
    asserts.eq(len(bad_drift.findings), 2)

    missing_one = testing.run(semver_version_sync, files = {
        "pyproject.toml": 'version = "0.2.1"\n',
    })
    asserts.eq(missing_one.findings, ())

    good = testing.run(semver_version_sync, files = {
        "pyproject.toml": 'version = "0.2.1"\n',
        "src/shac_mcp/__init__.py": '__version__ = "0.2.1"\n',
        "nix/shac-mcp.nix": '  version = "0.2.1";\n',
    })
    asserts.eq(good.findings, ())
