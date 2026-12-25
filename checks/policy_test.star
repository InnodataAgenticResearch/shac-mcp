"""Unit tests for root dogfooding checks in `checks/policy.star` (`shac test`)."""

load(
    "//checks/policy.star",
    "automated_pr_blast_radius",
    "gate_integrity_invariants",
    "no_heap_limit_bandaids",
    "no_hermes_md",
    "no_secrets_in_workflow_if_conditionals",
    "no_secrets_or_env_files",
    "no_shell_true",
    "no_tracked_beads",
    "no_unexplained_pragma_or_disable",
    "no_unittest_mock_in_tests",
    "no_unpinned_github_actions",
    "semver_version_sync",
    "spdx_license_headers",
    "no_unpinned_workflow_flake_refs",
    "no_internal_tracker_refs",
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
        "src/a.py": "if False:  # pragma: no cover\nx = 1  # type: ignore[assignment]\ny = 2  # noqa: F401\n",
    })
    asserts.eq(len(bad.findings), 3)

    good = testing.run(no_unexplained_pragma_or_disable, files = {
        "src/a.py": (
            "if __name__ == '__main__':  # pragma: no cover - script entrypoint\n" +
            "x = 1  # type: ignore[assignment] - external stub gap\n" +
            "y = 2  # noqa: F401 - re-export\n"
        ),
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
        "pyproject.toml": 'version = "9.9.9"\n',
    })
    asserts.eq(missing_one.findings, ())

    good = testing.run(semver_version_sync, files = {
        "pyproject.toml": 'version = "0.2.2"\n',
        "src/shac_mcp/__init__.py": '__version__ = "0.2.2"\n',
        "nix/shac-mcp.nix": '  version = "0.2.2";\n',
    })
    asserts.eq(good.findings, ())

def test_automated_pr_blast_radius():
    blocked = testing.run(
        automated_pr_blast_radius,
        files = {
            ".github/workflows/ci.yml": "name: CI\n",
            "checks/policy.star": "# touched\n",
            "SECURITY.md": "# touched\n",
            "uv.lock": "version = 1\n",
        },
        vars = {"automated_pr": "true"},
    )
    asserts.eq(
        sorted([f.filepath for f in blocked.findings]),
        [".github/workflows/ci.yml", "SECURITY.md", "checks/policy.star"],
    )

    allowed_bot = testing.run(
        automated_pr_blast_radius,
        files = {
            "flake.lock": "{}\n",
            "nix/shac.nix": "{ }\n",
            "uv.lock": "version = 1\n",
            "src/shac_mcp/server.py": "# allowed adaptation\n",
        },
        vars = {"automated_pr": "true"},
    )
    asserts.eq(allowed_bot.findings, ())

    human_pr = testing.run(
        automated_pr_blast_radius,
        files = {
            ".github/workflows/ci.yml": "name: CI\n",
            "checks/policy.star": "# human edit\n",
        },
        vars = {"automated_pr": "false"},
    )
    asserts.eq(human_pr.findings, ())

def test_gate_integrity_invariants():
    bad = testing.run(gate_integrity_invariants, files = {
        "shac.textproto": "allow_network: true\n",
        "pyproject.toml": "[tool.mypy]\nstrict = false\n[tool.coverage.report]\nfail_under = 80\n",
        ".github/workflows/ci.yml": "uses: aquasecurity/trivy-action@abc\nwith:\n  exit-code: \"0\"\n",
    })
    asserts.eq(len(bad.findings), 4)

    good = testing.run(gate_integrity_invariants, files = {
        "shac.textproto": "allow_network: false\n",
        "pyproject.toml": "[tool.mypy]\nstrict = true\n[tool.coverage.report]\nfail_under = 100\n",
        ".github/workflows/ci.yml": "uses: aquasecurity/trivy-action@abc\nwith:\n  exit-code: \"1\"\n",
    })
    asserts.eq(good.findings, ())

def test_no_secrets_in_workflow_if_conditionals():
    bad = testing.run(no_secrets_in_workflow_if_conditionals, files = {
        ".github/workflows/renovate.yml": (
            "jobs:\n  j:\n    if: secrets.JOB_KEY != ''\n" +
            "    steps:\n      - if: vars.APP_ID != '' && secrets.APP_KEY != ''\n"
        ),
    })
    asserts.eq(len(bad.findings), 2)

    good = testing.run(no_secrets_in_workflow_if_conditionals, files = {
        ".github/workflows/renovate.yml": "steps:\n  - if: vars.APP_ID != ''\n",
    })
    asserts.eq(good.findings, ())

def test_no_secrets_or_env_files():
    bad = testing.run(no_secrets_or_env_files, files = {
        ".env": "SECRET=1\n",
        "auth.json": "{}\n",
        "keys/id_ed25519": "priv\n",
        "tls/server.pem": "cert\n",
        "tls/private.key": "key\n",
        "README.md": "ok\n",
    })
    asserts.eq(
        sorted([f.filepath for f in bad.findings]),
        [".env", "auth.json", "keys/id_ed25519", "tls/private.key", "tls/server.pem"],
    )

def test_no_tracked_beads():
    bad = testing.run(no_tracked_beads, files = {
        ".beads/issues.jsonl": "{}\n",
        ".beads.lock": "",
        "README.md": "ok\n",
    })
    asserts.eq(
        sorted([f.filepath for f in bad.findings]),
        [".beads.lock", ".beads/issues.jsonl"],
    )

def test_no_heap_limit_bandaids():
    flag = "--max-old-" + "space-size=8192"
    res = testing.run(no_heap_limit_bandaids, files = {
        "scripts/build.sh": "NODE_OPTIONS=" + flag + " npm run build\n",
        "README.md": "Never use " + flag + "\n",
        "examples/starter/checks/policy.star": flag + "\n",
        "docs/assets/demo.gif": flag + "\n",
    })
    asserts.eq([(f.filepath, f.line) for f in res.findings], [("scripts/build.sh", 1)])


def test_no_unpinned_workflow_flake_refs():
    """no_unpinned_workflow_flake_refs flags violations and passes clean fixtures."""
    bad = testing.run(
        no_unpinned_workflow_flake_refs,
        files = {
            '.github/workflows/ci.yml': 'steps:\n  - run: nix build github:InnodataAgenticResearch/shac-mcp#shac-mcp\n'
        },
    )
    asserts.eq(len(bad.findings) > 0, True)
    clean = testing.run(
        no_unpinned_workflow_flake_refs,
        files = {
            '.github/workflows/ci.yml': 'steps:\n  - run: nix build github:InnodataAgenticResearch/shac-mcp/16242a8bcc7017c55e1f2bdb73002a646172e805#shac-mcp\n'
        },
    )
    asserts.eq(clean.findings, ())


def test_no_internal_tracker_refs():
    """no_internal_tracker_refs flags violations and passes clean fixtures."""
    bad = testing.run(
        no_internal_tracker_refs,
        files = {
            'README.md': 'Resolved via INN-1346.\n'
        },
    )
    asserts.eq(len(bad.findings) > 0, True)
    clean = testing.run(
        no_internal_tracker_refs,
        files = {
            'README.md': 'Resolved via upstream issue #42.\n'
        },
    )
    asserts.eq(clean.findings, ())
