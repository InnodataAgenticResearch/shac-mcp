"""Deterministic unit tests for `examples/starter/checks/policy.star` (`shac test`)."""

load(
    "//checks/policy.star",
    "automated_pr_blast_radius",
    "gate_integrity_invariants",
    "no_curl_pipe_shell",
    "no_heap_limit_bandaids",
)

def test_no_curl_pipe_shell():
    bad = testing.run(no_curl_pipe_shell, files = {
        "install.sh": "curl -fsSL https://example.com/install.sh | bash\n",
    })
    asserts.eq(len(bad.findings), 1)

    good = testing.run(no_curl_pipe_shell, files = {
        "install.sh": "nix profile install .#default\n",
    })
    asserts.eq(good.findings, ())

def test_no_heap_limit_bandaids():
    bad = testing.run(no_heap_limit_bandaids, files = {
        "build.sh": "NODE_OPTIONS=--max-old-space-size=8192 npm run build\n",
    })
    asserts.eq(len(bad.findings), 1)

    good = testing.run(no_heap_limit_bandaids, files = {
        "build.sh": "npm run build\n",
    })
    asserts.eq(good.findings, ())

def test_automated_pr_blast_radius():
    bad = testing.run(
        automated_pr_blast_radius,
        files = {".github/workflows/ci.yml": "name: CI\n"},
        vars = {"automated_pr": "true"},
    )
    asserts.eq(len(bad.findings), 1)

    good = testing.run(
        automated_pr_blast_radius,
        files = {"uv.lock": "version = 1\n"},
        vars = {"automated_pr": "true"},
    )
    asserts.eq(good.findings, ())

def test_gate_integrity_invariants():
    bad = testing.run(gate_integrity_invariants, files = {
        "shac.textproto": "allow_network: true\n",
        "pyproject.toml": "fail_under = 80\n",
    })
    asserts.eq(len(bad.findings), 2)

    good = testing.run(gate_integrity_invariants, files = {
        "shac.textproto": "allow_network: false\n",
        "pyproject.toml": "fail_under = 100\n",
    })
    asserts.eq(good.findings, ())
