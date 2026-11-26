"""Deterministic unit tests for `examples/starter/checks/policy.star` (`shac test`)."""

load("//checks/policy.star", "no_curl_pipe_shell", "no_heap_limit_bandaids")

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
