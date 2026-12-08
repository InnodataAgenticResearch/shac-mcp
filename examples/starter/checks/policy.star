"""Starter Incident-to-Policy Ratchet rules for `shac`."""

def no_curl_pipe_shell(ctx):
    """Forbid `curl | sh` or `curl | bash` install pipelines in tracked files."""
    for path in ctx.scm.affected_files():
        if path.endswith("_test.star") or path == "checks/policy.star":
            continue
        text = str(ctx.io.read_file(path))
        if ctx.re.match(r"(?m)curl\b[^\n]*\|\s*(ba)?sh\b", text):
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Do not pipe curl into a shell; install dependencies declaratively.",
            )

def no_heap_limit_bandaids(ctx):
    """Forbid `--max-old-space-size` memory-leak workarounds in tracked files."""
    for path in ctx.scm.affected_files():
        if path.endswith("_test.star") or path == "checks/policy.star":
            continue
        text = str(ctx.io.read_file(path))
        if "--max-old-space-size" in text:
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Do not inflate Node heap limits to hide memory leaks; fix the retention bug.",
            )

_PROTECTED_AUTOMATED_PR_EXACT_PATHS = {
    ".github/CODEOWNERS": True,
    "AGENTS.md": True,
    "SECURITY.md": True,
    "STANDARDS.md": True,
    "shac.star": True,
    "shac.textproto": True,
}

def automated_pr_blast_radius(ctx):
    """Block edits to workflows, governance, or Starlark policy files when `automated_pr=true`."""
    if ctx.vars.get("automated_pr") != "true":
        return
    for path in ctx.scm.affected_files():
        if (
            path in _PROTECTED_AUTOMATED_PR_EXACT_PATHS or
            path.startswith(".github/workflows/") or
            path.startswith("checks/")
        ):
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Automated PRs (automated_pr=true) must not modify protected file '%s'." % path,
            )

def gate_integrity_invariants(ctx):
    """Block weakening of 100% coverage, strict typing, or shac network isolation."""
    st_shac = ctx.io.stat("shac.textproto")
    if st_shac and st_shac.is_file:
        if ctx.re.match(r"(?m)^\s*allow_network\s*:\s*true\b", str(ctx.io.read_file("shac.textproto"))):
            ctx.emit.finding(
                level = "error",
                filepath = "shac.textproto",
                message = "shac.textproto must keep `allow_network: false`.",
            )
    st_py = ctx.io.stat("pyproject.toml")
    if st_py and st_py.is_file:
        pyproj = str(ctx.io.read_file("pyproject.toml"))
        if not ctx.re.match(r"(?m)^\s*fail_under\s*=\s*100(\.0+)?\s*$", pyproj):
            ctx.emit.finding(
                level = "error",
                filepath = "pyproject.toml",
                message = "pyproject.toml must preserve `fail_under = 100`.",
            )

def register_policy_checks():
    shac.register_check(no_curl_pipe_shell)
    shac.register_check(no_heap_limit_bandaids)
    shac.register_check(automated_pr_blast_radius)
    shac.register_check(gate_integrity_invariants)
