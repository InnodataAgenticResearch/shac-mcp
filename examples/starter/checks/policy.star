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

def register_policy_checks():
    shac.register_check(no_curl_pipe_shell)
    shac.register_check(no_heap_limit_bandaids)
