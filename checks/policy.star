"""Dogfooding policy checks enforced on `shac-mcp` itself (`shac check --all`)."""

def no_unpinned_github_actions(ctx):
    """Every `uses:` in `.github/workflows/*.yml` must pin a 40-char commit SHA."""
    for path in ctx.scm.affected_files():
        if not path.startswith(".github/workflows/") or not (path.endswith(".yml") or path.endswith(".yaml")):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            m = ctx.re.match(r"^\s*-?\s*uses:\s*([^\s#]+)", line)
            if not m:
                continue
            ref = m.groups[1]
            if ref.startswith("./"):
                continue
            if not ctx.re.match(r"^[^@]+@[0-9a-f]{40}$", ref):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "GitHub Action '%s' must be pinned to a full 40-character commit SHA." % ref,
                )

def no_unittest_mock_in_tests(ctx):
    """Tests must use deterministic fakes/dependency injection, never `unittest.mock`."""
    for path in ctx.scm.affected_files():
        if not path.startswith("tests/") or not path.endswith(".py"):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            if ctx.re.match(r"^\s*(from\s+unittest\s+import\s+mock|import\s+unittest\.mock|from\s+unittest\.mock\s+import)", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Do not use unittest.mock; inject deterministic fakes instead.",
                )

def no_unexplained_pragma_or_disable(ctx):
    """Coverage/linter exclusions must include a `- <reason>` explanation on the same line."""
    for path in ctx.scm.affected_files():
        if not (path.startswith("src/") or path.startswith("tests/")) or not path.endswith(".py"):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            if "# pragma: no cover" in line and not ctx.re.match(r".*#\s*pragma:\s*no\s*cover\s*-\s*\S+", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "`# pragma: no cover` requires `- <reason>` on the same line.",
                )

def no_shell_true(ctx):
    """Forbid `shell=True` in subprocess execution under `src/`."""
    for path in ctx.scm.affected_files():
        if not path.startswith("src/") or not path.endswith(".py"):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            if ctx.re.match(r".*\bshell\s*=\s*True\b.*", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Never invoke subprocess with shell=True; pass explicit argument lists.",
                )

def spdx_license_headers(ctx):
    """Every Python file in `src/` and `tests/` must carry an Apache-2.0 SPDX header."""
    for path in ctx.scm.affected_files():
        if not (path.startswith("src/") or path.startswith("tests/")) or not path.endswith(".py"):
            continue
        head = "\n".join(str(ctx.io.read_file(path)).splitlines()[:5])
        if "SPDX-License-Identifier: Apache-2.0" not in head:
            ctx.emit.finding(
                level = "error",
                filepath = path,
                line = 1,
                message = "Missing `# SPDX-License-Identifier: Apache-2.0` header.",
            )

def register_policy_checks():
    shac.register_check(no_unpinned_github_actions)
    shac.register_check(no_unittest_mock_in_tests)
    shac.register_check(no_unexplained_pragma_or_disable)
    shac.register_check(no_shell_true)
    shac.register_check(spdx_license_headers)
