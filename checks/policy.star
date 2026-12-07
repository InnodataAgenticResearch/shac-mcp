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

def no_hermes_md(ctx):
    """Forbid `HERMES.md` / `.hermes.md` so `AGENTS.md` remains the single agent guide."""
    for path in ctx.scm.all_files():
        name = path.rpartition("/")[2]
        if name in ("HERMES.md", ".hermes.md"):
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Use AGENTS.md instead of %s so agent instructions never shadow." % name,
            )

def semver_version_sync(ctx):
    """Enforce valid SemVer 2.0.0 and exact parity across pyproject.toml, __init__.py, and nix/shac-mcp.nix."""
    required = ("pyproject.toml", "src/shac_mcp/__init__.py", "nix/shac-mcp.nix")
    for req in required:
        st = ctx.io.stat(req)
        if not st or not st.is_file:
            return
    pyproj = str(ctx.io.read_file("pyproject.toml"))
    init_py = str(ctx.io.read_file("src/shac_mcp/__init__.py"))
    nix_drv = str(ctx.io.read_file("nix/shac-mcp.nix"))

    m_py = ctx.re.match(r'(?m)^version\s*=\s*"([^"]+)"', pyproj)
    m_init = ctx.re.match(r'(?m)^__version__\s*=\s*"([^"]+)"', init_py)
    m_nix = ctx.re.match(r'(?m)^\s*version\s*=\s*"([^"]+)"\s*;', nix_drv)

    v_py = m_py.groups[1] if m_py else ""
    v_init = m_init.groups[1] if m_init else ""
    v_nix = m_nix.groups[1] if m_nix else ""

    semver_re = r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$"
    if not ctx.re.match(semver_re, v_py):
        ctx.emit.finding(
            level = "error",
            filepath = "pyproject.toml",
            message = "Invalid SemVer 2.0.0 version '%s' in pyproject.toml." % v_py,
        )
        return
    if v_init != v_py:
        ctx.emit.finding(
            level = "error",
            filepath = "src/shac_mcp/__init__.py",
            message = "__version__ '%s' does not match pyproject.toml version '%s'." % (v_init, v_py),
        )
    if v_nix != v_py:
        ctx.emit.finding(
            level = "error",
            filepath = "nix/shac-mcp.nix",
            message = "Nix derivation version '%s' does not match pyproject.toml version '%s'." % (v_nix, v_py),
        )

def register_policy_checks():
    shac.register_check(no_unpinned_github_actions)
    shac.register_check(no_unittest_mock_in_tests)
    shac.register_check(no_unexplained_pragma_or_disable)
    shac.register_check(no_shell_true)
    shac.register_check(spdx_license_headers)
    shac.register_check(no_hermes_md)
    shac.register_check(semver_version_sync)
