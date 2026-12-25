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
    """Coverage/linter/type exclusions must include a `- <reason>` explanation on the same line."""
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
            if "# type: ignore" in line and not ctx.re.match(r".*#\s*type:\s*ignore(\[[^\]]+\])?\s*-\s*\S+", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "`# type: ignore` requires `- <reason>` on the same line.",
                )
            if "# noqa" in line and not ctx.re.match(r".*#\s*noqa(:[A-Za-z0-9,\s]+)?\s*-\s*\S+", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "`# noqa` requires `- <reason>` on the same line.",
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
    tracked = ctx.scm.all_files()
    required = ("pyproject.toml", "src/shac_mcp/__init__.py", "nix/shac-mcp.nix")
    for req in required:
        st = ctx.io.stat(req)
        if req not in tracked or not st or not st.is_file:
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
                message = "Automated PRs (automated_pr=true) must not modify protected workflow, governance, or policy file '%s'." % path,
            )

def gate_integrity_invariants(ctx):
    """Block weakening of 100% coverage, strict typing, Trivy hard-fail, or shac network isolation."""
    st_shac = ctx.io.stat("shac.textproto")
    if st_shac and st_shac.is_file:
        shac_cfg = str(ctx.io.read_file("shac.textproto"))
        if ctx.re.match(r"(?m)^\s*allow_network\s*:\s*true\b", shac_cfg):
            ctx.emit.finding(
                level = "error",
                filepath = "shac.textproto",
                message = "shac.textproto must keep `allow_network: false` to preserve hermetic sandbox isolation.",
            )
    st_py = ctx.io.stat("pyproject.toml")
    if st_py and st_py.is_file:
        pyproj = str(ctx.io.read_file("pyproject.toml"))
        if not ctx.re.match(r"(?m)^\s*fail_under\s*=\s*100(\.0+)?\s*$", pyproj):
            ctx.emit.finding(
                level = "error",
                filepath = "pyproject.toml",
                message = "pyproject.toml must preserve `fail_under = 100` coverage floor.",
            )
        if "[tool.mypy]" in pyproj and not ctx.re.match(r"(?m)^\s*strict\s*=\s*true\s*$", pyproj):
            ctx.emit.finding(
                level = "error",
                filepath = "pyproject.toml",
                message = "pyproject.toml must preserve `strict = true` under [tool.mypy].",
            )
    st_ci = ctx.io.stat(".github/workflows/ci.yml")
    if st_ci and st_ci.is_file:
        ci_yml = str(ctx.io.read_file(".github/workflows/ci.yml"))
        if "trivy-action" in ci_yml and 'exit-code: "1"' not in ci_yml and "exit-code: '1'" not in ci_yml:
            ctx.emit.finding(
                level = "error",
                filepath = ".github/workflows/ci.yml",
                message = "Trivy security gate in .github/workflows/ci.yml must preserve `exit-code: \"1\"`.",
            )

_FORBIDDEN_SECRET_FILES = {
    ".env": True,
    "id_ed25519": True,
    "id_rsa": True,
    "authorized_keys": True,
    "auth.json": True,
}

_BINARY_SKIP_SUFFIXES = (
    ".gif",
    ".png",
    ".jpg",
    ".jpeg",
    ".ico",
    ".webp",
    ".pdf",
    ".woff",
    ".woff2",
)

def no_secrets_or_env_files(ctx):
    """Ensure no live secrets, private keys, or .env files are tracked in git."""
    for path in ctx.scm.all_files(include_symlinks = True):
        base = path.rpartition("/")[2]
        if base in _FORBIDDEN_SECRET_FILES or path.endswith(".pem") or path.endswith(".key"):
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Forbidden secret or credential file '%s' must never be tracked in git." % path,
            )

def no_tracked_beads(ctx):
    """Local beads issue databases (.beads/) must never be committed."""
    for path in ctx.scm.all_files(include_symlinks = True):
        if path.startswith(".beads/") or path.startswith(".beads."):
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Local beads directory or file '%s' must not be committed." % path,
            )

def _is_binary_asset(path):
    for suffix in _BINARY_SKIP_SUFFIXES:
        if path.endswith(suffix):
            return True
    return False

def no_heap_limit_bandaids(ctx):
    """Forbid `--max-old-space-size` memory-leak workarounds in code or configs."""
    for path in ctx.scm.all_files(include_symlinks = True):
        if (
            path.endswith(".md") or
            path.startswith("checks/") or
            path.startswith("examples/") or
            _is_binary_asset(path)
        ):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            if ctx.re.match(r".*--max-old-space-size\b.*", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Do not inflate V8 heap limits with --max-old-space-size; fix the underlying memory leak.",
                )

def no_secrets_in_workflow_if_conditionals(ctx):
    """Forbid `secrets.*` inside GitHub Actions `if:` expressions (rejected at workflow parse time)."""
    for path in ctx.scm.affected_files():
        if not path.startswith(".github/workflows/") or not (path.endswith(".yml") or path.endswith(".yaml")):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            if ctx.re.match(r"^\s*-?\s*if:\s*.*\bsecrets\.[A-Za-z_]", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "GitHub Actions forbids `secrets.*` directly in `if:` conditionals; gate on `vars.*` or job `env:` instead.",
                )


def no_unpinned_workflow_flake_refs(ctx):
    """Every `github:<owner>/<repo>` Nix flake reference in `.github/workflows/*.yml` must pin a 40-char SHA."""
    for path in ctx.scm.affected_files():
        if not path.startswith(".github/workflows/") or not (path.endswith(".yml") or path.endswith(".yaml")):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            if ctx.re.match(r"^\s*#", line):
                continue
            m = ctx.re.match(r".*(github:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^\s\"'#]+)?(?:#[^\s\"']+)?).*", line)
            if not m:
                continue
            flake_ref = m.groups[1]
            if not ctx.re.match(r"^github:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[0-9a-f]{40}(?:#.+)?$", flake_ref):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Workflow Nix flake reference '%s' must pin a full 40-character commit SHA." % flake_ref,
                )


def no_internal_tracker_refs(ctx):
    """Forbid internal Linear or Beads tracker IDs in public repo files."""
    for path in ctx.scm.affected_files():
        if (
            path.startswith("checks/") or
            path.endswith(".gif") or
            path.endswith(".png") or
            path.endswith(".jpg") or
            path.endswith(".jpeg") or
            path.endswith(".ico") or
            path.endswith(".webp") or
            path.endswith(".pdf") or
            path.endswith(".woff") or
            path.endswith(".woff2")
        ):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            m = ctx.re.match(r".*\b(INN-[0-9]+|makor-(?:[a-z]*[0-9][a-z0-9]{1,4}|[a-z]{3,4}\.[0-9]+)(?:\.[0-9]+)*)\b.*", line)
            if m:
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Do not reference internal tracker ID '%s' in public repository files." % m.groups[1],
                )


def register_policy_checks():
    shac.register_check(no_unpinned_github_actions)
    shac.register_check(no_unittest_mock_in_tests)
    shac.register_check(no_unexplained_pragma_or_disable)
    shac.register_check(no_shell_true)
    shac.register_check(spdx_license_headers)
    shac.register_check(no_hermes_md)
    shac.register_check(no_secrets_or_env_files)
    shac.register_check(no_tracked_beads)
    shac.register_check(no_heap_limit_bandaids)
    shac.register_check(semver_version_sync)
    shac.register_check(automated_pr_blast_radius)
    shac.register_check(gate_integrity_invariants)
    shac.register_check(no_secrets_in_workflow_if_conditionals)
    shac.register_check(no_unpinned_workflow_flake_refs)
    shac.register_check(no_internal_tracker_refs)
