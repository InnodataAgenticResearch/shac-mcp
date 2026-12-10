# Formatters and linters. Every tool is called by name and comes from the flake's
# pinned dev tools; none are downloaded at check time.

def _rel(ctx, path):
    """Path relative to the repo root (tools sometimes print absolute paths)."""
    root = ctx.scm.root + "/"
    if path.startswith(root):
        return path[len(root):]
    return path

def _format(ctx, glob, cmd):
    """Runs `cmd` on each affected file via stdin in parallel; a different stdout is a fix."""
    procs = []
    for path in ctx.scm.affected_files(glob = glob):
        original = str(ctx.io.read_file(path))
        argv = cmd(path)
        procs.append((path, original, argv[0], ctx.os.exec(argv, stdin = original, raise_on_failure = False)))
    for path, original, tool, proc in procs:
        res = proc.wait()
        if res.retcode != 0:
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "%s failed: %s" % (tool, (res.stderr.strip() or res.stdout.strip())[:500]),
            )
        elif res.stdout != original:
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Not formatted (%s). Run `shac fmt` to fix." % tool,
                replacements = [res.stdout],
            )

def _ruff_format_cmd(path):
    return ["ruff", "format", "--no-cache", "--quiet", "--stdin-filename", path, "-"]

def _shfmt_cmd(path):
    return ["shfmt", "--filename", path]

def _nixfmt_cmd(_path):
    return ["nixfmt", "-"]

def _prettier_cmd(path):
    return ["prettier", "--stdin-filepath", path]

def prettier(ctx):
    """JavaScript and CSS formatting (prettier), e.g. the docs site config."""
    _format(ctx, ["*.js", "*.mjs", "*.cjs", "*.css"], _prettier_cmd)

def ruff_format(ctx):
    """Python formatting (ruff format)."""
    _format(ctx, "*.py", _ruff_format_cmd)

def shfmt(ctx):
    """Shell formatting (shfmt)."""
    _format(ctx, ["*.sh"], _shfmt_cmd)

def nixfmt(ctx):
    """Nix formatting (nixfmt)."""
    _format(ctx, "*.nix", _nixfmt_cmd)

def ruff_check(ctx):
    """Python lint (ruff check, rules from pyproject.toml)."""
    files = list(ctx.scm.affected_files(glob = "*.py"))
    if not files:
        return
    res = ctx.os.exec(
        ["ruff", "check", "--no-cache", "--output-format=json"] + files,
        ok_retcodes = [0, 1],
    ).wait()
    for d in json.decode(res.stdout):
        ctx.emit.finding(
            level = "error",
            message = "%s %s" % (d["code"], d["message"]),
            filepath = _rel(ctx, d["filename"]),
            line = d["location"]["row"],
            col = d["location"]["column"],
        )

def mypy(ctx):
    """Python types (mypy, strict per pyproject.toml)."""
    affected = [
        f
        for f in ctx.scm.affected_files(glob = "*.py")
        if f.startswith("src/") or f.startswith("tests/")
    ]
    if not affected:
        return
    res = ctx.os.exec(
        ["mypy", "--cache-dir=/dev/null"],
        ok_retcodes = [0, 1],
    ).wait()
    for line in res.stdout.splitlines():
        m = ctx.re.match(r"^(.+?):(\d+): error: (.*)$", line)
        if m:
            ctx.emit.finding(
                level = "error",
                message = m.groups[3],
                filepath = m.groups[1],
                line = int(m.groups[2]),
            )

def shellcheck(ctx):
    """Shell lint (shellcheck; every level is an error)."""
    files = list(ctx.scm.affected_files(glob = "*.sh"))
    if not files:
        return
    res = ctx.os.exec(
        ["shellcheck", "-f", "json1", "-s", "bash"] + files,
        ok_retcodes = [0, 1],
    ).wait()
    for c in json.decode(res.stdout)["comments"]:
        ctx.emit.finding(
            level = "error",
            message = "SC%d (%s): %s" % (c["code"], c["level"], c["message"]),
            filepath = c["file"],
            line = c["line"],
            col = c["column"],
        )

def statix(ctx):
    """Nix anti-patterns (statix), in parallel per affected file."""
    procs = [
        (path, ctx.os.exec(["statix", "check", "-o", "errfmt", path], ok_retcodes = [0, 1]))
        for path in ctx.scm.affected_files(glob = "*.nix")
    ]
    for path, proc in procs:
        res = proc.wait()
        for line in res.stdout.splitlines():
            m = ctx.re.match(r"^(.+?)>(\d+):(\d+):(\w):(\d+):(.*)$", line)
            if m:
                ctx.emit.finding(
                    level = "error",
                    message = "statix W%s: %s" % (m.groups[5], m.groups[6]),
                    filepath = path,
                    line = int(m.groups[2]),
                    col = int(m.groups[3]),
                )

def deadnix(ctx):
    """Unused Nix code (deadnix)."""
    files = list(ctx.scm.affected_files(glob = "*.nix"))
    if not files:
        return
    res = ctx.os.exec(["deadnix", "--output-format", "json"] + files, ok_retcodes = [0, 1]).wait()
    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        report = json.decode(line)
        for r in report.get("results", []):
            if "line" in r:
                ctx.emit.finding(
                    level = "error",
                    message = r["message"],
                    filepath = report["file"],
                    line = r["line"],
                    col = r["column"],
                )
            else:
                ctx.emit.finding(level = "error", message = r["message"], filepath = report["file"])

def yamllint(ctx):
    """YAML lint (yamllint --strict, config in .yamllint.yaml)."""
    files = list(ctx.scm.affected_files(glob = ["*.yaml", "*.yml"]))
    if not files:
        return
    res = ctx.os.exec(["yamllint", "--strict", "-f", "parsable"] + files, ok_retcodes = [0, 1, 2]).wait()
    for line in res.stdout.splitlines():
        m = ctx.re.match(r"^(.+?):(\d+):(\d+): \[(\w+)\] (.*)$", line)
        if m:
            ctx.emit.finding(
                level = "error",
                message = m.groups[5],
                filepath = m.groups[1],
                line = int(m.groups[2]),
                col = int(m.groups[3]),
            )

def markdownlint(ctx):
    """Markdown lint (markdownlint-cli2, config in .markdownlint-cli2.yaml)."""
    files = [f for f in ctx.scm.affected_files(glob = "*.md") if f != "AGENTS.md"]
    if not files:
        return
    res = ctx.os.exec(["markdownlint-cli2", "--no-globs"] + files, ok_retcodes = [0, 1]).wait()
    for line in (res.stdout + "\n" + res.stderr).splitlines():
        m = ctx.re.match(r"^(.+?):(\d+)(?::(\d+))? (?:error|warning) (\S+) (.*)$", line)
        if m and m.groups[1] in files:
            ctx.emit.finding(
                level = "error",
                message = "%s %s" % (m.groups[4], m.groups[5]),
                filepath = m.groups[1],
                line = int(m.groups[2]),
            )

def register_tool_checks():
    for impl in [ruff_format, shfmt, nixfmt, prettier]:
        shac.register_check(shac.check(impl, formatter = True))
    for impl in [ruff_check, mypy, shellcheck, statix, deadnix, yamllint, markdownlint]:
        shac.register_check(impl)
