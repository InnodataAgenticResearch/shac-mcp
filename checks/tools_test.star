# Tests for checks/tools.star: each wrapper's parsing of mocked tool output.

load(
    "//checks/tools.star",
    "deadnix",
    "markdownlint",
    "mypy",
    "nixfmt",
    "prettier",
    "ruff_check",
    "ruff_format",
    "shellcheck",
    "shfmt",
    "statix",
    "yamllint",
)

def _summary(res):
    return [(f.filepath, f.line, f.message) for f in res.findings]

def test_formatter_fix_is_applied():
    res = testing.run(nixfmt, files = {"a.nix": "{x=1;}\n"}, exec_mocks = [
        testing.exec_mock(cmd = ["nixfmt", "-"], stdout = "{ x = 1; }\n"),
    ])
    asserts.eq(res.files["a.nix"], "{ x = 1; }\n")

def test_formatter_clean_file_has_no_findings():
    res = testing.run(ruff_format, files = {"a.py": "x = 1\n"}, exec_mocks = [
        testing.exec_mock(cmd = ["ruff", "format", testing.any_args], stdout = "x = 1\n"),
    ])
    asserts.eq(res.findings, ())

def test_formatter_failure_is_a_finding():
    res = testing.run(shfmt, files = {"a.sh": "if\n"}, exec_mocks = [
        testing.exec_mock(cmd = ["shfmt", "--filename", "a.sh"], retcode = 1, stderr = "a.sh:1:1: syntax error"),
    ])
    asserts.eq(_summary(res), [("a.sh", 0, "shfmt failed: a.sh:1:1: syntax error")])

def test_ruff_check():
    out = json.encode([{
        "code": "F401",
        "message": "`os` imported but unused",
        "filename": testing.root + "/src/a.py",
        "location": {"row": 1, "column": 8},
    }])
    res = testing.run(ruff_check, files = {"src/a.py": "import os\n"}, exec_mocks = [
        testing.exec_mock(cmd = ["ruff", "check", testing.any_args], retcode = 1, stdout = out),
    ])
    asserts.eq(_summary(res), [("src/a.py", 1, "F401 `os` imported but unused")])

def test_mypy():
    res = testing.run(mypy, files = {
        "src/m.py": "def f(x): return x\n",
    }, exec_mocks = [
        testing.exec_mock(
            cmd = ["mypy", "--cache-dir=/dev/null"],
            retcode = 1,
            stdout = "src/m.py:1: error: Function is missing a type annotation  [no-untyped-def]\nFound 1 error in 1 file\n",
        ),
    ])
    asserts.eq(_summary(res), [
        ("src/m.py", 1, "Function is missing a type annotation  [no-untyped-def]"),
    ])

def test_shellcheck():
    out = json.encode({"comments": [
        {"file": "a.sh", "line": 2, "column": 6, "level": "info", "code": 2086, "message": "Double quote"},
    ]})
    res = testing.run(shellcheck, files = {"a.sh": "x\necho $1\n"}, exec_mocks = [
        testing.exec_mock(cmd = ["shellcheck", "-f", "json1", "-s", "bash", "a.sh"], retcode = 1, stdout = out),
    ])
    asserts.eq(_summary(res), [("a.sh", 2, "SC2086 (info): Double quote")])

def test_statix():
    res = testing.run(statix, files = {"a.nix": "x: { x = x; }\n"}, exec_mocks = [
        testing.exec_mock(
            cmd = ["statix", "check", "-o", "errfmt", "a.nix"],
            retcode = 1,
            stdout = "a.nix>1:6:W:3:This assignment is better written with `inherit`\n",
        ),
    ])
    asserts.eq(_summary(res), [("a.nix", 1, "statix W3: This assignment is better written with `inherit`")])

def test_deadnix():
    out = json.encode({"file": "a.nix", "results": [
        {"line": 1, "column": 9, "message": "Unused lambda pattern: b"},
        {"message": "unexpected end of file"},
    ]})
    res = testing.run(deadnix, files = {"a.nix": "{ a, b }: a\n"}, exec_mocks = [
        testing.exec_mock(cmd = ["deadnix", "--output-format", "json", "a.nix"], stdout = out + "\n\n"),
    ])
    asserts.eq(_summary(res), [
        ("a.nix", 1, "Unused lambda pattern: b"),
        ("a.nix", 0, "unexpected end of file"),
    ])

def test_yamllint():
    res = testing.run(yamllint, files = {"a.yaml": "k: 1\nk: 2\n"}, exec_mocks = [
        testing.exec_mock(
            cmd = ["yamllint", testing.any_args],
            retcode = 1,
            stdout = 'a.yaml:2:1: [error] duplication of key "k" in mapping (key-duplicates)\n',
        ),
    ])
    asserts.eq(_summary(res), [("a.yaml", 2, 'duplication of key "k" in mapping (key-duplicates)')])

def test_markdownlint():
    res = testing.run(markdownlint, files = {"a.md": "#Bad\n"}, exec_mocks = [
        testing.exec_mock(
            cmd = ["markdownlint-cli2", "--no-globs", "a.md"],
            retcode = 1,
            stderr = "a.md:1:1 error MD018/no-missing-space-atx No space after hash\n",
        ),
    ])
    asserts.eq(_summary(res), [("a.md", 1, "MD018/no-missing-space-atx No space after hash")])

def test_linters_skip_when_no_files_match():
    for check in [ruff_check, mypy, shellcheck, deadnix, yamllint, markdownlint]:
        asserts.eq(testing.run(check, files = {"notes.txt": "x\n"}).findings, ())

def test_prettier_formats_docs_config():
    res = testing.run(prettier, files = {"docs/a.mjs": "export default {a:1}\n"}, exec_mocks = [
        testing.exec_mock(
            cmd = ["prettier", "--stdin-filepath", "docs/a.mjs"],
            stdout = "export default { a: 1 };\n",
        ),
    ])
    asserts.eq(res.files["docs/a.mjs"], "export default { a: 1 };\n")
