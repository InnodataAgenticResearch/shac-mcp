---
title: Security Model
---

`shac-mcp` enforces five defense-in-depth boundaries between coding agents, the filesystem, and child processes:

## 1. AST `ctx.os` & Network Guard (`author.py`)

- Pure Starlark checks (`ctx.scm`, `ctx.io`, `ctx.re`, `ctx.vars`, `ctx.emit`) are permitted by default.
- `ctx.os` (including `ctx.os.exec(...)`, `o = ctx.os` aliasing, and `getattr(...)`) is **forbidden by default**.
- `--allow-exec-rules` (`SHAC_MCP_ALLOW_EXEC_RULES=1`) permits offline `ctx.os.exec(...)` calls **only** when `allow_network` is omitted or literally `False`, positional arguments do not reach index 4 (`allow_network`), and neither `*args` nor `**kwargs` unpacking is used.
- **Why this matters under `genericSandbox`:** When `shac` falls back from `nsjail` to `genericSandbox` (e.g. macOS or Ubuntu 24.04 with `apparmor_restrict_unprivileged_userns=1`), OS-level network namespaces are not active. Blocking `ctx.os` by default and AST-rejecting `allow_network != False` prevents authored rules from exfiltrating data or running arbitrary commands even without `nsjail`.

## 2. Workspace Root Confinement (`--root` / `SHAC_MCP_ROOT`)

- All 5 MCP tools confine `repo_dir` (and `receipt_out` in `shac_binary_cutover`) to `--root` / `$SHAC_MCP_ROOT`, defaulting to the startup working directory (`Path.cwd().resolve()`).
- Direct traversal (`..`) and symlink escapes outside `--root` fail safely unless `--allow-any-repo-dir` (`SHAC_MCP_ALLOW_ANY_REPO_DIR=1`) is explicitly passed.

## 3. Surgical Byte & Directory Rollback

- `shac_author_rule` formats only `[shac, "fmt", target_file, test_file]` (never repo-wide `shac fmt`), snapshots original file bytes (`read_bytes`/`write_bytes`), and removes newly created empty parent directories on rollback without touching unrelated dirty files.

## 4. Subprocess Stdio Isolation & Hard Timeouts

- Every child process runs with `stdin=subprocess.DEVNULL` so it can never consume JSON-RPC frames from `sys.stdin`.
- `--command-timeout` / `SHAC_MCP_COMMAND_TIMEOUT` (default `120` seconds) terminates hung commands cleanly and returns exit code `124`.

## 5. Opt-In Cutover & Zero Runtime Dependencies

- `shac_binary_cutover` is disabled and hidden from `tools/list` unless `--enable-cutover` is set.
- Runtime `dependencies = []` (Python 3.12+ standard library only).
