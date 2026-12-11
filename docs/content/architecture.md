---
title: Architecture
---

`shac-mcp` implements newline-delimited JSON-RPC 2.0 over stdio (`MCP_PROTOCOL_VERSION = "2024-11-05"`) using only the Python 3.12+ standard library (`dependencies = []`).

```text
  Coding Agent (Claude Code / Codex / Cursor / Hermes / OpenCode)
       |  JSON-RPC 2.0 over stdio
       v
  shac-mcp (src/shac_mcp/server.py)
   |-- shac_list_rules      -> lists checks in shac.star & checks/*.star
   |-- shac_check           -> shac check [--json-output] + shac test -> structured SARIF/JSON findings
   |-- shac_test            -> shac test [--json-output] [--only/--skip] [paths] -> Starlark TDD JSON results
   |-- shac_fix             -> converged shac fix [--json-output] -> remaining findings + git diff --stat
   |-- shac_converge        -> staged applyReplacements + multi-pass shac fix/fmt/check + affected_lines() -> atomic promotion
   |-- shac_author_rule     -> add-only AST lock + sandbox TDD + surgical byte/dir rollback
   |-- shac_sync_docs       -> marker-delimited AGENTS.md / design doc runtime capability sync & drift check
   `-- shac_binary_cutover  -> (opt-in Nix extra, disabled by default)
       |
       v
  shac binary ($SHAC_BIN or PATH, stdin=DEVNULL, 120s timeout)
```

## 1. Monotonic Authority Guard (`src/shac_mcp/author.py`)

When an agent invokes `shac_author_rule`:

1. **Path & Symlink Lock:** `rule_name` matches `^[a-z][a-z0-9_]{2,63}$`; `target_file` must be `shac.star` or `checks/<name>.star` (never `*_test.star` or `shac.textproto`); `test_file` must be `checks/<name>_test.star`; symlinks cannot escape `repo_root` or point at protected files.
2. **AST Validation:** `starlark_body` is parsed with Python's `ast.parse()`:
   - Top-level nodes must be function definitions only (`def`).
   - No function may shadow or redefine an existing rule or `register_*` entrypoint.
   - `ctx.emit.finding(...)` must be called inside `def <rule_name>(ctx):`.
   - `ctx.os` and `getattr(...)` are forbidden by default; `--allow-exec-rules` permits offline `ctx.os.exec(...)` only when `allow_network` is omitted or literally `False` without positional index 4, `*args`, or `**kwargs`.
3. **Ephemeral Sandbox TDD:** Candidate rules run via `testing.run(...)` in an isolated temporary directory (`positive_fixtures` must fail; `negative_fixtures` must pass).
4. **Live Repo Gate & Surgical Rollback:** Targeted `shac fmt <target_file> <test_file>`, `shac test`, and `shac check --all` run on the live repository; any failure restores exact original bytes and cleans up newly created empty parent directories.

## 2. Optional Nix Binary Cutover (`src/shac_mcp/cutover.py`)

Disabled by default unless `--enable-cutover` or `SHAC_MCP_ENABLE_CUTOVER=1` is passed:

1. **Build & Check:** Runs `shac test`, `shac check --all`, and `nix build <flake_ref> --no-link --print-out-paths`.
2. **Purity & Smoke Probe:** Confirms `$CANDIDATE/bin/<binary_name>` resides in `/nix/store` and passes `--help` (or `smoke_arg`).
3. **Profile Switch:** Upgrades the Nix profile and optionally restarts the target `systemd` unit.
4. **Watchdog & Auto-Rollback:** Probes `systemctl is-active` and optional `health_url`; rolls back on failure.
5. **SHA-256 Receipt:** Emits a deterministic `cutover_receipt.json` confined inside `--root`.

## 3. Ubuntu 24.04 AppArmor Fallback (`nix/patches/`)

Upstream `shac` embeds a Linux `nsjail` binary. On Ubuntu 24.04+ and GitHub Actions runners where `kernel.apparmor_restrict_unprivileged_userns=1` is enabled by default, `nix/patches/shac-apparmor-userns-fallback.patch` detects `/proc/sys/kernel/apparmor_restrict_unprivileged_userns == 1` and falls back cleanly to `genericSandbox`.
