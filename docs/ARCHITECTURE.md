# Architecture

## Overview

`shac-mcp` speaks newline-delimited JSON-RPC 2.0 over stdio (`MCP_PROTOCOL_VERSION = "2024-11-05"`) using only the Python 3.12+ standard library (`dependencies = []`).

```text
  Coding Agent (Claude Code / Codex / Cursor / Hermes / OpenCode)
       │  JSON-RPC 2.0 over stdio
       ▼
  shac-mcp (src/shac_mcp/server.py)
   ├── shac_list_rules      -> lists checks in shac.star & checks/*.star
   ├── shac_check           -> shac check [--json-output] [--all] [--no-untracked] [--diff-base] [--fail-level] [--only/--skip] [--var] [paths] + shac test [--json-output] -> structured SARIF/JSON findings
   ├── shac_fix             -> converged shac fix [--json-output] (formatters + fixers) -> remaining SARIF findings + git diff --stat
   ├── shac_author_rule     -> add-only rule lock + dry-run proof + auto-undo repo gate
   └── shac_binary_cutover  -> (optional Nix extra, disabled by default)
       │
       ▼
  shac binary ($SHAC_BIN or PATH)
```

---

## 1. Add-Only Rule Lock (`src/shac_mcp/author.py`)

> *An agent may tighten repo checks. It may never weaken or delete the checks governing it.*

When an agent calls `shac_author_rule`:

1. **Path & Symlink Lock:** `rule_name` must match `^[a-z][a-z0-9_]{2,63}$`; `target_file` must be `shac.star` or `checks/<name>.star` (never `*_test.star` or `shac.textproto`), `test_file` must be `checks/<name>_test.star`, and symlinks cannot escape `repo_root`.
2. **AST Check (Add-Only):** Existing rule names across `shac.star` and `checks/*.star` are scanned. `starlark_body` is parsed with Python's `ast.parse()` so only top-level `def` functions are allowed (no `load(...)` or global reassignments), no function can overwrite an existing rule or `register_*`, `def <rule_name>(ctx):` has a valid signature, `ctx.emit.finding(...)` is actually called, and removed `shac <0.1.62` `.new_lines()` calls are rejected in favor of `.affected_lines()`.
3. **No Sandbox Weakening or Docstring Injection:** `allow_network: true` tokens are rejected, and triple quotes / trailing backslashes in `docstring` are neutralized.
4. **Dry-Run Proof (Temp Folder):** In an isolated temp directory, `shac_author_rule` generates a `testing.run(...)` suite and runs `shac test`:
   - `positive_fixtures` (bad example) **must** emit at least one error.
   - `negative_fixtures` (clean example) **must** emit zero findings.
5. **Live Repo Gate with Auto-Undo:** The rule and unit test are written into `checks/policy.star` and `checks/policy_test.star`, and `shac test` + `shac check --all` run against the real repo. If either fails, both files revert verbatim.

---

## 2. Optional Nix Extra: Binary Cutover Harness (`src/shac_mcp/cutover.py`)

This Nix + `systemd` deployment helper is **disabled by default** and omitted from `tools/list`. Opt in only if you deploy Nix profiles via `shac-mcp --enable-cutover` (or `SHAC_MCP_ENABLE_CUTOVER=1`), or invoke the standalone `shac-cutover-harness` CLI:

1. **Build & Check:** Runs `shac test` and `shac check --all`, then builds the candidate (`nix build <flake_ref> --no-link --print-out-paths`).
2. **Purity & Smoke Probe:** Verifies `$CANDIDATE/bin/<binary_name>` resides in `/nix/store` (no `/usr/local/bin` or `/.local/bin`) and passes `--help` (or custom `smoke_arg`).
3. **Profile Switch:** Records the active profile generation, runs `nix profile upgrade`, and optionally restarts the `systemd` unit.
4. **Watchdog & Auto-Rollback:** Checks `systemctl is-active` and optional `health_url`; any failure runs `nix profile rollback`.
5. **SHA-256 Receipt:** Writes a signed-hash `cutover_receipt.json` summarizing all stages.

---

## 3. Ubuntu 24.04 AppArmor Fallback (`nix/patches/`)

Upstream `shac` embeds a Linux `nsjail` binary. On Ubuntu 24.04+ and GitHub Actions runners where `kernel.apparmor_restrict_unprivileged_userns=1` is enabled by default, `nsjail` fails with `mount('/', '/', ...): Permission denied`.

`nix/patches/shac-apparmor-userns-fallback.patch` updates `internal/sandbox/sandbox.go` to detect `/proc/sys/kernel/apparmor_restrict_unprivileged_userns == 1` and fall back cleanly to `genericSandbox`, matching upstream's existing read-only `/proc` fallback.
