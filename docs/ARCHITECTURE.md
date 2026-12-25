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
   ├── shac_test            -> shac test [--json-output] [--only/--skip] [--var] [paths] -> Starlark TDD JSON results
   ├── shac_fix             -> converged shac fix [--json-output] (formatters + fixers) -> remaining SARIF findings + git diff --stat
   ├── shac_converge        -> staged applyReplacements + multi-pass shac fix/fmt/check + affected_lines() -> atomic working-tree promotion
   ├── shac_author_rule     -> add-only rule lock + dry-run proof + auto-undo repo gate
   ├── shac_sync_docs       -> marker-delimited AGENTS.md / design doc runtime capability sync & drift check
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

<!-- BEGIN SHAC_RUNTIME_MAP -->

## Runtime Capability Map

- **Minimum `shac` version (`shac.textproto`):** `0.1.77` (`allow_network: false`)
- **Declared runtime `vars`:** `automated_pr`
- **Passthrough environment:** `NIX_STORE`
- **Registered Starlark checks:** 28 total (24 unit-tested in `checks/*_test.star`)

| Check | Source | Tested | Summary |
| --- | --- | --- | --- |
| `no_unpinned_github_actions` | `checks/policy.star` | yes | Every `uses:` in `.github/workflows/*.yml` must pin a 40-char commit SHA. |
| `no_unittest_mock_in_tests` | `checks/policy.star` | yes | Tests must use deterministic fakes/dependency injection, never `unittest.mock`. |
| `no_unexplained_pragma_or_disable` | `checks/policy.star` | yes | Coverage/linter/type exclusions must include a `- <reason>` explanation on the same line. |
| `no_shell_true` | `checks/policy.star` | yes | Forbid `shell=True` in subprocess execution under `src/`. |
| `spdx_license_headers` | `checks/policy.star` | yes | Every Python file in `src/` and `tests/` must carry an Apache-2.0 SPDX header. |
| `no_hermes_md` | `checks/policy.star` | yes | Forbid `HERMES.md` / `.hermes.md` so `AGENTS.md` remains the single agent guide. |
| `semver_version_sync` | `checks/policy.star` | yes | Enforce valid SemVer 2.0.0 and exact parity across pyproject.toml, \_\_init\_\_.py, and nix/shac-mcp.nix. |
| `automated_pr_blast_radius` | `checks/policy.star` | yes | Block edits to workflows, governance, or Starlark policy files when `automated_pr=true`. |
| `gate_integrity_invariants` | `checks/policy.star` | yes | Block weakening of 100% coverage, strict typing, Trivy hard-fail, or shac network isolation. |
| `no_secrets_or_env_files` | `checks/policy.star` | yes | Ensure no live secrets, private keys, or .env files are tracked in git. |
| `no_tracked_beads` | `checks/policy.star` | yes | Local beads issue databases (.beads/) must never be committed. |
| `no_heap_limit_bandaids` | `checks/policy.star` | yes | Forbid `--max-old-space-size` memory-leak workarounds in code or configs. |
| `no_secrets_in_workflow_if_conditionals` | `checks/policy.star` | yes | Forbid `secrets.*` inside GitHub Actions `if:` expressions (rejected at workflow parse time). |
| `no_unpinned_workflow_flake_refs` | `checks/policy.star` | yes | Every `github:<owner>/<repo>` Nix flake reference in `.github/workflows/*.yml` must pin a 40-char SHA. |
| `no_internal_tracker_refs` | `checks/policy.star` | yes | Forbid internal Linear or Beads tracker IDs in public repo files. |
| `_rel` | `checks/tools.star` | no | Path relative to the repo root (tools sometimes print absolute paths). |
| `_format` | `checks/tools.star` | yes | Runs `cmd` on each affected file via stdin in parallel; a different stdout is a fix. |
| `prettier` | `checks/tools.star` | yes | JavaScript and CSS formatting (prettier), e.g. the docs site config. |
| `ruff_format` | `checks/tools.star` | no | Python formatting (ruff format). |
| `shfmt` | `checks/tools.star` | no | Shell formatting (shfmt). |
| `nixfmt` | `checks/tools.star` | no | Nix formatting (nixfmt). |
| `ruff_check` | `checks/tools.star` | yes | Python lint (ruff check, rules from pyproject.toml). |
| `mypy` | `checks/tools.star` | yes | Python types (mypy, strict per pyproject.toml). |
| `shellcheck` | `checks/tools.star` | yes | Shell lint (shellcheck; every level is an error). |
| `statix` | `checks/tools.star` | yes | Nix anti-patterns (statix), in parallel per affected file. |
| `deadnix` | `checks/tools.star` | yes | Unused Nix code (deadnix). |
| `yamllint` | `checks/tools.star` | yes | YAML lint (yamllint --strict, config in .yamllint.yaml). |
| `markdownlint` | `checks/tools.star` | yes | Markdown lint (markdownlint-cli2, config in .markdownlint-cli2.yaml). |

<!-- END SHAC_RUNTIME_MAP -->
