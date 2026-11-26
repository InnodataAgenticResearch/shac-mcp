# Architecture

## Overview

`shac-mcp` speaks newline-delimited JSON-RPC 2.0 over stdio (`MCP_PROTOCOL_VERSION = "2024-11-05"`) using only the Python 3.12+ standard library (`dependencies = []`).

```text
  Coding Agent (Claude Code / Codex / Cursor / Hermes / OpenCode)
       │  JSON-RPC 2.0 over stdio
       ▼
  shac-mcp (src/shac_mcp/server.py)
   ├── shac_list_rules      -> AST/regex inventory of shac.star & checks/*.star
   ├── shac_check           -> shac check [--all] + shac test -> structured JSON findings
   ├── shac_fix             -> shac fmt + shac fix -> git diff --stat
   ├── shac_author_rule     -> Monotonic Authority Guard + sandbox TDD + live-repo gate
   └── shac_binary_cutover  -> (opt-in) 5-stage transactional Nix binary cutover harness
       │
       ▼
  shac binary ($SHAC_BIN or PATH)
```

---

## 1. Monotonic Authority Guard (`src/shac_mcp/author.py`)

> *The agent may change its working environment. It may never change the authority governing that environment.*

When an agent calls `shac_author_rule`:

1. **Strict Path & Symlink Confinement:** `rule_name` must match `^[a-z][a-z0-9_]{2,63}$`; `target_file` must match `shac.star` or `checks/<name>.star` (never `*_test.star` or `shac.textproto`), `test_file` must match `checks/<name>_test.star`, and both resolved paths must stay confined to those allowed paths inside `repo_root`.
2. **AST-Verified No-Weakening Guard:** Existing rule definitions and `shac.register_check(...)` registrations across `shac.star` and `checks/*.star` are scanned. `starlark_body` is parsed via `ast.parse()` to ensure only top-level function definitions exist (no `load(...)` or global reassignments), no defined function collides with an existing rule or reserved `register_*` name, `def <rule_name>(ctx):` has a valid signature, and `ctx.emit.finding(...)` is genuinely called.
3. **No Sandbox Relaxation or Docstring Injection:** `allow_network: true` tokens (any whitespace/casing) are rejected, and triple-quote sequences / trailing backslashes in `docstring` are neutralized before insertion.
4. **Ephemeral Sandbox TDD Proof:** In an isolated temporary directory, `shac_author_rule` synthesizes a `testing.run(...)` suite and executes `shac test`:
   - Every `positive_fixtures` payload **must** emit at least one error finding.
   - Every `negative_fixtures` payload **must** emit zero findings.
5. **Live-Repo Gate with Automatic Rollback:** The rule and its unit test are injected into `checks/policy.star` and `checks/policy_test.star`, and `shac test` + `shac check --all` are executed against the real repository. If either fails, the files are restored verbatim.

---

## 2. 5-Stage Transactional Nix Binary Cutover (`src/shac_mcp/cutover.py`)

Available via the standalone `shac-cutover-harness` CLI or opt-in MCP tool (`shac-mcp --enable-cutover`):

1. **Stage 1 — Candidate Build & Static Gate:** Runs `shac test` and `shac check --all`, then builds the candidate out-of-band (`nix build <flake_ref> --no-link --print-out-paths`).
2. **Stage 2 — Shadow Binary Contract Probe:** Verifies `$CANDIDATE/bin/<binary_name>` exists, links purely against `/nix/store` (rejecting `/usr/local/bin` and `/.local/bin`), and passes CLI smoke execution (`--help` or custom `smoke_arg`).
3. **Stage 3 — Atomic Profile Cutover:** Records the current Nix profile generation, executes `nix profile upgrade`, and optionally restarts the target `systemd` unit.
4. **Stage 4 — Post-Cutover Watchdog & Auto-Rollback:** Polls `systemctl is-active` and optional `health_url`. Any failure triggers `nix profile rollback` and restores the previous generation.
5. **Stage 5 — Cryptographic Cutover Receipt:** Computes a canonical SHA-256 digest over the cutover payload and writes `cutover_receipt.json`.

---

## 3. Ubuntu 24.04 AppArmor User-Namespace Fallback (`nix/patches/`)

Upstream `shac` embeds a prebuilt Linux `nsjail` binary. On Ubuntu 24.04+ and GitHub Actions runners where `kernel.apparmor_restrict_unprivileged_userns=1` is enabled by default, `nsjail` fails with `mount('/', '/', ...): Permission denied`.

`nix/patches/shac-apparmor-userns-fallback.patch` extends `internal/sandbox/sandbox.go` to detect `/proc/sys/kernel/apparmor_restrict_unprivileged_userns == 1` and fall back cleanly to `genericSandbox`, matching upstream's existing read-only `/proc` fallback.
