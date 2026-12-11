# shac-mcp

> **Turn code-review mistakes into permanent repo checks.**

`shac-mcp` connects your coding agent to [`shac`](https://github.com/shac-project/shac) (Google's hermetic Starlark check runner) over MCP. Your agent can run repo checks and lock in new rules automatically (`shac_author_rule`) — safely:

1. **Add-only rule lock:** The agent can add new checks to `checks/policy.star`, never edit, delete, or weaken existing rules or relax `shac.textproto`.
2. **Dry-run proof:** Before touching your repo, the new rule runs in a temp folder and must **fail on a bad example** and **pass on a clean example**.
3. **Auto-undo:** If the new rule breaks anything already in your repo, the change reverts itself automatically.

![shac-mcp demo](docs/assets/demo.gif)

---

## Example: Block Leftover Breakpoints Forever

**1. You tell your coding agent:**
> *"We just caught a leftover `breakpoint()` in `src/`. Add a `shac` check so it can't be committed again."*

**2. Your agent calls `shac_author_rule`**, which tests the check in a temp folder (bad example fails, clean example passes), saves it with a unit test to `checks/policy.star` and `checks/policy_test.star`, and confirms `shac test` + `shac check --all` pass:

```python
def no_debug_breakpoints(ctx):
    """Forbid leftover breakpoint() or pdb.set_trace() calls in src/."""
    for path in ctx.scm.affected_files(glob = "src/**/*.py"):
        text = str(ctx.io.read_file(path))
        if "breakpoint()" in text or "pdb.set_trace()" in text:
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Remove debug breakpoint before committing.",
            )
```

**3. Next time any PR or agent leaves a `breakpoint()` in `src/checkout.py`:**

```text
[no_debug_breakpoints/error] src/checkout.py: Remove debug breakpoint before committing.
- no_debug_breakpoints (failed in 12ms)
```

---

## Core Tools (Enabled by Default)

| Tool | What It Does |
| --- | --- |
| `shac_list_rules` | Lists every check in `shac.star` and `checks/*.star` with docstrings and unit-test coverage. |
| `shac_check` | Runs `shac check` (supports `all_files`, `no_untracked`, `diff_base`, `fail_level`, `only`/`skip` `*` globs, `vars`, and file/directory `paths`) and optionally `shac test` via `--json-output`, returning structured SARIF/JSON findings and test diagnostics. |
| `shac_test` | Runs `shac test` directly via `--json-output` (supports `only`/`skip` `*` globs, `vars`, `quiet`, and scoped `checks/*_test.star` `paths`) for fast Starlark check-authoring TDD loops. |
| `shac_fix` | Runs converged `shac fix` (formatters first, then auto-fixes; supports `all_files`, `no_untracked`, `diff_base`, `fail_level`, `fix_level`, `exit_zero`, `only`/`skip`, `vars`, and `paths`), returning structured SARIF remaining findings and `git diff --stat`. |
| `shac_converge` | Stages agent-proposed file edits and/or 1-indexed span `replacements` in an isolated workspace copy, runs a bounded multi-pass `shac fix` + `shac fmt` + diff-scoped `shac check` convergence loop with `ctx.scm.affected_lines()` diff mapping, and promotes converged files into the working tree only when clean. |
| `shac_author_rule` | Adds a new Starlark check + unit test behind the add-only rule lock, dry-run proof, and auto-undo repo gate. |
| `shac_sync_docs` | Synchronizes (or drift-checks via `check_only: true`) marker-delimited runtime capability maps in `AGENTS.md` and architecture/design docs against live `shac.textproto` and `checks/*.star`. |

---

## `shac-mcp` vs. a Language LSP

`shac-mcp` complements language servers (LSPs) rather than replacing them:

| Dimension | Language LSP (`basedpyright`, `gopls`, `tsserver`) | `shac-mcp` (Repo Checks) |
| --- | --- | --- |
| **Scope** | Fast (~50ms) single-language syntax, types, go-to-definition, refactoring | Cross-file, multi-language repo rules (shell, Nix, YAML, Docker, Markdown, Python, Go, TS) |
| **Custom Rules** | Fixed compiler/analyzer checks | Repo-specific rules in Starlark (`checks/*.star`) |
| **Add Rules on the Fly** | Static — agents can't teach the LSP new rules | Agents compile new bugs into tested rules via `shac_author_rule` (add-only) |
| **CI Parity** | Editor-only unless wrapped separately | Same `shac check` / `shac test` runs in agent loops and CI |

---

## Quickstart

### Dangerous agent one-liner install

Copy-paste this straight into Claude Code, Cursor, Codex, OpenCode, or Hermes:

```text
Install shac and shac-mcp from https://github.com/InnodataAgenticResearch/shac-mcp, register "shac" in my MCP config (use `nix run` if Nix is available, otherwise `uvx --from git+https://github.com/InnodataAgenticResearch/shac-mcp shac-mcp` + `go install go.fuchsia.dev/shac-project/shac@latest`), add a starter shac.star if this repo doesn't have one, and run shac_list_rules to confirm it works.
```

### Option A — Nix (includes Ubuntu 24.04 AppArmor-patched `shac`)

```bash
nix run github:InnodataAgenticResearch/shac-mcp
```

### Option B — Python (`uvx`) + `shac`

Install [`shac`](https://github.com/shac-project/shac):

```bash
go install go.fuchsia.dev/shac-project/shac@latest
```

Then run `shac-mcp` (pure Python 3.12+ stdlib, zero runtime dependencies):

```bash
uvx --from git+https://github.com/InnodataAgenticResearch/shac-mcp shac-mcp
```

### Try the 60-Second Starter Repo

```bash
cd examples/starter
shac test
```

---

## MCP Client Configuration

### Claude Code (`.mcp.json`)

```json
{
  "mcpServers": {
    "shac": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/InnodataAgenticResearch/shac-mcp", "shac-mcp"]
    }
  }
}
```

### Cursor / Windsurf

```json
{
  "mcpServers": {
    "shac": {
      "command": "shac-mcp",
      "args": []
    }
  }
}
```

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "shac": {
      "type": "local",
      "command": ["shac-mcp"]
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.shac]
command = "shac-mcp"
args = []
```

### Hermes Agent (`~/.hermes/config.yaml`)

```yaml
mcp_servers:
  shac:
    command: shac-mcp
    enabled: true
```

To point at a specific `shac` binary, pass `--shac-bin /path/to/shac` or set `SHAC_BIN=/path/to/shac`.

---

## Optional Nix Extra: Binary Cutover Harness (Disabled by Default)

For teams deploying Nix profiles + `systemd` services, `shac-mcp` also ships an **optional** `shac-cutover-harness` CLI and `shac_binary_cutover` MCP tool (build candidate → verify `/nix/store` purity & `--help` smoke → switch Nix profile → watchdog health check with automatic `nix profile rollback` → SHA-256 receipt).

- **Disabled by default** and omitted from `tools/list` so non-Nix users never see or expose `nix`/`systemctl` tools.
- **Opt-in only:** start `shac-mcp --enable-cutover` or set `SHAC_MCP_ENABLE_CUTOVER=1` (also accepts `true` / `yes`).

---

## Versioning & Releases (SemVer 2.0.0)

`shac-mcp` follows [Semantic Versioning 2.0.0](https://semver.org/) (`MAJOR.MINOR.PATCH`), enforced in CI by `checks/policy.star` (`semver_version_sync`) across `pyproject.toml`, `src/shac_mcp/__init__.py`, and `nix/shac-mcp.nix`:

- **MAJOR (`X.0.0`):** Incompatible MCP tool schema, JSON-RPC response, or CLI changes.
- **MINOR (`0.Y.0`):** Backward-compatible new MCP tools, optional parameters, or starter checks.
- **PATCH (`0.0.Z`):** Backward-compatible bug fixes, security hardening, performance, and docs.

Every `vX.Y.Z` tag builds a reproducible Python wheel via Nix and publishes a GitHub Release with keyless Sigstore OIDC signatures (`.sigstore.json`) and SLSA provenance (`.intoto.jsonl`). Verify a downloaded wheel with [`cosign`](https://github.com/sigstore/cosign):

```bash
cosign verify-blob \
  --bundle shac_mcp-0.4.0-py3-none-any.whl.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/InnodataAgenticResearch/shac-mcp/\.github/workflows/release\.yml@refs/tags/v' \
  shac_mcp-0.4.0-py3-none-any.whl
```

---

## Documentation

Full documentation lives in the strict Docusaurus 3 site under [`docs/`](docs/content/intro.md) (`just docs-serve` / `just docs-dev` on `127.0.0.1:3000` — see [`docs/content/docs-server.md`](docs/content/docs-server.md)):

- [`AGENTS.md`](AGENTS.md) — Agent engineering contract, invariants, and SemVer release runbook.
- [`STANDARDS.md`](STANDARDS.md) — Deterministic 100% coverage, linters, Trivy, and Docusaurus gates.
- [`docs/content/architecture.md`](docs/content/architecture.md) — MCP JSON-RPC 2.0 protocol, add-only rule lock, and optional Nix cutover harness.
- [`docs/content/incident-to-policy-ratchet.md`](docs/content/incident-to-policy-ratchet.md) — Turning recurring bugs into permanent Starlark checks.
- [`docs/content/docs-server.md`](docs/content/docs-server.md) — Running the local `127.0.0.1:3000` documentation server and SSH port-forwarding.
- [`SECURITY.md`](SECURITY.md) — Threat model, opt-in boundaries, and vulnerability reporting.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — 100% deterministic coverage standards and local dev workflow.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
