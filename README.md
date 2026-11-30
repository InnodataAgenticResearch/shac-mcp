# shac-mcp

> **Agents forget instructions in `AGENTS.md`. They can't forget a failing check.**

`shac-mcp` is a zero-dependency Python 3.12+ [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server for [`shac`](https://github.com/shac-project/shac) (Google's hermetic Starlark check runner).

It lets your coding agent run repo-wide checks and **turn any bug or bad pattern into a permanent lint rule** (`shac_author_rule`) — safely:

1. **Add-only rule lock:** The agent can add new checks to `checks/policy.star`, never edit, delete, or weaken existing rules or relax `shac.textproto`.
2. **Dry-run proof:** Before touching your repo, the new rule runs in a throwaway temp folder and must **fail on a bad example** and **pass on a clean example**.
3. **Auto-undo:** If the new rule breaks anything already in your repo, the change reverts itself automatically.

![shac-mcp demo](docs/assets/demo.gif)

---

## 10-Second Example

An agent spots a script hiding a memory leak behind `--max-old-space-size` and locks it out permanently:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "shac_author_rule",
    "arguments": {
      "repo_dir": ".",
      "rule_name": "no_heap_limit_bandaids",
      "docstring": "Forbid --max-old-space-size workarounds.",
      "starlark_body": "def no_heap_limit_bandaids(ctx):\n    for p in ctx.scm.affected_files():\n        if '--max-old-space-size' in str(ctx.io.read_file(p)):\n            ctx.emit.finding(level='error', filepath=p, message='Fix the memory leak instead of raising heap limits.')\n",
      "positive_fixtures": {"build.sh": "NODE_OPTIONS=--max-old-space-size=8192 npm run build\n"},
      "negative_fixtures": {"build.sh": "npm run build\n"}
    }
  }
}
```

`shac-mcp` verifies the rule in a temp folder, appends the check + unit test to `checks/policy.star` and `checks/policy_test.star`, and confirms `shac test` + `shac check --all` pass. Every future agent session and CI run blocks that pattern automatically.

---

## Core Tools (Enabled by Default)

| Tool | What It Does |
| --- | --- |
| `shac_list_rules` | Lists every check in `shac.star` and `checks/*.star` with docstrings and unit-test coverage. |
| `shac_check` | Runs `shac check` (defaults to changed files only for fast edit-loop feedback; pass `all_files: true` for `--all`) and optionally `shac test`, returning structured JSON findings. |
| `shac_fix` | Runs `shac fmt` and `shac fix`, returning exit codes and `git diff --stat`. |
| `shac_author_rule` | Adds a new Starlark check + unit test behind the add-only rule lock, dry-run proof, and auto-undo repo gate. |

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
  --bundle shac_mcp-0.1.1-py3-none-any.whl.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/InnodataAgenticResearch/shac-mcp/\.github/workflows/release\.yml@refs/tags/v' \
  shac_mcp-0.1.1-py3-none-any.whl
```

---

## Documentation

- [`AGENTS.md`](AGENTS.md) — Agent engineering contract, invariants, and SemVer release runbook.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — MCP JSON-RPC 2.0 protocol, add-only rule lock, and optional Nix cutover harness.
- [`docs/INCIDENT_TO_POLICY_RATCHET.md`](docs/INCIDENT_TO_POLICY_RATCHET.md) — Turning recurring bugs into permanent Starlark checks.
- [`SECURITY.md`](SECURITY.md) — Threat model, opt-in boundaries, and vulnerability reporting.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — 100% deterministic coverage standards and local dev workflow.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
