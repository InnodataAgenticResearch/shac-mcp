# shac-mcp

> **Prompts drift. Infrastructure is law.**

`shac-mcp` is a zero-dependency Python 3.12+ [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server for [`shac`](https://github.com/shac-project/shac) (Scalable Hermetic Analysis and Checks).

It turns `shac` from a CI-only linter into a **self-authoring Incident-to-Policy Ratchet** for coding agents: when an incident or bug pattern occurs once, an agent can compile a hermetic Starlark policy check + `testing.run(...)` unit test via `shac_author_rule`—structurally gated so agents can only tighten policy, never weaken it.

---

## Why `shac-mcp`?

- **Pure Python 3.12+ stdlib (`dependencies = []`):** Zero third-party runtime dependencies, instant startup, 100.00% deterministic line & branch test coverage.
- **Monotonic Authority Guard:** Agents can *add* new Starlark policy rules to `checks/policy.star`, but are structurally blocked from overwriting, deleting, or weakening existing checks or relaxing `shac.textproto`.
- **Ephemeral Sandbox TDD Proof:** `shac_author_rule` proves every new rule in an isolated temp sandbox (`positive_fixtures` must emit >=1 error, `negative_fixtures` must emit 0 findings via `testing.run`) and runs `shac test` + `shac check --all` against the live repo with automatic rollback on failure.
- **Fast Edit-Loop Default:** `shac_check` defaults to `all_files: false` (changed files only) for rapid turn-by-turn feedback; pass `all_files: true` for full-repository sweeps.
- **Opt-In Nix Binary Cutover:** Includes an optional 5-stage transactional Nix binary cutover harness (`shac-cutover-harness` / `--enable-cutover`) with shadow binary probes, post-cutover watchdog, automatic `nix profile rollback`, and SHA-256 `cutover_receipt.json`.

### `shac-mcp` vs. Language LSPs

`shac-mcp` complements language servers (LSPs) rather than replacing them:

| Dimension | Language LSP (`pyright`, `rust-analyzer`, `tsserver`) | `shac-mcp` (Starlark Policy Ratchet) |
| --- | --- | --- |
| **Scope** | Single-language syntax, types, go-to-definition, refactoring | Cross-file, polyglot repository policies (shell, Nix, YAML, Docker, Markdown, Python, Go, TS) |
| **Custom Invariants** | Fixed compiler/analyzer rules | Arbitrary repo-specific architectural & security contracts in Starlark (`checks/*.star`) |
| **Self-Authoring Ratchet** | Static; agents cannot teach the LSP new postmortem rules | Agents compile new incidents into tested rules via `shac_author_rule` (monotonic: can only tighten) |
| **CI Parity** | Editor-only unless separately wrapped | Exact same hermetic `shac check` / `shac test` runs in agent edit loops and CI |

Use your LSP for fast single-language code intelligence, and `shac-mcp` to enforce cross-file repository invariants and permanently ratchet postmortems out of existence.

---

## Tools Exposed

| Tool | Default | Description |
| --- | --- | --- |
| `shac_list_rules` | Enabled | Inventory all registered checks across `shac.star` and `checks/*.star` with docstrings and `checks/*_test.star` coverage parity. |
| `shac_check` | Enabled | Run `shac check` (default: affected files; `all_files: true` for `--all`) and optionally `shac test`, returning structured JSON findings and timings. |
| `shac_fix` | Enabled | Run `shac fmt` and `shac fix`, returning exit codes and `git diff --stat`. |
| `shac_author_rule` | Enabled | Author and register a new Starlark policy check + unit test gated by the Monotonic Authority Guard and ephemeral sandbox TDD verification. |
| `shac_binary_cutover` | **Opt-in** (`--enable-cutover`) | Run the 5-stage transactional Nix binary cutover harness with automatic rollback and SHA-256 receipt. |

---

## Quickstart

### Option A — Nix (includes AppArmor-patched `shac`)
```bash
nix run github:InnodataAgenticResearch/shac-mcp
```

### Option B — Python (`uvx` / `pip`) + `shac`
Install [`shac`](https://github.com/shac-project/shac):
```bash
go install go.fuchsia.dev/shac-project/shac@latest
```
Then run `shac-mcp`:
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

To point at a specific `shac` binary, pass `--shac-bin /path/to/shac` or set `SHAC_BIN`. To opt into the Nix binary cutover tool, pass `--enable-cutover` or set `SHAC_MCP_ENABLE_CUTOVER=1` (also accepts `true` / `yes`).

---

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — MCP JSON-RPC 2.0 protocol, Monotonic Authority Guard, and 5-stage transactional Nix binary cutover harness.
- [`docs/INCIDENT_TO_POLICY_RATCHET.md`](docs/INCIDENT_TO_POLICY_RATCHET.md) — The Incident-to-Policy Ratchet pattern and starter rule cookbook.
- [`SECURITY.md`](SECURITY.md) — Threat model, opt-in boundaries, and vulnerability reporting.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — 100% deterministic coverage standards and local dev workflow.

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
