---
title: Overview & Quickstart
slug: /
---

**Turn code-review mistakes into permanent Starlark repository checks.**

`shac-mcp` connects coding agents (Claude Code, Codex, Cursor, OpenCode, Hermes) to [`shac`](https://github.com/shac-project/shac) over the Model Context Protocol (MCP). Agents can run repository checks, apply formatters, and author new policy rules via `shac_author_rule` behind three non-bypassable gates:

1. **Monotonic Authority Guard (Add-Only):** Agents can add new checks to `checks/policy.star`, never edit, delete, or weaken existing rules, relax `shac.textproto`, or invoke `ctx.os` / `allow_network = True`.
2. **Ephemeral Sandbox TDD Proof:** Before touching the live repository, candidate rules execute in a temporary workspace where `positive_fixtures` must fail and `negative_fixtures` must pass.
3. **Surgical Auto-Undo Gate:** After writing the rule and its unit test, targeted `shac fmt`, `shac test`, and `shac check --all` run against the live repository; any failure restores exact original bytes and removes newly created empty directories.

## Quickstart

### Option A — Nix

```bash
nix run github:InnodataAgenticResearch/shac-mcp
```

### Option B — `uvx` + `shac`

```bash
go install go.fuchsia.dev/shac-project/shac@latest
uvx --from git+https://github.com/InnodataAgenticResearch/shac-mcp shac-mcp
```

## MCP Tools

| Tool | Default | Purpose |
| --- | --- | --- |
| `shac_list_rules` | Enabled | Lists all checks in `shac.star` and `checks/*.star` with docstrings and unit-test coverage. |
| `shac_check` | Enabled | Runs `shac check` and optional `shac test` (`--json-output`), returning structured SARIF/JSON findings. |
| `shac_test` | Enabled | Runs `shac test` directly (`--json-output`) with `only`/`skip`/`vars` and scoped `*_test.star` paths for Starlark TDD. |
| `shac_fix` | Enabled | Runs converged `shac fix`, returning remaining findings and `git diff --stat`. |
| `shac_converge` | Enabled | Stages proposed edits/span replacements in an isolated workspace copy and runs multi-pass `shac fix` + `shac fmt` + `shac check` with `affected_lines()` mapping before promoting to disk. |
| `shac_author_rule` | Enabled | Authors a new Starlark check + unit test behind the add-only AST lock, sandbox TDD, and surgical rollback gate. |
| `shac_sync_docs` | Enabled | Syncs or drift-checks marker-delimited runtime capability maps in `AGENTS.md` and design/architecture docs. |
| `shac_binary_cutover` | Opt-in (`--enable-cutover`) | 5-stage transactional Nix binary cutover with watchdog health verification and automatic `nix profile rollback`. |

## Next Pages

- [Architecture](architecture.md)
- [Incident-to-Policy Ratchet](incident-to-policy-ratchet.md)
- [Security Model](security.md)
- [Running the Docs Server](docs-server.md)
