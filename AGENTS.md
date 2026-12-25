# AGENTS.md — Agentic Engineering Guide for `shac-mcp`

> **Authority Invariant:** The agent may change its working environment. It may never change the authority governing that environment.

This file is the canonical instruction contract for coding, review, and release agents operating in `shac-mcp` (`HERMES.md` / `.hermes.md` are forbidden by `checks/policy.star` so agent instructions never split or shadow).

---

## 1. Repository Map

- `src/shac_mcp/server.py` — Pure Python 3.12+ stdlib JSON-RPC 2.0 stdio MCP server (`shac-mcp`).
- `src/shac_mcp/author.py` — Self-authoring policy ratchet (`shac_author_rule`) with AST-enforced Monotonic Authority Guard and ephemeral sandbox TDD verification.
- `src/shac_mcp/cutover.py` — Opt-in 5-stage transactional Nix binary cutover harness (`shac-cutover-harness` / `--enable-cutover`).
- `tests/` — Deterministic unit (`test_shac_mcp.py`) and seeded Hypothesis property-fuzz (`test_fuzz_properties.py`) suites.
- `checks/policy.star` & `checks/policy_test.star` — Self-dogfooding `shac` policy rules enforced on this repository.
- `examples/starter/` — Minimal runnable `shac` starter repository used in E2E tests.
- `flake.nix` & `nix/` — Hermetic Nix build, devShell, checks, and Ubuntu 24.04+ AppArmor `nsjail` fallback patch.

---

## 2. Hard Invariants (Never Weaken)

1. **Zero Runtime Dependencies:** `project.dependencies` in `pyproject.toml` must remain `[]` (Python 3.12+ stdlib only).
2. **100.00% Deterministic Line & Branch Coverage:**
   - Enforced on every run via `pytest` (`--cov=shac_mcp --cov-branch --cov-fail-under=100`).
   - No `unittest.mock`, real network I/O, `time.sleep`, or unseeded randomness; inject fakes (`CommandRunner`, `HealthProber`, `tmp_path`) and explicit `@seed(...)` on Hypothesis tests.
   - Any `# pragma: no cover` requires `- <reason>` on the same line.
3. **Monotonic Policy Ratchet:** Never delete or weaken rules in `checks/policy.star` or `src/shac_mcp/author.py`. Every bug fix lands with a regression test that failed before the fix.
4. **Supply-Chain Pinning:** Every GitHub Action in `.github/workflows/*.yml` must be pinned to a full 40-character commit SHA (`persist-credentials: false` on checkouts), and `.github/requirements-ci.txt` must remain SHA-256 hash-pinned (`--require-hashes`).
5. **Opt-In Cutover Boundary:** `shac_binary_cutover` must remain disabled by default unless `--enable-cutover` or `SHAC_MCP_ENABLE_CUTOVER=1` is explicitly set.

---

## 3. Verification Gate (One Command Proves It)

Before opening or approving any PR, run:

```bash
nix flake check -L
```

Or inside `nix develop`:

```bash
just check
```

Both execute `shac test`, `shac check --all`, `ruff format --check`, `ruff check`, `mypy --strict`, 2× randomized `pytest` (100% coverage), and the real `shac` E2E `author_shac_rule` test.

---

## 4. Versioning & Release Protocol (SemVer 2.0.0)

`shac-mcp` follows strict [Semantic Versioning 2.0.0](https://semver.org/) (`MAJOR.MINOR.PATCH`, pre-`1.0.0` minor bumps may refine beta contracts only when explicitly documented, though breaking MCP schema removals still warrant clear migration notes):

- **MAJOR (`X.0.0`):** Breaking changes to MCP tool names, required `inputSchema` fields, JSON-RPC response envelopes, or CLI flags.
- **MINOR (`0.Y.0`):** Backward-compatible new MCP tools, optional tool parameters, or new exported library APIs.
- **PATCH (`0.0.Z`):** Backward-compatible bug fixes, security hardening, performance improvements, and documentation/CI updates.

### Lockstep Version Files (Enforced by `semver_version_sync` in `checks/policy.star`)

When bumping a version, update **all three** files in the same PR:
1. `pyproject.toml` (`version = "X.Y.Z"`)
2. `src/shac_mcp/__init__.py` (`__version__ = "X.Y.Z"`)
3. `nix/shac-mcp.nix` (`version = "X.Y.Z";`)

### Cutting a Signed Release

1. Merge the version-bump PR into `main` after all required CI checks (`python 3.12`, `3.13`, `3.14`, `trivy`, `nix`) and `CODEOWNERS` review pass.
2. Push an annotated tag matching `vX.Y.Z` on the merged `main` commit:
   ```bash
   git tag -a vX.Y.Z -m "shac-mcp vX.Y.Z"
   git push origin vX.Y.Z
   ```
3. `.github/workflows/release.yml` verifies `vX.Y.Z` matches `pyproject.toml`, builds the wheel hermetically via Nix (`nix build .#shac-mcp.dist`), signs it with keyless Sigstore OIDC (`.sigstore.json`) and SLSA provenance (`.intoto.jsonl`), and publishes the GitHub Release.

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
