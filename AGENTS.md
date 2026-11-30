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
