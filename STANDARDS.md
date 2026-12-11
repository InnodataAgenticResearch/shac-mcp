# Engineering Standards for `shac-mcp`

This repository follows the canonical [`InnodataAgenticResearch` Open-Source Engineering Standards](https://github.com/InnodataAgenticResearch/.github/blob/main/OSS_STANDARDS.md) alongside the repo-specific agent contract in [`AGENTS.md`](AGENTS.md).

## 1. Deterministic Tests & 100% Coverage

- **Coverage gate:** 100.00% line and branch coverage (`pytest -p randomly --cov=shac_mcp --cov-branch --cov-fail-under=100`), executed twice in a row in random order to prove order-independent determinism.
- **Zero `unittest.mock`:** Inject deterministic fakes (`CommandRunner`, `HealthProber`, `tmp_path`) and explicit `@seed(...)` on Hypothesis tests. No real network I/O, wall-clock dependence, or `time.sleep` in unit tests.
- **Reasoned suppressions only:** Every `# pragma: no cover`, `# type: ignore`, or `# noqa` requires `- <reason>` on the same line (enforced by `no_unexplained_pragma_or_disable`).
- **Regression tests mandatory:** Every bug fix or security hardening patch lands with a deterministic regression test that failed before the fix.

## 2. Formatting, Linting & Strict Types

- Python: `ruff format --check src tests`, `ruff check src tests`, `mypy --strict src tests`.
- Nix: `nixfmt --check`, `statix check`, `deadnix --fail`.
- Policy-as-code: `shac test` and `shac check --all` (`allow_network: false` in `shac.textproto`).
- Zero warnings across all gates.

## 3. One Command Proves It

Run the hermetic verification gate before opening or approving any PR:

```bash
nix flake check -L
```

Inside `nix develop`, `just check` runs the same full verification matrix (`shac test`, `shac check --all`, `ruff`, `mypy --strict`, 2× randomized 100%-coverage `pytest`, Nix linters, and the real `shac` E2E `author_shac_rule` check).

## 4. Security & Supply-Chain Gates

- **Trivy (`vuln,secret,misconfig`):** Hard-fail (`exit-code: "1"`) on `CRITICAL,HIGH` unignored findings.
- **CodeQL SAST (`Analyze (python)`):** Required status check on `main`.
- **OpenSSF Scorecard (`.github/workflows/scorecard.yml`):** Continuous supply-chain scoring with SARIF upload to GitHub Code Scanning.
- **ClusterFuzzLite (`.clusterfuzzlite/`):** Continuous fuzzing on PRs and scheduled runs.
- **40-character SHA pinning:** Every external GitHub Action in `.github/workflows/*.yml` must be pinned to a full 40-char commit SHA with `persist-credentials: false` on checkouts and zero `secrets.*` in workflow `if:` conditionals.
- **Signed releases:** Keyless Sigstore OIDC bundles (`.sigstore.json`) and SLSA provenance (`.intoto.jsonl`) attached to every tagged release.

## 5. Working Rules for Agents & Contributors

- Preserve zero runtime dependencies (`project.dependencies = []` in `pyproject.toml`).
- Never weaken gates (`fail_under = 100`, `strict = true`, `allow_network: false`, `exit-code: "1"`).
- Never commit secrets, `.env` files, private keys, `.beads/`, or `--max-old-space-size` heap-limit workarounds.
- Keep `AGENTS.md` as the single canonical agent guide (`HERMES.md` / `.hermes.md` are forbidden by policy).
- Whenever a failure class should never recur, encode it as a `shac` rule in `checks/policy.star` with a `testing.run(...)` test in `checks/policy_test.star`.
