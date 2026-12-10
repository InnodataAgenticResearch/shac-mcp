# Contributing to `shac-mcp`

## Quality Gates

Every pull request must pass:

1. **Formatting & Linting:** `ruff format --check src tests` and `ruff check src tests` (zero warnings).
2. **Strict Typing:** `python3 -m mypy --strict src tests` (zero errors).
3. **100% Deterministic Line & Branch Coverage:**
   - `python3 -m pytest` runs with `-p randomly --cov=shac_mcp --cov-branch --cov-fail-under=100` (including deterministic `@seed(...)` `hypothesis` property-based fuzz suites) twice in a row.
   - Tests must be deterministic: no real network calls, sleeps, wall-clock dependence, or `unittest.mock`—inject fakes (`CommandRunner`, `HealthProber`, `tmp_path`).
   - Every bug fix must include a regression test that failed before the fix.
4. **Starter Policy Tests:** `cd examples/starter && shac test`.
5. **Security Scan:** `trivy fs --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed --scanners vuln,secret,misconfig .`.

## Running Locally

With Nix:

```bash
nix flake check -L
```

Or inside `nix develop` (or a Python 3.12+ venv with `ruff`, `mypy`, `pytest`, `pytest-cov`, `pytest-randomly`):

```bash
just check
```
