set shell := ["bash", "-euo", "pipefail", "-c"]

# Run the full quality gate: root shac dogfooding, format check, lint, strict types, 2x randomized 100%-coverage tests, and starter shac tests.
check:
    shac test
    shac check --all
    ruff format --check src tests
    ruff check src tests
    mypy --strict src tests
    pytest
    pytest
    shac test checks/policy_test.star

# Auto-format Python and Nix files.
fmt:
    ruff format src tests
    nixfmt flake.nix nix/shac.nix nix/shac-mcp.nix

# Run deterministic randomized unit tests with 100% branch coverage.
test:
    pytest

# Run static linters and strict type checks.
lint:
    shac check --all
    ruff check src tests
    mypy --strict src tests
