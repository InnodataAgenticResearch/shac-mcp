set shell := ["bash", "-euo", "pipefail", "-c"]

# Run the full quality gate: format check, lint, strict types, 2x randomized 100%-coverage tests, and starter shac tests.
check:
    ruff format --check src tests
    ruff check src tests
    mypy --strict src tests
    pytest
    pytest
    cd examples/starter && shac test

# Auto-format Python and Nix files.
fmt:
    ruff format src tests
    nixfmt flake.nix nix/shac.nix nix/shac-mcp.nix

# Run deterministic randomized unit tests with 100% branch coverage.
test:
    pytest

# Run static linters and strict type checks.
lint:
    ruff check src tests
    mypy --strict src tests
