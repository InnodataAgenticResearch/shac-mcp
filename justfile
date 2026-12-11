set shell := ["bash", "-euo", "pipefail", "-c"]

# Run the full quality gate: shac (format + lint + policy), types, 2x randomized 100%-coverage tests, starter E2E, and hermetic Docusaurus build.
check:
    shac test
    shac check --all
    ruff format --check src tests
    ruff check src tests
    python3 -m mypy --strict src tests
    python3 -m pytest
    python3 -m pytest
    PYTHONPATH=src python3 tests/e2e_starter.py
    PYTHONPATH=src python3 -c 'from pathlib import Path; from shac_mcp.server import sync_runtime_docs; r = sync_runtime_docs(Path("."), design_file="docs/ARCHITECTURE.md", check_only=True); assert r["ok"], r'
    nix build .#docs --no-link

# Docs: build the Docusaurus site hermetically with Nix and serve on 127.0.0.1:3000. Ctrl-C stops.
docs-serve:
    nix run .#docs-serve

# Docs: live-reload Docusaurus server on 127.0.0.1:3000 while editing pages. Ctrl-C stops.
docs-dev:
    cd docs && npm ci --no-audit --no-fund && npx docusaurus start --host 127.0.0.1 --port 3000 --no-open

# Auto-format all files via shac formatters.
fmt:
    shac fmt

# Run deterministic randomized unit + property-fuzz tests with 100% branch coverage.
test:
    python3 -m pytest

# Run static linters and strict type checks.
lint:
    shac check --all
    ruff check src tests
    python3 -m mypy --strict src tests
