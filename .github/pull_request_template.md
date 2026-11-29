## Summary

<!-- Describe what changed and why. -->

## Quality & Security Checklist

- [ ] `ruff format --check src tests` and `ruff check src tests` pass with zero warnings.
- [ ] `mypy --strict src tests` passes with zero errors.
- [ ] `pytest` passes twice in a row with **100.00% line & branch coverage** (deterministic, no `unittest.mock`, no network/sleeps).
- [ ] `shac test` and `shac check --all` pass at repository root and in `examples/starter/`.
- [ ] Runtime `dependencies` in `pyproject.toml` remains `[]` (stdlib-only).
- [ ] Contribution complies with the Apache-2.0 [`LICENSE`](../LICENSE).
