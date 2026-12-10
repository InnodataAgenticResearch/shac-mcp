---
title: Incident-to-Policy Ratchet
---

Prose instructions in `AGENTS.md` or `CLAUDE.md` decay as context compacts and sessions reset. `shac-mcp` turns every caught defect into an executable Starlark check enforced in milliseconds on every future edit and CI run.

## Workflow

1. **Identify the failure pattern:** For example, `NODE_OPTIONS=--max-old-space-size=8192` hiding a memory retention bug in `build.sh`.
2. **Fix the root cause** in application code first so the live repository is clean.
3. **Call `shac_author_rule`:**
   - `rule_name`: `"no_heap_limit_bandaids"`
   - `docstring`: `"Forbid --max-old-space-size memory-leak workarounds."`
   - `positive_fixtures`: `{"build.sh": "NODE_OPTIONS=--max-old-space-size=8192 npm run build\n"}`
   - `negative_fixtures`: `{"build.sh": "npm run build\n"}`
4. **Automatic verification:** `shac-mcp` proves the rule fails on `positive_fixtures` and passes on `negative_fixtures` in an isolated sandbox, formats only the touched Starlark files, and verifies `shac test` + `shac check --all` pass across the repository before committing the edit.

## End-to-End Starter Verification

`tests/e2e_starter.py` exercises this exact flow hermetically against `examples/starter/` on every `just check` and `nix flake check` run.
