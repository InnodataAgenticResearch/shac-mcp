# Turning Bugs into Permanent Repo Checks

## Why `AGENTS.md` Rules Aren't Enough

Writing a rule into `AGENTS.md` or `CLAUDE.md` ("don't pipe `curl` into `sh`", "don't hide OOMs behind `--max-old-space-size`") is only a suggestion. Context compacts, sessions reset, and agents eventually forget the note.

`shac-mcp` turns a resolved bug into a fast, deterministic Starlark check executed by `shac`:

```text
Bug caught in review or production
        │
        ▼
  shac_author_rule (MCP)
   ├── Add-only rule lock (can add checks, never weaken existing ones)
   ├── Dry-run proof in temp folder (bad sample MUST FAIL, clean sample MUST PASS)
   └── Auto-undo if existing repo files fail shac test / shac check --all
        │
        ▼
  checks/policy.star + checks/policy_test.star
        │
        ▼
  Blocked automatically in every future agent session & CI run
```

---

## Example

1. Someone spots `NODE_OPTIONS=--max-old-space-size=8192` hiding a memory leak in `build.sh`.
2. After fixing the root cause, the agent calls `shac_author_rule`:
   - `rule_name`: `"no_heap_limit_bandaids"`
   - `docstring`: `"Forbid --max-old-space-size memory-leak workarounds."`
   - `positive_fixtures`: `{"build.sh": "NODE_OPTIONS=--max-old-space-size=8192 npm run build\n"}`
   - `negative_fixtures`: `{"build.sh": "npm run build\n"}`
3. `shac-mcp` proves the rule in a temp folder, confirms the live repo passes `shac test` and `shac check --all`, and commits the check + unit test into `checks/policy.star` and `checks/policy_test.star`.
4. No future agent session or PR can reintroduce that bug.

See [`examples/starter/`](../examples/starter/) for a working runnable example.
