# The Incident-to-Policy Ratchet

## Why Prompt Rules Fail

Adding a rule to `AGENTS.md` or a system prompt ("never pipe `curl` into `sh`", "never hide OOMs behind `--max-old-space-size`", "never strip HTML with a naive regex") is a **suggestion**. Prompts compact, drift across sessions, and lose salience under long context.

A **policy ratchet** compiles every resolved incident into deterministic, hermetic Starlark code executed by `shac`:

```text
Incident / Postmortem
        │
        ▼
  shac_author_rule (MCP)
   ├── positive_fixtures (reproduces the incident -> must FAIL)
   ├── negative_fixtures (clean code -> must PASS)
   └── Monotonic Authority Guard (can only tighten, never weaken)
        │
        ▼
  checks/policy.star + checks/policy_test.star
        │
        ▼
  Blocked forever in every agent edit loop & CI run
```

---

## Example Workflow

1. An agent (or human) discovers a script introduced `NODE_OPTIONS=--max-old-space-size=8192` to paper over a memory leak.
2. After fixing the root cause, the agent calls `shac_author_rule`:
   - `rule_name`: `"no_heap_limit_bandaids"`
   - `docstring`: `"Forbid --max-old-space-size memory-leak workarounds."`
   - `positive_fixtures`: `{"build.sh": "NODE_OPTIONS=--max-old-space-size=8192 npm run build\n"}`
   - `negative_fixtures`: `{"build.sh": "npm run build\n"}`
3. `shac-mcp` proves the rule in a temporary sandbox via `testing.run(...)`, verifies the live repository passes `shac test` and `shac check --all`, and commits the rule into `checks/policy.star` and `checks/policy_test.star`.
4. No future agent session or PR can reintroduce that failure pattern.

See [`examples/starter/`](../examples/starter/) for a working runnable example.
