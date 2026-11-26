# Security Policy

## Threat Model & Built-In Guardrails

`shac-mcp` bridges LLM coding agents and `shac` (Scalable Hermetic Analysis and Checks). Because it can write Starlark rules into a repository and optionally drive Nix profile upgrades, it enforces four structural boundaries:

1. **Monotonic Authority Guard (`shac_author_rule`):**
   - **Strict Path & Symlink Confinement:** `target_file` must match `shac.star` or `checks/<name>.star` (never `*_test.star` or `shac.textproto`), and `test_file` must match `checks/<name>_test.star`. Both are resolved against `repo_root.resolve()` to block `..` traversal, symlink escapes outside the repository, intra-repo symlink redirection (e.g. pointing a `.star` symlink at `shac.textproto`), and Starlark `load(...)` string injection.
   - **AST-Verified Additive Ratcheting:** `starlark_body` is parsed via Python's `ast.parse()` and must contain only top-level function definitions—blocking arbitrary top-level statements (`load(...)`, assignments, calls), shadowing/redefining any existing rule name or `register_*` entrypoint, duplicate definitions, comment-spoofed `ctx.emit.finding(...)`, and `allow_network: true` tokens (regardless of whitespace or casing). Docstrings have triple-quote sequences and trailing backslashes neutralized before insertion.
   - **Mandatory Sandbox TDD & Live-Repo Rollback:** Every candidate rule must pass ephemeral sandbox `shac test` (`positive_fixtures` must emit >=1 finding; `negative_fixtures` must emit 0 findings via `testing.run`) and pass `shac test` + `shac check --all` against the live repository, rolling back both files (preserving existing 0-byte files) on any failure.
2. **Opt-In Cutover & Input Validation Boundary (`shac_binary_cutover`):**
   - `shac_binary_cutover` executes `nix build`, `nix profile upgrade`/`rollback`, and `systemctl`.
   - It is **disabled by default** and omitted from `tools/list` (and rejected on `tools/call`) unless the server is explicitly started with `--enable-cutover` or `SHAC_MCP_ENABLE_CUTOVER` set to `1`, `true`, or `yes`.
   - Before invoking any subprocess, `run_binary_cutover` validates `flake_ref` (non-empty, no leading `-`), `binary_name` (single filename without `/`, `\`, `..`, or leading `-`), `systemd_unit` (no leading `-`, `/`, or whitespace), `watchdog_probes` (integer), and `health_url` (`http://` or `https://` with a host only—blocking `file://` and other schemes).
3. **Graceful Subprocess & JSON-RPC Error Handling:**
   - Missing executables (`FileNotFoundError`) return a structured exit code `127` with diagnostic `stderr` instead of crashing the stdio server, and malformed JSON-RPC 2.0 `params`/`arguments` return standard `-32602` Invalid Params errors.
4. **Zero Third-Party Runtime Dependencies:**
   - The MCP server uses Python 3.12+ standard library only (`dependencies = []`) to minimize supply-chain exposure.

## Reporting a Vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/InnodataAgenticResearch/shac-mcp/security/advisories/new) on `InnodataAgenticResearch/shac-mcp` rather than opening a public issue. Include reproduction steps and affected versions.
