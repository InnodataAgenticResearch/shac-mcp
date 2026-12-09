# Security Policy

## Threat Model & Built-In Guardrails

`shac-mcp` bridges LLM coding agents and `shac` (Scalable Hermetic Analysis and Checks). Because it can write Starlark rules into a repository and optionally drive Nix profile upgrades, it enforces five structural boundaries:

1. **Monotonic Authority Guard (`shac_author_rule`):**
   - **Strict Path & Symlink Confinement:** `target_file` must match `shac.star` or `checks/<name>.star` (never `*_test.star` or `shac.textproto`), and `test_file` must match `checks/<name>_test.star`. Both are resolved against `repo_root.resolve()` to block `..` traversal, symlink escapes outside the repository, intra-repo symlink redirection (e.g. pointing a `.star` symlink at `shac.textproto`), and Starlark `load(...)` string injection.
   - **AST-Verified Additive Ratcheting & `ctx.os` / Network Lockdown:** `starlark_body` is parsed via Python's `ast.parse()` and must contain only top-level function definitions—blocking arbitrary top-level statements (`load(...)`, assignments, calls), shadowing/redefining any existing rule name or `register_*` entrypoint, duplicate definitions, comment-spoofed `ctx.emit.finding(...)`, `getattr(...)` bypasses, and `allow_network: true` tokens.
     - By default, **`ctx.os` (including `ctx.os.exec(...)`) is forbidden** in agent-authored rules; only pure Starlark checks (`ctx.scm`, `ctx.io`, `ctx.re`, `ctx.vars`, `ctx.emit`) may be authored.
     - Starting `shac-mcp` with `--allow-exec-rules` or `SHAC_MCP_ALLOW_EXEC_RULES=1` permits offline `ctx.os.exec(...)` calls **only** when `allow_network` is omitted or literally `False`, positional arguments do not reach index 4 (`allow_network`), and neither `*args` nor `**kwargs` unpacking is used.
     - **Why this matters for `shac`'s `genericSandbox`:** On Linux with nsjail and user namespaces enabled, `shac` isolates `ctx.os.exec` processes in mount and network namespaces. On hosts where `shac` falls back to `genericSandbox` (e.g., macOS, AppArmor-restricted kernels without userns, or environments lacking nsjail), OS-level network and filesystem isolation is significantly weaker. Blocking `ctx.os` by default and AST-blocking `allow_network != False` at the MCP boundary prevents an LLM from authoring a rule that exfiltrates data or runs arbitrary binaries even under `genericSandbox`.
   - **Mandatory Sandbox TDD & Surgical Byte/Dir Rollback:** Every candidate rule must pass ephemeral sandbox `shac test` (`positive_fixtures` must emit >=1 finding; `negative_fixtures` must emit 0 findings via `testing.run`), pass targeted `shac fmt <target_file> <test_file>` (never repo-wide `shac fmt`), and pass `shac test` + `shac check --all` against the live repository. On any failure, `shac-mcp` restores the exact original bytes (`read_bytes`/`write_bytes`) and removes newly created empty parent directories without touching unrelated dirty or unformatted files in `repo_root`.
2. **Workspace Root Confinement (`--root` / `SHAC_MCP_ROOT`):**
   - By default, `shac-mcp` confines `repo_dir` across all 5 MCP tools and `receipt_out` in `shac_binary_cutover` to `--root` / `$SHAC_MCP_ROOT` (defaulting to the server's startup working directory `Path.cwd().resolve()`). Paths resolving outside that root (including symlink escapes) fail safely with a structured authority error unless `--allow-any-repo-dir` or `SHAC_MCP_ALLOW_ANY_REPO_DIR=1` is explicitly passed.
3. **Opt-In Cutover & Input Validation Boundary (`shac_binary_cutover`):**
   - `shac_binary_cutover` executes `nix build`, `nix profile upgrade`/`rollback`, and `systemctl`.
   - It is **disabled by default** and omitted from `tools/list` (and rejected on `tools/call`) unless the server is explicitly started with `--enable-cutover` or `SHAC_MCP_ENABLE_CUTOVER` set to `1`, `true`, or `yes`.
   - Before invoking any subprocess, `run_binary_cutover` validates `flake_ref` (non-empty, no leading `-`), `binary_name` (single filename without `/`, `\`, `..`, or leading `-`), `systemd_unit` (no leading `-`, `/`, or whitespace), `watchdog_probes` (integer), and `health_url` (`http://` or `https://` with a host only—blocking `file://` and other schemes).
4. **Subprocess Stdio Isolation, Timeouts & Graceful JSON-RPC Error Handling:**
   - All child subprocesses run with `stdin=subprocess.DEVNULL` so they can never consume or corrupt JSON-RPC messages from `sys.stdin`, and enforce a hard timeout (`--command-timeout` / `SHAC_MCP_COMMAND_TIMEOUT`, default `120` seconds), returning exit code `124` on `TimeoutExpired` instead of blocking `serve_stdio`.
   - Missing executables (`FileNotFoundError`) return a structured exit code `127` with diagnostic `stderr` instead of crashing the stdio server, and malformed JSON-RPC 2.0 `params`/`arguments` return standard `-32602` Invalid Params errors.
5. **Zero Third-Party Runtime Dependencies:**
   - The MCP server uses Python 3.12+ standard library only (`dependencies = []`) to minimize supply-chain exposure.

## Reporting a Vulnerability

Please report security issues privately via [GitHub Security Advisories](https://github.com/InnodataAgenticResearch/shac-mcp/security/advisories/new) on `InnodataAgenticResearch/shac-mcp` rather than opening a public issue. Include reproduction steps and affected versions.
