#!/usr/bin/env bash
# Copyright 2026 Innodata Agentic Research
# SPDX-License-Identifier: Apache-2.0
#
# Renovate postUpgradeTask for shac-mcp:
# 1. Refreshes flake.lock and recomputes Go vendorHash in nix/shac.nix (via Mic92/nix-update
#    or Nix fixed-output hash mismatch extraction) when shac-src or nixpkgs updates.
# 2. Syncs min_shac_version in shac.textproto and examples/starter/shac.textproto.
# 3. Validates the candidate shac-mcp binary contract and enforces shac test +
#    shac check --all --var=automated_pr=true before Renovate opens/updates the PR.

set -euo pipefail

nix flake update --commit-lock-file=false

if ! nix build .#shac --no-link >/dev/null 2>build_shac.err; then
	nix run github:Mic92/nix-update -- --flake shac --version=skip 2>/dev/null || true
	if ! nix build .#shac --no-link >/dev/null 2>build_shac.err; then
		GOT_HASH="$(sed -n 's/.*got:[[:space:]]*\(sha256-[A-Za-z0-9+/=]*\).*/\1/p' build_shac.err | tail -n 1)"
		if [[ -z "${GOT_HASH}" ]]; then
			cat build_shac.err >&2
			rm -f build_shac.err
			exit 1
		fi
		python3 - "${GOT_HASH}" <<'PY'
import pathlib, re, sys
new_hash = sys.argv[1]
p = pathlib.Path("nix/shac.nix")
text = p.read_text(encoding="utf-8")
updated, count = re.subn(r'vendorHash\s*=\s*"sha256-[^"]+";', f'vendorHash = "{new_hash}";', text, count=1)
if count != 1:
    raise SystemExit("Failed to update vendorHash in nix/shac.nix")
p.write_text(updated, encoding="utf-8")
PY
	fi
fi
rm -f build_shac.err

SHAC_OUT="$(nix build .#shac --no-link --print-out-paths)"
SHAC_VER="$("${SHAC_OUT}/bin/shac" version | awk '{print $NF}' | sed 's/^v//')"
if [[ "${SHAC_VER}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	python3 - "${SHAC_VER}" <<'PY'
import pathlib, re, sys
ver = sys.argv[1]
for rel in ("shac.textproto", "examples/starter/shac.textproto"):
    p = pathlib.Path(rel)
    p.write_text(
        re.sub(r'min_shac_version:\s*"[^"]+"', f'min_shac_version: "{ver}"', p.read_text("utf-8")),
        encoding="utf-8",
    )
PY
fi

# Shadow contract verification (Stage 1 & 2 of shac-cutover-harness)
CANDIDATE_OUT="$(nix build .#shac-mcp --no-link --print-out-paths)"
"${CANDIDATE_OUT}/bin/shac-mcp" --help >/dev/null
"${CANDIDATE_OUT}/bin/shac-cutover-harness" --help >/dev/null

# Recompute docs npmDeps hash in flake.nix when docs/package-lock.json changes
if ! nix build .#docs --no-link >/dev/null 2>build_docs.err; then
	python3 - <<'PY'
import pathlib, re
p = pathlib.Path("flake.nix")
fake = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
updated, count = re.subn(
    r'(npmDeps\s*=\s*pkgs\.fetchNpmDeps\s*\{[^}]*?\bhash\s*=\s*)"sha256-[^"]+"',
    rf'\1"{fake}"',
    p.read_text(encoding="utf-8"),
    count=1,
    flags=re.DOTALL,
)
if count != 1:
    raise SystemExit("Failed to set placeholder npmDeps hash in flake.nix")
p.write_text(updated, encoding="utf-8")
PY
	nix build .#docs --no-link >/dev/null 2>build_docs.err || true
	DOCS_HASH="$(sed -n 's/.*got:[[:space:]]*\(sha256-[A-Za-z0-9+/=]*\).*/\1/p' build_docs.err | tail -n 1)"
	if [[ -z "${DOCS_HASH}" ]]; then
		cat build_docs.err >&2
		rm -f build_docs.err
		exit 1
	fi
	python3 - "${DOCS_HASH}" <<'PY'
import pathlib, re, sys
new_hash = sys.argv[1]
p = pathlib.Path("flake.nix")
updated, count = re.subn(
    r'(npmDeps\s*=\s*pkgs\.fetchNpmDeps\s*\{[^}]*?\bhash\s*=\s*)"sha256-[^"]+"',
    rf'\1"{new_hash}"',
    p.read_text(encoding="utf-8"),
    count=1,
    flags=re.DOTALL,
)
if count != 1:
    raise SystemExit("Failed to update npmDeps hash in flake.nix")
p.write_text(updated, encoding="utf-8")
PY
	nix build .#docs --no-link >/dev/null
fi
rm -f build_docs.err

# Deterministic policy-as-test & automated-PR blast-radius gate (diff-scoped for automated_pr=true)
nix develop -c shac test
nix develop -c shac check --diff-base=HEAD --var=automated_pr=true
nix develop -c shac check --all
