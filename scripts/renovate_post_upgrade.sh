#!/usr/bin/env bash
# Copyright 2026 Innodata Agentic Research
# SPDX-License-Identifier: Apache-2.0
#
# Renovate postUpgradeTask for shac-mcp:
# 1. Refreshes shac-src in flake.lock when flake.nix changes and recomputes Go vendorHash in
#    nix/shac.nix (via Mic92/nix-update or Nix fixed-output hash mismatch extraction).
# 2. Recomputes docs npmDeps.hash in flake.nix when docs/package-lock.json changes.
# 3. Validates the candidate shac-mcp binary contract and enforces shac test +
#    diff-scoped automated_pr=true policy checks before Renovate opens/updates the PR.

set -euo pipefail

if [[ -n "${NIX_CONFIG:-}" ]]; then
	NIX_CONFIG="$(printf '%s\nexperimental-features = nix-command flakes' "${NIX_CONFIG}")"
	export NIX_CONFIG
else
	export NIX_CONFIG="experimental-features = nix-command flakes"
fi

ERR_LOG="$(mktemp)"
REQ_SPEC="$(mktemp)"
REQ_OUT="${REQ_SPEC}.out"
cleanup() {
	rm -f "${ERR_LOG}" "${REQ_SPEC}" "${REQ_OUT}"
}
trap cleanup EXIT

if ! git diff --quiet -- flake.nix; then
	nix flake update shac-src
fi

if ! nix build .#shac --no-link >/dev/null 2>"${ERR_LOG}"; then
	nix run github:Mic92/nix-update -- --flake shac --version=skip 2>/dev/null || true
	if ! nix build .#shac --no-link >/dev/null 2>"${ERR_LOG}"; then
		GOT_HASH="$(sed -n 's/.*got:[[:space:]]*\(sha256-[A-Za-z0-9+/=]*\).*/\1/p' "${ERR_LOG}" | tail -n 1)"
		if [[ -z "${GOT_HASH}" ]]; then
			cat "${ERR_LOG}" >&2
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

SHAC_OUT="$(nix build .#shac --no-link --print-out-paths)"
SHAC_VER="$("${SHAC_OUT}/bin/shac" version | awk '{print $NF}')"
SHAC_VER="${SHAC_VER#v}"
if [[ "${SHAC_VER}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	python3 - "${SHAC_VER}" <<'PY'
import pathlib, re, sys
ver = sys.argv[1]
p = pathlib.Path("nix/shac.nix")
text = p.read_text(encoding="utf-8")
updated = re.sub(r'(\bversion\s*=\s*)"[^"]+";', rf'\1"{ver}";', text, count=1)
if updated != text:
    p.write_text(updated, encoding="utf-8")
PY
fi

# Shadow contract verification (Stage 1 & 2 of shac-cutover-harness)
CANDIDATE_OUT="$(nix build .#shac-mcp --no-link --print-out-paths)"
"${CANDIDATE_OUT}/bin/shac-mcp" --help >/dev/null
"${CANDIDATE_OUT}/bin/shac-cutover-harness" --help >/dev/null

# Refresh docs/package-lock.json when docs/package.json changes (skipArtifactsUpdate=true delegates lock updates here)
if ! git diff --quiet -- docs/package.json; then
	(cd docs && nix develop .. -c npm install --package-lock-only --ignore-scripts --no-audit --no-fund)
fi

# Recompute docs npmDeps hash in flake.nix when docs/package-lock.json changes
if ! nix build .#docs --no-link >/dev/null 2>"${ERR_LOG}"; then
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
	nix build .#docs --no-link >/dev/null 2>"${ERR_LOG}" || true
	DOCS_HASH="$(sed -n 's/.*got:[[:space:]]*\(sha256-[A-Za-z0-9+/=]*\).*/\1/p' "${ERR_LOG}" | tail -n 1)"
	if [[ -z "${DOCS_HASH}" ]]; then
		cat "${ERR_LOG}" >&2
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

if ! git diff --quiet -- flake.nix nix/shac.nix; then
	nix develop -c nixfmt flake.nix nix/shac.nix
fi

# Always ensure SHA256 wheel/sdist hashes in .github/requirements-ci.txt match pinned versions (idempotent & fail closed)
if [[ -f .github/requirements-ci.txt ]]; then
	UV_CMD=(uv)
	if ! command -v uv >/dev/null 2>&1; then
		UV_CMD=(nix shell --inputs-from . nixpkgs#uv -c uv)
	fi
	python3 -c '
import pathlib
for line in pathlib.Path(".github/requirements-ci.txt").read_text(encoding="utf-8").splitlines():
    s = line.strip()
    if s and not s.startswith("#") and not s.startswith("--hash="):
        print(s.rstrip("\\").strip())
' >"${REQ_SPEC}"
	rm -f "${REQ_OUT}"
	"${UV_CMD[@]}" pip compile --universal --generate-hashes --no-header --no-annotate --python-version 3.12 --quiet "${REQ_SPEC}" -o "${REQ_OUT}"
	mv "${REQ_OUT}" .github/requirements-ci.txt
fi

# Deterministic policy-as-test & automated-PR blast-radius gate (diff-scoped for auto-merged branches;
# human-reviewed workflow/governance branches are autogated by automerge-review.yml on GitHub Actions)
nix develop -c shac test
if ! git diff --name-only HEAD | grep -qE '^(\.github/workflows/|checks/|shac\.star$|shac\.textproto$|AGENTS\.md$|STANDARDS\.md$|OSS_STANDARDS\.md$|SECURITY\.md$|LICENSE$|\.github/CODEOWNERS$|renovate\.json$|\.trivyignore\.yaml$)'; then
	nix develop -c shac check --diff-base=HEAD --var=automated_pr=true
fi
nix develop -c shac check --all
