#!/usr/bin/env bash
# Copyright 2026 Innodata Agentic Research
# SPDX-License-Identifier: Apache-2.0
#
# Renovate postUpgradeTask for shac-mcp:
# 1. Refreshes shac-src in flake.lock when flake.nix changes and recomputes Go vendorHash in
#    nix/shac.nix (via Mic92/nix-update or Nix fixed-output hash mismatch extraction).
# 2. Recomputes docs npmDeps.hash in flake.nix when docs/package-lock.json changes.
# 3. Validates the candidate shac-mcp binary contract and enforces shac test, shac check --all,
#    and fail-closed automated_pr=true blast-radius checks (exempting pure .github/workflows/*.yml
#    updates only on human-reviewed renovate/github-actions* and renovate/major-* branches).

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

# Recompile SHA256 wheel/sdist hashes in .github/requirements-ci.txt only when Python/Nix inputs changed
# (never mutate .github/requirements-ci.txt during pure .github/workflows/*.yml human-reviewed bumps).
if [[ -f .github/requirements-ci.txt ]] && ! git diff --quiet HEAD -- .github/requirements-ci.txt pyproject.toml flake.lock; then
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
	if ! cmp -s "${REQ_OUT}" .github/requirements-ci.txt; then
		mv "${REQ_OUT}" .github/requirements-ci.txt
	fi
fi

# Fail-closed automated-PR blast-radius gate:
# Renovate executes postUpgradeTasks while HEAD is checked out on baseBranch (main) and supplies
# {{{branchName}}} via RENOVATE_POST_UPGRADE_COMMAND_DATA_FILE (configured in renovate.json).
# .github/workflows/automerge-review.yml excludes renovate/github-actions* and renovate/major-* from
# auto-merge so those PRs require human review, while gating all auto-merged renovate/* branches with
# --var=automated_pr=true. Skip --var=automated_pr=true here if and only if:
#   1. RENOVATE_POST_UPGRADE_COMMAND_DATA_FILE is a readable regular file containing a single-line
#      branch matching renovate/github-actions, renovate/github-actions/*, or renovate/major-*, AND
#   2. The non-empty working-tree diff (tracked + untracked) modifies ONLY top-level
#      .github/workflows/*.yml or .github/workflows/*.yaml files.
# All other branches, missing/empty/multiline data files, git errors, nested subdirectories,
# governance/policy edits, and mixed diffs fail closed.
should_run_automated_pr_blast_radius() {
	local data_file="${RENOVATE_POST_UPGRADE_COMMAND_DATA_FILE:-}"
	local branch raw_data tracked untracked combined line has_files=0
	if [[ -z "${data_file}" || ! -f "${data_file}" || -L "${data_file}" || ! -r "${data_file}" ]]; then
		return 0
	fi
	raw_data="$(<"${data_file}")" || return 0
	if [[ "${raw_data}" == *$'\n'* || "${raw_data}" == *$'\r'* ]]; then
		return 0
	fi
	branch="${raw_data}"
	case "${branch}" in
	renovate/github-actions | renovate/github-actions/* | renovate/major-*) ;;
	*)
		return 0
		;;
	esac
	tracked="$(git diff --no-renames --name-only HEAD --)" || return 0
	untracked="$(git ls-files --others --exclude-standard)" || return 0
	combined="$(printf '%s\n%s\n' "${tracked}" "${untracked}")"
	while IFS= read -r line; do
		[[ -z "${line}" ]] && continue
		has_files=1
		case "${line}" in
		.github/workflows/*/*)
			return 0
			;;
		.github/workflows/*.yml | .github/workflows/*.yaml) ;;
		*)
			return 0
			;;
		esac
	done <<<"${combined}"
	if [[ "${has_files}" -eq 1 ]]; then
		return 1
	fi
	return 0
}

nix develop -c shac test
if should_run_automated_pr_blast_radius; then
	nix develop -c shac check --diff-base=HEAD --var=automated_pr=true
fi
nix develop -c shac check --all
