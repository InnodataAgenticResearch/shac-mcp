# Copyright 2026 Innodata Agentic Research
# SPDX-License-Identifier: Apache-2.0
"""
5-Stage Transactional Nix Binary Cutover Harness (`shac-cutover-harness`).

Stages:
1. **Candidate Build & Static Shac Gate:**
   - Builds `$CANDIDATE` via `nix build <flake_ref> --no-link --print-out-paths`.
   - Runs `shac test` and `shac check --all` on the source repository.
2. **Shadow Binary Contract Probe:**
   - Verifies `$CANDIDATE/bin/<binary_name>` exists and is executable.
   - Verifies dynamic library / shebang purity (`/nix/store`, never `/usr/local` or `%h/.local`).
   - Runs `--help` (or custom `smoke_arg`) against the candidate binary.
3. **Atomic Profile Cutover & Service Reload:**
   - Records the active generation path (`readlink -f <profile_path>`).
   - Executes `nix profile upgrade` and `systemctl [--user] restart <systemd_unit>`.
4. **Post-Cutover Watchdog & Automatic Rollback:**
   - Polls `systemctl [--user] is-active <systemd_unit>` and `health_url`.
   - On failure during watchdog window, runs `nix profile rollback` and marks `rolled_back = True`.
5. **Cryptographic Cutover Receipt:**
   - Computes a SHA-256 receipt over the transcript and writes `cutover_receipt.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from shac_mcp.author import CommandResult, CommandRunner, resolve_shac_bin

HealthProber = Callable[[str], tuple[bool, int, str]]


def validate_health_url(url: str) -> tuple[bool, str]:
    """Ensure `url` uses an explicit `http://` or `https://` scheme with a host."""
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return (
            False,
            f"Invalid health_url '{url}': must use http:// or https:// with a host.",
        )
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return (
            False,
            f"Invalid health_url '{url}': must use http:// or https:// with a host.",
        )
    return True, "ok"


def _validate_cutover_inputs(
    *,
    flake_ref: str,
    binary_name: str,
    systemd_unit: str,
    health_url: str,
) -> tuple[bool, str]:
    """Validate cutover CLI/MCP parameters before invoking subprocesses."""
    if not flake_ref.strip() or flake_ref.strip().startswith("-"):
        return (
            False,
            f"Invalid flake_ref '{flake_ref}': must be non-empty and not start with '-'.",
        )
    if (
        not binary_name.strip()
        or binary_name in {".", ".."}
        or "/" in binary_name
        or "\\" in binary_name
        or binary_name.startswith("-")
    ):
        return (
            False,
            f"Invalid binary_name '{binary_name}': must be a single executable filename.",
        )
    if systemd_unit and (
        systemd_unit.startswith("-")
        or "/" in systemd_unit
        or any(ch.isspace() for ch in systemd_unit)
    ):
        return (
            False,
            f"Invalid systemd_unit '{systemd_unit}': must be a valid systemd unit name.",
        )
    if health_url:
        url_ok, url_msg = validate_health_url(health_url)
        if not url_ok:
            return False, url_msg
    return True, "ok"


def default_health_prober(  # pragma: no cover - network boundary
    url: str,
) -> tuple[bool, int, str]:
    """Perform an HTTP GET against `url` and return `(ok, status_code, body_snippet)`."""
    ok, err = validate_health_url(url)
    if not ok:
        return False, 0, err
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            status = int(resp.status)
            body = resp.read(512).decode("utf-8", errors="replace")
            return 200 <= status < 300, status, body
    except urllib.error.HTTPError as exc:
        return False, int(exc.code), str(exc.reason)
    except OSError as exc:
        return False, 0, str(exc)


def verify_binary_store_purity(binary_path: Path) -> tuple[bool, str]:
    """
    Verify `binary_path` exists, is a file, and contains `/nix/store` references
    without impure `/usr/local/bin` or `.local/bin` references.
    """
    if not binary_path.is_file():
        return False, f"Candidate binary not found at '{binary_path}'."
    raw = binary_path.read_bytes()
    for impure in (b"/usr/local/bin", b"/.local/bin"):
        if impure in raw:
            return (
                False,
                (
                    f"Impure path reference '{impure.decode()}' "
                    f"detected in candidate binary '{binary_path}'."
                ),
            )
    if b"/nix/store/" not in raw and not str(binary_path.resolve()).startswith("/nix/store/"):
        return (
            False,
            f"Candidate binary '{binary_path}' does not reside in or reference /nix/store/.",
        )
    return True, "ok"


def _compute_receipt_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def run_binary_cutover(
    *,
    repo_root: Path,
    flake_ref: str,
    binary_name: str,
    runner: CommandRunner,
    profile_path: Path | None = None,
    systemd_unit: str = "",
    user_service: bool = True,
    health_url: str = "",
    smoke_arg: str = "--help",
    watchdog_probes: int = 2,
    shac_bin: str | None = None,
    health_prober: HealthProber | None = None,
    receipt_out: Path | None = None,
) -> dict[str, Any]:
    """Execute the 5-stage Shac-gated Nix binary cutover harness."""
    active_shac = shac_bin or resolve_shac_bin()
    active_prober = health_prober or default_health_prober
    active_profile = profile_path or (Path.home() / ".nix-profile")
    previous_store_path = str(active_profile.resolve()) if active_profile.exists() else ""
    stages_passed: list[str] = []

    def _finalize(
        *,
        ok: bool,
        failed_stage: str = "",
        error: str = "",
        candidate_store_path: str = "",
        rolled_back: bool = False,
    ) -> dict[str, Any]:
        receipt: dict[str, Any] = {
            "ok": ok,
            "flake_ref": flake_ref,
            "binary_name": binary_name,
            "candidate_store_path": candidate_store_path,
            "previous_store_path": previous_store_path,
            "systemd_unit": systemd_unit,
            "user_service": user_service,
            "health_url": health_url,
            "stages_passed": list(stages_passed),
            "failed_stage": failed_stage,
            "rolled_back": rolled_back,
            "error": error,
        }
        receipt["receipt_sha256"] = _compute_receipt_sha256(receipt)
        if receipt_out is not None:
            receipt_out.parent.mkdir(parents=True, exist_ok=True)
            receipt_out.write_text(
                json.dumps(receipt, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        return receipt

    valid_ok, valid_msg = _validate_cutover_inputs(
        flake_ref=flake_ref,
        binary_name=binary_name,
        systemd_unit=systemd_unit,
        health_url=health_url,
    )
    if not valid_ok:
        return _finalize(
            ok=False,
            failed_stage="validation",
            error=valid_msg,
        )

    # Stage 1: Static Shac Gate (`shac test` + `shac check --all`) & Candidate Build
    test_res = runner([active_shac, "test"], repo_root)
    if test_res.returncode != 0:
        return _finalize(
            ok=False,
            failed_stage="stage1_shac_test",
            error=f"shac test failed: {test_res.stderr or test_res.stdout}".strip(),
        )

    check_res = runner([active_shac, "check", "--all"], repo_root)
    if check_res.returncode != 0:
        return _finalize(
            ok=False,
            failed_stage="stage1_shac_check",
            error=f"shac check --all failed: {check_res.stderr or check_res.stdout}".strip(),
        )

    build_res = runner(
        ["nix", "build", flake_ref, "--no-link", "--print-out-paths"],
        repo_root,
    )
    if build_res.returncode != 0 or not build_res.stdout.strip():
        return _finalize(
            ok=False,
            failed_stage="stage1_nix_build",
            error=f"nix build {flake_ref} failed: {build_res.stderr or build_res.stdout}".strip(),
        )

    candidate_store = build_res.stdout.strip().splitlines()[-1].strip()
    stages_passed.append("stage1_build_and_static_shac")

    # Stage 2: Shadow Binary Contract Probe
    candidate_bin = Path(candidate_store) / "bin" / binary_name
    pure_ok, pure_msg = verify_binary_store_purity(candidate_bin)
    if not pure_ok:
        return _finalize(
            ok=False,
            failed_stage="stage2_store_purity",
            error=pure_msg,
            candidate_store_path=candidate_store,
        )

    smoke_res = runner([str(candidate_bin), smoke_arg], repo_root)
    if smoke_res.returncode != 0:
        return _finalize(
            ok=False,
            failed_stage="stage2_binary_smoke",
            error=(
                f"Candidate smoke probe '{candidate_bin} {smoke_arg}' "
                f"exited {smoke_res.returncode}: {smoke_res.stderr}"
            ).strip(),
            candidate_store_path=candidate_store,
        )
    stages_passed.append("stage2_shadow_contract_probe")

    # Stage 3: Atomic Profile Cutover & Service Reload
    upgrade_res = runner(["nix", "profile", "upgrade", flake_ref], repo_root)
    if upgrade_res.returncode != 0:
        return _finalize(
            ok=False,
            failed_stage="stage3_profile_cutover",
            error=f"nix profile upgrade failed: {upgrade_res.stderr or upgrade_res.stdout}".strip(),
            candidate_store_path=candidate_store,
        )

    sys_prefix = ["systemctl", "--user"] if user_service else ["systemctl"]
    if systemd_unit:
        restart_res = runner([*sys_prefix, "restart", systemd_unit], repo_root)
        if restart_res.returncode != 0:
            runner(["nix", "profile", "rollback"], repo_root)
            return _finalize(
                ok=False,
                failed_stage="stage3_service_restart",
                error=(
                    f"systemctl restart {systemd_unit} failed; "
                    f"rolled back profile: {restart_res.stderr}"
                ).strip(),
                candidate_store_path=candidate_store,
                rolled_back=True,
            )
    stages_passed.append("stage3_atomic_profile_cutover")

    # Stage 4: Post-Cutover Watchdog & Automatic Rollback
    probe_count = max(1, watchdog_probes)
    for idx in range(probe_count):
        if systemd_unit:
            active_res = runner([*sys_prefix, "is-active", systemd_unit], repo_root)
            if active_res.returncode != 0:
                runner(["nix", "profile", "rollback"], repo_root)
                runner([*sys_prefix, "restart", systemd_unit], repo_root)
                return _finalize(
                    ok=False,
                    failed_stage="stage4_watchdog_systemd",
                    error=(
                        f"Watchdog probe {idx + 1}/{probe_count}: unit '{systemd_unit}' "
                        "became inactive; rolled back to previous generation."
                    ),
                    candidate_store_path=candidate_store,
                    rolled_back=True,
                )
        if health_url:
            h_ok, h_code, h_body = active_prober(health_url)
            if not h_ok:
                runner(["nix", "profile", "rollback"], repo_root)
                if systemd_unit:
                    runner([*sys_prefix, "restart", systemd_unit], repo_root)
                return _finalize(
                    ok=False,
                    failed_stage="stage4_watchdog_health",
                    error=(
                        f"Watchdog probe {idx + 1}/{probe_count}: health_url '{health_url}' "
                        f"returned {h_code} ({h_body}); rolled back to previous generation."
                    ),
                    candidate_store_path=candidate_store,
                    rolled_back=True,
                )
    stages_passed.append("stage4_watchdog_verified")
    stages_passed.append("stage5_receipt_sealed")

    return _finalize(
        ok=True,
        candidate_store_path=candidate_store,
        rolled_back=False,
    )


DEFAULT_COMMAND_TIMEOUT = 120.0


def _run_subprocess(
    cmd: list[str],
    cwd: Path,
    *,
    timeout: float = DEFAULT_COMMAND_TIMEOUT,
    run_fn: Callable[..., Any] | None = None,
) -> CommandResult:
    """Execute `cmd` in `cwd` with `stdin=DEVNULL` and a hard timeout (exit 124 on timeout)."""
    import os
    import subprocess

    active_run = run_fn if run_fn is not None else subprocess.run
    clean_env = {k: v for k, v in os.environ.items() if k != "GITHUB_RUN_ID"}
    try:
        proc = active_run(
            cmd,
            cwd=str(cwd),
            env=clean_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        out_text = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        err_text = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )
        timeout_msg = f"Command timed out after {timeout:g}s: {' '.join(cmd)}"
        combined_err = f"{err_text}\n{timeout_msg}".strip() if err_text else timeout_msg
        return CommandResult(returncode=124, stdout=out_text, stderr=combined_err)
    except FileNotFoundError:
        exe = cmd[0] if cmd else ""
        return CommandResult(
            returncode=127,
            stdout="",
            stderr=(
                f"Executable not found: '{exe}'. "
                "Ensure it is installed and on PATH (or set SHAC_BIN)."
            ),
        )
    except OSError as exc:
        return CommandResult(returncode=126, stdout="", stderr=str(exc))
    return CommandResult(
        returncode=int(proc.returncode),
        stdout=str(proc.stdout),
        stderr=str(proc.stderr),
    )


def make_command_runner(timeout: float = DEFAULT_COMMAND_TIMEOUT) -> CommandRunner:
    """Build a `CommandRunner` enforcing `stdin=DEVNULL` and `timeout` seconds."""
    if timeout <= 0:
        raise ValueError(f"command_timeout must be > 0, got {timeout}")

    def _runner(
        cmd: list[str], cwd: Path
    ) -> CommandResult:  # pragma: no cover - subprocess closure
        return _run_subprocess(cmd, cwd, timeout=timeout)

    return _runner


def default_command_runner(  # pragma: no cover - subprocess boundary
    cmd: list[str],
    cwd: Path,
) -> CommandResult:
    """Execute `cmd` in `cwd` using `subprocess.run` with `stdin=DEVNULL` and 120s timeout."""
    return _run_subprocess(cmd, cwd, timeout=DEFAULT_COMMAND_TIMEOUT)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shac-cutover-harness",
        description="5-Stage Shac-Gated Transactional Nix Binary Cutover Harness.",
    )
    parser.add_argument("--repo-dir", default=".", help="Repository root containing shac.star.")
    parser.add_argument("--flake-ref", required=True, help="Nix flake ref to build and upgrade.")
    parser.add_argument("--binary-name", required=True, help="Executable name under $out/bin/.")
    parser.add_argument("--systemd-unit", default="", help="Optional systemd unit to restart.")
    parser.add_argument(
        "--system-service",
        action="store_true",
        help="Manage a system-level systemd unit instead of --user.",
    )
    parser.add_argument("--health-url", default="", help="Optional HTTP /healthz URL to probe.")
    parser.add_argument("--smoke-arg", default="--help", help="CLI flag for Stage 2 binary probe.")
    parser.add_argument(
        "--watchdog-probes",
        type=int,
        default=2,
        help="Number of post-cutover watchdog probes to run.",
    )
    parser.add_argument(
        "--receipt-out",
        default="",
        help="Optional path to write cutover_receipt.json.",
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    stdout: TextIO | None = None,
    runner: CommandRunner | None = None,
    health_prober: HealthProber | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    out_stream = stdout or sys.stdout
    active_runner = runner or default_command_runner
    receipt_path = Path(args.receipt_out) if args.receipt_out else None

    result = run_binary_cutover(
        repo_root=Path(args.repo_dir).resolve(),
        flake_ref=args.flake_ref,
        binary_name=args.binary_name,
        runner=active_runner,
        systemd_unit=args.systemd_unit,
        user_service=not bool(args.system_service),
        health_url=args.health_url,
        smoke_arg=args.smoke_arg,
        watchdog_probes=args.watchdog_probes,
        health_prober=health_prober,
        receipt_out=receipt_path,
    )
    out_stream.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    out_stream.flush()
    return 0 if result["ok"] else 1


if __name__ == "__main__":  # pragma: no cover - script entrypoint
    raise SystemExit(main())
