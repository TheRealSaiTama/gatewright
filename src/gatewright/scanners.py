"""Deterministic scanner registry.

Every scanner here is read-only: it parses files and never builds, installs or
executes the target. Command lines are pinned to the installed tool versions and
must be re-checked whenever a tool is upgraded.

Deliberately not used:
  * osv-scanner --call-analysis, because for Rust it runs build scripts from
    the repository
  * gitleaks --redact, because it shortens the reported secret to a fixed
    placeholder, which collapses every fingerprint to the same value. The raw
    report is deleted after parsing instead, and stderr is masked.
"""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

_REPO_CONFIG = Path(__file__).resolve().parents[2] / "config" / "gitleaks.toml"
_PKG_CONFIG = Path(__file__).resolve().parent / "gitleaks.toml"
GITLEAKS_CONFIG = _REPO_CONFIG if _REPO_CONFIG.exists() else _PKG_CONFIG


@dataclass(frozen=True)
class Scanner:
    name: str
    binary: str
    version_argv: tuple[str, ...]
    build_argv: tuple[str, ...]
    output: str
    timeout: int
    description: str
    config: Path | None = None


SCANNERS: tuple[Scanner, ...] = (
    Scanner(
        name="gitleaks",
        binary="gitleaks",
        version_argv=("version",),
        build_argv=(
            "detect",
            "--config",
            "{config}",
            "--source",
            "{repo}",
            "--report-format",
            "json",
            "--report-path",
            "{out}",
            "--no-banner",
            "--exit-code",
            "0",
        ),
        output="gitleaks.json",
        timeout=900,
        description="secrets in the working tree and the single cloned commit",
        config=GITLEAKS_CONFIG,
    ),
    Scanner(
        name="semgrep",
        binary="semgrep",
        version_argv=("--version",),
        build_argv=(
            "scan",
            "--config",
            # "auto" requires metrics to be enabled; p/default works with --metrics=off.
            "p/default",
            "--json",
            "--output",
            "{out}",
            "--metrics=off",
            "--quiet",
            "{repo}",
        ),
        output="semgrep.json",
        timeout=1800,
        description="static analysis against the public registry ruleset",
    ),
    Scanner(
        name="trivy",
        binary="trivy",
        version_argv=("--version",),
        build_argv=(
            "fs",
            "--scanners",
            "vuln,secret,misconfig",
            "--format",
            "json",
            "--output",
            "{out}",
            "--quiet",
            "{repo}",
        ),
        output="trivy.json",
        timeout=1200,
        description="dependency CVEs, secrets and IaC misconfiguration",
    ),
    Scanner(
        name="osv-scanner",
        binary="osv-scanner",
        version_argv=("--version",),
        build_argv=(
            "scan",
            "source",
            "--format",
            "json",
            "--output-file",
            "{out}",
            "-r",
            "{repo}",
        ),
        output="osv.json",
        timeout=900,
        description="dependency advisories from the OSV database",
    ),
)


@dataclass
class ScannerRun:
    name: str
    version: str | None = None
    argv: list[str] = field(default_factory=list)
    exit_code: int | None = None
    duration_s: float = 0.0
    output_path: Path | None = None
    stderr_tail: str = ""
    skipped: str | None = None


def installed(path: str | None = None) -> list[Scanner]:
    return [scanner for scanner in SCANNERS if shutil.which(scanner.binary, path=path)]


def tool_version(
    scanner: Scanner, env: dict[str, str], executable: str | None = None
) -> str | None:
    binary = executable or scanner.binary
    try:
        result = subprocess.run(
            [binary, *scanner.version_argv],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    lines = (result.stdout or result.stderr or "").strip().splitlines()
    return lines[0][:120] if lines else None


def run(
    scanner: Scanner,
    repo: Path,
    outdir: Path,
    env: dict[str, str],
    executable: str | None = None,
) -> ScannerRun:
    """Run one scanner with the working directory set to a neutral path, so a
    repository-provided tool config file is not picked up automatically."""
    out = outdir / scanner.output
    binary = executable or scanner.binary
    argv = [
        binary,
        *[
            arg.format(repo=str(repo), out=str(out), config=str(scanner.config or ""))
            for arg in scanner.build_argv
        ],
    ]
    started = time.monotonic()
    try:
        result = subprocess.run(
            argv,
            env=env,
            cwd=str(outdir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=scanner.timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ScannerRun(
            scanner.name,
            argv=argv,
            duration_s=time.monotonic() - started,
            output_path=out,
            stderr_tail=f"timeout after {scanner.timeout}s",
        )
    except OSError as exc:
        return ScannerRun(
            scanner.name,
            argv=argv,
            duration_s=time.monotonic() - started,
            output_path=out,
            stderr_tail=str(exc),
        )
    return ScannerRun(
        scanner.name,
        argv=argv,
        exit_code=result.returncode,
        duration_s=time.monotonic() - started,
        output_path=out,
        stderr_tail=(result.stderr or "").strip()[-500:],
    )
