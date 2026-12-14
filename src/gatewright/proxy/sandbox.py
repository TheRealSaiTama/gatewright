"""Isolated sandbox execution for patch verification tests (never runs on host)."""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from gatewright.redact import mask_text


@dataclass(frozen=True)
class SandboxResult:
    ran: bool
    passed: bool
    exit_code: int | None
    output: str
    reason: str = ""


class SandboxRunner:
    """Runs repository tests inside an ephemeral --network=none container only."""

    def __init__(self, image: str = "python:3.12-slim-bookworm") -> None:
        self.image = image

    def is_available(self) -> bool:
        return shutil.which("docker") is not None

    async def run_pytest_patch(
        self, repo_dir: Path, patch_diff: str | None = None, *, timeout: int = 120
    ) -> SandboxResult:
        if not self.is_available():
            return SandboxResult(
                ran=False,
                passed=False,
                exit_code=None,
                output="",
                reason="docker unavailable; refusing to execute target tests on host",
            )
        if not (repo_dir / "tests").is_dir():
            return SandboxResult(
                ran=False,
                passed=False,
                exit_code=None,
                output="",
                reason="no tests directory found in target repository",
            )

        cmd = [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=512m",
            "--cpus=1",
            "-v",
            f"{repo_dir}:/repo:ro",
            "-w",
            "/repo",
            self.image,
            "python",
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests",
        ]

        def _exec() -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )

        try:
            res = await asyncio.to_thread(_exec)
            combined = mask_text(f"{res.stdout}\n{res.stderr}".strip()) or ""
            return SandboxResult(
                ran=True,
                passed=res.returncode == 0,
                exit_code=res.returncode,
                output=combined[-2000:],
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return SandboxResult(
                ran=False,
                passed=False,
                exit_code=None,
                output="",
                reason=f"sandbox execution error: {exc}",
            )
