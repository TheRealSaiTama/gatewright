"""Target acquisition.

Only https URLs and plain local paths are accepted. The clone is shallow, has
hooks and symlinks disabled, cannot prompt for credentials and never executes
anything from the repository.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

SAFE_URL = re.compile(r"^https://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+$")
_REJECTED_PREFIXES = ("http://", "git://", "ssh://", "git@", "file://", "ftp://")
_WIN_PASSTHROUGH = (
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "SYSTEMDRIVE",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
)


class CloneError(RuntimeError):
    pass


def clean_env(home: Path) -> dict[str, str]:
    """Minimal environment for anything that touches the target.

    No user tokens, no global git config, no credential helpers, so a scanner
    or a hostile repo cannot read the operator's credentials.
    """
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ASKPASS": "",
        "GIT_ALLOW_PROTOCOL": "https:file",
    }
    if os.name == "nt":
        for key in _WIN_PASSTHROUGH:
            value = os.environ.get(key)
            if value:
                env[key] = value
        # Keep USERPROFILE and temp directories inside the sandbox so neither
        # git nor a scanner reads ~/.gitconfig, _netrc or user-level secrets.
        env["USERPROFILE"] = str(home)
        tmp = str(home) if home.is_dir() else os.environ.get("TEMP", str(home))
        env["TEMP"] = tmp
        env["TMP"] = tmp
    return env


def validate_target(target: str) -> str:
    candidate = (target or "").strip()
    if not candidate:
        raise CloneError("empty target")
    if candidate.startswith("-"):
        raise CloneError(f"refusing {target!r}: must not start with '-'")
    if any(ch in candidate for ch in ("\x00", "\r", "\n")):
        raise CloneError(f"refusing {target!r}: contains control characters")
    lowered = candidate.lower()
    if lowered.startswith("https://"):
        if any(ch.isspace() for ch in candidate) or not SAFE_URL.match(candidate):
            raise CloneError(f"refusing {target!r}: not a plain https URL")
        return candidate
    if lowered.startswith(_REJECTED_PREFIXES):
        raise CloneError("only https:// URLs and local paths are accepted")
    return candidate


def clone(target: str, dest: Path, timeout: int = 900) -> Path:
    url = validate_target(target)
    dest.parent.mkdir(parents=True, exist_ok=True)
    env = clean_env(dest.parent)
    argv = ["git", "clone", "--depth", "1", "--no-tags", "--single-branch"]
    if not url.startswith("https://"):
        argv.append("--no-hardlinks")
    argv += [
        "--config",
        "core.hooksPath=/dev/null",
        "--config",
        "core.symlinks=false",
        "--",
        url,
        str(dest),
    ]
    try:
        result = subprocess.run(
            argv,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CloneError(f"git clone timed out after {timeout}s") from exc
    except OSError as exc:
        raise CloneError(f"git could not be started: {exc}") from exc
    if result.returncode != 0:
        tail = (result.stderr or "").strip()[-400:]
        raise CloneError(f"git clone failed ({result.returncode}): {tail}")
    return dest
