"""Cross-platform installer for pinned Gatewright scanner binaries.

Downloads gitleaks, trivy and osv-scanner into tools/bin/ and verifies every
download against its pinned SHA256 digest before extracting. Works on both
Linux (including WSL) and Windows so both environments share tools/bin/ without
filename collisions (.exe vs no extension).

Usage:
    python scripts/install-tools.py
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BIN = ROOT / "tools" / "bin"
DEFAULT_CACHE = ROOT / "tools" / "cache"


@dataclass(frozen=True)
class Asset:
    url: str
    archive_name: str
    sha256: str
    binary_name: str
    archive_member: str | None = None
    version_args: tuple[str, ...] = ("--version",)


ASSETS: dict[str, dict[str, Asset]] = {
    "gitleaks": {
        "linux-x64": Asset(
            url="https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
            archive_name="gitleaks_8.30.1_linux_x64.tar.gz",
            sha256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
            binary_name="gitleaks",
            archive_member="gitleaks",
            version_args=("version",),
        ),
        "linux-arm64": Asset(
            url="https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_arm64.tar.gz",
            archive_name="gitleaks_8.30.1_linux_arm64.tar.gz",
            sha256="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
            binary_name="gitleaks",
            archive_member="gitleaks",
            version_args=("version",),
        ),
        "windows-x64": Asset(
            url="https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip",
            archive_name="gitleaks_8.30.1_windows_x64.zip",
            sha256="d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e",
            binary_name="gitleaks.exe",
            archive_member="gitleaks.exe",
            version_args=("version",),
        ),
        "windows-arm64": Asset(
            url="https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_arm64.zip",
            archive_name="gitleaks_8.30.1_windows_arm64.zip",
            sha256="b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f",
            binary_name="gitleaks.exe",
            archive_member="gitleaks.exe",
            version_args=("version",),
        ),
    },
    "trivy": {
        "linux-x64": Asset(
            url="https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz",
            archive_name="trivy_0.77.0_Linux-64bit.tar.gz",
            sha256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
            binary_name="trivy",
            archive_member="trivy",
        ),
        "linux-arm64": Asset(
            url="https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-ARM64.tar.gz",
            archive_name="trivy_0.77.0_Linux-ARM64.tar.gz",
            sha256="fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595",
            binary_name="trivy",
            archive_member="trivy",
        ),
        "windows-x64": Asset(
            url="https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_windows-64bit.zip",
            archive_name="trivy_0.77.0_windows-64bit.zip",
            sha256="a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb",
            binary_name="trivy.exe",
            archive_member="trivy.exe",
        ),
    },
    "osv-scanner": {
        "linux-x64": Asset(
            url="https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64",
            archive_name="osv-scanner_linux_amd64",
            sha256="fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
            binary_name="osv-scanner",
        ),
        "linux-arm64": Asset(
            url="https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_arm64",
            archive_name="osv-scanner_linux_arm64",
            sha256="983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81",
            binary_name="osv-scanner",
        ),
        "windows-x64": Asset(
            url="https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_windows_amd64.exe",
            archive_name="osv-scanner_windows_amd64.exe",
            sha256="7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800",
            binary_name="osv-scanner.exe",
        ),
        "windows-arm64": Asset(
            url="https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_windows_arm64.exe",
            archive_name="osv-scanner_windows_arm64.exe",
            sha256="5f3998b55c9268f8468502bbcb60645038fd5b145ee5e685e6ae2a32e923afc7",
            binary_name="osv-scanner.exe",
        ),
    },
}


def detect_platform() -> str:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64", "x64"):
        arch = "x64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    else:
        raise RuntimeError(f"unsupported architecture: {platform.machine()}")
    if sys_name.startswith("linux"):
        return f"linux-{arch}"
    if sys_name.startswith("windows"):
        return f"windows-{arch}"
    raise RuntimeError(f"unsupported OS: {platform.system()}")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch_verified(url: str, dest: Path, expected_sha: str) -> Path:
    if dest.exists() and sha256_file(dest) == expected_sha:
        print(f"  cached  {dest.name}")
        return dest
    print(f"  fetch   {dest.name}")
    req = urllib.request.Request(url, headers={"User-Agent": "gatewright-installer/0.1"})
    tmp = dest.with_suffix(dest.suffix + ".part")
    try:
        with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as out:
            shutil.copyfileobj(resp, out)
        got = sha256_file(tmp)
        if got != expected_sha:
            raise RuntimeError(
                f"checksum mismatch for {dest.name}: expected {expected_sha}, got {got}"
            )
        tmp.replace(dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    print("  sha256  ok")
    return dest


def extract_binary(archive: Path, member_name: str, dest: Path) -> None:
    tmp = dest.with_suffix(dest.suffix + ".part")
    try:
        if archive.name.endswith(".tar.gz"):
            with tarfile.open(archive, "r:gz") as tf:
                match = next(
                    (
                        m
                        for m in tf.getmembers()
                        if m.isfile() and PurePosixPath(m.name).name == member_name
                    ),
                    None,
                )
                if match is None:
                    raise RuntimeError(f"{member_name} not found in {archive.name}")
                src = tf.extractfile(match)
                if src is None:
                    raise RuntimeError(f"could not read {member_name} from {archive.name}")
                with src, tmp.open("wb") as out:
                    shutil.copyfileobj(src, out)
        elif archive.name.endswith(".zip"):
            with zipfile.ZipFile(archive, "r") as zf:
                match_name = next(
                    (
                        info.filename
                        for info in zf.infolist()
                        if not info.is_dir()
                        and PurePosixPath(info.filename.replace("\\", "/")).name == member_name
                    ),
                    None,
                )
                if match_name is None:
                    raise RuntimeError(f"{member_name} not found in {archive.name}")
                with zf.open(match_name, "r") as src, tmp.open("wb") as out:
                    shutil.copyfileobj(src, out)
        else:
            raise RuntimeError(f"unsupported archive format: {archive.name}")
        tmp.replace(dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def make_executable(path: Path) -> None:
    if os.name != "nt":
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def install_all(plat: str, bin_dir: Path, cache_dir: Path, verify_run: bool = True) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)

    installed: list[tuple[Path, tuple[str, ...]]] = []
    for tool_name, by_plat in ASSETS.items():
        asset = by_plat.get(plat)
        if asset is None and plat == "windows-arm64":
            # Trivy 0.77.0 only publishes windows-64bit, which Windows ARM64 runs under emulation.
            asset = by_plat.get("windows-x64")
        if asset is None:
            raise RuntimeError(f"no {tool_name} binary configured for {plat}")

        print(tool_name)
        cached = fetch_verified(asset.url, cache_dir / asset.archive_name, asset.sha256)
        target = bin_dir / asset.binary_name
        if asset.archive_member:
            extract_binary(cached, asset.archive_member, target)
        else:
            shutil.copyfile(cached, target)
        make_executable(target)
        installed.append((target, asset.version_args))

    if verify_run:
        print()
        print(f"installed into {bin_dir}")
        for binary, args in installed:
            res = subprocess.run(
                [str(binary), *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            first = (res.stdout or res.stderr or "").strip().splitlines()
            print(f"  {binary.name:<18} {first[0] if first else f'exit {res.returncode}'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Install pinned scanner binaries")
    parser.add_argument("--platform", default="auto", help="target platform (e.g. linux-x64, windows-x64)")
    parser.add_argument("--dest", default=str(DEFAULT_BIN), help="destination bin directory")
    parser.add_argument("--cache", default=str(DEFAULT_CACHE), help="archive cache directory")
    parser.add_argument("--no-verify-run", action="store_true", help="skip executing --version checks")
    args = parser.parse_args(argv)

    plat = detect_platform() if args.platform == "auto" else args.platform
    install_all(plat, Path(args.dest), Path(args.cache), verify_run=not args.no_verify_run)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
