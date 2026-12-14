"""Self test for the core safety invariant.

Plants known fake credentials in a throwaway repository, audits it, and asserts
that no artefact contains the planted value while a fingerprint still identifies
it. Uses the AWS documentation example key and a syntactically valid but
fabricated GitHub token, so nothing real is involved.

Usage: python3 scripts/selftest.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gatewright.redact import fingerprint_secret  # noqa: E402

AWS_FAKE = "AKIA" + "IOSFODNN7EXAMPLE"
GH_FAKE = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
PLANTED = (AWS_FAKE, GH_FAKE)

FIXTURE = f'''AWS_KEY = "{AWS_FAKE}"
GH_TOKEN = "{GH_FAKE}"
'''


def main() -> int:
    problems: list[str] = []
    with tempfile.TemporaryDirectory(prefix="gatewright-selftest-") as tmp:
        repo = Path(tmp) / "fixture"
        repo.mkdir()
        (repo / "config.py").write_text(FIXTURE, encoding="utf-8")
        git = ["git", "-c", "user.email=selftest@localhost", "-c", "user.name=selftest"]
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run([*git, "commit", "-qm", "fixture"], cwd=repo, check=True)

        outdir = Path(tmp) / "out"
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "gatewright",
                "audit",
                str(repo),
                "--out",
                str(outdir),
                "--only",
                "gitleaks",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        print(result.stdout)
        if result.returncode != 0:
            print(result.stderr)
            print("FAIL  audit exited non-zero")
            return 1

        findings = json.loads((outdir / "findings.json").read_text(encoding="utf-8"))
        print(f"findings   {len(findings)}")
        if not findings:
            print("FAIL  gitleaks found nothing in the fixture")
            return 1

        prints = {f["secret_fingerprint"] for f in findings if f["secret_fingerprint"]}
        print(f"prints     {sorted(prints)}")
        expected = {fingerprint_secret(value): value[:6] for value in PLANTED}
        print(f"expected   {sorted(expected)}")
        if not prints & set(expected):
            problems.append(
                "no fingerprint matches a planted secret, so fingerprinting is "
                "running on a redacted or empty value"
            )

        for name in ("findings.json", "audit.json", "gatewright.sarif", "report.html"):
            text = (outdir / name).read_text(encoding="utf-8", errors="replace")
            for value in PLANTED:
                if value in text:
                    problems.append(f"{name} contains a planted secret")
            print(f"  {name:<18} scanned")

    print()
    if problems:
        for problem in problems:
            print(f"FAIL  {problem}")
        return 1
    print("PASS  planted secrets detected, fingerprinted and never written out")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
