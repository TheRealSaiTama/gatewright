from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gatewright.audit import audit
from gatewright.models import Finding
from gatewright.report import render
from gatewright.sarif import build


class SarifAndReportTests(unittest.TestCase):
    def test_sarif_structure_and_report_escaping(self) -> None:
        findings = [
            Finding(
                tool="semgrep",
                rule_id="xss-rule",
                title='<script>alert("xss")</script>',
                severity="high",
                message="Unsafe sink <img src=x onerror=alert(1)>",
                file="src/app.js",
                line=7,
                end_line=9,
                snippet="<script>evil()</script>",
                cwe=("CWE-79",),
                references=("https://example.com/advisory", "javascript:alert(1)"),
            ),
            Finding(
                tool="gitleaks",
                rule_id="github-pat",
                title="Token",
                severity="critical",
                message="Credential committed",
                file=".env",
                line=1,
                secret_fingerprint="sha256:deadbeef1234:len=40",
            ),
        ]
        sarif = build(findings, {"semgrep": "1.189.0", "gitleaks": "8.30.1"})
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 2)
        total_results = sum(len(run["results"]) for run in sarif["runs"])
        self.assertEqual(total_results, 2)

        html_doc = render(findings, {"target": "https://example.com/repo", "generated_at": "now", "gatewright_version": "0.1.0"})
        self.assertNotIn("<script>alert", html_doc)
        self.assertNotIn("javascript:alert(1)", html_doc)
        self.assertIn("&lt;script&gt;", html_doc)
        self.assertIn("sha256:deadbeef1234:len=40", html_doc)


class AuditIntegrationTests(unittest.TestCase):
    def test_audit_writes_artefacts_and_cleans_workdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "target"
            repo.mkdir()
            (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.email=test@localhost",
                    "-c",
                    "user.name=test",
                    "commit",
                    "-qm",
                    "init",
                ],
                cwd=repo,
                check=True,
            )

            outdir = root / "out"
            meta = audit(str(repo), outdir, only=("gitleaks",), keep=False)
            self.assertIsNone(meta["error"])
            self.assertFalse(Path(meta["workdir"]).exists())
            for name in ("findings.json", "audit.json", "gatewright.sarif", "report.html"):
                self.assertTrue((outdir / name).is_file(), f"missing {name}")
            loaded_meta = json.loads((outdir / "audit.json").read_text(encoding="utf-8"))
            self.assertEqual(loaded_meta["total"], 0)

    def test_audit_uses_explicit_cache_dir(self) -> None:
        from gatewright.audit import _cache_root

        with tempfile.TemporaryDirectory() as tmp:
            target_cache = Path(tmp) / "custom-cache"
            with mock.patch.dict(
                "os.environ", {"GATEWRIGHT_CACHE_DIR": str(target_cache)}
            ):
                resolved = _cache_root()
            self.assertEqual(resolved, target_cache)
            self.assertTrue(target_cache.is_dir())

    def test_audit_uses_explicit_workdir_base(self) -> None:
        from gatewright.audit import _workdir_base

        with tempfile.TemporaryDirectory() as tmp:
            target_work = Path(tmp) / "custom-work"
            with mock.patch.dict(
                "os.environ", {"GATEWRIGHT_WORKDIR": str(target_work)}
            ):
                resolved = _workdir_base()
            self.assertEqual(resolved, target_work)
            self.assertTrue(target_work.is_dir())
