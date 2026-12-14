from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gatewright.audit import audit
from gatewright.models import Finding
from gatewright.store.base import (
    AssetRecord,
    ExplorationNodeRecord,
    FindingRecord,
    TaskRecord,
    new_id,
)
from gatewright.store.sqlite_store import SQLiteGraphStore


class StoreAndResumeTests(unittest.TestCase):
    def test_sqlite_dual_graph_atomic_claim_and_crash_resume(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                store = SQLiteGraphStore(Path(tmp) / "test.db")
                await store.initialize()
                try:
                    tid = "task_resume_1"
                    await store.create_task(TaskRecord(id=tid, target="/tmp/repo", mode="repo"))
                    asset = await store.upsert_asset(
                        AssetRecord(
                            id=new_id("asset"),
                            task_id=tid,
                            kind="file",
                            name="app.py",
                            dedup_key="file:app.py",
                        )
                    )
                    # Duplicate dedup_key returns existing asset id
                    asset2 = await store.upsert_asset(
                        AssetRecord(
                            id=new_id("asset"),
                            task_id=tid,
                            kind="file",
                            name="app.py",
                            dedup_key="file:app.py",
                        )
                    )
                    self.assertEqual(asset.id, asset2.id)

                    intent = await store.add_node(
                        ExplorationNodeRecord(
                            id="int_1",
                            task_id=tid,
                            kind="intent",
                            title="Trace app.py",
                            status="pending",
                            direction_key="dir_1",
                            intent_type="repo_reachability_code",
                            step_index=1,
                        )
                    )
                    claimed = await store.claim_next_intent(tid, "worker-1")
                    self.assertIsNotNone(claimed)
                    self.assertEqual(claimed.id, intent.id)
                    self.assertIsNone(await store.claim_next_intent(tid, "worker-2"))

                    # Simulate crash recovery reclaiming stale claimed intents
                    reclaimed = await store.reclaim_stale_intents(tid)
                    self.assertEqual(reclaimed, 1)
                    reclaimed_again = await store.claim_next_intent(tid, "worker-3")
                    self.assertIsNotNone(reclaimed_again)
                    self.assertEqual(reclaimed_again.claimed_by, "worker-3")
                finally:
                    await store.close()

        asyncio.run(_run())


class FixtureRepoDryRunTests(unittest.TestCase):
    def test_tiny_fixture_repo_end_to_end_with_confirmed_and_appendix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "tiny-vuln-app"
            repo.mkdir()
            prod_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
            test_tok = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
            (repo / "app.py").write_text(
                "import os\n"
                "from flask import Flask, request\n"
                "app = Flask(__name__)\n"
                f'GH_PROD = "{prod_tok}"\n'
                "@app.route('/run')\n"
                "def run_cmd():\n"
                "    return os.system(request.args.get('cmd', ''))\n",
                encoding="utf-8",
            )
            (repo / "tests").mkdir()
            (repo / "tests" / "test_fixture.py").write_text(
                f'FAKE_TEST_GH = "{test_tok}"\n',
                encoding="utf-8",
            )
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
                    "fixture",
                ],
                cwd=repo,
                check=True,
            )

            outdir = root / "out"
            meta = audit(str(repo), outdir, only=("gitleaks",))
            self.assertIsNone(meta["error"])
            self.assertGreaterEqual(meta["confirmed_total"], 1)
            self.assertGreaterEqual(meta["appendix_total"], 1)
            self.assertTrue(meta["threat_model_md"])
            self.assertTrue((outdir / "graph.json").is_file())
            self.assertTrue((outdir / "gatewright.db").is_file())

            findings = json.loads((outdir / "findings.json").read_text(encoding="utf-8"))
            statuses = {f["file"]: f["status"] for f in findings}
            self.assertEqual(statuses.get("app.py"), "confirmed")
            self.assertEqual(statuses.get("tests/test_fixture.py"), "rejected")

            html = (outdir / "report.html").read_text(encoding="utf-8")
            self.assertIn("Confirmed Findings", html)
            self.assertIn("Appendix: Unconfirmed", html)
            self.assertIn("Threat Model", html)
            self.assertNotIn(prod_tok, html)
            self.assertNotIn(test_tok, html)
