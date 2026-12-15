from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gatewright.api.app import create_stdlib_server


class ApiAndSseConsoleTests(unittest.TestCase):
    def test_http_api_task_graph_findings_and_sse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "sample"
            repo.mkdir()
            (repo / "main.py").write_text(
                'API_TOKEN = "' + "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + '"\n',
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
                    "init",
                ],
                cwd=repo,
                check=True,
            )

            server, _service, close_all = create_stdlib_server(
                root / "api.db", host="127.0.0.1", port=0
            )
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                with urllib.request.urlopen(f"{base}/", timeout=5) as r:
                    html_index = r.read().decode("utf-8")
                    self.assertIn("Gatewright", html_index)
                with urllib.request.urlopen(f"{base}/landing", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertIn("Gatewright", r.read().decode("utf-8"))
                with urllib.request.urlopen(f"{base}/screenshots/vault.png", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get_content_type(), "image/png")
                    self.assertTrue(r.read(8).startswith(b"\x89PNG"))
                with urllib.request.urlopen(f"{base}/favicon.svg", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(r.headers.get_content_type(), "image/svg+xml")
                    self.assertIn("#0a0a0c", r.read().decode("utf-8"))
                asset_match = re.search(r"/assets/[^\"'>\s]+\.js", html_index)
                if asset_match:
                    with urllib.request.urlopen(f"{base}{asset_match.group(0)}", timeout=5) as r:
                        self.assertEqual(r.status, 200)
                with urllib.request.urlopen(f"{base}/health", timeout=5) as r:
                    self.assertEqual(json.loads(r.read()), {"ok": True})

                req = urllib.request.Request(
                    f"{base}/tasks",
                    data=json.dumps({"target": str(repo), "mode": "repo", "only": ["gitleaks"]}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    self.assertEqual(r.status, 202)
                    tid = json.loads(r.read())["task_id"]

                status = "running"
                for _ in range(240):
                    with urllib.request.urlopen(f"{base}/tasks/{tid}", timeout=5) as r:
                        detail = json.loads(r.read())
                    status = detail["task"]["status"]
                    if status in ("completed", "failed"):
                        break
                    time.sleep(0.15)
                self.assertEqual(status, "completed")

                with urllib.request.urlopen(f"{base}/tasks/{tid}/graph", timeout=5) as r:
                    graph = json.loads(r.read())
                self.assertGreaterEqual(len(graph["goals"]), 3)
                self.assertGreaterEqual(len(graph["assets"]), 1)

                with urllib.request.urlopen(f"{base}/tasks/{tid}/findings", timeout=5) as r:
                    f_data = json.loads(r.read())
                self.assertGreaterEqual(f_data["confirmed_total"], 1)

                with urllib.request.urlopen(f"{base}/tasks/{tid}/events", timeout=5) as r:
                    sse_body = r.read().decode("utf-8")
                self.assertIn("event: task_started", sse_body)
                self.assertIn("event: task_finished", sse_body)

                with urllib.request.urlopen(f"{base}/tasks/{tid}/export/sarif", timeout=5) as r:
                    sarif = json.loads(r.read())
                self.assertEqual(sarif["version"], "2.1.0")
                with urllib.request.urlopen(f"{base}/tasks/{tid}/export/report", timeout=5) as r:
                    self.assertIn("Gatewright report", r.read().decode("utf-8"))
                with urllib.request.urlopen(f"{base}/favicon.svg", timeout=5) as r:
                    self.assertIn("<svg", r.read().decode("utf-8"))
            finally:
                close_all()
                thread.join(timeout=5.0)
