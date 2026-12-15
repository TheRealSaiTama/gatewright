"""Gatewright HTTP/SSE API (shared service + FastAPI adapter + stdlib fallback)."""

from __future__ import annotations

import asyncio
import json
import mimetypes
import threading
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from gatewright import __version__
from gatewright.engine.events import EventBus
from gatewright.engine.loop import TaskEngine
from gatewright.models import SEVERITIES, Finding
from gatewright.ownership.gate import OwnershipError, OwnershipGate
from gatewright.ownership.scope import ScopeArtifact
from gatewright.report import render as render_html_report
from gatewright.sarif import build as build_sarif
from gatewright.store.base import GraphStore, TaskRecord, new_id
from gatewright.store.factory import open_store

_API_DIR = Path(__file__).resolve().parent
_CONSOLE_HTML = (_API_DIR / "console.html").read_text(encoding="utf-8")
_STATIC_DIR = _API_DIR / "static"


def _static_file(rel_path: str) -> tuple[bytes, str] | None:
    """Resolve a built SPA static asset safely within _STATIC_DIR."""
    if not _STATIC_DIR.is_dir():
        return None
    clean = rel_path.lstrip("/") or "index.html"
    try:
        root_resolved = _STATIC_DIR.resolve()
        candidate = (root_resolved / clean).resolve()
        if not candidate.is_relative_to(root_resolved) or not candidate.is_file():
            return None
        mime, _ = mimetypes.guess_type(str(candidate))
        return candidate.read_bytes(), (mime or "application/octet-stream")
    except OSError:
        return None


def _index_html() -> bytes:
    found = _static_file("index.html")
    if found is not None:
        return found[0]
    return _CONSOLE_HTML.encode("utf-8")


class GatewrightService:
    """Backend service shared by FastAPI and the zero-dependency HTTP server."""

    def __init__(
        self,
        store: GraphStore,
        bus: EventBus | None = None,
        *,
        signing_key: bytes | None = None,
    ) -> None:
        self.store = store
        self.bus = bus or EventBus()
        self.signing_key = signing_key
        self._bg_tasks: dict[str, asyncio.Task[Any]] = {}

    async def initialize(self) -> None:
        await self.store.initialize()

    async def start_task(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        target = str(body.get("target") or "").strip()
        mode = str(body.get("mode") or "repo").strip().lower()
        only = tuple(body.get("only") or ())
        if not target:
            return 400, {"error": "target is required"}
        if mode not in ("repo", "url"):
            return 400, {"error": "mode must be 'repo' or 'url'"}

        scope_obj: ScopeArtifact | None = None
        if body.get("scope"):
            scope_obj = ScopeArtifact.from_json(json.dumps(body["scope"]))

        tid = str(body.get("task_id") or new_id("task"))
        await self.store.create_task(
            TaskRecord(id=tid, target=target, mode=mode, status="running", phase="init")
        )
        engine = TaskEngine(self.store, bus=self.bus, signing_key=self.signing_key)
        task = asyncio.create_task(
            engine.execute_task(
                target=target,
                mode=mode,
                only=only,
                scope=scope_obj,
                task_id=tid,
            )
        )
        self._bg_tasks[tid] = task
        return 202, {"task_id": tid, "target": target, "mode": mode, "status": "running"}

    async def wait_all(self) -> None:
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks.values(), return_exceptions=True)

    async def list_tasks(self) -> dict[str, Any]:
        tasks = await self.store.list_tasks()
        return {"tasks": [asdict(t) for t in tasks]}

    async def get_task_detail(self, task_id: str) -> tuple[int, dict[str, Any]]:
        task = await self.store.get_task(task_id)
        if task is None:
            return 404, {"error": "task not found"}
        overview = await self.store.get_graph_overview(task_id)
        return 200, {"task": asdict(task), "overview": overview}

    async def get_task_graph(self, task_id: str) -> tuple[int, dict[str, Any]]:
        task = await self.store.get_task(task_id)
        if task is None:
            return 404, {"error": "task not found"}
        goals = await self.store.list_goals(task_id)
        constraints = await self.store.list_constraints(task_id)
        assets = await self.store.list_assets(task_id)
        nodes = await self.store.list_nodes(task_id)
        edges = await self.store.list_edges(task_id)
        anchors = await self.store.list_anchors(task_id)
        coverage = await self.store.list_coverage(task_id)
        activity = await self.store.list_activity(task_id, limit=500)
        scope = await self.store.get_scope(task_id)
        return 200, {
            "task": asdict(task),
            "scope": asdict(scope) if scope else None,
            "goals": [asdict(g) for g in goals],
            "constraints": [asdict(c) for c in constraints],
            "assets": [asdict(a) for a in assets],
            "nodes": [asdict(n) for n in nodes],
            "edges": [asdict(e) for e in edges],
            "anchors": [asdict(a) for a in anchors],
            "coverage": [asdict(c) for c in coverage],
            "activity": [asdict(a) for a in activity],
        }

    async def get_task_findings(self, task_id: str) -> tuple[int, dict[str, Any]]:
        task = await self.store.get_task(task_id)
        if task is None:
            return 404, {"error": "task not found"}
        findings = await self.store.list_findings(task_id)
        evidence = await self.store.list_evidence(task_id)
        ev_map: dict[str, list[dict[str, Any]]] = {}
        for ev in evidence:
            ev_map.setdefault(ev.finding_id, []).append(asdict(ev))
        confirmed = [asdict(f) for f in findings if f.status == "confirmed"]
        appendix = [asdict(f) for f in findings if f.status != "confirmed"]
        return 200, {
            "confirmed_total": len(confirmed),
            "appendix_total": len(appendix),
            "confirmed": confirmed,
            "appendix": appendix,
            "evidence_by_finding": ev_map,
        }

    async def export_task_artifact(
        self, task_id: str, kind: str
    ) -> tuple[int, bytes, str]:
        task = await self.store.get_task(task_id)
        if task is None:
            return 404, json.dumps({"error": "task not found"}).encode("utf-8"), "application/json"
        records = await self.store.list_findings(task_id)
        evidence = await self.store.list_evidence(task_id)
        ev_ids: dict[str, list[str]] = {}
        for ev in evidence:
            ev_ids.setdefault(ev.finding_id, []).append(ev.id)
        models = [
            Finding(
                tool=r.tool,
                rule_id=r.rule_id,
                title=r.title,
                severity=r.severity,
                message=r.message,
                file=r.file,
                line=r.line,
                end_line=r.end_line,
                snippet=r.snippet,
                secret_fingerprint=r.secret_fingerprint,
                cwe=tuple(r.cwe),
                references=tuple(r.references),
                status=r.status,
                reachability=r.reachability,
                triage_note=r.triage_note,
                fix_patch=r.fix_patch,
                evidence_ids=tuple(ev_ids.get(r.id, [])),
            )
            for r in records
        ]
        if kind == "sarif":
            data = build_sarif(models, {})
            return 200, json.dumps(data, indent=2).encode("utf-8"), "application/sarif+json"
        if kind == "findings":
            data = [asdict(m) for m in models]
            return 200, json.dumps(data, indent=2).encode("utf-8"), "application/json"
        if kind == "report":
            meta = {
                "target": task.target,
                "mode": task.mode,
                "generated_at": task.updated_at,
                "gatewright_version": __version__,
                "threat_model_md": task.threat_model_md,
                "counts": {
                    s: sum(1 for m in models if m.severity == s) for s in SEVERITIES
                },
            }
            return 200, render_html_report(models, meta).encode("utf-8"), "text/html; charset=utf-8"
        return 404, b"unknown export", "text/plain"

    def create_challenge(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        target = str(body.get("target") or "").strip()
        if not target:
            return 400, {"error": "target is required"}
        gate = OwnershipGate(signing_key=self.signing_key)
        try:
            ch = gate.create_challenge(target)
        except OwnershipError as exc:
            return 400, {"error": str(exc)}
        return 200, asdict(ch)

    def verify_scope(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        target = str(body.get("target") or "").strip()
        method = str(body.get("method") or "").strip()
        token = str(body.get("token") or "").strip()
        task_id = str(body.get("task_id") or new_id("task"))
        if not (target and method and token):
            return 400, {"error": "target, method, and token are required"}
        gate = OwnershipGate(signing_key=self.signing_key)
        try:
            artifact = gate.verify_url_target(
                task_id=task_id,
                target_url=target,
                method=method,
                expected_token=token,
                excluded_paths=list(body.get("excluded_paths") or []),
                rate_limit_rps=float(body.get("rate_limit_rps", 2.0)),
                deep_opt_in=bool(body.get("deep_opt_in", False)),
            )
        except OwnershipError as exc:
            return 403, {"error": str(exc)}
        return 200, json.loads(artifact.to_json())


def create_fastapi_app(db_target: str | Path = "gatewright.db"):
    """Build FastAPI app when `fastapi` is installed."""
    from fastapi import FastAPI, HTTPException
    from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

    store = open_store(db_target)
    service = GatewrightService(store)
    app = FastAPI(title="Gatewright API", version=__version__)

    @app.on_event("startup")
    async def _startup() -> None:
        await service.initialize()

    @app.on_event("shutdown")
    async def _shutdown() -> None:
        await store.close()

    @app.get("/", response_class=HTMLResponse)
    async def console():
        return Response(content=_index_html(), media_type="text/html; charset=utf-8")

    @app.get("/landing", response_class=HTMLResponse)
    async def landing():
        return Response(content=_index_html(), media_type="text/html; charset=utf-8")

    @app.get("/assets/{asset_path:path}")
    async def static_asset(asset_path: str):
        found = _static_file(f"assets/{asset_path}")
        if found is None:
            raise HTTPException(status_code=404, detail="asset not found")
        payload, mime = found
        return Response(content=payload, media_type=mime)

    @app.get("/screenshots/{asset_path:path}")
    async def screenshot_asset(asset_path: str):
        found = _static_file(f"screenshots/{asset_path}")
        if found is None:
            raise HTTPException(status_code=404, detail="screenshot not found")
        payload, mime = found
        return Response(content=payload, media_type=mime)

    @app.get("/favicon.svg")
    async def favicon_svg():
        found = _static_file("favicon.svg")
        if found is None:
            raise HTTPException(status_code=404, detail="favicon not found")
        payload, mime = found
        return Response(content=payload, media_type=mime)

    @app.get("/health")
    async def health() -> dict[str, bool]:
        return {"ok": True}

    @app.post("/scope/challenge")
    async def challenge(body: dict[str, Any]):
        code, data = service.create_challenge(body)
        return JSONResponse(status_code=code, content=data)

    @app.post("/scope/verify")
    async def verify(body: dict[str, Any]):
        code, data = service.verify_scope(body)
        return JSONResponse(status_code=code, content=data)

    @app.post("/tasks")
    async def create_task(body: dict[str, Any]):
        code, data = await service.start_task(body)
        return JSONResponse(status_code=code, content=data)

    @app.get("/tasks")
    async def list_tasks():
        return await service.list_tasks()

    @app.get("/tasks/{task_id}")
    async def get_task(task_id: str):
        code, data = await service.get_task_detail(task_id)
        if code != 200:
            raise HTTPException(status_code=code, detail=data["error"])
        return data

    @app.get("/tasks/{task_id}/graph")
    async def get_graph(task_id: str):
        code, data = await service.get_task_graph(task_id)
        if code != 200:
            raise HTTPException(status_code=code, detail=data["error"])
        return data

    @app.get("/tasks/{task_id}/findings")
    async def get_findings(task_id: str):
        code, data = await service.get_task_findings(task_id)
        if code != 200:
            raise HTTPException(status_code=code, detail=data["error"])
        return data

    @app.get("/tasks/{task_id}/export/{kind}")
    async def export_artifact(task_id: str, kind: str):
        code, payload, mime = await service.export_task_artifact(task_id, kind)
        if code != 200:
            raise HTTPException(status_code=code, detail="export unavailable")
        return Response(content=payload, media_type=mime)

    @app.get("/tasks/{task_id}/events")
    async def stream_events(task_id: str):
        async def _gen():
            task = await service.store.get_task(task_id)
            hist = service.bus.history(task_id)
            if not hist and task and task.status in ("completed", "failed"):
                from gatewright.engine.events import TaskEvent

                yield TaskEvent(
                    task_id=task_id,
                    event_type="task_started",
                    data={"target": task.target, "mode": task.mode},
                ).to_sse()
                for act in await service.store.list_activity(task_id, limit=200):
                    yield TaskEvent(
                        task_id=task_id,
                        event_type=act.action,
                        data={"actor": act.actor, **act.detail},
                        timestamp=act.created_at,
                    ).to_sse()
                yield TaskEvent(
                    task_id=task_id,
                    event_type="task_finished",
                    data={"status": task.status, "error": task.error},
                ).to_sse()
                return
            async for evt in service.bus.subscribe(task_id, replay=True):
                yield evt.to_sse()
                if evt.event_type in ("task_finished", "task_failed"):
                    break

        return StreamingResponse(_gen(), media_type="text/event-stream")

    return app


def create_stdlib_server(
    db_target: str | Path = "gatewright.db",
    *,
    host: str = "127.0.0.1",
    port: int = 8080,
):
    """Zero-dependency HTTP/SSE server sharing GatewrightService."""
    loop = asyncio.new_event_loop()
    store = open_store(db_target)
    service = GatewrightService(store)

    ready = threading.Event()

    def _run_loop() -> None:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(service.initialize())
        ready.set()
        loop.run_forever()
        loop.run_until_complete(service.wait_all())
        loop.run_until_complete(store.close())
        loop.close()

    thread = threading.Thread(target=_run_loop, daemon=True)
    thread.start()
    ready.wait(timeout=10.0)

    def _call(coro):
        return asyncio.run_coroutine_threadsafe(coro, loop).result(timeout=30.0)

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(self, status: int, payload: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            self._send_bytes(
                status,
                json.dumps(data).encode("utf-8"),
                "application/json; charset=utf-8",
            )

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                parsed = json.loads(raw.decode("utf-8"))
                return parsed if isinstance(parsed, dict) else {}
            except (UnicodeDecodeError, json.JSONDecodeError):
                return {}

        def _stream_sse(self, task_id: str) -> None:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()

            hist = service.bus.history(task_id)
            task = _call(service.store.get_task(task_id))
            if hist:
                for evt in hist:
                    self.wfile.write(evt.to_sse().encode("utf-8"))
                self.wfile.flush()
                if any(e.event_type in ("task_finished", "task_failed") for e in hist):
                    return
            elif task and task.status in ("completed", "failed"):
                from gatewright.engine.events import TaskEvent

                self.wfile.write(
                    TaskEvent(
                        task_id=task_id,
                        event_type="task_started",
                        data={"target": task.target, "mode": task.mode},
                    )
                    .to_sse()
                    .encode("utf-8")
                )
                for act in _call(service.store.list_activity(task_id, limit=200)):
                    self.wfile.write(
                        TaskEvent(
                            task_id=task_id,
                            event_type=act.action,
                            data={"actor": act.actor, **act.detail},
                            timestamp=act.created_at,
                        )
                        .to_sse()
                        .encode("utf-8")
                    )
                self.wfile.write(
                    TaskEvent(
                        task_id=task_id,
                        event_type="task_finished",
                        data={"status": task.status, "error": task.error},
                    )
                    .to_sse()
                    .encode("utf-8")
                )
                self.wfile.flush()
                return

            # Task is actively running: stream new live events until finished.
            seen = len(hist)
            while True:
                curr_hist = service.bus.history(task_id)
                while seen < len(curr_hist):
                    evt = curr_hist[seen]
                    seen += 1
                    try:
                        self.wfile.write(evt.to_sse().encode("utf-8"))
                        self.wfile.flush()
                    except OSError:
                        return
                    if evt.event_type in ("task_finished", "task_failed"):
                        return
                curr_task = _call(service.store.get_task(task_id))
                if curr_task and curr_task.status in ("completed", "failed") and seen >= len(service.bus.history(task_id)):
                    return
                threading.Event().wait(0.25)

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/", "/landing", "/landing/"):
                self._send_bytes(HTTPStatus.OK, _index_html(), "text/html; charset=utf-8")
                return
            if path.startswith("/assets/") or path.startswith("/screenshots/") or path in ("/favicon.svg", "/vite.svg"):
                found = _static_file(path)
                if found is not None:
                    self._send_bytes(HTTPStatus.OK, found[0], found[1])
                    return
            if path == "/health":
                self._send_json(200, {"ok": True})
                return
            if path == "/tasks":
                self._send_json(200, _call(service.list_tasks()))
                return
            parts = [p for p in path.split("/") if p]
            if len(parts) == 2 and parts[0] == "tasks":
                code, data = _call(service.get_task_detail(parts[1]))
                self._send_json(code, data)
                return
            if len(parts) == 3 and parts[0] == "tasks":
                tid, sub = parts[1], parts[2]
                if sub == "graph":
                    code, data = _call(service.get_task_graph(tid))
                    self._send_json(code, data)
                    return
                if sub == "findings":
                    code, data = _call(service.get_task_findings(tid))
                    self._send_json(code, data)
                    return
                if sub == "events":
                    self._stream_sse(tid)
                    return
            if len(parts) == 4 and parts[0] == "tasks" and parts[2] == "export":
                code, payload, mime = _call(service.export_task_artifact(parts[1], parts[3]))
                self._send_bytes(code, payload, mime)
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            body = self._read_json()
            if path == "/scope/challenge":
                code, data = service.create_challenge(body)
                self._send_json(code, data)
                return
            if path == "/scope/verify":
                code, data = service.verify_scope(body)
                self._send_json(code, data)
                return
            if path == "/tasks":
                code, data = _call(service.start_task(body))
                self._send_json(code, data)
                return
            self._send_json(404, {"error": "not found"})

    server = ThreadingHTTPServer((host, port), _Handler)

    def close_all() -> None:
        server.shutdown()
        server.server_close()
        loop.call_soon_threadsafe(loop.stop)
        thread.join(timeout=10.0)

    return server, service, close_all
