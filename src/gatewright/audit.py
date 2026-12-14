"""Audit orchestration backed by the dual-graph TaskEngine and Evidence Gate.

Invariants enforced end to end:
  * nothing from the target repository is ever executed, built or installed on host
  * every subprocess and HTTP probe passes through ToolProxy with stripped env
  * URL targets require verified signed OwnershipGate proof before any packet
  * confirmed findings require fresh-context Validator replay success
  * raw secrets never reach any output artefact, log, or SQL store
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from gatewright import __version__
from gatewright.engine.events import EventBus
from gatewright.engine.loop import (
    EngineRunResult,
    TaskEngine,
    _cache_root,
    _workdir_base,
)
from gatewright.models import SEVERITIES
from gatewright.ownership.scope import ScopeArtifact
from gatewright.redact import mask_text
from gatewright.report import render
from gatewright.sarif import build
from gatewright.store.factory import open_store


def _build_meta_and_write_outputs(
    *,
    target: str,
    mode: str,
    outdir: Path,
    db_target: str,
    result: EngineRunResult,
) -> dict[str, Any]:
    ordered = sorted(result.findings, key=lambda f: f.sort_key())
    confirmed = [f for f in ordered if f.status == "confirmed"]
    appendix = [f for f in ordered if f.status != "confirmed"]

    meta: dict[str, Any] = {
        "task_id": result.task_id,
        "target": target,
        "mode": mode,
        "gatewright_version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "workdir": str(result.workdir),
        "kept": result.kept,
        "db": db_target,
        "error": result.error,
        "tools": [
            {
                "name": run.name,
                "version": run.version,
                "argv": run.argv,
                "exit_code": run.exit_code,
                "duration_s": round(run.duration_s, 2),
                "stderr_tail": mask_text(run.stderr_tail) or "",
                "skipped": run.skipped,
            }
            for run in result.runs
        ],
        "counts": {
            name: sum(1 for finding in ordered if finding.severity == name)
            for name in SEVERITIES
        },
        "total": len(ordered),
        "confirmed_counts": {
            name: sum(1 for finding in confirmed if finding.severity == name)
            for name in SEVERITIES
        },
        "confirmed_total": len(confirmed),
        "appendix_counts": {
            name: sum(1 for finding in appendix if finding.severity == name)
            for name in SEVERITIES
        },
        "appendix_total": len(appendix),
        "goals": result.overview.get("goals", []),
        "threat_model_md": result.threat_model_md,
        "engine_overview": result.overview,
    }

    (outdir / "findings.json").write_text(
        json.dumps([asdict(finding) for finding in ordered], indent=2), encoding="utf-8"
    )
    (outdir / "audit.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    (outdir / "gatewright.sarif").write_text(
        json.dumps(build(ordered, result.versions), indent=2), encoding="utf-8"
    )
    (outdir / "report.html").write_text(render(ordered, meta), encoding="utf-8")
    (outdir / "graph.json").write_text(
        json.dumps(
            {
                "overview": result.overview,
                "evidence_by_finding": result.evidence_by_finding,
                "threat_model_md": result.threat_model_md,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return meta


async def audit_async(
    target: str,
    outdir: Path,
    only: tuple[str, ...] = (),
    keep: bool = False,
    *,
    mode: str = "repo",
    scope: ScopeArtifact | None = None,
    db_url: str | Path | None = None,
    task_id: str | None = None,
    bus: EventBus | None = None,
    signing_key: bytes | None = None,
) -> dict[str, Any]:
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    db_target = str(db_url or (outdir / "gatewright.db"))
    store = open_store(db_target)
    try:
        engine = TaskEngine(store, bus=bus, signing_key=signing_key)
        result = await engine.execute_task(
            target=target,
            mode=mode,
            only=only,
            keep=keep,
            scope=scope,
            task_id=task_id,
        )
        return _build_meta_and_write_outputs(
            target=target,
            mode=mode,
            outdir=outdir,
            db_target=db_target,
            result=result,
        )
    finally:
        await store.close()


def audit(
    target: str,
    outdir: Path,
    only: tuple[str, ...] = (),
    keep: bool = False,
    *,
    mode: str = "repo",
    scope: ScopeArtifact | None = None,
    db_url: str | Path | None = None,
    task_id: str | None = None,
    signing_key: bytes | None = None,
) -> dict[str, Any]:
    return asyncio.run(
        audit_async(
            target=target,
            outdir=outdir,
            only=only,
            keep=keep,
            mode=mode,
            scope=scope,
            db_url=db_url,
            task_id=task_id,
            signing_key=signing_key,
        )
    )
