"""Asyncio dual-graph Engine implementing the closed planner/worker/validator loop."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from gatewright import __version__
from gatewright.agents.llm import LLMBudget, LLMRouter
from gatewright.agents.repo_tools import RepoToolkit
from gatewright.agents.roles import GoalsAgent, PlannerAgent, ValidatorAgent, WorkerAgent
from gatewright.clone import CloneError, clean_env, clone
from gatewright.evidence.validator import FreshValidator
from gatewright.models import Finding
from gatewright.normalize import parse
from gatewright.ownership.gate import OwnershipError, OwnershipGate
from gatewright.ownership.scope import ScopeArtifact, ScopeError, verify_scope_artifact
from gatewright.proxy.sandbox import SandboxRunner
from gatewright.proxy.tool_proxy import BudgetExhaustedError, ProxyBudgets, ToolBlockedError, ToolProxy
from gatewright.redact import mask_text
from gatewright.scanners import SCANNERS, Scanner, ScannerRun, tool_version
from gatewright.store.base import (
    ActivityRecord,
    AnchorRecord,
    AssetRecord,
    CoverageRecord,
    ExplorationEdgeRecord,
    ExplorationNodeRecord,
    FindingRecord,
    GraphStore,
    TaskRecord,
    TaskScopeRecord,
    new_id,
)
from gatewright.engine.events import EventBus
from gatewright.web.prober import WebProber

MAX_REPORT_BYTES = 256 * 1024 * 1024
TOOLS_BIN = Path(__file__).resolve().parents[3] / "tools" / "bin"


def _cache_root() -> Path:
    explicit = os.environ.get("GATEWRIGHT_CACHE_DIR")
    if explicit:
        root = Path(explicit)
        root.mkdir(parents=True, exist_ok=True)
        return root
    base = (
        os.environ.get("XDG_CACHE_HOME")
        or os.environ.get("LOCALAPPDATA")
        or str(Path.home() / ".cache")
    )
    root = Path(base) / "gatewright"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _workdir_base() -> Path | None:
    explicit = os.environ.get("GATEWRIGHT_WORKDIR")
    if not explicit:
        return None
    root = Path(explicit)
    root.mkdir(parents=True, exist_ok=True)
    return root


def _scanner_env(workdir: Path) -> dict[str, str]:
    env = clean_env(workdir)
    extra_paths: list[str] = []
    if TOOLS_BIN.is_dir():
        extra_paths.append(str(TOOLS_BIN))
    py_bin = Path(sys.executable).parent
    if py_bin.is_dir():
        extra_paths.append(str(py_bin))
    if extra_paths:
        env["PATH"] = os.pathsep.join([*extra_paths, env["PATH"]])
    cache = _cache_root()
    env["XDG_CACHE_HOME"] = str(cache)
    env["TRIVY_CACHE_DIR"] = str(cache / "trivy")
    env["SEMGREP_SEND_METRICS"] = "off"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _rmtree(path: Path) -> None:
    def _clear_readonly(func, target_path: str, _exc: object) -> None:
        try:
            os.chmod(target_path, stat.S_IWRITE)
            func(target_path)
        except OSError:
            pass

    if not path.exists():
        return
    try:
        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=_clear_readonly)
        else:
            shutil.rmtree(path, onerror=_clear_readonly)
    except OSError:
        pass


@dataclass
class EngineRunResult:
    task_id: str
    workdir: Path
    kept: bool
    error: str | None
    runs: list[ScannerRun]
    versions: dict[str, str | None]
    findings: list[Finding]
    overview: dict[str, Any]
    threat_model_md: str | None
    evidence_by_finding: dict[str, list[dict[str, Any]]]


class TaskEngine:
    """Runs or resumes a dual-graph Gatewright security audit task."""

    def __init__(
        self,
        store: GraphStore,
        *,
        bus: EventBus | None = None,
        llm: LLMRouter | None = None,
        worker_count: int = 3,
        signing_key: bytes | None = None,
    ) -> None:
        self.store = store
        self.bus = bus or EventBus()
        self.llm = llm or LLMRouter()
        self.worker_count = max(1, worker_count)
        self.signing_key = signing_key

    async def execute_task(
        self,
        *,
        target: str,
        mode: str = "repo",
        only: tuple[str, ...] = (),
        keep: bool = False,
        scope: ScopeArtifact | None = None,
        task_id: str | None = None,
        budgets: ProxyBudgets | None = None,
    ) -> EngineRunResult:
        await self.store.initialize()
        tid = task_id or new_id("task")
        workdir = Path(tempfile.mkdtemp(prefix="gatewright-", dir=_workdir_base()))
        env = _scanner_env(workdir)
        proxy_budgets = budgets or ProxyBudgets()

        existing_task = await self.store.get_task(tid)
        if existing_task is None:
            await self.store.create_task(
                TaskRecord(
                    id=tid,
                    target=target,
                    mode=mode,
                    status="running",
                    phase="init",
                    budget={
                        "max_tool_calls": proxy_budgets.max_tool_calls,
                        "max_http_requests": proxy_budgets.max_http_requests,
                        "max_tokens": self.llm.budget.max_tokens,
                    },
                )
            )
        else:
            await self.store.update_task(tid, status="running")

        await self.bus.publish(tid, "task_started", {"target": target, "mode": mode})

        # Enforce Ownership Gate before any outbound network activity.
        gate = OwnershipGate(signing_key=self.signing_key)
        resolved_scope: ScopeArtifact
        if mode == "url":
            if scope is None:
                stored_scope = await self.store.get_scope(tid)
                if stored_scope and stored_scope.signature:
                    scope = ScopeArtifact(
                        task_id=tid,
                        mode=stored_scope.mode,
                        allowed_hosts=stored_scope.allowed_hosts,
                        excluded_paths=stored_scope.excluded_paths,
                        banned_classes=stored_scope.banned_classes,
                        rate_limit_rps=stored_scope.rate_limit_rps,
                        window_start=stored_scope.window_start or "",
                        window_end=stored_scope.window_end or "",
                        ownership_proof=stored_scope.ownership_proof,
                        signature=stored_scope.signature,
                    )
            if scope is None:
                err = "ownership gate blocked URL mode: verified signed scope is required"
                await self.store.update_task(tid, status="failed", phase="ownership_gate", error=err)
                await self.bus.publish(tid, "task_failed", {"error": err})
                await self.bus.close_stream(tid)
                if not keep:
                    _rmtree(workdir)
                return EngineRunResult(
                    task_id=tid,
                    workdir=workdir,
                    kept=keep,
                    error=err,
                    runs=[],
                    versions={},
                    findings=[],
                    overview=await self.store.get_graph_overview(tid),
                    threat_model_md=None,
                    evidence_by_finding={},
                )
            try:
                verify_scope_artifact(scope, signing_key=self.signing_key)
            except ScopeError as exc:
                err = f"ownership gate rejected scope: {exc}"
                await self.store.update_task(tid, status="failed", phase="ownership_gate", error=err)
                await self.bus.publish(tid, "task_failed", {"error": err})
                await self.bus.close_stream(tid)
                if not keep:
                    _rmtree(workdir)
                return EngineRunResult(
                    task_id=tid,
                    workdir=workdir,
                    kept=keep,
                    error=err,
                    runs=[],
                    versions={},
                    findings=[],
                    overview=await self.store.get_graph_overview(tid),
                    threat_model_md=None,
                    evidence_by_finding={},
                )
            resolved_scope = scope
        else:
            resolved_scope = scope or gate.issue_repo_scope(task_id=tid, target=target)

        await self.store.upsert_scope(
            TaskScopeRecord(
                id=new_id("scope"),
                task_id=tid,
                mode=resolved_scope.mode,
                allowed_hosts=resolved_scope.allowed_hosts,
                excluded_paths=resolved_scope.excluded_paths,
                banned_classes=resolved_scope.banned_classes,
                rate_limit_rps=resolved_scope.rate_limit_rps,
                window_start=resolved_scope.window_start,
                window_end=resolved_scope.window_end,
                ownership_proof=resolved_scope.ownership_proof,
                signature=resolved_scope.signature,
                verified=bool(resolved_scope.ownership_proof.get("verified")),
            )
        )

        async def _on_activity(actor: str, action: str, detail: dict[str, Any]) -> None:
            await self.store.log_activity(
                ActivityRecord(
                    id=new_id("act"),
                    task_id=tid,
                    actor=actor,
                    action=action,
                    detail=detail,
                )
            )
            await self.bus.publish(tid, action, {"actor": actor, **detail})

        proxy = ToolProxy(
            task_id=tid,
            workdir=workdir,
            scope=resolved_scope,
            signing_key=self.signing_key,
            budgets=proxy_budgets,
            on_activity=_on_activity,
        )

        runs: list[ScannerRun] = []
        versions: dict[str, str | None] = {}
        error_msg: str | None = None
        repo_tools: RepoToolkit | None = None
        web_prober: WebProber | None = None

        try:
            # Step 1: Goals & constraints (skip if already seeded on resume)
            if not await self.store.list_goals(tid):
                goals, _constraints = await GoalsAgent(self.store, self.llm).seed(tid, target, mode)
                await self.bus.publish(
                    tid, "goals_seeded", {"goals": [g.title for g in goals]}
                )

            # Reclaim any intents interrupted mid-flight if resuming
            reclaimed = await self.store.reclaim_stale_intents(tid)
            if reclaimed:
                await _on_activity("engine", "resume_reclaimed_intents", {"count": reclaimed})

            # Step 2: Seed facts
            if mode == "repo":
                repo = workdir / "repo"
                await self.store.update_task(tid, phase="seed_clone")
                await asyncio.to_thread(clone, target, repo, 900)
                repo_tools = RepoToolkit(repo, proxy)

                await self.store.update_task(tid, phase="seed_scanners")
                runs, versions = await self._seed_repo_scanners(
                    tid, repo, workdir, env, proxy, only=only, keep=keep
                )
                await self._seed_repo_directions(tid, repo_tools)
            else:
                await self.store.update_task(tid, phase="seed_surface")
                web_prober = WebProber(proxy)
                await self._seed_url_directions(tid, target)

            # Step 3: Closed Planner -> Worker loop
            await self.store.update_task(tid, phase="explore")
            planner = PlannerAgent(self.store, self.llm)
            worker_agent = WorkerAgent(
                store=self.store,
                proxy=proxy,
                llm=self.llm,
                repo_tools=repo_tools,
                web_prober=web_prober,
                sandbox=SandboxRunner(),
            )
            await self._run_planner_worker_loop(
                tid, target=target, planner=planner, worker=worker_agent
            )

            # Step 4: Fresh-context Validator pass (Evidence Gate)
            await self.store.update_task(tid, phase="validate")
            fresh_validator = FreshValidator(
                store=self.store,
                proxy=proxy,
                repo_tools=repo_tools,
                llm=self.llm,
            )
            outcomes = await ValidatorAgent(self.store, fresh_validator).validate_all(tid)
            for out in outcomes:
                await self.bus.publish(
                    tid,
                    "finding_validated",
                    {
                        "finding_id": out.finding_id,
                        "verdict": out.verdict,
                        "status": out.finding_status,
                    },
                )

            # Step 5: Prove goals strictly backed by evidence refs
            proved = await planner.prove_goals_with_evidence(tid)
            await self.bus.publish(tid, "goals_proved", {"proved_goal_ids": proved})
            await self.store.update_task(
                tid,
                status="completed",
                phase="done",
                usage={
                    "tool_calls": proxy.budgets.tool_calls_used,
                    "http_requests": proxy.budgets.http_requests_used,
                    "llm_tokens": self.llm.budget.tokens_used,
                    "llm_turns": self.llm.budget.turns_used,
                },
            )
        except (CloneError, OwnershipError, ToolBlockedError, BudgetExhaustedError) as exc:
            error_msg = str(exc)
            await self.store.update_task(tid, status="failed", error=error_msg)
        except Exception as exc:  # noqa: BLE001
            error_msg = f"{type(exc).__name__}: {exc}"
            await self.store.update_task(tid, status="failed", error=error_msg)
        finally:
            if not keep:
                _rmtree(workdir)

        task_row = await self.store.get_task(tid)
        overview = await self.store.get_graph_overview(tid)
        stored_findings = await self.store.list_findings(tid)
        all_evidence = await self.store.list_evidence(tid)
        ev_by_finding: dict[str, list[dict[str, Any]]] = {}
        ev_ids_by_finding: dict[str, list[str]] = {}
        for ev in all_evidence:
            ev_ids_by_finding.setdefault(ev.finding_id, []).append(ev.id)
            ev_by_finding.setdefault(ev.finding_id, []).append(
                {
                    "id": ev.id,
                    "kind": ev.kind,
                    "location": ev.location,
                    "quote": ev.quote,
                    "replay_command": ev.replay_command,
                    "expected": ev.expected,
                    "actual": ev.actual,
                    "validator_verdict": ev.validator_verdict,
                    "validator_notes": ev.validator_notes,
                }
            )

        out_findings: list[Finding] = []
        for rec in stored_findings:
            out_findings.append(
                Finding(
                    tool=rec.tool,
                    rule_id=rec.rule_id,
                    title=rec.title,
                    severity=rec.severity,
                    message=rec.message,
                    file=rec.file,
                    line=rec.line,
                    end_line=rec.end_line,
                    snippet=rec.snippet,
                    secret_fingerprint=rec.secret_fingerprint,
                    cwe=tuple(rec.cwe),
                    references=tuple(rec.references),
                    status=rec.status,
                    reachability=rec.reachability,
                    triage_note=rec.triage_note,
                    fix_patch=rec.fix_patch,
                    evidence_ids=tuple(ev_ids_by_finding.get(rec.id, [])),
                )
            )
        out_findings.sort(key=lambda f: f.sort_key())

        await self.bus.publish(
            tid,
            "task_finished",
            {"status": "failed" if error_msg else "completed", "error": error_msg},
        )
        await self.bus.close_stream(tid)
        return EngineRunResult(
            task_id=tid,
            workdir=workdir,
            kept=keep,
            error=error_msg,
            runs=runs,
            versions=versions,
            findings=out_findings,
            overview=overview,
            threat_model_md=task_row.threat_model_md if task_row else None,
            evidence_by_finding=ev_by_finding,
        )

    async def _seed_repo_scanners(
        self,
        task_id: str,
        repo: Path,
        workdir: Path,
        env: dict[str, str],
        proxy: ToolProxy,
        *,
        only: tuple[str, ...],
        keep: bool,
    ) -> tuple[list[ScannerRun], dict[str, str | None]]:
        repo_asset = await self.store.upsert_asset(
            AssetRecord(
                id=new_id("asset"),
                task_id=task_id,
                kind="repo",
                name=repo.name,
                dedup_key="repo:root",
            )
        )
        runs: list[ScannerRun] = []
        versions: dict[str, str | None] = {}
        selected = [s for s in SCANNERS if not only or s.name in only]

        for scanner in selected:
            if scanner.config is not None and not scanner.config.exists():
                runs.append(
                    ScannerRun(name=scanner.name, skipped=f"missing config file {scanner.config}")
                )
                continue
            resolved = shutil.which(scanner.binary, path=env.get("PATH"))
            if resolved is None:
                runs.append(
                    ScannerRun(name=scanner.name, skipped=f"{scanner.binary} is not installed")
                )
                continue
            versions[scanner.name] = await asyncio.to_thread(
                tool_version, scanner, env, resolved
            )
            run = await self._run_scanner_through_proxy(
                scanner, repo, workdir, env, resolved, proxy
            )
            run.version = versions[scanner.name]
            runs.append(run)
            output = run.output_path
            try:
                if output is None or not output.exists():
                    run.skipped = "scanner produced no report"
                    continue
                size = output.stat().st_size
                if size > MAX_REPORT_BYTES:
                    run.skipped = f"report too large ({size} bytes)"
                    continue
                try:
                    parsed = parse(scanner.name, output, repo)
                except (json.JSONDecodeError, OSError, KeyError, TypeError, ValueError) as exc:
                    run.skipped = f"unparsable report: {exc}"
                    continue

                for item in parsed:
                    await self._ingest_seed_finding(task_id, repo_asset.id, item)
                await self.bus.publish(
                    task_id,
                    "scanner_done",
                    {"scanner": scanner.name, "findings_count": len(parsed)},
                )
            finally:
                if not keep and output is not None:
                    output.unlink(missing_ok=True)
        return runs, versions

    async def _run_scanner_through_proxy(
        self,
        scanner: Scanner,
        repo: Path,
        outdir: Path,
        env: dict[str, str],
        executable: str,
        proxy: ToolProxy,
    ) -> ScannerRun:
        out = outdir / scanner.output
        argv = [
            executable,
            *[
                arg.format(repo=str(repo), out=str(out), config=str(scanner.config or ""))
                for arg in scanner.build_argv
            ],
        ]
        res = await proxy.run_command(
            argv, env=env, cwd=outdir, timeout=scanner.timeout, actor="seed_scanner"
        )
        return ScannerRun(
            name=scanner.name,
            argv=res.argv,
            exit_code=res.exit_code,
            duration_s=res.duration_s,
            output_path=out,
            stderr_tail=res.stderr[-500:],
        )

    async def _ingest_seed_finding(
        self, task_id: str, repo_asset_id: str, finding: Finding
    ) -> None:
        asset_id = repo_asset_id
        if finding.file:
            akind = "dependency" if finding.tool == "osv-scanner" else "file"
            asset = await self.store.upsert_asset(
                AssetRecord(
                    id=new_id("asset"),
                    task_id=task_id,
                    kind=akind,
                    name=finding.file,
                    parent_id=repo_asset_id,
                    dedup_key=f"{akind}:{finding.file}",
                )
            )
            asset_id = asset.id

        fnode = await self.store.add_node(
            ExplorationNodeRecord(
                id=new_id("fnode"),
                task_id=task_id,
                kind="finding",
                title=f"{finding.tool}:{finding.rule_id}",
                status="done",
                payload={"tool": finding.tool, "rule_id": finding.rule_id, "file": finding.file},
            )
        )
        await self.store.add_anchor(
            AnchorRecord(
                id=new_id("anch"),
                task_id=task_id,
                node_id=fnode.id,
                asset_id=asset_id,
                relation="observed_on",
            )
        )
        await self.store.upsert_finding(
            FindingRecord(
                id=new_id("find"),
                task_id=task_id,
                fingerprint=finding.fingerprint(),
                tool=finding.tool,
                rule_id=finding.rule_id,
                title=finding.title,
                severity=finding.severity,
                message=finding.message,
                file=finding.file,
                line=finding.line,
                end_line=finding.end_line,
                snippet=finding.snippet,
                secret_fingerprint=finding.secret_fingerprint,
                cwe=list(finding.cwe),
                references=list(finding.references),
                status="unconfirmed",
                reachability="unverified",
                asset_id=asset_id,
                node_id=fnode.id,
            )
        )

    async def _seed_repo_directions(self, task_id: str, repo_tools: RepoToolkit) -> None:
        findings = await self.store.list_findings(task_id)
        directions = [("repo_threat_model", "repo_threat_model")]
        if any(f.secret_fingerprint or f.tool == "gitleaks" for f in findings):
            directions.append(("repo_triage_secrets", "repo_triage_secrets"))
        if any(not f.secret_fingerprint and f.tool in ("semgrep", "trivy") and f.line for f in findings):
            directions.append(("repo_reachability_code", "repo_reachability_code"))
        if any(f.tool == "osv-scanner" or (f.tool == "trivy" and not f.secret_fingerprint and not f.line) for f in findings):
            directions.append(("repo_dependency_audit", "repo_dependency_audit"))

        for dkey, dtype in directions:
            await self.store.upsert_coverage(
                CoverageRecord(
                    id=new_id("cov"),
                    task_id=task_id,
                    direction_key=dkey,
                    direction_type=dtype,
                    status="uncovered",
                )
            )

    async def _seed_url_directions(self, task_id: str, target_url: str) -> None:
        host = urlparse(target_url).hostname or target_url
        domain_asset = await self.store.upsert_asset(
            AssetRecord(
                id=new_id("asset"),
                task_id=task_id,
                kind="domain",
                name=host,
                dedup_key=f"domain:{host}",
            )
        )
        for dkey, dtype in (
            (f"url_passive:{host}", "url_passive_recon"),
            (f"url_headers_cors:{host}", "url_safe_headers_cors"),
            (f"url_discovery:{host}", "url_endpoint_discovery"),
        ):
            await self.store.upsert_coverage(
                CoverageRecord(
                    id=new_id("cov"),
                    task_id=task_id,
                    direction_key=dkey,
                    direction_type=dtype,
                    asset_id=domain_asset.id,
                    status="uncovered",
                )
            )

    async def _run_planner_worker_loop(
        self,
        task_id: str,
        *,
        target: str,
        planner: PlannerAgent,
        worker: WorkerAgent,
    ) -> None:
        step_index = 0
        for _round in range(12):
            specs = await planner.plan_next(task_id, step_index)
            pending = await self.store.list_nodes(task_id, kind="intent", status="pending")
            if not specs and not pending:
                break

            for spec in specs:
                step_index += 1
                inode = await self.store.add_node(
                    ExplorationNodeRecord(
                        id=new_id("intent"),
                        task_id=task_id,
                        kind="intent",
                        title=spec.title,
                        status="pending",
                        direction_key=spec.direction_key,
                        intent_type=spec.intent_type,
                        payload=spec.payload or {},
                        step_index=step_index,
                    )
                )
                await self.store.upsert_coverage(
                    CoverageRecord(
                        id=new_id("cov"),
                        task_id=task_id,
                        direction_key=spec.direction_key,
                        direction_type=spec.intent_type,
                        asset_id=spec.asset_id,
                        status="in_progress",
                        intent_node_id=inode.id,
                    )
                )
                if spec.asset_id:
                    await self.store.add_anchor(
                        AnchorRecord(
                            id=new_id("anch"),
                            task_id=task_id,
                            node_id=inode.id,
                            asset_id=spec.asset_id,
                            relation="targets",
                        )
                    )
                await self.bus.publish(
                    task_id,
                    "intent_emitted",
                    {"intent_id": inode.id, "type": spec.intent_type, "title": spec.title},
                )

            async def _worker_loop(worker_idx: int) -> None:
                worker_id = f"worker-{worker_idx}"
                while True:
                    intent = await self.store.claim_next_intent(task_id, worker_id)
                    if intent is None:
                        return
                    await self.bus.publish(
                        task_id,
                        "intent_claimed",
                        {
                            "intent_id": intent.id,
                            "worker": worker_id,
                            "type": intent.intent_type,
                        },
                    )
                    try:
                        res = await worker.execute_intent(task_id, intent, target=target)
                        await self.store.update_node(intent.id, status="done", result=res)
                        await self.bus.publish(
                            task_id,
                            "intent_done",
                            {"intent_id": intent.id, "worker": worker_id, "result": res},
                        )
                    except (ToolBlockedError, BudgetExhaustedError) as exc:
                        await self.store.update_node(
                            intent.id, status="failed", result={"error": str(exc)}
                        )
                        if intent.direction_key and intent.intent_type:
                            await self.store.upsert_coverage(
                                CoverageRecord(
                                    id=new_id("cov"),
                                    task_id=task_id,
                                    direction_key=intent.direction_key,
                                    direction_type=intent.intent_type,
                                    status="blocked",
                                    intent_node_id=intent.id,
                                )
                            )
                        raise

            await asyncio.gather(
                *[_worker_loop(i + 1) for i in range(self.worker_count)]
            )
