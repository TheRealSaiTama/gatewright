"""SQLite implementation of the dual-graph store (zero external dependencies)."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from gatewright.redact import mask_text
from gatewright.store.base import (
    ActivityRecord,
    AnchorRecord,
    AssetRecord,
    ConstraintRecord,
    CoverageRecord,
    EvidenceRecord,
    ExplorationEdgeRecord,
    ExplorationNodeRecord,
    FindingRecord,
    GoalRecord,
    TaskRecord,
    TaskScopeRecord,
    build_graph_overview,
    utc_now_iso,
)

_SCHEMA_PATH = Path(__file__).resolve().parent / "migrations" / "sqlite" / "001_init.sql"


def _dumps(obj: Any) -> str:
    return mask_text(json.dumps(obj, ensure_ascii=False)) or "{}"


def _loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


class SQLiteGraphStore:
    def __init__(self, db_path: Path | str) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")

    async def initialize(self) -> None:
        sql = _SCHEMA_PATH.read_text(encoding="utf-8")

        def _init() -> None:
            with self._lock:
                self._conn.executescript(sql)
                self._conn.commit()

        await asyncio.to_thread(_init)

    async def close(self) -> None:
        def _close() -> None:
            with self._lock:
                self._conn.close()

        await asyncio.to_thread(_close)

    def _run(self, fn, *args, **kwargs):
        def _locked():
            with self._lock:
                return fn(*args, **kwargs)

        return asyncio.to_thread(_locked)

    async def create_task(self, task: TaskRecord) -> TaskRecord:
        def _op() -> TaskRecord:
            self._conn.execute(
                """
                INSERT INTO tasks(id, target, mode, status, phase, budget_json, usage_json, threat_model_md, error, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    task.id,
                    task.target,
                    task.mode,
                    task.status,
                    task.phase,
                    _dumps(task.budget),
                    _dumps(task.usage),
                    mask_text(task.threat_model_md),
                    mask_text(task.error),
                    task.created_at,
                    task.updated_at,
                ),
            )
            self._conn.commit()
            return task

        return await self._run(_op)

    def _row_to_task(self, row: sqlite3.Row) -> TaskRecord:
        return TaskRecord(
            id=row["id"],
            target=row["target"],
            mode=row["mode"],
            status=row["status"],
            phase=row["phase"],
            budget=_loads(row["budget_json"], {}),
            usage=_loads(row["usage_json"], {}),
            threat_model_md=row["threat_model_md"],
            error=row["error"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    async def get_task(self, task_id: str) -> TaskRecord | None:
        def _op() -> TaskRecord | None:
            row = self._conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            return self._row_to_task(row) if row else None

        return await self._run(_op)

    async def list_tasks(self, limit: int = 50) -> list[TaskRecord]:
        def _op() -> list[TaskRecord]:
            rows = self._conn.execute(
                "SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self._row_to_task(r) for r in rows]

        return await self._run(_op)

    async def update_task(
        self,
        task_id: str,
        *,
        status: str | None = None,
        phase: str | None = None,
        usage: dict[str, Any] | None = None,
        threat_model_md: str | None = None,
        error: str | None = None,
    ) -> None:
        def _op() -> None:
            fields: list[str] = ["updated_at = ?"]
            params: list[Any] = [utc_now_iso()]
            if status is not None:
                fields.append("status = ?")
                params.append(status)
            if phase is not None:
                fields.append("phase = ?")
                params.append(phase)
            if usage is not None:
                fields.append("usage_json = ?")
                params.append(_dumps(usage))
            if threat_model_md is not None:
                fields.append("threat_model_md = ?")
                params.append(mask_text(threat_model_md))
            if error is not None:
                fields.append("error = ?")
                params.append(mask_text(error))
            params.append(task_id)
            self._conn.execute(f"UPDATE tasks SET {', '.join(fields)} WHERE id = ?", params)
            self._conn.commit()

        await self._run(_op)

    async def upsert_scope(self, scope: TaskScopeRecord) -> TaskScopeRecord:
        def _op() -> TaskScopeRecord:
            self._conn.execute(
                """
                INSERT INTO task_scope(id, task_id, mode, allowed_hosts_json, excluded_paths_json, banned_classes_json, rate_limit_rps, window_start, window_end, ownership_proof_json, signature, verified)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    mode = excluded.mode,
                    allowed_hosts_json = excluded.allowed_hosts_json,
                    excluded_paths_json = excluded.excluded_paths_json,
                    banned_classes_json = excluded.banned_classes_json,
                    rate_limit_rps = excluded.rate_limit_rps,
                    window_start = excluded.window_start,
                    window_end = excluded.window_end,
                    ownership_proof_json = excluded.ownership_proof_json,
                    signature = excluded.signature,
                    verified = excluded.verified
                """,
                (
                    scope.id,
                    scope.task_id,
                    scope.mode,
                    _dumps(scope.allowed_hosts),
                    _dumps(scope.excluded_paths),
                    _dumps(scope.banned_classes),
                    scope.rate_limit_rps,
                    scope.window_start,
                    scope.window_end,
                    _dumps(scope.ownership_proof),
                    scope.signature,
                    1 if scope.verified else 0,
                ),
            )
            self._conn.commit()
            return scope

        return await self._run(_op)

    async def get_scope(self, task_id: str) -> TaskScopeRecord | None:
        def _op() -> TaskScopeRecord | None:
            row = self._conn.execute(
                "SELECT * FROM task_scope WHERE task_id = ?", (task_id,)
            ).fetchone()
            if not row:
                return None
            return TaskScopeRecord(
                id=row["id"],
                task_id=row["task_id"],
                mode=row["mode"],
                allowed_hosts=_loads(row["allowed_hosts_json"], []),
                excluded_paths=_loads(row["excluded_paths_json"], []),
                banned_classes=_loads(row["banned_classes_json"], []),
                rate_limit_rps=float(row["rate_limit_rps"]),
                window_start=row["window_start"],
                window_end=row["window_end"],
                ownership_proof=_loads(row["ownership_proof_json"], {}),
                signature=row["signature"],
                verified=bool(row["verified"]),
            )

        return await self._run(_op)

    async def add_goal(self, goal: GoalRecord) -> GoalRecord:
        def _op() -> GoalRecord:
            self._conn.execute(
                """
                INSERT INTO goals(id, task_id, title, description, status, evidence_refs_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    goal.id,
                    goal.task_id,
                    goal.title,
                    goal.description,
                    goal.status,
                    _dumps(goal.evidence_refs),
                    goal.created_at,
                    goal.updated_at,
                ),
            )
            self._conn.commit()
            return goal

        return await self._run(_op)

    async def list_goals(self, task_id: str) -> list[GoalRecord]:
        def _op() -> list[GoalRecord]:
            rows = self._conn.execute(
                "SELECT * FROM goals WHERE task_id = ? ORDER BY created_at ASC", (task_id,)
            ).fetchall()
            return [
                GoalRecord(
                    id=r["id"],
                    task_id=r["task_id"],
                    title=r["title"],
                    description=r["description"],
                    status=r["status"],
                    evidence_refs=_loads(r["evidence_refs_json"], []),
                    created_at=r["created_at"],
                    updated_at=r["updated_at"],
                )
                for r in rows
            ]

        return await self._run(_op)

    async def update_goal(
        self, goal_id: str, *, status: str, evidence_refs: list[str] | None = None
    ) -> None:
        def _op() -> None:
            if evidence_refs is None:
                self._conn.execute(
                    "UPDATE goals SET status = ?, updated_at = ? WHERE id = ?",
                    (status, utc_now_iso(), goal_id),
                )
            else:
                self._conn.execute(
                    "UPDATE goals SET status = ?, evidence_refs_json = ?, updated_at = ? WHERE id = ?",
                    (status, _dumps(evidence_refs), utc_now_iso(), goal_id),
                )
            self._conn.commit()

        await self._run(_op)

    async def add_constraint(self, constraint: ConstraintRecord) -> ConstraintRecord:
        def _op() -> ConstraintRecord:
            self._conn.execute(
                """
                INSERT INTO constraints(id, task_id, kind, rule, enforced_in, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    constraint.id,
                    constraint.task_id,
                    constraint.kind,
                    constraint.rule,
                    constraint.enforced_in,
                    constraint.created_at,
                ),
            )
            self._conn.commit()
            return constraint

        return await self._run(_op)

    async def list_constraints(self, task_id: str) -> list[ConstraintRecord]:
        def _op() -> list[ConstraintRecord]:
            rows = self._conn.execute(
                "SELECT * FROM constraints WHERE task_id = ? ORDER BY created_at ASC",
                (task_id,),
            ).fetchall()
            return [
                ConstraintRecord(
                    id=r["id"],
                    task_id=r["task_id"],
                    kind=r["kind"],
                    rule=r["rule"],
                    enforced_in=r["enforced_in"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

        return await self._run(_op)

    async def upsert_asset(self, asset: AssetRecord) -> AssetRecord:
        def _op() -> AssetRecord:
            self._conn.execute(
                """
                INSERT INTO assets(id, task_id, kind, name, parent_id, dedup_key, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id, dedup_key) DO UPDATE SET
                    metadata_json = excluded.metadata_json,
                    parent_id = COALESCE(assets.parent_id, excluded.parent_id)
                """,
                (
                    asset.id,
                    asset.task_id,
                    asset.kind,
                    asset.name,
                    asset.parent_id,
                    asset.dedup_key,
                    _dumps(asset.metadata),
                    asset.created_at,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM assets WHERE task_id = ? AND dedup_key = ?",
                (asset.task_id, asset.dedup_key),
            ).fetchone()
            self._conn.commit()
            assert row is not None
            return AssetRecord(
                id=row["id"],
                task_id=row["task_id"],
                kind=row["kind"],
                name=row["name"],
                dedup_key=row["dedup_key"],
                parent_id=row["parent_id"],
                metadata=_loads(row["metadata_json"], {}),
                created_at=row["created_at"],
            )

        return await self._run(_op)

    async def list_assets(self, task_id: str) -> list[AssetRecord]:
        def _op() -> list[AssetRecord]:
            rows = self._conn.execute(
                "SELECT * FROM assets WHERE task_id = ? ORDER BY created_at ASC", (task_id,)
            ).fetchall()
            return [
                AssetRecord(
                    id=r["id"],
                    task_id=r["task_id"],
                    kind=r["kind"],
                    name=r["name"],
                    dedup_key=r["dedup_key"],
                    parent_id=r["parent_id"],
                    metadata=_loads(r["metadata_json"], {}),
                    created_at=r["created_at"],
                )
                for r in rows
            ]

        return await self._run(_op)

    def _row_to_node(self, row: sqlite3.Row) -> ExplorationNodeRecord:
        return ExplorationNodeRecord(
            id=row["id"],
            task_id=row["task_id"],
            kind=row["kind"],
            title=row["title"],
            status=row["status"],
            direction_key=row["direction_key"],
            intent_type=row["intent_type"],
            claimed_by=row["claimed_by"],
            payload=_loads(row["payload_json"], {}),
            result=_loads(row["result_json"], {}),
            step_index=int(row["step_index"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    async def add_node(self, node: ExplorationNodeRecord) -> ExplorationNodeRecord:
        def _op() -> ExplorationNodeRecord:
            self._conn.execute(
                """
                INSERT INTO exploration_nodes(id, task_id, kind, title, status, direction_key, intent_type, claimed_by, payload_json, result_json, step_index, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    node.id,
                    node.task_id,
                    node.kind,
                    mask_text(node.title) or node.title,
                    node.status,
                    node.direction_key,
                    node.intent_type,
                    node.claimed_by,
                    _dumps(node.payload),
                    _dumps(node.result),
                    node.step_index,
                    node.created_at,
                    node.updated_at,
                ),
            )
            self._conn.commit()
            return node

        return await self._run(_op)

    async def update_node(
        self,
        node_id: str,
        *,
        status: str | None = None,
        claimed_by: str | None = None,
        result: dict[str, Any] | None = None,
    ) -> None:
        def _op() -> None:
            fields: list[str] = ["updated_at = ?"]
            params: list[Any] = [utc_now_iso()]
            if status is not None:
                fields.append("status = ?")
                params.append(status)
            if claimed_by is not None:
                fields.append("claimed_by = ?")
                params.append(claimed_by)
            if result is not None:
                fields.append("result_json = ?")
                params.append(_dumps(result))
            params.append(node_id)
            self._conn.execute(
                f"UPDATE exploration_nodes SET {', '.join(fields)} WHERE id = ?", params
            )
            self._conn.commit()

        await self._run(_op)

    async def claim_next_intent(
        self, task_id: str, worker_id: str
    ) -> ExplorationNodeRecord | None:
        def _op() -> ExplorationNodeRecord | None:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    """
                    SELECT * FROM exploration_nodes
                    WHERE task_id = ? AND kind = 'intent' AND status = 'pending'
                    ORDER BY step_index ASC, created_at ASC
                    LIMIT 1
                    """,
                    (task_id,),
                ).fetchone()
                if row is None:
                    self._conn.commit()
                    return None
                now = utc_now_iso()
                self._conn.execute(
                    """
                    UPDATE exploration_nodes
                    SET status = 'claimed', claimed_by = ?, updated_at = ?
                    WHERE id = ? AND status = 'pending'
                    """,
                    (worker_id, now, row["id"]),
                )
                updated = self._conn.execute(
                    "SELECT * FROM exploration_nodes WHERE id = ?", (row["id"],)
                ).fetchone()
                self._conn.commit()
                return self._row_to_node(updated) if updated else None
            except Exception:
                self._conn.rollback()
                raise

        return await self._run(_op)

    async def reclaim_stale_intents(self, task_id: str) -> int:
        def _op() -> int:
            cur = self._conn.execute(
                """
                UPDATE exploration_nodes
                SET status = 'pending', claimed_by = NULL, updated_at = ?
                WHERE task_id = ? AND kind = 'intent' AND status = 'claimed'
                """,
                (utc_now_iso(), task_id),
            )
            self._conn.commit()
            return cur.rowcount

        return await self._run(_op)

    async def list_nodes(
        self, task_id: str, *, kind: str | None = None, status: str | None = None
    ) -> list[ExplorationNodeRecord]:
        def _op() -> list[ExplorationNodeRecord]:
            clauses = ["task_id = ?"]
            params: list[Any] = [task_id]
            if kind is not None:
                clauses.append("kind = ?")
                params.append(kind)
            if status is not None:
                clauses.append("status = ?")
                params.append(status)
            rows = self._conn.execute(
                f"SELECT * FROM exploration_nodes WHERE {' AND '.join(clauses)} ORDER BY step_index ASC, created_at ASC",
                params,
            ).fetchall()
            return [self._row_to_node(r) for r in rows]

        return await self._run(_op)

    async def add_edge(self, edge: ExplorationEdgeRecord) -> ExplorationEdgeRecord:
        def _op() -> ExplorationEdgeRecord:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO exploration_edges(id, task_id, from_node_id, to_node_id, edge_type, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    edge.id,
                    edge.task_id,
                    edge.from_node_id,
                    edge.to_node_id,
                    edge.edge_type,
                    edge.created_at,
                ),
            )
            self._conn.commit()
            return edge

        return await self._run(_op)

    async def list_edges(self, task_id: str) -> list[ExplorationEdgeRecord]:
        def _op() -> list[ExplorationEdgeRecord]:
            rows = self._conn.execute(
                "SELECT * FROM exploration_edges WHERE task_id = ? ORDER BY created_at ASC",
                (task_id,),
            ).fetchall()
            return [
                ExplorationEdgeRecord(
                    id=r["id"],
                    task_id=r["task_id"],
                    from_node_id=r["from_node_id"],
                    to_node_id=r["to_node_id"],
                    edge_type=r["edge_type"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

        return await self._run(_op)

    async def add_anchor(self, anchor: AnchorRecord) -> AnchorRecord:
        def _op() -> AnchorRecord:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO anchors(id, task_id, node_id, asset_id, relation, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    anchor.id,
                    anchor.task_id,
                    anchor.node_id,
                    anchor.asset_id,
                    anchor.relation,
                    anchor.created_at,
                ),
            )
            self._conn.commit()
            return anchor

        return await self._run(_op)

    async def list_anchors(self, task_id: str) -> list[AnchorRecord]:
        def _op() -> list[AnchorRecord]:
            rows = self._conn.execute(
                "SELECT * FROM anchors WHERE task_id = ? ORDER BY created_at ASC",
                (task_id,),
            ).fetchall()
            return [
                AnchorRecord(
                    id=r["id"],
                    task_id=r["task_id"],
                    node_id=r["node_id"],
                    asset_id=r["asset_id"],
                    relation=r["relation"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

        return await self._run(_op)

    def _row_to_finding(self, row: sqlite3.Row) -> FindingRecord:
        return FindingRecord(
            id=row["id"],
            task_id=row["task_id"],
            fingerprint=row["fingerprint"],
            tool=row["tool"],
            rule_id=row["rule_id"],
            title=row["title"],
            severity=row["severity"],
            message=row["message"],
            file=row["file"],
            line=row["line"],
            end_line=row["end_line"],
            snippet=row["snippet"],
            secret_fingerprint=row["secret_fingerprint"],
            cwe=_loads(row["cwe_json"], []),
            references=_loads(row["references_json"], []),
            status=row["status"],
            reachability=row["reachability"],
            triage_note=row["triage_note"],
            fix_patch=row["fix_patch"],
            asset_id=row["asset_id"],
            node_id=row["node_id"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    async def upsert_finding(self, finding: FindingRecord) -> FindingRecord:
        def _op() -> FindingRecord:
            self._conn.execute(
                """
                INSERT INTO findings(id, task_id, fingerprint, tool, rule_id, title, severity, message, file, line, end_line, snippet, secret_fingerprint, cwe_json, references_json, status, reachability, triage_note, fix_patch, asset_id, node_id, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id, fingerprint) DO UPDATE SET
                    snippet = COALESCE(excluded.snippet, findings.snippet),
                    triage_note = COALESCE(excluded.triage_note, findings.triage_note),
                    fix_patch = COALESCE(excluded.fix_patch, findings.fix_patch),
                    updated_at = excluded.updated_at
                """,
                (
                    finding.id,
                    finding.task_id,
                    finding.fingerprint,
                    finding.tool,
                    finding.rule_id,
                    mask_text(finding.title) or finding.title,
                    finding.severity,
                    mask_text(finding.message) or "",
                    finding.file,
                    finding.line,
                    finding.end_line,
                    mask_text(finding.snippet),
                    finding.secret_fingerprint,
                    _dumps(finding.cwe),
                    _dumps(finding.references),
                    finding.status,
                    finding.reachability,
                    mask_text(finding.triage_note),
                    mask_text(finding.fix_patch),
                    finding.asset_id,
                    finding.node_id,
                    finding.created_at,
                    finding.updated_at,
                ),
            )
            row = self._conn.execute(
                "SELECT * FROM findings WHERE task_id = ? AND fingerprint = ?",
                (finding.task_id, finding.fingerprint),
            ).fetchone()
            self._conn.commit()
            assert row is not None
            return self._row_to_finding(row)

        return await self._run(_op)

    async def list_findings(self, task_id: str) -> list[FindingRecord]:
        def _op() -> list[FindingRecord]:
            rows = self._conn.execute(
                "SELECT * FROM findings WHERE task_id = ? ORDER BY created_at ASC",
                (task_id,),
            ).fetchall()
            return [self._row_to_finding(r) for r in rows]

        return await self._run(_op)

    async def update_finding(
        self,
        finding_id: str,
        *,
        status: str | None = None,
        reachability: str | None = None,
        triage_note: str | None = None,
        fix_patch: str | None = None,
    ) -> None:
        def _op() -> None:
            fields: list[str] = ["updated_at = ?"]
            params: list[Any] = [utc_now_iso()]
            if status is not None:
                fields.append("status = ?")
                params.append(status)
            if reachability is not None:
                fields.append("reachability = ?")
                params.append(reachability)
            if triage_note is not None:
                fields.append("triage_note = ?")
                params.append(mask_text(triage_note))
            if fix_patch is not None:
                fields.append("fix_patch = ?")
                params.append(mask_text(fix_patch))
            params.append(finding_id)
            self._conn.execute(
                f"UPDATE findings SET {', '.join(fields)} WHERE id = ?", params
            )
            self._conn.commit()

        await self._run(_op)

    async def add_evidence(self, evidence: EvidenceRecord) -> EvidenceRecord:
        def _op() -> EvidenceRecord:
            self._conn.execute(
                """
                INSERT INTO finding_evidence(id, task_id, finding_id, kind, location, quote, replay_command, expected, actual, http_request, http_response, validator_verdict, validator_notes, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence.id,
                    evidence.task_id,
                    evidence.finding_id,
                    evidence.kind,
                    evidence.location,
                    mask_text(evidence.quote),
                    mask_text(evidence.replay_command),
                    mask_text(evidence.expected),
                    mask_text(evidence.actual),
                    mask_text(evidence.http_request),
                    mask_text(evidence.http_response),
                    evidence.validator_verdict,
                    mask_text(evidence.validator_notes),
                    evidence.created_at,
                ),
            )
            self._conn.commit()
            return evidence

        return await self._run(_op)

    async def list_evidence(
        self, task_id: str, *, finding_id: str | None = None
    ) -> list[EvidenceRecord]:
        def _op() -> list[EvidenceRecord]:
            if finding_id is None:
                rows = self._conn.execute(
                    "SELECT * FROM finding_evidence WHERE task_id = ? ORDER BY created_at ASC",
                    (task_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM finding_evidence WHERE task_id = ? AND finding_id = ? ORDER BY created_at ASC",
                    (task_id, finding_id),
                ).fetchall()
            return [
                EvidenceRecord(
                    id=r["id"],
                    task_id=r["task_id"],
                    finding_id=r["finding_id"],
                    kind=r["kind"],
                    location=r["location"],
                    quote=r["quote"],
                    replay_command=r["replay_command"],
                    expected=r["expected"],
                    actual=r["actual"],
                    http_request=r["http_request"],
                    http_response=r["http_response"],
                    validator_verdict=r["validator_verdict"],
                    validator_notes=r["validator_notes"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

        return await self._run(_op)

    async def update_evidence_verdict(
        self, evidence_id: str, *, verdict: str, notes: str | None = None
    ) -> None:
        def _op() -> None:
            self._conn.execute(
                """
                UPDATE finding_evidence
                SET validator_verdict = ?, validator_notes = ?
                WHERE id = ?
                """,
                (verdict, mask_text(notes), evidence_id),
            )
            self._conn.commit()

        await self._run(_op)

    async def log_activity(self, event: ActivityRecord) -> ActivityRecord:
        def _op() -> ActivityRecord:
            self._conn.execute(
                """
                INSERT INTO activity(id, task_id, actor, action, detail_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    event.id,
                    event.task_id,
                    event.actor,
                    event.action,
                    _dumps(event.detail),
                    event.created_at,
                ),
            )
            self._conn.commit()
            return event

        return await self._run(_op)

    async def list_activity(
        self, task_id: str, *, limit: int = 200
    ) -> list[ActivityRecord]:
        def _op() -> list[ActivityRecord]:
            rows = self._conn.execute(
                "SELECT * FROM activity WHERE task_id = ? ORDER BY created_at ASC LIMIT ?",
                (task_id, limit),
            ).fetchall()
            return [
                ActivityRecord(
                    id=r["id"],
                    task_id=r["task_id"],
                    actor=r["actor"],
                    action=r["action"],
                    detail=_loads(r["detail_json"], {}),
                    created_at=r["created_at"],
                )
                for r in rows
            ]

        return await self._run(_op)

    async def upsert_coverage(self, cov: CoverageRecord) -> CoverageRecord:
        def _op() -> CoverageRecord:
            self._conn.execute(
                """
                INSERT INTO coverage(id, task_id, direction_key, direction_type, asset_id, status, intent_node_id, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id, direction_key) DO UPDATE SET
                    status = excluded.status,
                    intent_node_id = COALESCE(excluded.intent_node_id, coverage.intent_node_id),
                    updated_at = excluded.updated_at
                """,
                (
                    cov.id,
                    cov.task_id,
                    cov.direction_key,
                    cov.direction_type,
                    cov.asset_id,
                    cov.status,
                    cov.intent_node_id,
                    cov.updated_at,
                ),
            )
            self._conn.commit()
            return cov

        return await self._run(_op)

    async def list_coverage(self, task_id: str) -> list[CoverageRecord]:
        def _op() -> list[CoverageRecord]:
            rows = self._conn.execute(
                "SELECT * FROM coverage WHERE task_id = ? ORDER BY direction_key ASC",
                (task_id,),
            ).fetchall()
            return [
                CoverageRecord(
                    id=r["id"],
                    task_id=r["task_id"],
                    direction_key=r["direction_key"],
                    direction_type=r["direction_type"],
                    asset_id=r["asset_id"],
                    status=r["status"],
                    intent_node_id=r["intent_node_id"],
                    updated_at=r["updated_at"],
                )
                for r in rows
            ]

        return await self._run(_op)

    async def get_graph_overview(self, task_id: str) -> dict[str, Any]:
        return await build_graph_overview(self, task_id)
