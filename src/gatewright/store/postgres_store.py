"""PostgreSQL implementation of the dual-graph store using psycopg v3 async."""

from __future__ import annotations

import json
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

_SCHEMA_PATH = Path(__file__).resolve().parent / "migrations" / "postgres" / "001_init.sql"


def _dumps(obj: Any) -> str:
    return mask_text(json.dumps(obj, ensure_ascii=False)) or "{}"


def _loads(val: Any, default: Any) -> Any:
    if val is None:
        return default
    if isinstance(val, (dict, list)):
        return val
    try:
        return json.loads(val)
    except (TypeError, json.JSONDecodeError):
        return default


class PostgresGraphStore:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self._conn: Any = None

    async def _get_conn(self) -> Any:
        if self._conn is None:
            try:
                import psycopg
                from psycopg.rows import dict_row
            except ImportError as exc:
                raise RuntimeError(
                    "PostgreSQL support requires psycopg (`pip install gatewright[server]`)"
                ) from exc
            self._conn = await psycopg.AsyncConnection.connect(
                self.dsn, row_factory=dict_row, autocommit=True
            )
        return self._conn

    async def initialize(self) -> None:
        conn = await self._get_conn()
        sql = _SCHEMA_PATH.read_text(encoding="utf-8")
        await conn.execute(sql)

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    async def create_task(self, task: TaskRecord) -> TaskRecord:
        conn = await self._get_conn()
        await conn.execute(
            """
            INSERT INTO tasks(id, target, mode, status, phase, budget_json, usage_json, threat_model_md, error, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, %s)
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
        return task

    def _row_to_task(self, row: dict[str, Any]) -> TaskRecord:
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
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    async def get_task(self, task_id: str) -> TaskRecord | None:
        conn = await self._get_conn()
        cur = await conn.execute("SELECT * FROM tasks WHERE id = %s", (task_id,))
        row = await cur.fetchone()
        return self._row_to_task(row) if row else None

    async def list_tasks(self, limit: int = 50) -> list[TaskRecord]:
        conn = await self._get_conn()
        cur = await conn.execute(
            "SELECT * FROM tasks ORDER BY created_at DESC LIMIT %s", (limit,)
        )
        return [self._row_to_task(r) for r in await cur.fetchall()]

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
        conn = await self._get_conn()
        fields: list[str] = ["updated_at = %s"]
        params: list[Any] = [utc_now_iso()]
        if status is not None:
            fields.append("status = %s")
            params.append(status)
        if phase is not None:
            fields.append("phase = %s")
            params.append(phase)
        if usage is not None:
            fields.append("usage_json = %s::jsonb")
            params.append(_dumps(usage))
        if threat_model_md is not None:
            fields.append("threat_model_md = %s")
            params.append(mask_text(threat_model_md))
        if error is not None:
            fields.append("error = %s")
            params.append(mask_text(error))
        params.append(task_id)
        await conn.execute(f"UPDATE tasks SET {', '.join(fields)} WHERE id = %s", params)

    async def upsert_scope(self, scope: TaskScopeRecord) -> TaskScopeRecord:
        conn = await self._get_conn()
        await conn.execute(
            """
            INSERT INTO task_scope(id, task_id, mode, allowed_hosts_json, excluded_paths_json, banned_classes_json, rate_limit_rps, window_start, window_end, ownership_proof_json, signature, verified)
            VALUES (%s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s, %s, %s, %s::jsonb, %s, %s)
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
                scope.verified,
            ),
        )
        return scope

    async def get_scope(self, task_id: str) -> TaskScopeRecord | None:
        conn = await self._get_conn()
        cur = await conn.execute("SELECT * FROM task_scope WHERE task_id = %s", (task_id,))
        row = await cur.fetchone()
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
            window_start=str(row["window_start"]) if row["window_start"] else None,
            window_end=str(row["window_end"]) if row["window_end"] else None,
            ownership_proof=_loads(row["ownership_proof_json"], {}),
            signature=row["signature"],
            verified=bool(row["verified"]),
        )

    async def add_goal(self, goal: GoalRecord) -> GoalRecord:
        conn = await self._get_conn()
        await conn.execute(
            """
            INSERT INTO goals(id, task_id, title, description, status, evidence_refs_json, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s)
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
        return goal

    async def list_goals(self, task_id: str) -> list[GoalRecord]:
        conn = await self._get_conn()
        cur = await conn.execute(
            "SELECT * FROM goals WHERE task_id = %s ORDER BY created_at ASC", (task_id,)
        )
        return [
            GoalRecord(
                id=r["id"],
                task_id=r["task_id"],
                title=r["title"],
                description=r["description"],
                status=r["status"],
                evidence_refs=_loads(r["evidence_refs_json"], []),
                created_at=str(r["created_at"]),
                updated_at=str(r["updated_at"]),
            )
            for r in await cur.fetchall()
        ]

    async def update_goal(
        self, goal_id: str, *, status: str, evidence_refs: list[str] | None = None
    ) -> None:
        conn = await self._get_conn()
        if evidence_refs is None:
            await conn.execute(
                "UPDATE goals SET status = %s, updated_at = %s WHERE id = %s",
                (status, utc_now_iso(), goal_id),
            )
        else:
            await conn.execute(
                "UPDATE goals SET status = %s, evidence_refs_json = %s::jsonb, updated_at = %s WHERE id = %s",
                (status, _dumps(evidence_refs), utc_now_iso(), goal_id),
            )

    async def add_constraint(self, constraint: ConstraintRecord) -> ConstraintRecord:
        conn = await self._get_conn()
        await conn.execute(
            """
            INSERT INTO constraints(id, task_id, kind, rule, enforced_in, created_at)
            VALUES (%s, %s, %s, %s, %s, %s)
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
        return constraint

    async def list_constraints(self, task_id: str) -> list[ConstraintRecord]:
        conn = await self._get_conn()
        cur = await conn.execute(
            "SELECT * FROM constraints WHERE task_id = %s ORDER BY created_at ASC",
            (task_id,),
        )
        return [
            ConstraintRecord(
                id=r["id"],
                task_id=r["task_id"],
                kind=r["kind"],
                rule=r["rule"],
                enforced_in=r["enforced_in"],
                created_at=str(r["created_at"]),
            )
            for r in await cur.fetchall()
        ]

    async def upsert_asset(self, asset: AssetRecord) -> AssetRecord:
        conn = await self._get_conn()
        cur = await conn.execute(
            """
            INSERT INTO assets(id, task_id, kind, name, parent_id, dedup_key, metadata_json, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s)
            ON CONFLICT(task_id, dedup_key) DO UPDATE SET
                metadata_json = excluded.metadata_json,
                parent_id = COALESCE(assets.parent_id, excluded.parent_id)
            RETURNING *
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
        row = await cur.fetchone()
        return AssetRecord(
            id=row["id"],
            task_id=row["task_id"],
            kind=row["kind"],
            name=row["name"],
            dedup_key=row["dedup_key"],
            parent_id=row["parent_id"],
            metadata=_loads(row["metadata_json"], {}),
            created_at=str(row["created_at"]),
        )

    async def list_assets(self, task_id: str) -> list[AssetRecord]:
        conn = await self._get_conn()
        cur = await conn.execute(
            "SELECT * FROM assets WHERE task_id = %s ORDER BY created_at ASC", (task_id,)
        )
        return [
            AssetRecord(
                id=r["id"],
                task_id=r["task_id"],
                kind=r["kind"],
                name=r["name"],
                dedup_key=r["dedup_key"],
                parent_id=r["parent_id"],
                metadata=_loads(r["metadata_json"], {}),
                created_at=str(r["created_at"]),
            )
            for r in await cur.fetchall()
        ]

    def _row_to_node(self, r: dict[str, Any]) -> ExplorationNodeRecord:
        return ExplorationNodeRecord(
            id=r["id"],
            task_id=r["task_id"],
            kind=r["kind"],
            title=r["title"],
            status=r["status"],
            direction_key=r["direction_key"],
            intent_type=r["intent_type"],
            claimed_by=r["claimed_by"],
            payload=_loads(r["payload_json"], {}),
            result=_loads(r["result_json"], {}),
            step_index=int(r["step_index"]),
            created_at=str(r["created_at"]),
            updated_at=str(r["updated_at"]),
        )

    async def add_node(self, node: ExplorationNodeRecord) -> ExplorationNodeRecord:
        conn = await self._get_conn()
        await conn.execute(
            """
            INSERT INTO exploration_nodes(id, task_id, kind, title, status, direction_key, intent_type, claimed_by, payload_json, result_json, step_index, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s)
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
        return node

    async def update_node(
        self,
        node_id: str,
        *,
        status: str | None = None,
        claimed_by: str | None = None,
        result: dict[str, Any] | None = None,
    ) -> None:
        conn = await self._get_conn()
        fields: list[str] = ["updated_at = %s"]
        params: list[Any] = [utc_now_iso()]
        if status is not None:
            fields.append("status = %s")
            params.append(status)
        if claimed_by is not None:
            fields.append("claimed_by = %s")
            params.append(claimed_by)
        if result is not None:
            fields.append("result_json = %s::jsonb")
            params.append(_dumps(result))
        params.append(node_id)
        await conn.execute(
            f"UPDATE exploration_nodes SET {', '.join(fields)} WHERE id = %s", params
        )

    async def claim_next_intent(
        self, task_id: str, worker_id: str
    ) -> ExplorationNodeRecord | None:
        conn = await self._get_conn()
        cur = await conn.execute(
            """
            WITH next_row AS (
                SELECT id FROM exploration_nodes
                WHERE task_id = %s AND kind = 'intent' AND status = 'pending'
                ORDER BY step_index ASC, created_at ASC
                LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
            UPDATE exploration_nodes
            SET status = 'claimed', claimed_by = %s, updated_at = %s
            WHERE id IN (SELECT id FROM next_row)
            RETURNING *
            """,
            (task_id, worker_id, utc_now_iso()),
        )
        row = await cur.fetchone()
        return self._row_to_node(row) if row else None

    async def reclaim_stale_intents(self, task_id: str) -> int:
        conn = await self._get_conn()
        cur = await conn.execute(
            """
            UPDATE exploration_nodes
            SET status = 'pending', claimed_by = NULL, updated_at = %s
            WHERE task_id = %s AND kind = 'intent' AND status = 'claimed'
            """,
            (utc_now_iso(), task_id),
        )
        return cur.rowcount or 0

    async def list_nodes(
        self, task_id: str, *, kind: str | None = None, status: str | None = None
    ) -> list[ExplorationNodeRecord]:
        conn = await self._get_conn()
        clauses = ["task_id = %s"]
        params: list[Any] = [task_id]
        if kind is not None:
            clauses.append("kind = %s")
            params.append(kind)
        if status is not None:
            clauses.append("status = %s")
            params.append(status)
        cur = await conn.execute(
            f"SELECT * FROM exploration_nodes WHERE {' AND '.join(clauses)} ORDER BY step_index ASC, created_at ASC",
            params,
        )
        return [self._row_to_node(r) for r in await cur.fetchall()]

    async def add_edge(self, edge: ExplorationEdgeRecord) -> ExplorationEdgeRecord:
        conn = await self._get_conn()
        await conn.execute(
            """
            INSERT INTO exploration_edges(id, task_id, from_node_id, to_node_id, edge_type, created_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT DO NOTHING
            """,
            (edge.id, edge.task_id, edge.from_node_id, edge.to_node_id, edge.edge_type, edge.created_at),
        )
        return edge

    async def list_edges(self, task_id: str) -> list[ExplorationEdgeRecord]:
        conn = await self._get_conn()
        cur = await conn.execute(
            "SELECT * FROM exploration_edges WHERE task_id = %s ORDER BY created_at ASC", (task_id,)
        )
        return [
            ExplorationEdgeRecord(
                id=r["id"],
                task_id=r["task_id"],
                from_node_id=r["from_node_id"],
                to_node_id=r["to_node_id"],
                edge_type=r["edge_type"],
                created_at=str(r["created_at"]),
            )
            for r in await cur.fetchall()
        ]

    async def add_anchor(self, anchor: AnchorRecord) -> AnchorRecord:
        conn = await self._get_conn()
        await conn.execute(
            """
            INSERT INTO anchors(id, task_id, node_id, asset_id, relation, created_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT DO NOTHING
            """,
            (anchor.id, anchor.task_id, anchor.node_id, anchor.asset_id, anchor.relation, anchor.created_at),
        )
        return anchor

    async def list_anchors(self, task_id: str) -> list[AnchorRecord]:
        conn = await self._get_conn()
        cur = await conn.execute(
            "SELECT * FROM anchors WHERE task_id = %s ORDER BY created_at ASC", (task_id,)
        )
        return [
            AnchorRecord(
                id=r["id"],
                task_id=r["task_id"],
                node_id=r["node_id"],
                asset_id=r["asset_id"],
                relation=r["relation"],
                created_at=str(r["created_at"]),
            )
            for r in await cur.fetchall()
        ]

    def _row_to_finding(self, r: dict[str, Any]) -> FindingRecord:
        return FindingRecord(
            id=r["id"],
            task_id=r["task_id"],
            fingerprint=r["fingerprint"],
            tool=r["tool"],
            rule_id=r["rule_id"],
            title=r["title"],
            severity=r["severity"],
            message=r["message"],
            file=r["file"],
            line=r["line"],
            end_line=r["end_line"],
            snippet=r["snippet"],
            secret_fingerprint=r["secret_fingerprint"],
            cwe=_loads(r["cwe_json"], []),
            references=_loads(r["references_json"], []),
            status=r["status"],
            reachability=r["reachability"],
            triage_note=r["triage_note"],
            fix_patch=r["fix_patch"],
            asset_id=r["asset_id"],
            node_id=r["node_id"],
            created_at=str(r["created_at"]),
            updated_at=str(r["updated_at"]),
        )

    async def upsert_finding(self, finding: FindingRecord) -> FindingRecord:
        conn = await self._get_conn()
        cur = await conn.execute(
            """
            INSERT INTO findings(id, task_id, fingerprint, tool, rule_id, title, severity, message, file, line, end_line, snippet, secret_fingerprint, cwe_json, references_json, status, reachability, triage_note, fix_patch, asset_id, node_id, created_at, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT(task_id, fingerprint) DO UPDATE SET
                snippet = COALESCE(excluded.snippet, findings.snippet),
                triage_note = COALESCE(excluded.triage_note, findings.triage_note),
                fix_patch = COALESCE(excluded.fix_patch, findings.fix_patch),
                updated_at = excluded.updated_at
            RETURNING *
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
        return self._row_to_finding(await cur.fetchone())

    async def list_findings(self, task_id: str) -> list[FindingRecord]:
        conn = await self._get_conn()
        cur = await conn.execute(
            "SELECT * FROM findings WHERE task_id = %s ORDER BY created_at ASC", (task_id,)
        )
        return [self._row_to_finding(r) for r in await cur.fetchall()]

    async def update_finding(
        self,
        finding_id: str,
        *,
        status: str | None = None,
        reachability: str | None = None,
        triage_note: str | None = None,
        fix_patch: str | None = None,
    ) -> None:
        conn = await self._get_conn()
        fields: list[str] = ["updated_at = %s"]
        params: list[Any] = [utc_now_iso()]
        if status is not None:
            fields.append("status = %s")
            params.append(status)
        if reachability is not None:
            fields.append("reachability = %s")
            params.append(reachability)
        if triage_note is not None:
            fields.append("triage_note = %s")
            params.append(mask_text(triage_note))
        if fix_patch is not None:
            fields.append("fix_patch = %s")
            params.append(mask_text(fix_patch))
        params.append(finding_id)
        await conn.execute(f"UPDATE findings SET {', '.join(fields)} WHERE id = %s", params)

    async def add_evidence(self, evidence: EvidenceRecord) -> EvidenceRecord:
        conn = await self._get_conn()
        await conn.execute(
            """
            INSERT INTO finding_evidence(id, task_id, finding_id, kind, location, quote, replay_command, expected, actual, http_request, http_response, validator_verdict, validator_notes, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
        return evidence

    async def list_evidence(
        self, task_id: str, *, finding_id: str | None = None
    ) -> list[EvidenceRecord]:
        conn = await self._get_conn()
        if finding_id is None:
            cur = await conn.execute(
                "SELECT * FROM finding_evidence WHERE task_id = %s ORDER BY created_at ASC",
                (task_id,),
            )
        else:
            cur = await conn.execute(
                "SELECT * FROM finding_evidence WHERE task_id = %s AND finding_id = %s ORDER BY created_at ASC",
                (task_id, finding_id),
            )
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
                created_at=str(r["created_at"]),
            )
            for r in await cur.fetchall()
        ]

    async def update_evidence_verdict(
        self, evidence_id: str, *, verdict: str, notes: str | None = None
    ) -> None:
        conn = await self._get_conn()
        await conn.execute(
            "UPDATE finding_evidence SET validator_verdict = %s, validator_notes = %s WHERE id = %s",
            (verdict, mask_text(notes), evidence_id),
        )

    async def log_activity(self, event: ActivityRecord) -> ActivityRecord:
        conn = await self._get_conn()
        await conn.execute(
            """
            INSERT INTO activity(id, task_id, actor, action, detail_json, created_at)
            VALUES (%s, %s, %s, %s, %s::jsonb, %s)
            """,
            (event.id, event.task_id, event.actor, event.action, _dumps(event.detail), event.created_at),
        )
        return event

    async def list_activity(
        self, task_id: str, *, limit: int = 200
    ) -> list[ActivityRecord]:
        conn = await self._get_conn()
        cur = await conn.execute(
            "SELECT * FROM activity WHERE task_id = %s ORDER BY created_at ASC LIMIT %s",
            (task_id, limit),
        )
        return [
            ActivityRecord(
                id=r["id"],
                task_id=r["task_id"],
                actor=r["actor"],
                action=r["action"],
                detail=_loads(r["detail_json"], {}),
                created_at=str(r["created_at"]),
            )
            for r in await cur.fetchall()
        ]

    async def upsert_coverage(self, cov: CoverageRecord) -> CoverageRecord:
        conn = await self._get_conn()
        await conn.execute(
            """
            INSERT INTO coverage(id, task_id, direction_key, direction_type, asset_id, status, intent_node_id, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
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
        return cov

    async def list_coverage(self, task_id: str) -> list[CoverageRecord]:
        conn = await self._get_conn()
        cur = await conn.execute(
            "SELECT * FROM coverage WHERE task_id = %s ORDER BY direction_key ASC", (task_id,)
        )
        return [
            CoverageRecord(
                id=r["id"],
                task_id=r["task_id"],
                direction_key=r["direction_key"],
                direction_type=r["direction_type"],
                asset_id=r["asset_id"],
                status=r["status"],
                intent_node_id=r["intent_node_id"],
                updated_at=str(r["updated_at"]),
            )
            for r in await cur.fetchall()
        ]

    async def get_graph_overview(self, task_id: str) -> dict[str, Any]:
        return await build_graph_overview(self, task_id)
