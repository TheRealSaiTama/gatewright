"""Record models and async storage protocol for the dual graphs."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol
from uuid import uuid4


def new_id(prefix: str = "") -> str:
    uid = uuid4().hex[:16]
    return f"{prefix}_{uid}" if prefix else uid


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class TaskRecord:
    id: str
    target: str
    mode: str
    status: str = "pending"
    phase: str = "init"
    budget: dict[str, Any] = field(default_factory=dict)
    usage: dict[str, Any] = field(default_factory=dict)
    threat_model_md: str | None = None
    error: str | None = None
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)


@dataclass
class TaskScopeRecord:
    id: str
    task_id: str
    mode: str
    allowed_hosts: list[str] = field(default_factory=list)
    excluded_paths: list[str] = field(default_factory=list)
    banned_classes: list[str] = field(default_factory=list)
    rate_limit_rps: float = 2.0
    window_start: str | None = None
    window_end: str | None = None
    ownership_proof: dict[str, Any] = field(default_factory=dict)
    signature: str | None = None
    verified: bool = False


@dataclass
class GoalRecord:
    id: str
    task_id: str
    title: str
    description: str
    status: str = "pending"
    evidence_refs: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)


@dataclass
class ConstraintRecord:
    id: str
    task_id: str
    kind: str
    rule: str
    enforced_in: str
    created_at: str = field(default_factory=utc_now_iso)


@dataclass
class AssetRecord:
    id: str
    task_id: str
    kind: str
    name: str
    dedup_key: str
    parent_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)


@dataclass
class ExplorationNodeRecord:
    id: str
    task_id: str
    kind: str
    title: str
    status: str = "pending"
    direction_key: str | None = None
    intent_type: str | None = None
    claimed_by: str | None = None
    payload: dict[str, Any] = field(default_factory=dict)
    result: dict[str, Any] = field(default_factory=dict)
    step_index: int = 0
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)


@dataclass
class ExplorationEdgeRecord:
    id: str
    task_id: str
    from_node_id: str
    to_node_id: str
    edge_type: str
    created_at: str = field(default_factory=utc_now_iso)


@dataclass
class AnchorRecord:
    id: str
    task_id: str
    node_id: str
    asset_id: str
    relation: str
    created_at: str = field(default_factory=utc_now_iso)


@dataclass
class FindingRecord:
    id: str
    task_id: str
    fingerprint: str
    tool: str
    rule_id: str
    title: str
    severity: str
    message: str
    file: str | None = None
    line: int | None = None
    end_line: int | None = None
    snippet: str | None = None
    secret_fingerprint: str | None = None
    cwe: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    status: str = "unconfirmed"
    reachability: str = "unverified"
    triage_note: str | None = None
    fix_patch: str | None = None
    asset_id: str | None = None
    node_id: str | None = None
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)


@dataclass
class EvidenceRecord:
    id: str
    task_id: str
    finding_id: str
    kind: str
    location: str | None = None
    quote: str | None = None
    replay_command: str | None = None
    expected: str | None = None
    actual: str | None = None
    http_request: str | None = None
    http_response: str | None = None
    validator_verdict: str = "pending"
    validator_notes: str | None = None
    created_at: str = field(default_factory=utc_now_iso)


@dataclass
class ActivityRecord:
    id: str
    task_id: str
    actor: str
    action: str
    detail: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)


@dataclass
class CoverageRecord:
    id: str
    task_id: str
    direction_key: str
    direction_type: str
    status: str
    asset_id: str | None = None
    intent_node_id: str | None = None
    updated_at: str = field(default_factory=utc_now_iso)


class GraphStore(Protocol):
    async def initialize(self) -> None: ...
    async def close(self) -> None: ...
    async def create_task(self, task: TaskRecord) -> TaskRecord: ...
    async def get_task(self, task_id: str) -> TaskRecord | None: ...
    async def list_tasks(self, limit: int = 50) -> list[TaskRecord]: ...
    async def update_task(
        self,
        task_id: str,
        *,
        status: str | None = None,
        phase: str | None = None,
        usage: dict[str, Any] | None = None,
        threat_model_md: str | None = None,
        error: str | None = None,
    ) -> None: ...
    async def upsert_scope(self, scope: TaskScopeRecord) -> TaskScopeRecord: ...
    async def get_scope(self, task_id: str) -> TaskScopeRecord | None: ...
    async def add_goal(self, goal: GoalRecord) -> GoalRecord: ...
    async def list_goals(self, task_id: str) -> list[GoalRecord]: ...
    async def update_goal(
        self, goal_id: str, *, status: str, evidence_refs: list[str] | None = None
    ) -> None: ...
    async def add_constraint(self, constraint: ConstraintRecord) -> ConstraintRecord: ...
    async def list_constraints(self, task_id: str) -> list[ConstraintRecord]: ...
    async def upsert_asset(self, asset: AssetRecord) -> AssetRecord: ...
    async def list_assets(self, task_id: str) -> list[AssetRecord]: ...
    async def add_node(self, node: ExplorationNodeRecord) -> ExplorationNodeRecord: ...
    async def update_node(
        self,
        node_id: str,
        *,
        status: str | None = None,
        claimed_by: str | None = None,
        result: dict[str, Any] | None = None,
    ) -> None: ...
    async def claim_next_intent(
        self, task_id: str, worker_id: str
    ) -> ExplorationNodeRecord | None: ...
    async def reclaim_stale_intents(self, task_id: str) -> int: ...
    async def list_nodes(
        self, task_id: str, *, kind: str | None = None, status: str | None = None
    ) -> list[ExplorationNodeRecord]: ...
    async def add_edge(self, edge: ExplorationEdgeRecord) -> ExplorationEdgeRecord: ...
    async def list_edges(self, task_id: str) -> list[ExplorationEdgeRecord]: ...
    async def add_anchor(self, anchor: AnchorRecord) -> AnchorRecord: ...
    async def list_anchors(self, task_id: str) -> list[AnchorRecord]: ...
    async def upsert_finding(self, finding: FindingRecord) -> FindingRecord: ...
    async def list_findings(self, task_id: str) -> list[FindingRecord]: ...
    async def update_finding(
        self,
        finding_id: str,
        *,
        status: str | None = None,
        reachability: str | None = None,
        triage_note: str | None = None,
        fix_patch: str | None = None,
    ) -> None: ...
    async def add_evidence(self, evidence: EvidenceRecord) -> EvidenceRecord: ...
    async def list_evidence(
        self, task_id: str, *, finding_id: str | None = None
    ) -> list[EvidenceRecord]: ...
    async def update_evidence_verdict(
        self, evidence_id: str, *, verdict: str, notes: str | None = None
    ) -> None: ...
    async def log_activity(self, event: ActivityRecord) -> ActivityRecord: ...
    async def list_activity(
        self, task_id: str, *, limit: int = 200
    ) -> list[ActivityRecord]: ...
    async def upsert_coverage(self, cov: CoverageRecord) -> CoverageRecord: ...
    async def list_coverage(self, task_id: str) -> list[CoverageRecord]: ...
    async def get_graph_overview(self, task_id: str) -> dict[str, Any]: ...


async def build_graph_overview(store: GraphStore, task_id: str) -> dict[str, Any]:
    """Compute a compact dual-graph and coverage summary shared by all stores."""
    task = await store.get_task(task_id)
    goals = await store.list_goals(task_id)
    constraints = await store.list_constraints(task_id)
    assets = await store.list_assets(task_id)
    nodes = await store.list_nodes(task_id)
    edges = await store.list_edges(task_id)
    anchors = await store.list_anchors(task_id)
    findings = await store.list_findings(task_id)
    coverage = await store.list_coverage(task_id)
    return {
        "task": {
            "id": task.id if task else task_id,
            "target": task.target if task else "",
            "mode": task.mode if task else "",
            "status": task.status if task else "",
            "phase": task.phase if task else "",
        },
        "goals": [
            {
                "id": g.id,
                "title": g.title,
                "status": g.status,
                "evidence_refs": g.evidence_refs,
            }
            for g in goals
        ],
        "constraints": [
            {"kind": c.kind, "rule": c.rule, "enforced_in": c.enforced_in}
            for c in constraints
        ],
        "assets_total": len(assets),
        "nodes_total": len(nodes),
        "edges_total": len(edges),
        "anchors_total": len(anchors),
        "findings_by_status": {
            st: sum(1 for f in findings if f.status == st)
            for st in ("confirmed", "unconfirmed", "rejected")
        },
        "coverage_by_status": {
            st: sum(1 for c in coverage if c.status == st)
            for st in ("uncovered", "in_progress", "covered", "blocked")
        },
        "uncovered_directions": [
            {
                "direction_key": c.direction_key,
                "direction_type": c.direction_type,
                "asset_id": c.asset_id,
            }
            for c in coverage
            if c.status == "uncovered"
        ],
    }
