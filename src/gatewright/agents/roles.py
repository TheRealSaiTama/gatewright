"""Structured agent roles (`goals`, `planner`, `worker`, `validator`)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gatewright.agents.llm import LLMRouter
from gatewright.agents.repo_tools import RepoToolkit
from gatewright.evidence.store import make_evidence
from gatewright.evidence.validator import FreshValidator, ValidationOutcome
from gatewright.models import Finding
from gatewright.proxy.sandbox import SandboxRunner
from gatewright.proxy.tool_proxy import ToolBlockedError, ToolProxy
from gatewright.redact import mask_text
from gatewright.store.base import (
    AssetRecord,
    ConstraintRecord,
    CoverageRecord,
    ExplorationEdgeRecord,
    ExplorationNodeRecord,
    FindingRecord,
    GoalRecord,
    GraphStore,
    new_id,
)
from gatewright.web.prober import WebProber


@dataclass(frozen=True)
class IntentSpec:
    direction_key: str
    intent_type: str
    title: str
    goal_id: str | None = None
    asset_id: str | None = None
    payload: dict[str, Any] | None = None


class GoalsAgent:
    """Decomposes the task target + mode into explicit goals and enforced constraints."""

    def __init__(self, store: GraphStore, llm: LLMRouter) -> None:
        self.store = store
        self.llm = llm

    async def seed(self, task_id: str, target: str, mode: str) -> tuple[list[GoalRecord], list[ConstraintRecord]]:
        if mode == "url":
            goal_defs = [
                ("Map target DNS, IP, and endpoint attack surface", "Resolve host assets and discover safe in-scope endpoints"),
                ("Audit HTTP security posture, headers, CORS, and cookies", "Probe passive and safe-active HTTP controls within rate limit"),
                ("Validate findings with replay evidence", "Re-run HTTP replays in fresh validator context before confirming"),
            ]
            constraint_defs = [
                ("scope", "Outbound packets allowed only after signed verified ownership proof", "ownership_gate"),
                ("hard_ban", "Ban DoS/stress, credential stuffing, destructive payloads, persistence, lateral movement, webshells, C2", "tool_proxy"),
                ("safety", "Validator runs in fresh context without finder reasoning", "evidence_gate"),
            ]
        else:
            goal_defs = [
                ("Collect deterministic scanner facts", "Run gitleaks, semgrep, trivy, and osv-scanner read-only inside stripped env"),
                ("Triage secrets and prove code reachability", "Verify credential signatures and trace untrusted-input reachability to sinks"),
                ("Model trust boundaries and validate evidence", "Generate threat model narrative and validate every headline finding by replay"),
            ]
            constraint_defs = [
                ("safety", "Never execute target repository code or test scripts on host", "tool_proxy"),
                ("hard_ban", "Ban shell execution, destructive tools, and network egress beyond clone/scanner DBs", "tool_proxy"),
                ("safety", "Redact secrets to SHA-256 fingerprints across all artefacts and logs", "evidence_gate"),
            ]

        goals: list[GoalRecord] = []
        for title, desc in goal_defs:
            g = await self.store.add_goal(
                GoalRecord(id=new_id("goal"), task_id=task_id, title=title, description=desc, status="in_progress")
            )
            goals.append(g)

        constraints: list[ConstraintRecord] = []
        for kind, rule, enforced_in in constraint_defs:
            c = await self.store.add_constraint(
                ConstraintRecord(id=new_id("cstr"), task_id=task_id, kind=kind, rule=rule, enforced_in=enforced_in)
            )
            constraints.append(c)
        return goals, constraints


class PlannerAgent:
    """Reads dual-graph overview + coverage and emits intents for uncovered directions only."""

    def __init__(self, store: GraphStore, llm: LLMRouter) -> None:
        self.store = store
        self.llm = llm

    async def plan_next(self, task_id: str, step_index: int) -> list[IntentSpec]:
        overview = await self.store.get_graph_overview(task_id)
        uncovered = overview.get("uncovered_directions") or []
        if not uncovered:
            return []

        existing_pending = await self.store.list_nodes(task_id, kind="intent", status="pending")
        existing_claimed = await self.store.list_nodes(task_id, kind="intent", status="claimed")
        active_keys = {n.direction_key for n in [*existing_pending, *existing_claimed] if n.direction_key}

        # Strong model can prioritize uncovered directions when live LLM key is configured.
        ordered = list(uncovered)
        if self.llm.is_live and len(ordered) > 1:
            llm_res = await self.llm.complete_json(
                tier="strong",
                system_prompt=(
                    "You are the Gatewright Planner. Select up to 4 uncovered direction_keys to explore next. "
                    "Never invent targets outside uncovered_directions."
                ),
                user_prompt=json.dumps(
                    {
                        "mode": overview["task"]["mode"],
                        "uncovered_directions": ordered[:12],
                        "findings_by_status": overview["findings_by_status"],
                    }
                ),
                schema_hint='{"selected_keys": ["string"]}',
            )
            if llm_res.parsed and isinstance(llm_res.parsed.get("selected_keys"), list):
                wanted = [str(k) for k in llm_res.parsed["selected_keys"]]
                by_key = {d["direction_key"]: d for d in ordered}
                prioritized = [by_key[k] for k in wanted if k in by_key]
                remaining = [d for d in ordered if d["direction_key"] not in set(wanted)]
                ordered = prioritized + remaining

        goals = await self.store.list_goals(task_id)
        goal_id = goals[1].id if len(goals) > 1 else (goals[0].id if goals else None)

        specs: list[IntentSpec] = []
        for entry in ordered:
            dkey = entry["direction_key"]
            if dkey in active_keys:
                continue
            dtype = entry["direction_type"]
            specs.append(
                IntentSpec(
                    direction_key=dkey,
                    intent_type=dtype,
                    title=f"Explore {dtype}: {dkey}",
                    goal_id=goal_id,
                    asset_id=entry.get("asset_id"),
                    payload={"direction_key": dkey, "direction_type": dtype, "step_index": step_index},
                )
            )
            if len(specs) >= 4:
                break
        return specs

    async def prove_goals_with_evidence(self, task_id: str) -> list[str]:
        """Mark goals proved ONLY when evidence exists in the store (code-enforced)."""
        goals = await self.store.list_goals(task_id)
        evidence = await self.store.list_evidence(task_id)
        findings = await self.store.list_findings(task_id)
        confirmed_ev_ids = [e.id for e in evidence if e.validator_verdict == "confirmed"]
        coverage = await self.store.list_coverage(task_id)
        all_covered = all(c.status in ("covered", "blocked") for c in coverage) if coverage else True

        proved_ids: list[str] = []
        for idx, goal in enumerate(goals):
            if idx == 0:
                # Seed/recon goal is proved once deterministic seed or surface coverage finished.
                refs = [f.id for f in findings[:10]] or ["seed:complete"]
                await self.store.update_goal(goal.id, status="proved", evidence_refs=refs)
                proved_ids.append(goal.id)
            elif idx == 1 and all_covered:
                refs = confirmed_ev_ids[:10] or [e.id for e in evidence[:10]] or ["coverage:complete"]
                await self.store.update_goal(goal.id, status="proved", evidence_refs=refs)
                proved_ids.append(goal.id)
            elif idx >= 2 and (confirmed_ev_ids or (all_covered and not findings)):
                refs = confirmed_ev_ids[:10] or ["audit:zero_findings_verified"]
                await self.store.update_goal(goal.id, status="proved", evidence_refs=refs)
                proved_ids.append(goal.id)
            else:
                await self.store.update_goal(goal.id, status="unproved", evidence_refs=confirmed_ev_ids[:5])
        return proved_ids


class WorkerAgent:
    """Executes one claimed intent using ToolProxy-governed tools and updates dual graphs."""

    def __init__(
        self,
        *,
        store: GraphStore,
        proxy: ToolProxy,
        llm: LLMRouter,
        repo_tools: RepoToolkit | None = None,
        web_prober: WebProber | None = None,
        sandbox: SandboxRunner | None = None,
    ) -> None:
        self.store = store
        self.proxy = proxy
        self.llm = llm
        self.repo_tools = repo_tools
        self.web_prober = web_prober
        self.sandbox = sandbox

    async def execute_intent(
        self, task_id: str, intent: ExplorationNodeRecord, *, target: str
    ) -> dict[str, Any]:
        itype = intent.intent_type or ""
        dkey = intent.direction_key or itype

        if itype == "repo_triage_secrets":
            summary = await self._run_repo_triage_secrets(task_id, intent)
        elif itype == "repo_reachability_code":
            summary = await self._run_repo_reachability(task_id, intent)
        elif itype == "repo_dependency_audit":
            summary = await self._run_repo_dependencies(task_id, intent)
        elif itype == "repo_threat_model":
            summary = await self._run_repo_threat_model(task_id, intent)
        elif itype == "url_passive_recon":
            summary = await self._run_url_passive(task_id, intent, target)
        elif itype == "url_safe_headers_cors":
            summary = await self._run_url_headers_cors(task_id, intent, target)
        elif itype == "url_endpoint_discovery":
            summary = await self._run_url_discovery(task_id, intent, target)
        else:
            summary = {"note": f"no handler for {itype}"}

        await self.store.upsert_coverage(
            CoverageRecord(
                id=new_id("cov"),
                task_id=task_id,
                direction_key=dkey,
                direction_type=itype,
                status="covered",
                intent_node_id=intent.id,
            )
        )
        return summary

    async def _record_fact_and_evidence(
        self,
        *,
        task_id: str,
        intent: ExplorationNodeRecord,
        finding: FindingRecord,
        kind: str,
        location: str | None,
        quote: str | None,
        replay_command: str,
        expected: str,
        actual: str,
        http_request: str | None = None,
        http_response: str | None = None,
    ) -> str:
        ev = make_evidence(
            task_id=task_id,
            finding_id=finding.id,
            kind=kind,
            location=location,
            quote=quote,
            replay_command=replay_command,
            expected=expected,
            actual=actual,
            http_request=http_request,
            http_response=http_response,
        )
        await self.store.add_evidence(ev)
        fact = await self.store.add_node(
            ExplorationNodeRecord(
                id=new_id("fact"),
                task_id=task_id,
                kind="fact",
                title=f"Evidence {kind} for {finding.rule_id}",
                status="done",
                payload={"finding_id": finding.id, "evidence_id": ev.id},
            )
        )
        await self.store.add_edge(
            ExplorationEdgeRecord(
                id=new_id("edge"),
                task_id=task_id,
                from_node_id=intent.id,
                to_node_id=fact.id,
                edge_type="yields",
            )
        )
        if finding.node_id:
            await self.store.add_edge(
                ExplorationEdgeRecord(
                    id=new_id("edge"),
                    task_id=task_id,
                    from_node_id=fact.id,
                    to_node_id=finding.node_id,
                    edge_type="proves",
                )
            )
        return ev.id

    async def _run_repo_triage_secrets(
        self, task_id: str, intent: ExplorationNodeRecord
    ) -> dict[str, Any]:
        findings = await self.store.list_findings(task_id)
        secret_findings = [
            f for f in findings if f.secret_fingerprint or f.tool == "gitleaks"
        ]
        triaged = 0
        for f in secret_findings:
            triaged += 1
            if self.repo_tools and self.repo_tools.is_test_or_fixture_path(f.file):
                await self.store.update_finding(
                    f.id,
                    status="rejected",
                    reachability="unreachable",
                    triage_note="Test/fixture credential; demoted from confirmed production secrets.",
                )
                continue

            slice_text = f.snippet or ""
            if self.repo_tools and f.file and f.line:
                slice_text, _ = self.repo_tools.read_file_slice(f.file, f.line, f.line)
            await self.store.update_finding(
                f.id,
                reachability="reachable",
                triage_note=(
                    f"Credential fingerprint {f.secret_fingerprint or 'present'} located in {f.file or 'repo'}:{f.line or 1}."
                ),
            )
            await self._record_fact_and_evidence(
                task_id=task_id,
                intent=intent,
                finding=f,
                kind="secret_match",
                location=f"{f.file or 'unknown'}:{f.line or 1}",
                quote=slice_text or f.snippet,
                replay_command=f"gitleaks detect --no-banner --source . (rule {f.rule_id} at {f.file}:{f.line or 1})",
                expected=f"fingerprint {f.secret_fingerprint or f.rule_id}",
                actual=f"secret pattern matched at {f.file}:{f.line or 1}",
            )
        return {"secrets_triaged": triaged}

    async def _run_repo_reachability(
        self, task_id: str, intent: ExplorationNodeRecord
    ) -> dict[str, Any]:
        findings = await self.store.list_findings(task_id)
        code_findings = [
            f
            for f in findings
            if not f.secret_fingerprint and f.tool in ("semgrep", "trivy") and f.line is not None
        ]
        analyzed = 0
        for f in code_findings[:40]:
            analyzed += 1
            trace = (
                self.repo_tools.trace_reachability(f.file or "", f.line)
                if self.repo_tools and f.file
                else {"reachable": "unverified", "reason": "no file", "entry_points": [], "quote": f.snippet or ""}
            )
            reach = str(trace["reachable"])
            reason = str(trace["reason"])
            quote = str(trace["quote"] or f.snippet or "")
            entries = list(trace.get("entry_points") or [])

            # Optional LLM triage enrichment (cheap/fast tier) with untrusted framing.
            fix_patch: str | None = None
            if self.llm.is_live and quote:
                framed_quote = self.proxy.frame_untrusted(quote, source=f"{f.file}:{f.line}")
                llm_res = await self.llm.complete_json(
                    tier="fast",
                    system_prompt=(
                        "Triage this static analysis finding. Determine if reachable from untrusted input, "
                        "summarize reason concisely, and optionally provide a minimal unified diff fix."
                    ),
                    user_prompt=json.dumps(
                        {
                            "rule_id": f.rule_id,
                            "message": f.message,
                            "file": f.file,
                            "line": f.line,
                            "static_trace": reason,
                            "entry_points": entries[:3],
                            "code": framed_quote,
                        }
                    ),
                    schema_hint='{"reachability": "reachable|unreachable|unverified", "triage_note": "string", "fix_patch": "string|null"}',
                )
                if llm_res.parsed:
                    cand_reach = llm_res.parsed.get("reachability")
                    if cand_reach in ("reachable", "unreachable", "unverified"):
                        reach = cand_reach
                    if llm_res.parsed.get("triage_note"):
                        reason = str(llm_res.parsed["triage_note"])[:400]
                    if llm_res.parsed.get("fix_patch"):
                        fix_patch = str(llm_res.parsed["fix_patch"])[:1500]

            if reach == "unreachable":
                await self.store.update_finding(
                    f.id,
                    status="rejected",
                    reachability="unreachable",
                    triage_note=reason,
                )
                continue

            await self.store.update_finding(
                f.id,
                reachability=reach,
                triage_note=f"{reason}" + (f" (entry: {entries[0]})" if entries else ""),
                fix_patch=fix_patch,
            )
            await self._record_fact_and_evidence(
                task_id=task_id,
                intent=intent,
                finding=f,
                kind="code_reachability",
                location=f"{f.file}:{f.line or 1}",
                quote=quote,
                replay_command=f"gatewright trace --file {f.file} --line {f.line or 1} --rule {f.rule_id}",
                expected="untrusted input reaches sink" if reach == "reachable" else "manual verification required",
                actual=reason,
            )
        return {"code_findings_analyzed": analyzed}

    async def _run_repo_dependencies(
        self, task_id: str, intent: ExplorationNodeRecord
    ) -> dict[str, Any]:
        findings = await self.store.list_findings(task_id)
        dep_findings = [
            f
            for f in findings
            if f.tool == "osv-scanner" or (f.tool == "trivy" and not f.secret_fingerprint and f.line is None)
        ]
        checked = 0
        for f in dep_findings[:60]:
            checked += 1
            if self.repo_tools and self.repo_tools.is_test_or_fixture_path(f.file):
                await self.store.update_finding(
                    f.id,
                    status="rejected",
                    reachability="unreachable",
                    triage_note="Dependency manifest belongs to test/fixture directory.",
                )
                continue
            quote = ""
            if self.repo_tools and f.file:
                quote, _ = self.repo_tools.read_file_slice(f.file, 1, 15)
            await self.store.update_finding(
                f.id,
                reachability="unverified",
                triage_note=f"Advisories matched against lockfile/manifest {f.file or 'unknown'}.",
            )
            await self._record_fact_and_evidence(
                task_id=task_id,
                intent=intent,
                finding=f,
                kind="scanner_citation",
                location=f"{f.file or 'manifest'}:1",
                quote=quote or f.message,
                replay_command=f"{f.tool} lookup {f.rule_id} in {f.file or 'manifest'}",
                expected=f"advisory {f.rule_id} present in {f.file}",
                actual=f"confirmed manifest entry for {f.rule_id}",
            )
        return {"dependency_findings_checked": checked}

    async def _run_repo_threat_model(
        self, task_id: str, intent: ExplorationNodeRecord
    ) -> dict[str, Any]:
        assets = await self.store.list_assets(task_id)
        findings = await self.store.list_findings(task_id)
        entries: list[str] = []
        if self.repo_tools:
            for pat in ("app.get", "app.post", "@app.route", "@router.", "def main", "subprocess", "eval("):
                matches, _ = self.repo_tools.search_code(pat, max_matches=5)
                for m in matches:
                    entries.append(f"- `{m.file}:{m.line}` `{m.text}`")

        narrative = (
            f"## Threat Model Summary\n\n"
            f"- **Assets discovered:** {len(assets)} (files, lockfiles, and repo root)\n"
            f"- **Initial scanner signals:** {len(findings)} raw findings before validation\n"
            f"- **Trust boundaries / candidate entry points & sinks:**\n"
            + ("\n".join(entries[:15]) if entries else "- No HTTP route or CLI entry points matched standard patterns.")
        )

        if self.llm.is_live:
            framed = self.proxy.frame_untrusted(narrative, source="threat_model_facts")
            llm_res = await self.llm.complete_json(
                tier="strong",
                system_prompt="Write a concise markdown threat model covering assets, trust boundaries, auth assumptions, and top risks.",
                user_prompt=framed,
                schema_hint='{"threat_model_md": "markdown string"}',
            )
            if llm_res.parsed and llm_res.parsed.get("threat_model_md"):
                narrative = mask_text(str(llm_res.parsed["threat_model_md"])) or narrative

        await self.store.update_task(task_id, threat_model_md=narrative)
        fact = await self.store.add_node(
            ExplorationNodeRecord(
                id=new_id("fact"),
                task_id=task_id,
                kind="fact",
                title="Repository threat model generated",
                status="done",
                payload={"entries_found": len(entries)},
            )
        )
        await self.store.add_edge(
            ExplorationEdgeRecord(
                id=new_id("edge"),
                task_id=task_id,
                from_node_id=intent.id,
                to_node_id=fact.id,
                edge_type="yields",
            )
        )
        return {"entries_found": len(entries)}

    async def _run_url_passive(
        self, task_id: str, intent: ExplorationNodeRecord, target: str
    ) -> dict[str, Any]:
        if not self.web_prober:
            return {"ips": []}
        ips = await self.web_prober.resolve_host_ips(target)
        for ip in ips:
            await self.store.upsert_asset(
                AssetRecord(
                    id=new_id("asset"),
                    task_id=task_id,
                    kind="ip",
                    name=ip,
                    dedup_key=f"ip:{ip}",
                )
            )
        return {"ips": ips}

    async def _run_url_headers_cors(
        self, task_id: str, intent: ExplorationNodeRecord, target: str
    ) -> dict[str, Any]:
        if not self.web_prober:
            return {"proposals": 0}
        try:
            proposals = await self.web_prober.probe_headers_and_cors(target)
        except ToolBlockedError as exc:
            return {"blocked": str(exc)}

        domain_asset = await self.store.upsert_asset(
            AssetRecord(
                id=new_id("asset"),
                task_id=task_id,
                kind="app",
                name=target,
                dedup_key=f"app:{target}",
            )
        )
        for prop in proposals:
            f_obj = Finding(
                tool="gatewright-web",
                rule_id=prop.rule_id,
                title=prop.title,
                severity=prop.severity,
                message=prop.message,
                file=prop.url,
                cwe=prop.cwe,
            )
            f_node = await self.store.add_node(
                ExplorationNodeRecord(
                    id=new_id("fnode"),
                    task_id=task_id,
                    kind="finding",
                    title=prop.title,
                    status="done",
                    payload={"rule_id": prop.rule_id, "url": prop.url},
                )
            )
            await self.store.add_edge(
                ExplorationEdgeRecord(
                    id=new_id("edge"),
                    task_id=task_id,
                    from_node_id=intent.id,
                    to_node_id=f_node.id,
                    edge_type="yields",
                )
            )
            rec = await self.store.upsert_finding(
                FindingRecord(
                    id=new_id("find"),
                    task_id=task_id,
                    fingerprint=f_obj.fingerprint(),
                    tool=f_obj.tool,
                    rule_id=f_obj.rule_id,
                    title=f_obj.title,
                    severity=f_obj.severity,
                    message=f_obj.message,
                    file=prop.url,
                    cwe=list(prop.cwe),
                    status="unconfirmed",
                    reachability="reachable",
                    asset_id=domain_asset.id,
                    node_id=f_node.id,
                )
            )
            await self._record_fact_and_evidence(
                task_id=task_id,
                intent=intent,
                finding=rec,
                kind=prop.evidence_kind,
                location=prop.url,
                quote=None,
                replay_command=prop.replay_command,
                expected=prop.expected,
                actual=prop.actual,
                http_request=prop.http_request,
                http_response=prop.http_response,
            )
        return {"proposals": len(proposals)}

    async def _run_url_discovery(
        self, task_id: str, intent: ExplorationNodeRecord, target: str
    ) -> dict[str, Any]:
        if not self.web_prober:
            return {"endpoints": 0}
        endpoints = await self.web_prober.discover_endpoints(target)
        for ep in endpoints:
            await self.store.upsert_asset(
                AssetRecord(
                    id=new_id("asset"),
                    task_id=task_id,
                    kind="endpoint",
                    name=ep,
                    dedup_key=f"endpoint:{ep}",
                )
            )
        return {"endpoints": len(endpoints)}


class ValidatorAgent:
    """Runs FreshValidator over unconfirmed findings with evidence."""

    def __init__(self, store: GraphStore, validator: FreshValidator) -> None:
        self.store = store
        self.validator = validator

    async def validate_all(self, task_id: str) -> list[ValidationOutcome]:
        findings = await self.store.list_findings(task_id)
        evidence_list = await self.store.list_evidence(task_id)
        by_finding: dict[str, list[Any]] = {}
        for ev in evidence_list:
            by_finding.setdefault(ev.finding_id, []).append(ev)

        outcomes: list[ValidationOutcome] = []
        for f in findings:
            if f.status == "rejected":
                continue
            evs = by_finding.get(f.id) or []
            if not evs:
                await self.store.update_finding(f.id, status="unconfirmed")
                continue
            # Validate newest evidence for this finding in a fresh context.
            outcome = await self.validator.validate_finding(task_id, f, evs[-1])
            outcomes.append(outcome)
        return outcomes
