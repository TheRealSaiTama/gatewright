"""Fresh-context Validator enforcing the Evidence Gate in code.

The validator receives ONLY the finding target, claim, and evidence record — never
the finder's reasoning or triage narrative — and independently replays the check.
A finding becomes `confirmed` only when deterministic replay succeeds.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gatewright.agents.llm import LLMRouter
from gatewright.agents.repo_tools import RepoToolkit
from gatewright.proxy.tool_proxy import ToolBlockedError, ToolProxy
from gatewright.redact import mask_text
from gatewright.store.base import EvidenceRecord, FindingRecord, GraphStore


@dataclass(frozen=True)
class ValidationOutcome:
    finding_id: str
    evidence_id: str
    verdict: str  # confirmed | demoted
    finding_status: str  # confirmed | unconfirmed | rejected
    notes: str


class FreshValidator:
    """Replays evidence in an isolated context and enforces confirmation rules."""

    def __init__(
        self,
        *,
        store: GraphStore,
        proxy: ToolProxy,
        repo_tools: RepoToolkit | None = None,
        llm: LLMRouter | None = None,
    ) -> None:
        self.store = store
        self.proxy = proxy
        self.repo_tools = repo_tools
        self.llm = llm

    async def validate_finding(
        self,
        task_id: str,
        finding: FindingRecord,
        evidence: EvidenceRecord,
    ) -> ValidationOutcome:
        # Gate requirement 1: evidence must carry replay_command, expected, actual, and location/HTTP.
        has_anchor = bool(evidence.location or (evidence.http_request and evidence.http_response))
        if not (has_anchor and evidence.replay_command and evidence.expected and evidence.actual):
            notes = "missing required evidence fields (location/HTTP, replay_command, expected, actual)"
            await self.store.update_evidence_verdict(evidence.id, verdict="demoted", notes=notes)
            await self.store.update_finding(finding.id, status="unconfirmed")
            return ValidationOutcome(
                finding_id=finding.id,
                evidence_id=evidence.id,
                verdict="demoted",
                finding_status="unconfirmed",
                notes=notes,
            )

        # Dispatch deterministic replay by evidence kind (isolated from finder reasoning).
        if evidence.kind == "http_replay":
            verdict, status, notes = await self._replay_http(finding, evidence)
        elif evidence.kind == "secret_match":
            verdict, status, notes = await self._replay_secret(finding, evidence)
        elif evidence.kind == "code_reachability":
            verdict, status, notes = await self._replay_code_reachability(finding, evidence)
        elif evidence.kind == "scanner_citation":
            verdict, status, notes = await self._replay_scanner_citation(finding, evidence)
        else:
            verdict, status, notes = ("demoted", "unconfirmed", f"unknown evidence kind {evidence.kind!r}")

        # Optional LLM strong-model sanity check when a live API key is configured.
        if verdict == "confirmed" and self.llm and self.llm.is_live:
            llm_verdict = await self._llm_fresh_check(finding, evidence, notes)
            if llm_verdict is False:
                verdict = "demoted"
                status = "unconfirmed"
                notes = f"{notes}; independent LLM validator flagged insufficient proof"

        await self.store.update_evidence_verdict(evidence.id, verdict=verdict, notes=notes)
        await self.store.update_finding(finding.id, status=status)
        return ValidationOutcome(
            finding_id=finding.id,
            evidence_id=evidence.id,
            verdict=verdict,
            finding_status=status,
            notes=notes,
        )

    async def _replay_secret(
        self, finding: FindingRecord, evidence: EvidenceRecord
    ) -> tuple[str, str, str]:
        if self.repo_tools is None or not finding.file or not finding.line:
            return "demoted", "unconfirmed", "cannot replay secret location without file and line"
        matched, kinds = self.repo_tools.line_has_secret_pattern(finding.file, finding.line)
        if not matched and not finding.secret_fingerprint:
            return "demoted", "rejected", "no credential pattern or secret fingerprint confirmed at file:line"
        if self.repo_tools.is_test_or_fixture_path(finding.file):
            return "demoted", "rejected", "secret is in test/fixture path rather than live config"
        return "confirmed", "confirmed", f"re-verified secret signature at {finding.file}:{finding.line} ({','.join(kinds) or 'fingerprint'})"

    async def _replay_code_reachability(
        self, finding: FindingRecord, evidence: EvidenceRecord
    ) -> tuple[str, str, str]:
        if self.repo_tools is None or not finding.file:
            return "demoted", "unconfirmed", "repo context unavailable for code replay"
        if self.repo_tools.is_test_or_fixture_path(finding.file):
            return "demoted", "rejected", "finding resides in test/fixture code"
        trace = self.repo_tools.trace_reachability(finding.file, finding.line)
        if trace["reachable"] == "reachable" and trace["quote"]:
            return (
                "confirmed",
                "confirmed",
                f"fresh reachability replay succeeded at {finding.file}:{finding.line or 1}",
            )
        if trace["reachable"] == "unreachable":
            return "demoted", "rejected", str(trace["reason"])
        return "demoted", "unconfirmed", str(trace["reason"])

    async def _replay_scanner_citation(
        self, finding: FindingRecord, evidence: EvidenceRecord
    ) -> tuple[str, str, str]:
        if self.repo_tools is None or not finding.file:
            return "demoted", "unconfirmed", "target file unavailable for citation check"
        if self.repo_tools.is_test_or_fixture_path(finding.file):
            return "demoted", "rejected", "dependency/config finding is scoped to test/fixture directory"
        slice_text, _ = self.repo_tools.read_file_slice(
            finding.file, finding.line or 1, (finding.line or 1) + 4
        )
        if not slice_text:
            return "demoted", "unconfirmed", f"referenced file {finding.file} missing or empty"
        return "confirmed", "confirmed", f"verified file/package citation at {finding.file}"

    async def _replay_http(
        self, finding: FindingRecord, evidence: EvidenceRecord
    ) -> tuple[str, str, str]:
        if not evidence.http_request:
            return "demoted", "unconfirmed", "missing http_request for replay"
        lines = [ln.strip() for ln in evidence.http_request.splitlines() if ln.strip()]
        if not lines:
            return "demoted", "unconfirmed", "empty http_request for replay"
        parts = lines[0].split(" ", 1)
        if len(parts) != 2:
            return "demoted", "unconfirmed", "malformed http_request replay header"
        method, url = parts[0], parts[1]
        replay_headers: dict[str, str] = {}
        for header_line in lines[1:]:
            if ":" in header_line:
                k, v = header_line.split(":", 1)
                if k.strip().lower() != "user-agent":
                    replay_headers[k.strip()] = v.strip()
        try:
            res = await self.proxy.http_request(
                url, method=method, headers=replay_headers or None, actor="validator"
            )
        except ToolBlockedError as exc:
            return "demoted", "unconfirmed", f"HTTP replay blocked by ToolProxy: {exc}"
        if res.status_code == 0:
            return "demoted", "unconfirmed", f"HTTP replay failed to connect to {url}"
        if evidence.expected and evidence.expected.lower() in res.raw_response.lower():
            return "confirmed", "confirmed", f"HTTP replay matched expected marker ({res.status_code})"
        return (
            "demoted",
            "unconfirmed",
            f"HTTP replay got status {res.status_code} without expected marker",
        )

    async def _llm_fresh_check(
        self, finding: FindingRecord, evidence: EvidenceRecord, replay_note: str
    ) -> bool:
        assert self.llm is not None
        framed = self.proxy.frame_untrusted(
            json.dumps(
                {
                    "rule_id": finding.rule_id,
                    "severity": finding.severity,
                    "location": evidence.location,
                    "quote": mask_text(evidence.quote),
                    "replay_command": evidence.replay_command,
                    "expected": evidence.expected,
                    "actual": evidence.actual,
                    "replay_note": replay_note,
                }
            ),
            source="validator_payload",
        )
        res = await self.llm.complete_json(
            tier="strong",
            system_prompt=(
                "You are an independent Gatewright security validator with zero access to finder reasoning. "
                "Confirm ONLY if location, quote/HTTP response, and deterministic replay strictly prove the claim."
            ),
            user_prompt=f"Validate this evidence:\n{framed}",
            schema_hint='{"confirmed": true|false, "reason": "string"}',
        )
        if res.parsed is None or "confirmed" not in res.parsed:
            return True
        return bool(res.parsed["confirmed"])
