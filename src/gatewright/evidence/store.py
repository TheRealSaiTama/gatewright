"""Evidence store helpers enforcing Phase 4 confirmation invariants."""

from __future__ import annotations

from gatewright.redact import mask_text
from gatewright.store.base import EvidenceRecord, GraphStore, new_id


def make_evidence(
    *,
    task_id: str,
    finding_id: str,
    kind: str,
    location: str | None,
    quote: str | None,
    replay_command: str,
    expected: str,
    actual: str,
    http_request: str | None = None,
    http_response: str | None = None,
) -> EvidenceRecord:
    return EvidenceRecord(
        id=new_id("ev"),
        task_id=task_id,
        finding_id=finding_id,
        kind=kind,
        location=location,
        quote=mask_text(quote),
        replay_command=mask_text(replay_command),
        expected=mask_text(expected),
        actual=mask_text(actual),
        http_request=mask_text(http_request),
        http_response=mask_text(http_response),
        validator_verdict="pending",
    )


async def summarize_evidence_coverage(store: GraphStore, task_id: str) -> dict[str, int]:
    evidence = await store.list_evidence(task_id)
    return {
        "total": len(evidence),
        "confirmed": sum(1 for e in evidence if e.validator_verdict == "confirmed"),
        "demoted": sum(1 for e in evidence if e.validator_verdict == "demoted"),
        "pending": sum(1 for e in evidence if e.validator_verdict == "pending"),
    }
