"""SARIF 2.1.0 output, one run per scanner.

SARIF is the interchange format GitHub code scanning reads, so a Gatewright
audit can be uploaded to a repository as-is.
"""

from __future__ import annotations

from gatewright.models import Finding

_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _location(finding: Finding) -> dict | None:
    physical: dict = {}
    if finding.file:
        physical["artifactLocation"] = {"uri": finding.file}
    if finding.line:
        region: dict = {"startLine": finding.line}
        if finding.end_line:
            region["endLine"] = finding.end_line
        physical["region"] = region
    return {"physicalLocation": physical} if physical else None


def build(findings: list[Finding], tool_versions: dict[str, str | None]) -> dict:
    by_tool: dict[str, list[Finding]] = {}
    for finding in findings:
        by_tool.setdefault(finding.tool, []).append(finding)

    runs = []
    for tool, items in sorted(by_tool.items()):
        rules: dict[str, dict] = {}
        results = []
        for finding in items:
            rules.setdefault(
                finding.rule_id,
                {
                    "id": finding.rule_id,
                    "name": finding.title[:120],
                    "shortDescription": {"text": finding.title[:200]},
                    "properties": {
                        "cwe": list(finding.cwe),
                        "references": list(finding.references),
                    },
                },
            )
            properties: dict = {
                "severity": finding.severity,
                "gatewrightStatus": finding.status,
                "reachability": finding.reachability,
            }
            if finding.secret_fingerprint:
                properties["secretFingerprint"] = finding.secret_fingerprint
            if finding.evidence_ids:
                properties["evidenceIds"] = list(finding.evidence_ids)
            result: dict = {
                "ruleId": finding.rule_id,
                "level": _LEVEL.get(finding.severity, "note"),
                "message": {"text": finding.message},
                "partialFingerprints": {"gatewright/v1": finding.fingerprint()},
                "properties": properties,
            }
            if finding.status == "rejected":
                result["suppressions"] = [
                    {
                        "kind": "inSource",
                        "justification": finding.triage_note
                        or "Demoted by Gatewright validator",
                    }
                ]
            location = _location(finding)
            if location:
                result["locations"] = [location]
            results.append(result)
        runs.append(
            {
                "tool": {
                    "driver": {
                        "name": tool,
                        "version": tool_versions.get(tool) or "unknown",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
    }
