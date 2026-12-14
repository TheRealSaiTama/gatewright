"""Verify an audit output directory.

Checks the invariants that matter for an audit of an untrusted repository:
  * no high confidence credential pattern survives into any artefact
  * findings.json and the SARIF file agree on the finding count
  * every finding carries a tool, a rule id, a severity and a message

Usage: python3 scripts/check-output.py gatewright-out
"""

from __future__ import annotations

import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gatewright.models import SEVERITIES  # noqa: E402
from gatewright.redact import HIGH_CONFIDENCE, find_secret_kinds  # noqa: E402

ARTEFACTS = ("findings.json", "audit.json", "gatewright.sarif", "report.html")


def main(outdir: str) -> int:
    root = Path(outdir)
    problems: list[str] = []

    for name in ARTEFACTS:
        if not (root / name).exists():
            problems.append(f"missing artefact {name}")
    if problems:
        for problem in problems:
            print(f"FAIL  {problem}")
        return 1

    findings = json.loads((root / "findings.json").read_text(encoding="utf-8"))
    meta = json.loads((root / "audit.json").read_text(encoding="utf-8"))
    sarif = json.loads((root / "gatewright.sarif").read_text(encoding="utf-8"))

    print(f"target     {meta['target']}")
    print(f"generated  {meta['generated_at']}")
    print(f"total      {len(findings)} (audit.json says {meta['total']})")
    if len(findings) != meta["total"]:
        problems.append("findings.json and audit.json disagree on the total")

    print()
    print("tools")
    for tool in meta["tools"]:
        state = tool["skipped"] or f"exit {tool['exit_code']} in {tool['duration_s']}s"
        print(f"  {tool['name']:<12} {state}")
        if tool["stderr_tail"]:
            print(f"               stderr: {tool['stderr_tail'][:200]}")

    print()
    print("findings per tool")
    per_tool = collections.Counter(f["tool"] for f in findings)
    per_sev = collections.Counter((f["tool"], f["severity"]) for f in findings)
    for tool in sorted(per_tool):
        breakdown = ", ".join(
            f"{sev}={per_sev[(tool, sev)]}" for sev in SEVERITIES if per_sev[(tool, sev)]
        )
        print(f"  {tool:<12} {per_tool[tool]:>4}  {breakdown}")

    print()
    print("secret handling")
    prints = [f["secret_fingerprint"] for f in findings if f["secret_fingerprint"]]
    distinct = len(set(prints))
    print(f"  fingerprinted secrets  {len(prints)} ({distinct} distinct)")
    if prints and distinct == 1:
        problems.append("every secret fingerprint is identical, fingerprinting is broken")

    for name in ARTEFACTS:
        text = (root / name).read_text(encoding="utf-8", errors="replace")
        kinds = set(find_secret_kinds(text))
        leaks = kinds & HIGH_CONFIDENCE
        if leaks:
            problems.append(f"{name} contains credential patterns: {sorted(leaks)}")
            print(f"  {name:<18} LEAK {sorted(leaks)}")
        elif kinds:
            print(f"  {name:<18} ok (generic matches: {sorted(kinds)})")
        else:
            print(f"  {name:<18} ok")

    print()
    print("sarif")
    runs = sarif.get("runs", [])
    sarif_results = sum(len(run.get("results", [])) for run in runs)
    print(f"  version {sarif.get('version')}, {len(runs)} run(s), {sarif_results} result(s)")
    if sarif.get("version") != "2.1.0":
        problems.append("sarif version is not 2.1.0")
    if sarif_results != len(findings):
        problems.append("sarif result count does not match findings.json")

    print()
    print("finding shape")
    for finding in findings:
        for field in ("tool", "rule_id", "severity", "message", "title"):
            if not finding.get(field):
                problems.append(f"finding missing {field}: {finding.get('rule_id')}")
                break
        if finding["severity"] not in SEVERITIES:
            problems.append(f"unknown severity {finding['severity']}")
    print(f"  {len(findings)} findings checked")

    print()
    if problems:
        for problem in problems:
            print(f"FAIL  {problem}")
        return 1
    print("PASS  all invariants hold")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1] if len(sys.argv) > 1 else "gatewright-out"))
