"""Parse each scanner's JSON into the common Finding model.

Two rules apply to every parser: secrets are reduced to a fingerprint and never
carried through, and every string that reaches an output artefact is masked.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from gatewright.models import Finding, normalize_severity
from gatewright.redact import fingerprint_secret, mask_text

MAX_SNIPPET = 400
MAX_MESSAGE = 1200
MAX_TITLE = 200


def _clip(value: object, limit: int) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text[:limit] + " ...[truncated]" if len(text) > limit else text


def _int(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _rel(value: object, root: Path) -> str | None:
    if not value:
        return None
    text = str(value).replace("\\", "/")
    root_text = str(root).replace("\\", "/").rstrip("/")
    if root_text:
        prefix = root_text + "/"
        matches = (
            text.lower().startswith(prefix.lower())
            if os.name == "nt"
            else text.startswith(prefix)
        )
        if matches:
            return text[len(prefix) :]
    if text.startswith("./"):
        return text[2:]
    return text


def _str_list(value: object) -> tuple[str, ...]:
    if not value:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(item) for item in value if item)  # type: ignore[union-attr]


def _url_list(value: object) -> tuple[str, ...]:
    """Keep only http(s) references, so a hostile repo cannot inject a
    javascript: or data: URL into a report link."""
    if not value:
        return ()
    if isinstance(value, str):
        entries: list[object] = [value]
    else:
        entries = list(value)  # type: ignore[arg-type]
    urls: list[str] = []
    for entry in entries:
        if isinstance(entry, dict):
            entry = entry.get("url")
        if entry and str(entry).lower().startswith(("http://", "https://")):
            urls.append(str(entry))
    return tuple(urls)


def _load(path: Path) -> object:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return json.load(handle)


def from_gitleaks(path: Path, root: Path) -> list[Finding]:
    data = _load(path)
    findings: list[Finding] = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        rule = str(item.get("RuleID") or "gitleaks")
        secret = str(item.get("Secret") or "")
        match = str(item.get("Match") or "")
        description = str(item.get("Description") or rule)
        findings.append(
            Finding(
                tool="gitleaks",
                rule_id=rule,
                title=_clip(description, MAX_TITLE) or rule,
                severity="critical" if "private-key" in rule.lower() else "high",
                message=(
                    f"Credential committed to the repository ({description}). "
                    "Rotate it, then remove it from history."
                ),
                file=_rel(item.get("File"), root),
                line=_int(item.get("StartLine")),
                end_line=_int(item.get("EndLine")),
                snippet=_clip(mask_text(match), MAX_SNIPPET),
                secret_fingerprint=fingerprint_secret(secret) if secret else None,
                cwe=("CWE-798",),
                references=_url_list(item.get("References")),
            )
        )
    return findings


def _read_code_slice(
    root: Path, rel_path: str | None, start_line: int | None, end_line: int | None
) -> str | None:
    if not rel_path or not start_line or start_line < 1:
        return None
    try:
        root_resolved = root.resolve()
        candidate = (root_resolved / rel_path).resolve()
        if not candidate.is_relative_to(root_resolved) or candidate.is_symlink():
            return None
        if not candidate.is_file():
            return None
        lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    last = min(len(lines), max(start_line, end_line or start_line), start_line + 11)
    if start_line > len(lines):
        return None
    rendered = [f"{num}: {lines[num - 1]}" for num in range(start_line, last + 1)]
    return "\n".join(rendered) if rendered else None


def from_semgrep(path: Path, root: Path) -> list[Finding]:
    data = _load(path)
    results = data.get("results") if isinstance(data, dict) else None
    findings: list[Finding] = []
    for item in results or []:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        check_id = str(item.get("check_id") or "semgrep")
        rel_path = _rel(item.get("path"), root)
        start_line = _int((item.get("start") or {}).get("line"))
        end_line = _int((item.get("end") or {}).get("line"))
        raw_lines = extra.get("lines")
        if not raw_lines or str(raw_lines).strip().lower() == "requires login":
            raw_lines = _read_code_slice(root, rel_path, start_line, end_line)
        findings.append(
            Finding(
                tool="semgrep",
                rule_id=check_id,
                title=_clip(
                    metadata.get("shortDescription") or check_id, MAX_TITLE
                )
                or check_id,
                severity=normalize_severity(extra.get("severity"), "medium"),
                message=_clip(mask_text(extra.get("message")), MAX_MESSAGE) or "",
                file=rel_path,
                line=start_line,
                end_line=end_line,
                snippet=_clip(mask_text(raw_lines), MAX_SNIPPET),
                cwe=_str_list(metadata.get("cwe")),
                references=_url_list(metadata.get("references")),
            )
        )
    return findings


def _trivy_code_snippet(lines: object) -> str:
    if not lines or not isinstance(lines, list):
        return ""
    rendered: list[str] = []
    for item in lines:
        if isinstance(item, dict):
            content = item.get("Content")
            if content is None:
                if item.get("Truncated"):
                    rendered.append("...")
                continue
            if item.get("Truncated") and not str(content):
                rendered.append("...")
                continue
            num = item.get("Number")
            rendered.append(f"{num}: {content}" if num is not None else str(content))
        elif item is not None:
            rendered.append(str(item))
    return "\n".join(rendered)


def from_trivy(path: Path, root: Path) -> list[Finding]:
    data = _load(path)
    results = data.get("Results") if isinstance(data, dict) else None
    findings: list[Finding] = []
    for result in results or []:
        if not isinstance(result, dict):
            continue
        target = _rel(result.get("Target"), root)
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "trivy-vuln")
            detail = (
                f"{vuln.get('PkgName')} {vuln.get('InstalledVersion')} is affected. "
                f"Fix: {vuln.get('FixedVersion') or 'no fix published'}. "
                f"{vuln.get('Description') or ''}"
            )
            findings.append(
                Finding(
                    tool="trivy",
                    rule_id=vuln_id,
                    title=_clip(vuln.get("Title") or vuln_id, MAX_TITLE) or vuln_id,
                    severity=normalize_severity(vuln.get("Severity"), "info"),
                    message=_clip(mask_text(detail), MAX_MESSAGE) or "",
                    file=target,
                    cwe=_str_list(vuln.get("CweIDs")),
                    references=_url_list(vuln.get("References"))[:10],
                )
            )
        for secret in result.get("Secrets") or []:
            if not isinstance(secret, dict):
                continue
            match = str(secret.get("Match") or "")
            code = (secret.get("Code") or {}).get("Lines") or []
            findings.append(
                Finding(
                    tool="trivy",
                    rule_id=str(secret.get("RuleID") or "trivy-secret"),
                    title=_clip(secret.get("Title") or "secret", MAX_TITLE) or "secret",
                    severity=normalize_severity(secret.get("Severity"), "high"),
                    message=(
                        "Credential found by secret scanning. Rotate it, then "
                        "remove it from history."
                    ),
                    file=target,
                    line=_int(secret.get("StartLine")),
                    end_line=_int(secret.get("EndLine")),
                    snippet=_clip(
                        mask_text(match or _trivy_code_snippet(code)),
                        MAX_SNIPPET,
                    ),
                    secret_fingerprint=fingerprint_secret(match) if match else None,
                    cwe=("CWE-798",),
                )
            )
        for mis in result.get("Misconfigurations") or []:
            if not isinstance(mis, dict):
                continue
            cause = mis.get("CauseMetadata") or {}
            code = (cause.get("Code") or {}).get("Lines") or []
            mis_id = str(mis.get("ID") or "trivy-misconfig")
            findings.append(
                Finding(
                    tool="trivy",
                    rule_id=mis_id,
                    title=_clip(mis.get("Title") or mis_id, MAX_TITLE) or mis_id,
                    severity=normalize_severity(mis.get("Severity"), "medium"),
                    message=_clip(
                        mask_text(mis.get("Message") or mis.get("Description")),
                        MAX_MESSAGE,
                    )
                    or "",
                    file=target,
                    line=_int(cause.get("StartLine")),
                    end_line=_int(cause.get("EndLine")),
                    snippet=_clip(
                        mask_text(_trivy_code_snippet(code)), MAX_SNIPPET
                    ),
                    references=_url_list(cause.get("PrimaryURL")),
                )
            )
    return findings


def _score_to_severity(score_value: object) -> str | None:
    try:
        score = float(score_value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _osv_severity(vuln: dict, fallback_score: object = None) -> str | None:
    database_specific = vuln.get("database_specific") or {}
    if database_specific.get("severity"):
        return str(database_specific["severity"])
    for entry in vuln.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        mapped = _score_to_severity(entry.get("score"))
        if mapped:
            return mapped
    return _score_to_severity(fallback_score)


def from_osv(path: Path, root: Path) -> list[Finding]:
    data = _load(path)
    results = data.get("results") if isinstance(data, dict) else None
    findings: list[Finding] = []
    for result in results or []:
        if not isinstance(result, dict):
            continue
        source = result.get("source") or {}
        source_path = _rel(source.get("path"), root)
        for entry in result.get("packages") or []:
            if not isinstance(entry, dict):
                continue
            package = entry.get("package") or {}
            name = package.get("name") or "?"
            version = package.get("version") or "?"
            group_scores: dict[str, object] = {}
            for group in entry.get("groups") or []:
                if not isinstance(group, dict):
                    continue
                max_sev = group.get("max_severity")
                if max_sev is None:
                    continue
                for gid in [*(group.get("ids") or []), *(group.get("aliases") or [])]:
                    if gid and gid not in group_scores:
                        group_scores[str(gid)] = max_sev
            for vuln in entry.get("vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("id") or "osv")
                db_specific = vuln.get("database_specific") or {}
                fallback_score = group_scores.get(vuln_id)
                findings.append(
                    Finding(
                        tool="osv-scanner",
                        rule_id=vuln_id,
                        title=_clip(vuln.get("summary") or vuln_id, MAX_TITLE)
                        or vuln_id,
                        severity=normalize_severity(
                            _osv_severity(vuln, fallback_score=fallback_score),
                            "info",
                        ),
                        message=_clip(
                            mask_text(
                                f"{name} {version}: {vuln.get('summary') or ''}"
                            ),
                            MAX_MESSAGE,
                        )
                        or "",
                        file=source_path,
                        cwe=_str_list(db_specific.get("cwe_ids")),
                        references=_url_list(vuln.get("references"))[:10],
                    )
                )
    return findings


PARSERS = {
    "gitleaks": from_gitleaks,
    "semgrep": from_semgrep,
    "trivy": from_trivy,
    "osv-scanner": from_osv,
}


def parse(scanner_name: str, path: Path, root: Path) -> list[Finding]:
    parser = PARSERS.get(scanner_name)
    if parser is None or not path.exists():
        return []
    return parser(path, root)
