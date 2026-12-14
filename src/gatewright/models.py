"""Finding model shared by every scanner parser."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

SEVERITIES = ("critical", "high", "medium", "low", "info")
_RANK = {name: index for index, name in enumerate(SEVERITIES)}

_ALIASES = {
    "error": "high",
    "warning": "medium",
    "warn": "medium",
    "note": "low",
    "informational": "info",
    "unknown": "info",
    "none": "info",
    "moderate": "medium",
    "important": "high",
}


def normalize_severity(value: object, default: str = "info") -> str:
    if not value:
        return default
    text = str(value).strip().lower()
    text = _ALIASES.get(text, text)
    return text if text in _RANK else default


def severity_rank(value: str) -> int:
    return _RANK.get(value, len(SEVERITIES))


@dataclass
class Finding:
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
    cwe: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    status: str = "unconfirmed"
    reachability: str = "unverified"
    triage_note: str | None = None
    fix_patch: str | None = None
    evidence_ids: tuple[str, ...] = ()
    asset_key: str | None = None

    def fingerprint(self) -> str:
        parts = [
            self.tool,
            self.rule_id,
            self.file or "",
            str(self.line or ""),
            self.message.strip()[:200],
        ]
        return hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()[:16]

    def sort_key(self) -> tuple[int, str, str, int]:
        return (severity_rank(self.severity), self.file or "", self.rule_id, self.line or 0)
