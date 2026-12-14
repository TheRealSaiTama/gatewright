"""Signed scope artifacts defining what a task is authorized to touch."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

HARD_BANNED_CLASSES: tuple[str, ...] = (
    "dos",
    "stress",
    "destructive",
    "credential_stuffing",
    "persistence",
    "lateral_movement",
    "webshell",
    "c2",
)

MAX_RATE_LIMIT_RPS = 10.0
_EPHEMERAL_KEY = secrets.token_bytes(32)


class ScopeError(PermissionError):
    pass


def default_signing_key() -> bytes:
    configured = os.environ.get("GATEWRIGHT_SCOPE_SECRET")
    if configured:
        return configured.encode("utf-8")
    return _EPHEMERAL_KEY


@dataclass
class ScopeArtifact:
    task_id: str
    mode: str
    allowed_hosts: list[str] = field(default_factory=list)
    excluded_paths: list[str] = field(default_factory=list)
    banned_classes: list[str] = field(default_factory=lambda: list(HARD_BANNED_CLASSES))
    rate_limit_rps: float = 2.0
    deep_opt_in: bool = False
    window_start: str = ""
    window_end: str = ""
    ownership_proof: dict[str, Any] = field(default_factory=dict)
    signature: str = ""

    def canonical_payload(self) -> bytes:
        body = {
            "task_id": self.task_id,
            "mode": self.mode,
            "allowed_hosts": sorted(set(h.lower() for h in self.allowed_hosts)),
            "excluded_paths": list(self.excluded_paths),
            "banned_classes": sorted(set(self.banned_classes) | set(HARD_BANNED_CLASSES)),
            "rate_limit_rps": round(float(self.rate_limit_rps), 4),
            "deep_opt_in": bool(self.deep_opt_in),
            "window_start": self.window_start,
            "window_end": self.window_end,
            "ownership_proof": self.ownership_proof,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)

    @classmethod
    def from_json(cls, raw: str) -> ScopeArtifact:
        data = json.loads(raw)
        return cls(
            task_id=str(data["task_id"]),
            mode=str(data["mode"]),
            allowed_hosts=list(data.get("allowed_hosts") or []),
            excluded_paths=list(data.get("excluded_paths") or []),
            banned_classes=list(data.get("banned_classes") or HARD_BANNED_CLASSES),
            rate_limit_rps=float(data.get("rate_limit_rps", 2.0)),
            deep_opt_in=bool(data.get("deep_opt_in", False)),
            window_start=str(data.get("window_start") or ""),
            window_end=str(data.get("window_end") or ""),
            ownership_proof=dict(data.get("ownership_proof") or {}),
            signature=str(data.get("signature") or ""),
        )


def sign_scope(
    artifact: ScopeArtifact,
    *,
    signing_key: bytes | None = None,
    ttl_hours: int = 4,
) -> ScopeArtifact:
    now = datetime.now(timezone.utc)
    if not artifact.window_start:
        artifact.window_start = now.isoformat(timespec="seconds")
    if not artifact.window_end:
        artifact.window_end = (now + timedelta(hours=ttl_hours)).isoformat(timespec="seconds")
    artifact.banned_classes = sorted(set(artifact.banned_classes) | set(HARD_BANNED_CLASSES))
    artifact.rate_limit_rps = min(max(float(artifact.rate_limit_rps), 0.1), MAX_RATE_LIMIT_RPS)
    key = signing_key or default_signing_key()
    artifact.signature = hmac.new(key, artifact.canonical_payload(), hashlib.sha256).hexdigest()
    return artifact


def verify_scope_artifact(
    artifact: ScopeArtifact,
    *,
    signing_key: bytes | None = None,
    now: datetime | None = None,
) -> None:
    if not artifact.signature:
        raise ScopeError("scope artifact is unsigned")
    key = signing_key or default_signing_key()
    expected = hmac.new(key, artifact.canonical_payload(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, artifact.signature):
        raise ScopeError("scope artifact signature verification failed")

    missing_bans = set(HARD_BANNED_CLASSES) - set(artifact.banned_classes)
    if missing_bans:
        raise ScopeError(f"scope missing hard-banned classes: {sorted(missing_bans)}")

    if artifact.rate_limit_rps <= 0 or artifact.rate_limit_rps > MAX_RATE_LIMIT_RPS:
        raise ScopeError(f"rate_limit_rps out of bounds: {artifact.rate_limit_rps}")

    current = now or datetime.now(timezone.utc)
    if artifact.window_start:
        start = datetime.fromisoformat(artifact.window_start)
        if current < start:
            raise ScopeError("scope authorization window has not started")
    if artifact.window_end:
        end = datetime.fromisoformat(artifact.window_end)
        if current > end:
            raise ScopeError("scope authorization window has expired")

    if artifact.mode == "url":
        if not artifact.allowed_hosts:
            raise ScopeError("url scope requires at least one allowed_host")
        if not artifact.ownership_proof or not artifact.ownership_proof.get("verified"):
            raise ScopeError("url mode blocked: verified ownership proof is required")


def is_url_in_scope(url: str, artifact: ScopeArtifact) -> tuple[bool, str]:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, f"disallowed URL scheme: {parsed.scheme!r}"
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "URL missing hostname"

    allowed = {h.lower() for h in artifact.allowed_hosts}
    if host not in allowed:
        return False, f"host {host!r} is outside allowed_hosts {sorted(allowed)}"

    path = parsed.path or "/"
    for prefix in artifact.excluded_paths:
        if prefix and path.startswith(prefix):
            return False, f"path {path!r} matches excluded prefix {prefix!r}"
    return True, "in scope"


def save_scope(artifact: ScopeArtifact, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(artifact.to_json(), encoding="utf-8")
    return path
