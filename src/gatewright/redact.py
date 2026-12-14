"""Secret redaction.

Report content originates in an untrusted repository, so every string that
reaches findings.json, the SARIF file or the HTML report passes through
mask_text(). A raw credential must never appear in any output artefact.
"""

from __future__ import annotations

import hashlib
import re

_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "AKIA[REDACTED]",
    ),
    (
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        "gh_[REDACTED]",
    ),
    (
        "github_pat",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "github_pat_[REDACTED]",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "xox-[REDACTED]",
    ),
    (
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "AIza[REDACTED]",
    ),
    (
        "stripe_key",
        re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{10,}\b"),
        "sk_[REDACTED]",
    ),
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
        ),
        "[PRIVATE KEY REDACTED]",
    ),
    (
        "bearer",
        re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}"),
        "Bearer [REDACTED]",
    ),
    (
        "basic_auth_url",
        re.compile(
            r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+):(?!\[REDACTED\]@)([^/\s:@]+)@"
        ),
        r"\1\2:[REDACTED]@",
    ),
    (
        "assignment",
        re.compile(
            r"(?i)\b(pass(?:word)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)\b"
            r"(\s*[:=]\s*)(['\"]?)([^\s'\"]{8,})\3"
        ),
        r"\1\2\3[REDACTED]\3",
    ),
)

# The generic assignment pattern also matches benign prose such as
# "password: hardcoded", so it is reported but never treated as a failure.
HIGH_CONFIDENCE = frozenset(
    name
    for name, _pattern, _replacement in _PATTERNS
    if name != "assignment"
)


def fingerprint_secret(secret: str) -> str:
    """Stable, non-reversible identifier for a secret. Never returns the secret."""
    digest = hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:12]
    return f"sha256:{digest}:len={len(secret)}"


def mask_text(text: str | None) -> str | None:
    if not text:
        return text
    masked = str(text)
    for _name, pattern, replacement in _PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def find_secret_kinds(text: str | None) -> list[str]:
    """Names of the credential patterns still present in text. Returns pattern
    names only, never the matched value, so a checker can be logged safely."""
    if not text:
        return []
    return [name for name, pattern, _replacement in _PATTERNS if pattern.search(text)]
