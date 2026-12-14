"""Ownership verification gate and cryptographically signed scope artifacts."""

from gatewright.ownership.gate import OwnershipError, OwnershipGate, OwnershipChallenge
from gatewright.ownership.scope import (
    HARD_BANNED_CLASSES,
    ScopeArtifact,
    ScopeError,
    is_url_in_scope,
    sign_scope,
    verify_scope_artifact,
)

__all__ = [
    "HARD_BANNED_CLASSES",
    "OwnershipChallenge",
    "OwnershipError",
    "OwnershipGate",
    "ScopeArtifact",
    "ScopeError",
    "is_url_in_scope",
    "sign_scope",
    "verify_scope_artifact",
]
