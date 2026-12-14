"""Evidence modeling and fresh-context validator."""

from gatewright.evidence.store import make_evidence, summarize_evidence_coverage
from gatewright.evidence.validator import FreshValidator, ValidationOutcome

__all__ = [
    "FreshValidator",
    "ValidationOutcome",
    "make_evidence",
    "summarize_evidence_coverage",
]
