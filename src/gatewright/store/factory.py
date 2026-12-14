"""Store factory selecting SQLite or PostgreSQL from URL or path."""

from __future__ import annotations

from pathlib import Path

from gatewright.store.base import GraphStore
from gatewright.store.postgres_store import PostgresGraphStore
from gatewright.store.sqlite_store import SQLiteGraphStore


def open_store(db_target: str | Path) -> GraphStore:
    text = str(db_target)
    if text.startswith(("postgresql://", "postgres://")):
        return PostgresGraphStore(text)
    if text.startswith("sqlite:///"):
        return SQLiteGraphStore(text[len("sqlite:///") :])
    return SQLiteGraphStore(text)
