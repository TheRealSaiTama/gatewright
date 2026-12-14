"""In-process SSE event bus for live task/agent-tree streaming."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, AsyncIterator

from gatewright.redact import mask_text


@dataclass(frozen=True)
class TaskEvent:
    task_id: str
    event_type: str
    data: dict[str, Any]
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    def to_sse(self) -> str:
        safe_payload = mask_text(json.dumps({"type": self.event_type, "timestamp": self.timestamp, **self.data})) or "{}"
        return f"event: {self.event_type}\ndata: {safe_payload}\n\n"


class EventBus:
    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[TaskEvent | None]]] = {}
        self._history: dict[str, list[TaskEvent]] = {}

    def history(self, task_id: str) -> list[TaskEvent]:
        return list(self._history.get(task_id, []))

    async def publish(self, task_id: str, event_type: str, data: dict[str, Any]) -> None:
        evt = TaskEvent(task_id=task_id, event_type=event_type, data=data)
        hist = self._history.setdefault(task_id, [])
        hist.append(evt)
        if len(hist) > 500:
            del hist[: len(hist) - 500]
        for q in list(self._subscribers.get(task_id, ())):
            await q.put(evt)

    async def close_stream(self, task_id: str) -> None:
        for q in list(self._subscribers.get(task_id, ())):
            await q.put(None)

    async def subscribe(self, task_id: str, *, replay: bool = True) -> AsyncIterator[TaskEvent]:
        queue: asyncio.Queue[TaskEvent | None] = asyncio.Queue()
        subs = self._subscribers.setdefault(task_id, set())
        subs.add(queue)
        try:
            if replay:
                for evt in self.history(task_id):
                    yield evt
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield item
        finally:
            subs.discard(queue)
