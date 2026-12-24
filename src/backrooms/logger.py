"""Structured JSONL audit logger with optional real-time event listeners."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import threading
from typing import Any


EventListener = Callable[[dict[str, Any]], None]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(slots=True)
class AuditLogger:
    """Appends one JSON object per line (JSONL) and notifies live listeners."""

    path: Path | None = None
    _listeners: list[EventListener] = field(default_factory=list, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def add_listener(self, listener: EventListener) -> None:
        self._listeners.append(listener)

    def remove_listener(self, listener: EventListener) -> None:
        if listener in self._listeners:
            self._listeners.remove(listener)

    def log(self, event_type: str, **fields: Any) -> dict[str, Any]:
        record: dict[str, Any] = {
            "timestamp": _utc_now_iso(),
            "event": event_type,
            **fields,
        }

        if self.path is not None:
            line = json.dumps(record, ensure_ascii=False) + "\n"
            with self._lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line)

        for listener in list(self._listeners):
            listener(record)

        return record
