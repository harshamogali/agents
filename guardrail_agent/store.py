"""Tracks which feed items were already handled so each daily run only processes new announcements."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

RETENTION_DAYS = 120


class ProcessedStore:
    def __init__(self, path: Path):
        self.path = path
        self._data: dict[str, dict] = {}
        if path.exists():
            self._data = json.loads(path.read_text() or "{}").get("items", {})

    def __contains__(self, guid: str) -> bool:
        return guid in self._data

    def __len__(self) -> int:
        return len(self._data)

    def mark(self, guid: str, *, title: str, status: str, detail: str = "", outputs: list[str] | None = None) -> None:
        self._data[guid] = {
            "title": title,
            "status": status,
            "detail": detail,
            "outputs": outputs or [],
            "processed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }

    def save(self) -> None:
        cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)
        self._data = {
            k: v for k, v in self._data.items() if datetime.fromisoformat(v["processed_at"]) >= cutoff
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        ordered = dict(sorted(self._data.items(), key=lambda kv: kv[1]["processed_at"], reverse=True))
        self.path.write_text(json.dumps({"items": ordered}, indent=2) + "\n")
