from __future__ import annotations

import json
import threading
import time
from pathlib import Path

VERSION = 1


class Store:
    def __init__(self, path):
        self.path = Path(path) if path else None
        self._targets = self._load()
        self._lock = threading.Lock()

    def _load(self):
        if not self.path or not self.path.exists():
            return {}
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return payload.get("targets", {}) if payload.get("version") == VERSION else {}

    def bucket(self, key):
        with self._lock:
            return TargetState(self._targets.setdefault(key, {}))

    def save(self):
        if not self.path:
            return
        payload = {"version": VERSION, "saved_at": time.time(), "targets": self._targets}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(self.path)


class TargetState:
    def __init__(self, values):
        self.values = values

    def get(self, key, default=None):
        return self.values.get(key, default)

    def set(self, key, value):
        self.values[key] = value

    def push(self, key, value, limit=20):
        series = self.values.setdefault(key, [])
        series.append(value)
        del series[:-limit]
        return series
