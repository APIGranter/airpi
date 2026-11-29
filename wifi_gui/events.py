"""Thread-safe, bounded event log with optional JSONL file persistence."""

import json
import os
import threading
import time
from collections import deque


class EventLog:
    def __init__(self, maxlen=400, log_path=None):
        self._items = deque(maxlen=maxlen)
        self._lock = threading.Lock()
        self._seq = 0
        self.log_path = None
        if log_path:
            self.set_log_path(log_path)

    def set_log_path(self, path):
        self.log_path = os.path.abspath(path)
        parent = os.path.dirname(self.log_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    def add(self, level, message, source="system"):
        entry = {
            "id": self._seq + 1,
            "time": time.strftime("%H:%M:%S"),
            "epoch": time.time(),
            "level": level,
            "source": source,
            "message": message,
        }
        with self._lock:
            self._seq += 1
            entry["id"] = self._seq
            self._items.appendleft(entry)
            if self.log_path:
                try:
                    with open(self.log_path, "a", errors="replace") as handle:
                        handle.write(json.dumps(entry) + "\n")
                    if os.path.getsize(self.log_path) > 2 * 1024 * 1024:
                        os.replace(self.log_path, self.log_path + ".1")
                except OSError:
                    pass

    def list(self, limit=100):
        with self._lock:
            return [
                {key: value for key, value in item.items() if key != "epoch"}
                for item in list(self._items)[:limit]
            ]


events = EventLog()
