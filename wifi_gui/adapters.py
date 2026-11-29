"""Tracks wireless adapters and reserves them for captures."""

import threading
import time

from .scanner import list_interfaces


class AdapterPool:
    def __init__(self, refresh_ttl=8, prefer_builtin=True):
        self._lock = threading.RLock()
        self._adapters = []
        self._assignments = {}  # adapter name -> capture id
        self._last_refresh = 0
        self._refresh_ttl = refresh_ttl
        self.prefer_builtin = prefer_builtin

    def refresh(self, force=False):
        with self._lock:
            if (
                not force
                and self._adapters
                and time.time() - self._last_refresh < self._refresh_ttl
            ):
                return self.snapshot()
            self._adapters = list_interfaces()
            available = {adapter["name"] for adapter in self._adapters}
            for name in list(self._assignments):
                if name not in available:
                    del self._assignments[name]
            self._last_refresh = time.time()
            return self.snapshot()

    def acquire(self, band="auto", interface=None, capture_id=None):
        """Reserve a free adapter and return its name, or None if none fits."""
        with self._lock:
            self.refresh()
            candidates = [
                adapter
                for adapter in self._adapters
                if adapter["name"] not in self._assignments
            ]
            # Only monitor-mode adapters can capture. A managed interface (e.g. the
            # leftover wlan0 after airmon-ng created wlan0mon) makes airodump-ng exit
            # within a couple of seconds, so never hand one out - let the capture
            # queue and wait for a monitor adapter to free up instead.
            candidates = [a for a in candidates if a.get("mode") == "monitor"]
            if interface:
                candidates = [a for a in candidates if a["name"] == interface]
            if band in ("2.4", "5"):
                matching = [a for a in candidates if band in a.get("bands", [])]
                matching += [a for a in candidates if not a.get("bands")]
                candidates = matching
            if not candidates:
                return None

            candidates.sort(
                key=lambda a: (
                    a["mode"] != "monitor",
                    self.prefer_builtin and a["source"] != "built-in",
                    a["name"],
                )
            )
            chosen = candidates[0]["name"]
            self._assignments[chosen] = capture_id
            return chosen

    def release(self, capture_id):
        with self._lock:
            released = [
                name
                for name, owner in self._assignments.items()
                if owner == capture_id
            ]
            for name in released:
                del self._assignments[name]
            return released

    def snapshot(self):
        with self._lock:
            return [
                {
                    **adapter,
                    "busy": adapter["name"] in self._assignments,
                    "assigned_to": self._assignments.get(adapter["name"]),
                }
                for adapter in self._adapters
            ]

    def set_preference(self, prefer_builtin):
        with self._lock:
            self.prefer_builtin = bool(prefer_builtin)
