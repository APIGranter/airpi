"""Small JSON-backed configuration store."""

import json
import os
import threading

DEFAULTS = {
    "scan_seconds": 15,
    "capture_timeout": 300,
    "band": "auto",
    "retry_count": 0,
    "retry_window": 120,
    "post_capture_seconds": 45,
    "campaign_scan_interval": 1800,
    "disk_limit_mb": 512,
    "wordlist_path": "/usr/share/wordlists/rockyou.txt",
    "event_log": "logs/events.jsonl",
    "prefer_builtin": True,
    "max_monitor_adapters": 2,
    "management_interface": "",
    "telegram_enabled": False,
    "telegram_notify_all": False,
    "telegram_debounce_seconds": 3,
}


class Config:
    def __init__(self, path=None):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.path = path or os.environ.get("WIFI_CONFIG") or os.path.join(root, "config.json")
        self._lock = threading.RLock()
        self._data = dict(DEFAULTS)
        self.load()

    def load(self):
        if not os.path.isfile(self.path):
            return
        try:
            with open(self.path, "r", errors="replace") as handle:
                loaded = json.load(handle)
            if isinstance(loaded, dict):
                for key in DEFAULTS:
                    if key in loaded:
                        self._data[key] = loaded[key]
        except Exception:
            pass

    def all(self):
        with self._lock:
            return dict(self._data)

    def get(self, key, default=None):
        with self._lock:
            return self._data.get(key, DEFAULTS.get(key, default))

    def update(self, values):
        with self._lock:
            for key, value in (values or {}).items():
                if key in DEFAULTS:
                    self._data[key] = value
            self._save_locked()
            return dict(self._data)

    def reset(self):
        with self._lock:
            self._data = dict(DEFAULTS)
            self._save_locked()
            return dict(self._data)

    def _save_locked(self):
        temporary = self.path + ".tmp"
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            with open(temporary, "w") as handle:
                json.dump(self._data, handle, indent=2)
            os.replace(temporary, self.path)
        except Exception:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def positive_int(value, default, minimum=1, maximum=100000):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(minimum, min(number, maximum))
