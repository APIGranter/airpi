"""Optional Telegram notifications using the official Bot HTTP API.

Credentials come from environment variables only, so they never end up in
config.json or in an exported capture bundle:

    TELEGRAM_BOT_TOKEN
    TELEGRAM_CHAT_ID
"""

import json
import os
import queue
import threading
import time
import urllib.request

API_ROOT = "https://api.telegram.org/bot"


def credentials():
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    return token, chat


def is_configured():
    token, chat = credentials()
    return bool(token and chat)


def build_message(capture):
    """Plain-text message; no HTML so ESSIDs need no escaping."""
    status = capture.get("status")
    title = "EAPOL captured" if status == "captured" else "Capture ended: %s" % status
    verdict = "verified" if capture.get("verified") else (
        "needs review" if capture.get("needs_review") else "detected"
    )
    lines = [
        title,
        "",
        "Network: %s" % capture.get("essid"),
        "BSSID: %s" % capture.get("bssid"),
        "Channel/band: %s / %s GHz" % (capture.get("channel"), capture.get("band")),
        "Adapter: %s" % (capture.get("adapter") or "none"),
        "Duration: %ss" % capture.get("duration"),
        "Confidence: %s%% (%s)" % (capture.get("confidence"), verdict),
    ]
    if capture.get("reason"):
        lines.append("Reason: %s" % capture["reason"])
    if capture.get("cap_files"):
        lines.append("File: %s" % capture["cap_files"][0])
    return "\n".join(lines)


class TelegramNotifier:
    def __init__(self, enabled=False, notify_all=False, debounce_seconds=3, max_attempts=4):
        self.enabled = bool(enabled)
        self.notify_all = bool(notify_all)
        self.debounce = max(0, min(int(debounce_seconds), 30))
        self.max_attempts = max(1, min(int(max_attempts), 8))
        self._queue = queue.Queue()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._worker, daemon=True)
        self._thread.start()

    def status(self):
        return {
            "enabled": self.enabled,
            "configured": is_configured(),
            "notify_all": self.notify_all,
            "debounce_seconds": self.debounce,
            "queued": self._queue.qsize(),
        }

    def set_enabled(self, enabled):
        self.enabled = bool(enabled)

    def set_notify_all(self, value):
        self.notify_all = bool(value)

    def set_debounce(self, seconds):
        self.debounce = max(0, min(int(seconds), 30))

    def notify_capture(self, capture):
        status = capture.get("status")
        if status != "captured" and not self.notify_all:
            return False
        if not self.enabled or not is_configured():
            return False
        self._queue.put((str(capture.get("id")), build_message(capture), 0))
        return True

    def send_test(self):
        if not is_configured():
            return False
        self._queue.put(("test", "AirPi test message - Telegram notifications are working.", 0))
        return True

    def _worker(self):
        while not self._stop.is_set():
            try:
                first = self._queue.get(timeout=1)
            except queue.Empty:
                continue

            batch = [first]
            seen = {first[0]}
            deadline = time.time() + self.debounce
            while len(batch) < 10 and time.time() < deadline:
                try:
                    item = self._queue.get(timeout=max(0, deadline - time.time()))
                except queue.Empty:
                    break
                if item[0] not in seen:
                    seen.add(item[0])
                    batch.append(item)

            text = "\n\n".join(item[1] for item in batch)
            if self._send(text):
                continue

            for identifier, message, attempts in batch:
                if attempts + 1 < self.max_attempts:
                    self._queue.put((identifier, message, attempts + 1))
            time.sleep(min(2 ** min(first[2], 5), 30))

    @staticmethod
    def _send(text):
        token, chat = credentials()
        if not token or not chat:
            return False
        payload = json.dumps(
            {"chat_id": chat, "text": text, "disable_web_page_preview": True}
        ).encode("utf-8")
        request = urllib.request.Request(
            "%s%s/sendMessage" % (API_ROOT, token),
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return 200 <= response.status < 300
        except Exception:
            return False
