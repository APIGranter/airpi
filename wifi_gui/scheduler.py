"""Campaign scheduler.

Cycles capture attempts across a user-chosen set of targets, prioritising the
networks that show client activity, and parking each target the moment it
yields an aircrack-verified handshake. Perpetual and system-wide: it keeps
cycling the un-captured targets - active ones first, quiet ones to the back -
until every target is parked or the campaign is stopped. It only ever touches
the targets it was given, never anything else in the air.
"""

import threading
import time

from .events import events

TICK = 5  # seconds between scheduler passes


class Campaign:
    def __init__(self, manager, pool, scan_fn, scan_seconds=15):
        self.manager = manager
        self.pool = pool
        self.scan_fn = scan_fn
        self.scan_seconds = max(3, int(scan_seconds))
        self._lock = threading.RLock()
        self._targets = []
        self._thread = None
        self._stop = threading.Event()
        self._active = False
        self._last_scan = 0
        self.timeout = 300
        self.scan_interval = 1800
        self.perpetual = True

    # ---- control -----------------------------------------------------
    def start(self, networks, timeout=300, scan_interval=1800, perpetual=True):
        with self._lock:
            if self._active:
                return {"ok": False, "error": "A campaign is already running"}
            targets, seen = [], set()
            for net in networks or []:
                bssid = (net.get("bssid") or "").strip().upper()
                if not bssid or bssid in seen:
                    continue
                seen.add(bssid)
                clients = int(net.get("clients") or 0)
                targets.append({
                    "bssid": bssid,
                    "essid": net.get("essid") or bssid,
                    "channel": net.get("channel"),
                    "band": self._band_for(net.get("channel")),
                    "state": "pending",
                    "attempts": 0,
                    "clients": clients,
                    "last_attempt": None,
                    "last_active": time.time() if clients > 0 else None,
                    "capture_id": None,
                    "confidence": 0,
                })
            if not targets:
                return {"ok": False, "error": "No targets selected"}
            self._targets = targets
            self.timeout = max(30, int(timeout))
            self.scan_interval = max(60, int(scan_interval))
            self.perpetual = bool(perpetual)
            self._last_scan = 0
            self._stop.clear()
            self._active = True
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        events.add("info", "Campaign started over %d target(s)" % len(targets), "scheduler")
        return {"ok": True, "targets": len(targets)}

    def stop(self):
        with self._lock:
            was = self._active
            self._active = False
            self._stop.set()
        if was:
            events.add("info", "Campaign stopped", "scheduler")
        return {"ok": True, "stopped": was}

    # ---- loop --------------------------------------------------------
    def _run(self):
        try:
            while not self._stop.is_set():
                self._maybe_scan()
                self._reconcile()
                self._dispatch()
                if self._all_parked():
                    break
                # Single-pass mode: stop once every target has been tried at least
                # once and nothing is still capturing (perpetual keeps cycling).
                if not self.perpetual and self._pass_complete():
                    break
                self._stop.wait(TICK)
        finally:
            with self._lock:
                self._active = False
                parked = sum(1 for t in self._targets if t["state"] == "parked")
                total = len(self._targets)
            events.add(
                "ok" if parked and parked == total else "warn",
                "Campaign finished - %d/%d captured" % (parked, total),
                "scheduler",
            )

    def _maybe_scan(self):
        if self._last_scan and time.time() - self._last_scan < self.scan_interval:
            return
        free = [a for a in self.pool.snapshot()
                if a.get("mode") == "monitor" and not a.get("busy")]
        if not free:
            return  # all radios capturing; refresh activity when one frees
        try:
            result = self.scan_fn(free[0]["name"], self.scan_seconds, "auto") or {}
        except Exception as exc:  # keep the campaign alive on a bad scan
            self._last_scan = time.time()
            events.add("warn", "Campaign scan failed: %s" % exc, "scheduler")
            return
        self._last_scan = time.time()
        by_bssid = {(n.get("bssid") or "").upper(): n for n in result.get("networks", [])}
        with self._lock:
            for t in self._targets:
                n = by_bssid.get(t["bssid"])
                if n is None:
                    continue
                t["clients"] = int(n.get("clients") or 0)
                if t["clients"] > 0:
                    t["last_active"] = time.time()
                if n.get("channel") not in (None, "", 0):
                    t["channel"] = n.get("channel")
            active = sum(1 for t in self._targets
                         if t["clients"] > 0 and t["state"] != "parked")
        events.add("info", "Campaign rescan - %d active target(s)" % active, "scheduler")

    def _reconcile(self):
        statuses = {c["id"]: c for c in self.manager.status()}
        with self._lock:
            for t in self._targets:
                if t["state"] != "capturing":
                    continue
                cap = statuses.get(t["capture_id"])
                if cap is None:
                    t["state"], t["capture_id"] = "pending", None
                    continue
                t["confidence"] = max(t["confidence"], int(cap.get("confidence") or 0))
                if cap["status"] in ("running", "queued"):
                    continue
                t["capture_id"] = None
                t["last_attempt"] = time.time()
                t["attempts"] += 1
                if cap.get("verified"):
                    t["state"] = "parked"
                    events.add("ok", "Parked %s - verified handshake" % t["essid"], "scheduler")
                else:
                    t["state"] = "pending"

    def _dispatch(self):
        snap = self.pool.snapshot()
        monitor = [a for a in snap if a.get("mode") == "monitor"]
        free = [a for a in monitor if not a.get("busy")]
        if not free:
            return
        with self._lock:
            capturing = sum(1 for t in self._targets if t["state"] == "capturing")
            slots = min(len(free), len(monitor) - capturing)
            if slots <= 0:
                return
            free_bands = {b for a in free for b in (a.get("bands") or [])}
            pending = sorted((t for t in self._targets if t["state"] == "pending"),
                             key=self._priority)
            for t in pending:
                if slots <= 0:
                    break
                if t["band"] in ("2.4", "5") and free_bands and t["band"] not in free_bands:
                    continue  # no free adapter for this band right now
                res = self.manager.start(
                    {"bssid": t["bssid"], "essid": t["essid"], "channel": t["channel"]},
                    None, self.timeout, band=t["band"], retry_left=0,
                )
                if res.get("ok"):
                    t["state"] = "capturing"
                    t["capture_id"] = res.get("capture", {}).get("id")
                    t["last_attempt"] = time.time()
                    slots -= 1

    def _priority(self, t):
        now = time.time()
        active = t["clients"] > 0 or (
            t["last_active"] and now - t["last_active"] < self.scan_interval * 2
        )
        # active targets first (0 < 1), then least-recently-attempted
        return (0 if active else 1, t["last_attempt"] or 0)

    def _pass_complete(self):
        with self._lock:
            return bool(self._targets) and all(
                t["state"] == "parked" or (t["state"] == "pending" and t["attempts"] > 0)
                for t in self._targets
            ) and not any(t["state"] == "capturing" for t in self._targets)

    def _all_parked(self):
        with self._lock:
            return bool(self._targets) and all(t["state"] == "parked" for t in self._targets)

    # ---- status ------------------------------------------------------
    def status(self):
        with self._lock:
            targets = [{
                "bssid": t["bssid"], "essid": t["essid"], "channel": t["channel"],
                "band": t["band"], "state": t["state"], "attempts": t["attempts"],
                "clients": t["clients"], "confidence": t["confidence"],
                "last_attempt": t["last_attempt"], "last_active": t["last_active"],
            } for t in self._targets]
            summary = {
                "total": len(self._targets),
                "parked": sum(1 for t in self._targets if t["state"] == "parked"),
                "capturing": sum(1 for t in self._targets if t["state"] == "capturing"),
                "pending": sum(1 for t in self._targets if t["state"] == "pending"),
            }
            return {
                "active": self._active, "timeout": self.timeout,
                "scan_interval": self.scan_interval, "last_scan": self._last_scan,
                "perpetual": self.perpetual,
                "targets": targets, "summary": summary,
            }

    @staticmethod
    def _band_for(channel):
        try:
            return "5" if int(channel) >= 36 else "2.4"
        except (TypeError, ValueError):
            return "auto"
