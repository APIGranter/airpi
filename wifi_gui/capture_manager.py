"""Capture orchestration: adapter pool, queue, tmux sessions and EAPOL checks."""

import glob
import json
import os
import re
import shutil
import tempfile
import threading
import time
import uuid

from .adapters import AdapterPool
from .events import events
from .utils import ensure_dir, is_mac, run_command, shell_join

POLL_INTERVAL = 2
MIN_EAPOL_FRAMES = 2
VERIFIED_THRESHOLD = 70
INDEX_FILE = "index.json"

# tshark renamed these fields across Wireshark versions; try modern names first.
_EAPOL_FIELDS = (
    ("wlan_rsna_eapol.keydes.replay_counter", "wlan_rsna_eapol.keydes.nonce"),
    ("eapol.keydes.replay_counter", "eapol.keydes.nonce"),
    ("eapol_key.replay_counter", "eapol_key.nonce"),
)


class CaptureManager:
    def __init__(
        self,
        capture_dir="captures",
        pool=None,
        retry_window=120,
        disk_limit_mb=512,
        notifier=None,
        post_capture_seconds=45,
    ):
        self.capture_dir = ensure_dir(os.path.abspath(capture_dir))
        self.index_path = os.path.join(self.capture_dir, INDEX_FILE)
        self.pool = pool or AdapterPool()
        self.retry_window = retry_window
        self.post_capture_seconds = max(5, int(post_capture_seconds))
        self._eapol_fields = None  # cached working (replay, nonce) tshark field names
        self.disk_limit_mb = disk_limit_mb
        self.notifier = notifier
        self._captures = {}
        self._queue = []
        self._lock = threading.RLock()
        self._load()
        self.enforce_retention()

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------
    def _load(self):
        if not os.path.isfile(self.index_path):
            return
        try:
            with open(self.index_path, "r", errors="replace") as handle:
                records = json.load(handle)
            for record in records:
                record.setdefault("paused_total", 0)
                record.setdefault("paused_at", None)
                record.setdefault("pids", [])
                record.setdefault("evidence", "")
                record.setdefault("band", "auto")
                record.setdefault("first_hit_at", None)
                record.setdefault("verified", False)
                record.setdefault("confidence", 0)
                record.setdefault("needs_review", False)
                record.setdefault("evidence_lines", [])
                record.setdefault(
                    "signals", {"airodump": False, "frames": 0, "replay": 0, "nonces": 0}
                )
                record.setdefault("network", {})
                record.setdefault("attempt", 1)
                record.setdefault("retry_left", 0)
                record.setdefault("parent", None)
                record.setdefault("requested_interface", None)
                record.setdefault("adapter", None)
                record.setdefault("queued_at", None)
                if record.get("status") in ("running", "queued", "paused"):
                    record["status"] = "interrupted"
                    record["reason"] = "App restarted; tmux session no longer available"
                    record["finished_at"] = time.time()
                    record["paused_at"] = None
                record["cap_files"] = sorted(glob.glob(record.get("base", "") + "*.cap"))
                self._captures[record["id"]] = record
        except Exception as exc:
            events.add("error", "Could not load capture index: %s" % exc, "capture")

    def _save(self):
        """Write the index atomically. Caller must hold self._lock."""
        fd, temporary = tempfile.mkstemp(
            prefix="index-", suffix=".json", dir=self.capture_dir
        )
        try:
            with os.fdopen(fd, "w") as handle:
                json.dump(list(self._captures.values()), handle, indent=2)
            os.replace(temporary, self.index_path)
        except Exception as exc:
            events.add("error", "Could not save capture index: %s" % exc, "capture")
            try:
                os.unlink(temporary)
            except OSError:
                pass

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def start(
        self,
        network,
        interface=None,
        timeout=300,
        band=None,
        retry_left=0,
        attempt=1,
        parent=None,
    ):
        bssid = (network.get("bssid") or "").strip().upper()
        if not is_mac(bssid):
            return {"ok": False, "error": "Invalid BSSID: %s" % bssid}

        record = self._build_record(
            network, interface, timeout, band, retry_left, attempt, parent
        )
        adapter = self.pool.acquire(record["band"], interface, record["id"])
        with self._lock:
            self._captures[record["id"]] = record
            if adapter:
                launched = self._launch(record, adapter)
            else:
                record["status"] = "queued"
                record["queued_at"] = time.time()
                self._queue.append(record["id"])
                self._save()
                launched = True

        if launched:
            events.add(
                "info",
                "%s %s (%s) on channel %s [%s]%s"
                % (
                    "Queued" if not adapter else "Capturing",
                    record["essid"],
                    bssid,
                    record["channel"],
                    record["band"],
                    " via %s" % adapter if adapter else " - no adapter free",
                ),
                "capture",
            )
        return {
            "ok": launched,
            "queued": not bool(adapter),
            "capture": self._public(record),
        }

    def pause(self, capture_id):
        with self._lock:
            capture = self._captures.get(capture_id)
            if not capture or capture["status"] != "running":
                return {"ok": False, "error": "Capture is not running"}
            if capture.get("paused_at"):
                return {"ok": False, "error": "Capture is already paused"}
            pids = self._airodump_pids(capture["session"])
            if not pids:
                return {"ok": False, "error": "Could not find the airodump-ng process"}
            for pid in pids:
                run_command(["kill", "-STOP", str(pid)])
            capture["pids"] = pids
            capture["paused_at"] = time.time()
            self._save()
            public = self._public(capture)
        events.add("warn", "Paused capture %s" % capture["essid"], "capture")
        return {"ok": True, "capture": public}

    def resume(self, capture_id):
        with self._lock:
            capture = self._captures.get(capture_id)
            if not capture or not capture.get("paused_at"):
                return {"ok": False, "error": "Capture is not paused"}
            for pid in capture.get("pids", []):
                run_command(["kill", "-CONT", str(pid)])
            capture["paused_total"] = capture.get("paused_total", 0) + (
                time.time() - capture["paused_at"]
            )
            capture["paused_at"] = None
            capture["pids"] = []
            self._save()
            public = self._public(capture)
        events.add("info", "Resumed capture %s" % capture["essid"], "capture")
        return {"ok": True, "capture": public}

    def stop(self, capture_id):
        with self._lock:
            capture = self._captures.get(capture_id)
            if not capture:
                return {"ok": False, "error": "Unknown capture"}
            if capture["status"] == "queued":
                capture["status"] = "stopped"
                capture["reason"] = "Cancelled while queued"
                capture["finished_at"] = time.time()
                self._queue = [cid for cid in self._queue if cid != capture_id]
                self.pool.release(capture_id)
                self._save()
                self._drain_queue()
                return {"ok": True, "capture": self._public(capture)}
            if capture["status"] != "running":
                return {"ok": False, "error": "Capture is not running"}
            self._kill(capture["session"], capture.get("pids", []))
            self._finalise_stop(capture, "Cancelled by user")
            self._save()
            self._drain_queue()
            public = self._public(capture)
        events.add("warn", "Cancelled capture %s" % capture["essid"], "capture")
        return {"ok": True, "capture": public}

    def stop_all(self):
        stopped = 0
        with self._lock:
            for capture in self._captures.values():
                if capture["status"] == "running":
                    self._kill(capture["session"], capture.get("pids", []))
                    self._finalise_stop(capture, "Cancelled by user (all)")
                    stopped += 1
                elif capture["status"] == "queued":
                    capture["status"] = "stopped"
                    capture["reason"] = "Cancelled while queued"
                    capture["finished_at"] = time.time()
                    self.pool.release(capture["id"])
                    stopped += 1
            self._queue = []
            if stopped:
                self._save()
                self._drain_queue()
        events.add("warn", "Cancelled %d capture(s)" % stopped, "capture")
        return {"ok": True, "stopped": stopped}

    def delete(self, capture_id):
        with self._lock:
            capture = self._captures.get(capture_id)
            if not capture:
                return {"ok": False, "error": "Unknown capture"}
            if capture["status"] in ("running", "queued"):
                return {"ok": False, "error": "Cancel the capture before deleting it"}
            for path in capture.get("cap_files", []):
                try:
                    if os.path.isfile(path):
                        os.remove(path)
                except OSError:
                    pass
            self._queue = [cid for cid in self._queue if cid != capture_id]
            del self._captures[capture_id]
            self._save()
        events.add("warn", "Deleted stored capture %s" % capture["essid"], "capture")
        return {"ok": True}

    def verify(self, capture_id):
        with self._lock:
            capture = self._captures.get(capture_id)
            if not capture or capture["status"] in ("running", "queued"):
                return {"ok": False, "error": "Capture is not finished"}
            verified, detail, detail_lines = self._verify_capture(capture)
            capture["verified"] = verified
            capture["confidence"] = self._confidence(capture.get("signals", {}), verified)
            capture["needs_review"] = (
                not verified or capture["confidence"] < VERIFIED_THRESHOLD
            )
            lines = list(capture.get("evidence_lines", []))
            for line in [detail] + detail_lines:
                if line not in lines:
                    lines.append(line)
            capture["evidence_lines"] = lines
            capture["evidence"] = "; ".join(
                line for line in lines if not line.startswith("tshark:")
            )
            self._save()
        events.add("ok" if verified else "warn", "%s: %s" % (capture["essid"], detail), "capture")
        return {
            "ok": True,
            "verified": verified,
            "detail": detail,
            "confidence": capture["confidence"],
            "needs_review": capture["needs_review"],
        }

    def status(self):
        with self._lock:
            return [self._public(capture) for capture in self._captures.values()]

    def pool_status(self):
        return self.pool.snapshot()

    def queue_status(self):
        with self._lock:
            return [
                self._public(self._captures[cid])
                for cid in self._queue
                if cid in self._captures
            ]

    def enforce_retention(self, limit_mb=None):
        limit_mb = self.disk_limit_mb if limit_mb is None else limit_mb
        limit = max(1, int(limit_mb)) * 1024 * 1024
        with self._lock:
            files = []
            for capture in self._captures.values():
                if capture["status"] in ("running", "queued"):
                    continue
                stamp = capture.get("finished_at") or capture.get("started_at") or 0
                for path in capture.get("cap_files", []):
                    if os.path.isfile(path):
                        files.append((stamp, path, os.path.getsize(path)))
            total = sum(size for _, _, size in files)
            removed = []
            for _, path, size in sorted(files):
                if total <= limit:
                    break
                try:
                    os.remove(path)
                    total -= size
                    removed.append(os.path.basename(path))
                except OSError:
                    pass
            if removed:
                for capture in self._captures.values():
                    capture["cap_files"] = [
                        path
                        for path in capture.get("cap_files", [])
                        if os.path.isfile(path)
                    ]
                self._save()
        if removed:
            events.add(
                "warn",
                "Disk retention removed %d old capture(s): %s"
                % (len(removed), ", ".join(removed[:5])),
                "capture",
            )
        return {"removed": removed, "bytes": total, "limit_bytes": limit}

    # ------------------------------------------------------------------
    # Launch / scheduling
    # ------------------------------------------------------------------
    def _build_record(
        self, network, interface, timeout, band, retry_left, attempt, parent
    ):
        bssid = network["bssid"].strip().upper()
        channel = network.get("channel")
        # Resolve the radio band from the channel so a 5 GHz target is never
        # handed a 2.4-only adapter (it waits for a band-capable one instead).
        # An explicit 2.4/5 choice is honoured; "auto"/unset derives from channel.
        if band not in ("2.4", "5"):
            band = self._band_for(channel)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        capture_id = "cap_%s_%s_%s" % (
            bssid.replace(":", "").lower(),
            stamp,
            uuid.uuid4().hex[:4],
        )
        return {
            "id": capture_id,
            "bssid": bssid,
            "essid": network.get("essid") or bssid,
            "channel": channel,
            "band": band,
            "network": dict(network),
            "interface": interface or None,
            "requested_interface": interface or None,
            "adapter": None,
            "session": None,
            "command": None,
            "base": os.path.join(self.capture_dir, capture_id + "_handshake"),
            "timeout": max(30, min(int(timeout), 3600)),
            "started_at": None,
            "finished_at": None,
            "status": "queued",
            "reason": None,
            "evidence": "",
            "evidence_lines": [],
            "signals": {"airodump": False, "frames": 0, "replay": 0, "nonces": 0},
            "confidence": 0,
            "verified": False,
            "needs_review": False,
            "cap_files": [],
            "paused_at": None,
            "paused_total": 0,
            "pids": [],
            "retry_left": max(0, int(retry_left)),
            "retry_window": self.retry_window,
            "attempt": max(1, int(attempt)),
            "parent": parent,
            "queued_at": time.time(),
        }

    def _launch(self, record, adapter):
        """Launch tmux for a record. Caller must hold self._lock."""
        session = "wificap_%s_%s" % (
            record["bssid"].replace(":", "")[-8:],
            uuid.uuid4().hex[:6],
        )
        command = ["airodump-ng", "--bssid", record["bssid"]]
        if str(record["channel"]).isdigit():
            command += ["-c", str(record["channel"])]
        command += [
            "-w", record["base"],
            "--write-interval", "1",
            # Write the pcap (.cap) so EAPOL handshake frames are actually saved;
            # "csv" alone writes only the network summary and no capture file.
            "--output-format", "pcap,csv",
            adapter,
        ]
        rc, out, err = run_command(
            ["tmux", "new-session", "-d", "-s", session, shell_join(command)]
        )
        if rc != 0:
            message = (err or out or "tmux failed").strip()
            record["status"] = "failed"
            record["reason"] = message
            record["finished_at"] = time.time()
            record["interface"] = adapter
            self.pool.release(record["id"])
            self._save()
            events.add("error", "Could not start tmux session %s: %s" % (session, message), "capture")
            return False

        record.update(
            status="running",
            session=session,
            adapter=adapter,
            interface=adapter,
            command=shell_join(command),
            started_at=time.time(),
            queued_at=None,
            reason=None,
        )
        self._save()
        threading.Thread(target=self._monitor, args=(record["id"],), daemon=True).start()
        events.add(
            "info",
            "Started %s (%s) on channel %s [%s] via %s in tmux:%s"
            % (
                record["essid"],
                record["bssid"],
                record["channel"],
                record["band"],
                adapter,
                session,
            ),
            "capture",
        )
        return True

    def _drain_queue(self):
        """Try to launch queued captures now that adapters may be free."""
        with self._lock:
            remaining = []
            for capture_id in list(self._queue):
                record = self._captures.get(capture_id)
                if not record or record["status"] != "queued":
                    continue
                adapter = self.pool.acquire(
                    record["band"], record.get("requested_interface"), capture_id
                )
                if adapter:
                    self._launch(record, adapter)
                else:
                    remaining.append(capture_id)
            self._queue = remaining
            self._save()

    # ------------------------------------------------------------------
    # Background monitoring
    # ------------------------------------------------------------------
    def _monitor(self, capture_id):
        with self._lock:
            capture = self._captures[capture_id]

        while True:
            with self._lock:
                current = self._captures.get(capture_id)
                if not current or current["status"] != "running":
                    return

            if current.get("paused_at"):
                time.sleep(POLL_INTERVAL)
                continue

            alive = self._session_alive(current["session"])
            found, evidence, verified, confidence, evidence_lines, signals = self._detect(
                current
            )

            with self._lock:
                latest = self._captures.get(capture_id)
                if not latest or latest["status"] != "running":
                    return

            now = time.time()
            first_hit = current.get("first_hit_at")

            # First sign of a handshake: commit to completing it. Keep listening
            # (even past the nominal timeout) until aircrack verifies it or a short
            # grace window elapses, instead of stopping on the very first frame.
            if found and first_hit is None:
                with self._lock:
                    rec = self._captures.get(capture_id)
                    if rec and rec["status"] == "running":
                        rec["first_hit_at"] = now
                        self._save()
                first_hit = now
                events.add(
                    "info",
                    "%s: handshake frames seen, confirming..." % current["essid"],
                    "capture",
                )

            # A verified, complete handshake is all we need - stop now.
            if verified:
                self._kill(current["session"], current.get("pids", []))
                self._finish(
                    capture_id, "captured", "Verified EAPOL handshake captured",
                    evidence, verified, confidence, evidence_lines, signals,
                )
                return

            if first_hit is not None:
                # Saw EAPOL but not verified yet: keep collecting until the grace
                # window closes or airodump dies, then keep what we have.
                if now >= first_hit + self.post_capture_seconds or not alive:
                    self._kill(current["session"], current.get("pids", []))
                    self._finish(
                        capture_id, "captured",
                        "EAPOL handshake captured (not fully verified)",
                        evidence, verified, confidence, evidence_lines, signals,
                    )
                    return
            else:
                # Nothing seen yet: fail fast if airodump died, else expire at the
                # timeout so the scheduler can move on to another target.
                if not alive:
                    self._finish(
                        capture_id, "failed",
                        "airodump-ng session ended before a handshake was captured",
                        evidence, verified, confidence, evidence_lines, signals,
                    )
                    return
                deadline = (
                    current["started_at"]
                    + current["timeout"]
                    + current.get("paused_total", 0)
                )
                if now >= deadline:
                    self._kill(current["session"], current.get("pids", []))
                    self._finish(
                        capture_id, "expired",
                        "Timed out after %ds without a handshake" % current["timeout"],
                        evidence, verified, confidence, evidence_lines, signals,
                    )
                    return

            time.sleep(POLL_INTERVAL)

    def _detect(self, capture):
        """Return (found, evidence, verified, confidence, evidence_lines, signals)."""
        human = []
        raw_lines = []
        signals = {"airodump": False, "frames": 0, "replay": 0, "nonces": 0}
        found = False

        rc, out, _ = run_command(
            ["tmux", "capture-pane", "-p", "-t", capture["session"]], timeout=5
        )
        handshake = re.search(r"(?i)WPA handshake:\s*" + re.escape(capture["bssid"]), out)
        if rc == 0 and handshake:
            found = True
            signals["airodump"] = True
            human.append("airodump-ng reported WPA handshake")

        eapol = self._eapol_evidence(capture)
        signals["frames"] = eapol["frames"]
        signals["replay"] = len(eapol["replay"])
        signals["nonces"] = len(eapol["nonces"])
        raw_lines = ["tshark: %s" % line for line in eapol["lines"]]

        if eapol["frames"] >= MIN_EAPOL_FRAMES:
            found = True
            human.append("%d BSSID-matched EAPOL frames" % eapol["frames"])
        if signals["replay"] >= 2:
            human.append("%d distinct replay counters" % signals["replay"])
        if signals["nonces"] >= 2:
            human.append("%d distinct nonces" % signals["nonces"])

        verified = False
        detail_lines = []
        if found:
            verified, detail, detail_lines = self._verify_capture(capture)
            human.append(detail)
        confidence = self._confidence(signals, verified)
        evidence_lines = human + detail_lines + raw_lines
        return (
            found,
            "; ".join(human),
            verified,
            confidence,
            evidence_lines,
            signals,
        )

    def _eapol_field_candidates(self):
        """Yield (replay_field, nonce_field) pairs, cached working pair first."""
        if self._eapol_fields:
            yield self._eapol_fields
        for pair in _EAPOL_FIELDS:
            if pair != self._eapol_fields:
                yield pair

    def _eapol_evidence(self, capture):
        """Count BSSID-matched EAPOL frames, distinct replay counters and nonces."""
        result = {"frames": 0, "replay": set(), "nonces": set(), "lines": []}
        target = capture["bssid"].lower()
        display_filter = "eapol && wlan.bssid == %s" % target
        files = sorted(glob.glob(capture["base"] + "*.cap"))
        for capfile in files:
            out = ""
            got = False
            for replay_f, nonce_f in self._eapol_field_candidates():
                command = [
                    "tshark", "-r", capfile, "-Y", display_filter,
                    "-T", "fields", "-e", "frame.number",
                    "-e", replay_f, "-e", nonce_f,
                ]
                rc, cand_out, err = run_command(command, timeout=20)
                if rc == 0:
                    self._eapol_fields = (replay_f, nonce_f)
                    out = cand_out
                    got = True
                    break
                if not re.search(r"(?i)(aren'?t valid|unknown|invalid)", err):
                    out = cand_out  # real tshark error, not a bad field name
                    got = True
                    break
            if not got:
                _, out, _ = run_command(
                    ["tshark", "-r", capfile, "-Y", display_filter,
                     "-T", "fields", "-e", "frame.number"],
                    timeout=20,
                )
            for line in out.splitlines():
                if not line.strip():
                    continue
                result["frames"] += 1
                parts = line.split("\t")
                if len(parts) > 1 and parts[1].strip():
                    result["replay"].add(parts[1].strip())
                if len(parts) > 2 and parts[2].strip():
                    result["nonces"].add(parts[2].strip())
                if len(result["lines"]) < 8:
                    result["lines"].append(line.strip())
        return result

    def _verify_capture(self, capture):
        """Run aircrack-ng, optionally via wpaclean, and return (verified, detail, lines)."""
        files = sorted(glob.glob(capture["base"] + "*.cap")) or capture.get("cap_files", [])
        if not files:
            return False, "no capture file to verify", []

        lines = []
        fd, wordlist = tempfile.mkstemp(prefix="verify-wl-", suffix=".txt")
        temporary_files = []
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write("verification-only\n")

            for path in files:
                target = path
                if shutil.which("wpaclean"):
                    descriptor, cleaned = tempfile.mkstemp(
                        prefix="wpa-clean-", suffix=".cap"
                    )
                    os.close(descriptor)
                    temporary_files.append(cleaned)
                    rc, _, _ = run_command(["wpaclean", cleaned, path], timeout=30)
                    if rc == 0 and os.path.isfile(cleaned) and os.path.getsize(cleaned) > 0:
                        target = cleaned
                        lines.append("wpaclean reduced capture before verification")

                rc, out, err = run_command(
                    ["aircrack-ng", "-w", wordlist, target], timeout=30
                )
                text = (out + "\n" + err).strip()
                match = re.search(r"(?i)(\d+)\s+handshake", text)
                count = int(match.group(1)) if match else 0
                verified = count >= 1 or bool(re.search(r"(?i)handshake\s+found", text))
                if verified:
                    detail = "aircrack-ng verified %d handshake(s)" % max(count, 1)
                    lines.append(detail)
                    return True, detail, lines

            detail = "aircrack-ng found no usable handshake"
            lines.append(detail)
            return False, detail, lines
        finally:
            for path in [wordlist] + temporary_files:
                try:
                    os.unlink(path)
                except OSError:
                    pass

    @staticmethod
    def _confidence(signals, verified):
        score = 0
        if signals.get("airodump"):
            score += 35
        if signals.get("frames", 0) >= MIN_EAPOL_FRAMES:
            score += 20
        if signals.get("replay", 0) >= 2:
            score += 15
        if signals.get("nonces", 0) >= 2:
            score += 10
        if verified:
            score += 20
        return min(100, score)

    def _finish(
        self,
        capture_id,
        status,
        reason,
        evidence,
        verified=False,
        confidence=None,
        evidence_lines=None,
        signals=None,
    ):
        with self._lock:
            capture = self._captures.get(capture_id)
            if not capture or capture["status"] != "running":
                # Already finalised elsewhere (e.g. cancelled during _detect).
                return None
            if confidence is None:
                confidence = self._confidence(signals or capture.get("signals", {}), verified)
            capture.update(
                status=status,
                reason=reason,
                evidence=evidence,
                verified=bool(verified),
                confidence=int(confidence),
                needs_review=bool(not verified or confidence < VERIFIED_THRESHOLD),
                evidence_lines=list(evidence_lines or []),
                signals=dict(signals or capture.get("signals", {})),
                finished_at=time.time(),
                paused_at=None,
                pids=[],
                cap_files=sorted(glob.glob(capture["base"] + "*.cap")),
            )
            self.pool.release(capture_id)

            if status == "expired" and capture.get("retry_left", 0) > 0:
                retry = self._build_record(
                    capture["network"],
                    capture.get("requested_interface"),
                    capture.get("retry_window", self.retry_window),
                    capture.get("band"),
                    capture["retry_left"] - 1,
                    capture.get("attempt", 1) + 1,
                    capture.get("parent") or capture["id"],
                )
                retry["status"] = "queued"
                retry["reason"] = "Retry after expiry"
                self._captures[retry["id"]] = retry
                self._queue.append(retry["id"])
                events.add(
                    "info",
                    "Queued retry %d/%d for %s"
                    % (
                        retry["attempt"] - 1,
                        capture.get("retry_left", 0) + 1,
                        capture["essid"],
                    ),
                    "capture",
                )

            self._save()
            self._drain_queue()
            public = self._public(capture)

        level = "ok" if status == "captured" else "warn"
        events.add(
            level,
            "%s - %s (%s, %d%% confidence)"
            % (capture["essid"], reason, evidence or "no evidence", capture["confidence"]),
            "capture",
        )
        if self.notifier is not None:
            self.notifier.notify_capture(public)
        return public

    def _finalise_stop(self, capture, reason):
        capture["status"] = "stopped"
        capture["reason"] = reason
        capture["finished_at"] = time.time()
        capture["paused_at"] = None
        capture["pids"] = []
        capture["cap_files"] = sorted(glob.glob(capture["base"] + "*.cap"))
        self.pool.release(capture["id"])

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _band_for(channel, fallback="auto"):
        try:
            return "5" if int(channel) >= 36 else "2.4"
        except (TypeError, ValueError):
            return fallback if fallback in ("2.4", "5") else "auto"

    @staticmethod
    def _session_alive(session):
        rc, _, _ = run_command(["tmux", "has-session", "-t", session])
        return rc == 0

    @staticmethod
    def _kill(session, pids=None):
        for pid in pids or []:
            run_command(["kill", "-CONT", str(pid)])
        run_command(["tmux", "kill-session", "-t", session])

    @staticmethod
    def _descendants(pid):
        found = []
        try:
            with open("/proc/%s/task/%s/children" % (pid, pid)) as handle:
                children = handle.read().split()
            for child in children:
                if child.isdigit():
                    found.append(child)
                    found.extend(CaptureManager._descendants(child))
        except (OSError, ValueError):
            pass
        return found

    @classmethod
    def _airodump_pids(cls, session):
        rc, out, _ = run_command(["tmux", "list-panes", "-t", session, "-F", "#{pane_pid}"])
        if rc != 0:
            return []
        pane_pids = [line.strip() for line in out.splitlines() if line.strip().isdigit()]
        descendants = []
        for pid in pane_pids:
            descendants.extend(cls._descendants(pid))
        return descendants or pane_pids

    @staticmethod
    def _public(capture):
        now = time.time()
        paused_at = capture.get("paused_at")
        paused_total = capture.get("paused_total", 0)
        active_pause = now - paused_at if paused_at else 0
        if capture.get("started_at"):
            end = capture.get("finished_at") or now
            elapsed = max(
                0, int((end - capture["started_at"]) - paused_total - active_pause)
            )
        else:
            elapsed = 0
        return {
            "id": capture["id"],
            "bssid": capture["bssid"],
            "essid": capture["essid"],
            "channel": capture.get("channel"),
            "band": capture.get("band", "auto"),
            "interface": capture.get("interface"),
            "adapter": capture.get("adapter"),
            "session": capture.get("session"),
            "command": capture.get("command"),
            "status": capture["status"],
            "paused": bool(paused_at),
            "complete": capture["status"] == "captured",
            "verified": bool(capture.get("verified")),
            "confidence": int(capture.get("confidence", 0)),
            "needs_review": bool(capture.get("needs_review", False)),
            "signals": capture.get("signals", {}),
            "reason": capture.get("reason"),
            "evidence": capture.get("evidence", ""),
            "evidence_lines": capture.get("evidence_lines", []),
            "started_at": capture.get("started_at"),
            "finished_at": capture.get("finished_at"),
            "queued_at": capture.get("queued_at"),
            "elapsed": elapsed,
            "duration": elapsed if capture.get("finished_at") else None,
            "paused_total": int(paused_total + active_pause),
            "timeout": capture.get("timeout"),
            "attempt": capture.get("attempt", 1),
            "retry_left": capture.get("retry_left", 0),
            "parent": capture.get("parent"),
            "cap_files": [os.path.basename(p) for p in capture.get("cap_files", [])],
            "cap_paths": capture.get("cap_files", []),
        }
