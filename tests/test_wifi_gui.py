import json
import os
import tempfile
import time
import unittest
import zipfile
from unittest.mock import MagicMock, patch

from wifi_gui.adapters import AdapterPool
from wifi_gui.capture_manager import CaptureManager
from wifi_gui.config import Config
from wifi_gui.exporter import build_export
from wifi_gui.health import health_snapshot
from wifi_gui.notifier import build_message, is_configured
from wifi_gui.scanner import parse_airodump_csv
from wifi_gui.scheduler import Campaign

CSV_SAMPLE = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID Length, SSID, Key ID
AA:BB:CC:DD:EE:FF, 2026-11-26 10:00:00, 2026-11-26 10:00:10, 6, 54, WPA2, CCMP, PSK, -42, 100, 0, 0.0.0.0, 5, MyNet,
11:22:33:44:55:66, 2026-11-26 10:00:01, 2026-11-26 10:00:09, 149, 54, WPA2, CCMP, PSK, -70, 50, 0, 0.0.0.0, 4, Guest,
Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
00:11:22:33:44:55, 2026-11-26 10:00:05, 2026-11-26 10:00:10, -50, 10, AA:BB:CC:DD:EE:FF,
"""


class ScannerTests(unittest.TestCase):
    def test_csv_parsing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "scan.csv")
            with open(path, "w") as handle:
                handle.write(CSV_SAMPLE)
            networks = parse_airodump_csv(path)
        self.assertEqual(len(networks), 2)
        self.assertEqual(networks[0]["essid"], "MyNet")
        self.assertEqual(networks[0]["channel"], 6)
        self.assertEqual(networks[1]["channel"], 149)
        self.assertEqual(networks[0]["bssid"], "AA:BB:CC:DD:EE:FF")

    def test_scan_reads_airodump_suffixed_csv(self):
        # airodump-ng writes "<base>-01.csv", not "<base>.csv"; scan_networks must find it.
        from wifi_gui import scanner

        def fake_run_command(command, timeout=None, capture=True):
            base = command[command.index("--write") + 1]
            with open(base + "-01.csv", "w") as handle:
                handle.write(CSV_SAMPLE)
            return 0, "", ""

        with patch.object(scanner, "run_command", side_effect=fake_run_command):
            result = scanner.scan_networks("wlan0", seconds=3, band="auto")
        self.assertEqual(len(result["networks"]), 2)
        self.assertEqual(result["networks"][0]["essid"], "MyNet")

    def test_scan_output_is_capped(self):
        # airodump's terminal spam must never bloat scan_state / the API payload.
        from wifi_gui import scanner

        huge = "\x1b[2J" + ("noise " * 1000000)  # ~6 MB of ANSI-laced junk

        def fake_run(command, timeout=None, capture=True):
            base = command[command.index("--write") + 1]
            with open(base + "-01.csv", "w") as handle:
                handle.write(CSV_SAMPLE)
            return 0, huge, huge

        with patch.object(scanner, "run_command", side_effect=fake_run):
            result = scanner.scan_networks("wlan0", seconds=3, band="auto")
        self.assertLessEqual(len(result["output"]), 4000)   # capped tail
        self.assertEqual(len(result["networks"]), 2)        # network list intact

    def test_csv_parsing_counts_associated_clients(self):
        sample = (
            "BSSID, First, Last, channel, Speed, Privacy, Cipher, Auth, Power, # beacons, # IV, LAN IP, ID, ESSID, Key\n"
            "AA:BB:CC:DD:EE:FF, t, t, 6, 54, WPA2, CCMP, PSK, -40, 100, 0, 0.0.0.0, 5, MyNet,\n"
            "\n"
            "Station MAC, First, Last, Power, # packets, BSSID, Probes\n"
            "11:22:33:44:55:66, t, t, -50, 20, AA:BB:CC:DD:EE:FF,\n"
            "77:88:99:AA:BB:CC, t, t, -60, 10, AA:BB:CC:DD:EE:FF,\n"
            "DE:AD:BE:EF:00:01, t, t, -70, 5, (not associated),\n"
        )
        fd, path = tempfile.mkstemp(suffix=".csv")
        os.write(fd, sample.encode()); os.close(fd)
        try:
            nets = parse_airodump_csv(path)
        finally:
            os.unlink(path)
        self.assertEqual(len(nets), 1)
        self.assertEqual(nets[0]["clients"], 2)  # two associated; "(not associated)" ignored

    def _prepare_env(self, adapters, default_route_dev):
        """Patch scanner so ensure_monitor_interfaces runs without touching hardware."""
        from wifi_gui import scanner
        self._started = []
        self._kills = {"n": 0}

        def fake_start(name):
            self._started.append(name)
            return {"ok": True, "monitor_interface": name + "mon", "output": ""}

        def fake_run(command, timeout=None):
            if command[:4] == ["ip", "-o", "route", "show"]:
                return 0, "default via 192.168.1.1 dev %s proto dhcp" % default_route_dev, ""
            if command == ["airmon-ng", "check", "kill"]:
                self._kills["n"] += 1
                return 0, "", ""
            return 0, "", ""

        return scanner, patch.object(scanner, "list_interfaces", return_value=adapters), \
            patch.object(scanner, "start_monitor_mode", side_effect=fake_start), \
            patch.object(scanner, "run_command", side_effect=fake_run), \
            patch.object(scanner.time, "sleep")

    def test_prepare_ethernet_frees_all_caps_and_staggers(self):
        adapters = [
            {"name": "wlan0", "mode": "managed", "source": "built-in", "bands": ["2.4"]},
            {"name": "wlan1", "mode": "managed", "source": "usb", "bands": ["2.4", "5"]},
            {"name": "wlan2", "mode": "managed", "source": "usb", "bands": ["5"]},
        ]
        scanner, p_list, p_start, p_run, p_sleep = self._prepare_env(adapters, "eth0")
        with p_list, p_start, p_run, p_sleep as sleep_mock:
            res = scanner.ensure_monitor_interfaces(max_adapters=2, kill_interfering=True, settle_seconds=2)
        self.assertTrue(res["ok"])
        self.assertEqual(self._kills["n"], 1)                 # ethernet mgmt -> check kill ran
        self.assertEqual(self._started, ["wlan0", "wlan1"])   # built-in first, capped at 2
        self.assertEqual(res["monitors"], ["wlan0mon", "wlan1mon"])
        sleep_mock.assert_called_once()                       # one stagger between two bring-ups

    def test_prepare_protects_wifi_management_and_skips_kill(self):
        adapters = [
            {"name": "wlan0", "mode": "managed", "source": "built-in", "bands": ["2.4"]},
            {"name": "wlan1", "mode": "managed", "source": "usb", "bands": ["2.4", "5"]},
        ]
        scanner, p_list, p_start, p_run, p_sleep = self._prepare_env(adapters, "wlan0")
        with p_list, p_start, p_run, p_sleep:
            res = scanner.ensure_monitor_interfaces(max_adapters=2, kill_interfering=True)
        self.assertEqual(self._kills["n"], 0)                 # mgmt on wifi -> never check kill
        self.assertEqual(self._started, ["wlan1"])            # wlan0 protected, not converted
        self.assertIn("wlan0", res["skipped"])
        self.assertFalse(res["killed"])

    def test_prepare_refuses_when_only_radio_is_management(self):
        adapters = [{"name": "wlan0", "mode": "managed", "source": "built-in", "bands": ["2.4"]}]
        scanner, p_list, p_start, p_run, p_sleep = self._prepare_env(adapters, "wlan0")
        with p_list, p_start, p_run, p_sleep:
            res = scanner.ensure_monitor_interfaces(max_adapters=2, kill_interfering=True)
        self.assertFalse(res["ok"])
        self.assertTrue(res["refused"])
        self.assertEqual(self._started, [])                   # nothing brought up
        self.assertEqual(res["monitors"], [])

    def test_prepare_counts_existing_monitor_toward_cap(self):
        adapters = [
            {"name": "wlan0", "mode": "monitor", "source": "built-in", "bands": ["2.4"]},
            {"name": "wlan1", "mode": "managed", "source": "usb", "bands": ["2.4", "5"]},
        ]
        scanner, p_list, p_start, p_run, p_sleep = self._prepare_env(adapters, "eth0")
        with p_list, p_start, p_run, p_sleep:
            res = scanner.ensure_monitor_interfaces(max_adapters=1, kill_interfering=True)
        self.assertEqual(self._started, [])                   # cap already met by existing monitor
        self.assertEqual(res["monitors"], ["wlan0"])


class ConfigTests(unittest.TestCase):
    def test_defaults_update_and_persistence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "config.json")
            config = Config(path)
            self.assertEqual(config.get("scan_seconds"), 15)
            config.update({"retry_count": 3, "prefer_builtin": False, "unknown": "ignored"})
            reloaded = Config(path)
            self.assertEqual(reloaded.get("retry_count"), 3)
            self.assertFalse(reloaded.get("prefer_builtin"))
            self.assertNotIn("unknown", reloaded.all())
            reloaded.reset()
            self.assertEqual(reloaded.get("retry_count"), 0)


FIRST_ADAPTER = {
    "name": "wlan0", "mode": "monitor", "phy": "phy0", "bands": ["2.4", "5"],
    "driver": "brcmfmac", "source": "built-in", "label": "Built-in 2.4+5 GHz (wlan0)",
}
SECOND_ADAPTER = {
    "name": "wlan1", "mode": "monitor", "phy": "phy1", "bands": ["2.4"],
    "driver": "rtl8xxxu", "source": "usb", "label": "USB 2.4 GHz (wlan1)",
}


class AdapterPoolTests(unittest.TestCase):
    def test_band_matching_and_release(self):
        with patch("wifi_gui.adapters.list_interfaces", return_value=[FIRST_ADAPTER, SECOND_ADAPTER]):
            pool = AdapterPool(prefer_builtin=True)
            self.assertEqual(pool.acquire("5", capture_id="one"), "wlan0")
            self.assertIsNone(pool.acquire("5", capture_id="two"))
            self.assertEqual(pool.acquire("2.4", capture_id="two"), "wlan1")
            self.assertEqual(pool.release("one"), ["wlan0"])
            self.assertEqual(pool.acquire("5", capture_id="three"), "wlan0")

    def test_explicit_interface_must_be_free(self):
        with patch("wifi_gui.adapters.list_interfaces", return_value=[FIRST_ADAPTER, SECOND_ADAPTER]):
            pool = AdapterPool()
            self.assertEqual(pool.acquire("2.4", "wlan1", "one"), "wlan1")
            self.assertIsNone(pool.acquire("2.4", "wlan1", "two"))

    def test_acquire_never_hands_out_managed_adapter(self):
        # A managed interface can't capture; airodump dies in ~2s on it.
        monitor = {"name": "wlan0mon", "mode": "monitor", "source": "built-in", "bands": ["2.4", "5"]}
        managed = {"name": "wlan0", "mode": "managed", "source": "built-in", "bands": ["2.4", "5"]}
        with patch("wifi_gui.adapters.list_interfaces", return_value=[managed, monitor]):
            pool = AdapterPool()
            self.assertEqual(pool.acquire(capture_id="one"), "wlan0mon")  # monitor, not managed
            self.assertIsNone(pool.acquire(capture_id="two"))             # only managed left -> queue, not fail


class CaptureManagerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = self.directory.name
        self.manager = CaptureManager(self.root, retry_window=60)

    def tearDown(self):
        self.directory.cleanup()

    def _record(self, **overrides):
        record = {
            "id": "cap_test", "bssid": "AA:BB:CC:DD:EE:FF", "essid": "TestNet",
            "channel": 6, "band": "2.4", "network": {"bssid": "AA:BB:CC:DD:EE:FF"},
            "interface": "wlan0", "requested_interface": None, "adapter": "wlan0",
            "session": "old", "command": "x", "base": os.path.join(self.root, "cap_test_handshake"),
            "timeout": 300, "started_at": time.time() - 100, "finished_at": time.time() - 40,
            "status": "captured", "reason": "EAPOL handshake captured", "evidence": "",
            "verified": True, "cap_files": [], "paused_at": None, "paused_total": 10,
            "pids": [], "retry_left": 0, "retry_window": 60, "attempt": 1,
            "parent": None, "queued_at": None,
        }
        record.update(overrides)
        return record

    def test_build_record_derives_band_from_channel(self):
        mgr = self.manager
        net = {"bssid": "aa:bb:cc:dd:ee:ff", "essid": "X"}
        r5 = mgr._build_record({**net, "channel": "44"}, None, 300, "auto", 0, 1, None)
        self.assertEqual(r5["band"], "5")          # 5 GHz channel -> band 5
        r24 = mgr._build_record({**net, "channel": "6"}, None, 300, "auto", 0, 1, None)
        self.assertEqual(r24["band"], "2.4")       # 2.4 GHz channel -> band 2.4
        forced = mgr._build_record({**net, "channel": "6"}, None, 300, "5", 0, 1, None)
        self.assertEqual(forced["band"], "5")      # explicit choice honoured
        unknown = mgr._build_record({**net, "channel": ""}, None, 300, "auto", 0, 1, None)
        self.assertEqual(unknown["band"], "auto")  # unknown channel -> auto

    def test_persistence_and_duration(self):
        self.manager._captures["cap_test"] = self._record()
        self.manager._save()
        reloaded = CaptureManager(self.root)
        capture = reloaded.status()[0]
        self.assertTrue(capture["complete"])
        self.assertTrue(capture["verified"])
        self.assertEqual(capture["duration"], 50)  # 60s wall - 10s paused
        self.assertEqual(capture["status"], "captured")

    def test_live_record_becomes_interrupted_on_restart(self):
        self.manager._captures["cap_test"] = self._record(status="running", finished_at=None)
        self.manager._save()
        reloaded = CaptureManager(self.root)
        self.assertEqual(reloaded.status()[0]["status"], "interrupted")

    def test_queue_waits_for_adapter(self):
        network = {"bssid": "AA:BB:CC:DD:EE:FF", "essid": "TestNet", "channel": 6}
        with patch.object(self.manager.pool, "acquire", side_effect=[None, "wlan0"]), \
             patch.object(self.manager, "_launch") as launch:
            result = self.manager.start(network, timeout=120)
            self.assertTrue(result["queued"])
            self.assertEqual(len(self.manager.queue_status()), 1)
            self.manager._drain_queue()
            self.assertEqual(launch.call_count, 1)
            self.assertEqual(len(self.manager.queue_status()), 0)

    def test_retry_is_queued_after_expiry(self):
        record = self._record(status="running", finished_at=None, retry_left=2)
        self.manager._captures[record["id"]] = record
        with patch.object(self.manager.pool, "acquire", return_value=None), \
             patch.object(self.manager, "_launch"):
            self.manager._finish(record["id"], "expired", "timed out", "", False)
        queued = self.manager.queue_status()
        self.assertEqual(len(queued), 1)
        self.assertEqual(queued[0]["attempt"], 2)
        self.assertEqual(queued[0]["retry_left"], 1)

    def test_confidence_and_notification_on_finish(self):
        notifier = MagicMock()
        manager = CaptureManager(self.root, notifier=notifier)
        record = self._record(status="running", finished_at=None)
        manager._captures[record["id"]] = record
        signals = {"airodump": True, "frames": 2, "replay": 2, "nonces": 2}
        self.assertEqual(CaptureManager._confidence(signals, True), 100)
        self.assertEqual(CaptureManager._confidence(signals, False), 80)
        with patch.object(manager, "_drain_queue"):
            manager._finish(
                record["id"], "captured", "EAPOL handshake captured",
                "signals", True, 95, ["evidence line"], signals,
            )
        public = manager.status()[0]
        self.assertEqual(public["confidence"], 95)
        self.assertFalse(public["needs_review"])
        notifier.notify_capture.assert_called_once()

    def test_retention_removes_oldest(self):
        older = os.path.join(self.root, "old.cap")
        newer = os.path.join(self.root, "new.cap")
        for path in (older, newer):
            with open(path, "wb") as handle:
                handle.write(b"0" * (700 * 1024))
        now = time.time()
        self.manager._captures["old"] = self._record(
            id="old", base=os.path.join(self.root, "old"), cap_files=[older], finished_at=now - 100
        )
        self.manager._captures["new"] = self._record(
            id="new", base=os.path.join(self.root, "new"), cap_files=[newer], finished_at=now
        )
        result = self.manager.enforce_retention(limit_mb=0)
        self.assertIn("old.cap", result["removed"])
        self.assertFalse(os.path.exists(older))
        self.assertTrue(os.path.exists(newer))


class ExportTests(unittest.TestCase):
    def test_bundle_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            capture_path = os.path.join(directory, "test-01.cap")
            with open(capture_path, "wb") as handle:
                handle.write(b"capture")
            capture = {
                "essid": "Net", "bssid": "AA:BB:CC:DD:EE:FF", "channel": 6,
                "band": "2.4", "complete": True, "verified": True,
                "duration": 42, "cap_files": ["test-01.cap"],
            }
            bundle = build_export([capture], directory, None, "/tmp/words.txt")
            with zipfile.ZipFile(bundle) as archive:
                names = archive.namelist()
                self.assertIn("test-01.cap", names)
                self.assertIn("README.txt", names)
                self.assertIn("crack.sh", names)
                self.assertIn(b"42s", archive.read("README.txt"))


class NotifierTests(unittest.TestCase):
    def test_message_contents(self):
        capture = {
            "status": "captured", "essid": "ClassDemo", "bssid": "AA:BB:CC:DD:EE:FF",
            "channel": 149, "band": "5", "adapter": "wlan0", "duration": 42,
            "verified": True, "needs_review": False, "confidence": 100,
            "reason": "EAPOL handshake captured", "cap_files": ["cap-01.cap"],
        }
        text = build_message(capture)
        self.assertIn("EAPOL captured", text)
        self.assertIn("ClassDemo", text)
        self.assertIn("100% (verified)", text)
        self.assertIn("cap-01.cap", text)

    def test_credentials_required(self):
        with patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "", "TELEGRAM_CHAT_ID": ""}, clear=True):
            self.assertFalse(is_configured())
        with patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "abc", "TELEGRAM_CHAT_ID": "123"}, clear=True):
            self.assertTrue(is_configured())


class HealthTests(unittest.TestCase):
    def test_snapshot_shape(self):
        snapshot = health_snapshot()
        self.assertIn("dependencies", snapshot)
        self.assertIn("airodump-ng", snapshot["dependencies"])
        self.assertIn("disk", snapshot)
        self.assertIn("free", snapshot["disk"])
        self.assertIsInstance(snapshot["missing"], list)


if __name__ == "__main__":
    unittest.main()


class _FakePool:
    def __init__(self, adapters): self._adapters = adapters
    def snapshot(self): return [dict(a) for a in self._adapters]


class _FakeCaptureManager:
    def __init__(self): self._caps = {}; self.started = []
    def start(self, network, interface=None, timeout=300, band=None, retry_left=0):
        cid = "cap%d" % (len(self.started) + 1)
        self.started.append((network["bssid"], band))
        self._caps[cid] = {"id": cid, "status": "running", "verified": False, "confidence": 0}
        return {"ok": True, "queued": False, "capture": {"id": cid}}
    def status(self): return list(self._caps.values())
    def finish(self, cid, verified):
        self._caps[cid].update(status="captured" if verified else "expired",
                               verified=verified, confidence=100 if verified else 20)


class CampaignTests(unittest.TestCase):
    ONE_ADAPTER = [{"name": "wlan0mon", "mode": "monitor", "bands": ["2.4", "5"], "busy": False}]

    def _campaign(self):
        pool = _FakePool([dict(a) for a in self.ONE_ADAPTER])
        mgr = _FakeCaptureManager()
        return Campaign(mgr, pool, scan_fn=lambda *a, **k: {"networks": []}), pool, mgr

    def _targets(self):
        return [
            {"bssid": "AA:AA:AA:AA:AA:AA", "essid": "Active", "channel": 6, "band": "2.4",
             "state": "pending", "attempts": 0, "clients": 2, "last_attempt": None,
             "last_active": time.time(), "capture_id": None, "confidence": 0},
            {"bssid": "BB:BB:BB:BB:BB:BB", "essid": "Quiet", "channel": 6, "band": "2.4",
             "state": "pending", "attempts": 0, "clients": 0, "last_attempt": None,
             "last_active": None, "capture_id": None, "confidence": 0},
        ]

    def test_dispatch_prioritises_active_and_caps_at_adapter_count(self):
        camp, _, mgr = self._campaign()
        camp._targets = self._targets()
        camp._dispatch()
        capturing = [t for t in camp._targets if t["state"] == "capturing"]
        self.assertEqual(len(capturing), 1)
        self.assertEqual(capturing[0]["essid"], "Active")

    def test_parks_on_verified_then_runs_next(self):
        camp, _, mgr = self._campaign()
        camp._targets = self._targets()
        camp._dispatch()
        active = next(t for t in camp._targets if t["essid"] == "Active")
        mgr.finish(active["capture_id"], verified=True)
        camp._reconcile()
        self.assertEqual(active["state"], "parked")
        camp._dispatch()
        quiet = next(t for t in camp._targets if t["essid"] == "Quiet")
        self.assertEqual(quiet["state"], "capturing")

    def test_unverified_capture_requeues(self):
        camp, _, mgr = self._campaign()
        camp._targets = self._targets()
        camp._dispatch()
        active = next(t for t in camp._targets if t["essid"] == "Active")
        mgr.finish(active["capture_id"], verified=False)
        camp._reconcile()
        self.assertEqual(active["state"], "pending")
        self.assertEqual(active["attempts"], 1)

    def test_all_parked_detection(self):
        camp, _, _ = self._campaign()
        camp._targets = self._targets()
        for t in camp._targets:
            t["state"] = "parked"
        self.assertTrue(camp._all_parked())
