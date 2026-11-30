import io
import os
import threading
import time
import zipfile
from urllib.parse import quote

from flask import (
    Flask,
    jsonify,
    render_template,
    request,
    send_file,
    send_from_directory,
    url_for,
)

from wifi_gui.adapters import AdapterPool
from wifi_gui.capture_manager import CaptureManager
from wifi_gui.config import Config, positive_int
from wifi_gui.events import events
from wifi_gui.exporter import build_export
from wifi_gui.health import health_snapshot
from wifi_gui.notifier import TelegramNotifier
from wifi_gui.scheduler import Campaign
from wifi_gui.scanner import (
    ensure_monitor_interfaces,
    list_interfaces,
    scan_networks,
    start_monitor_mode,
)

app = Flask(__name__)
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0  # never let the browser cache a stale app.js


def _asset_stamp(filename):
    try:
        return int(os.path.getmtime(os.path.join(app.static_folder, filename)))
    except OSError:
        return 0


@app.context_processor
def inject_asset_url():
    def asset_url(filename):
        return url_for("static", filename=filename) + "?v=" + str(_asset_stamp(filename))
    return {"asset_url": asset_url, "asset_build": _asset_stamp("app.js")}


config = Config()
log_path = config.get("event_log")
if log_path:
    events.set_log_path(
        log_path if os.path.isabs(log_path) else os.path.join(os.getcwd(), log_path)
    )

pool = AdapterPool(prefer_builtin=bool(config.get("prefer_builtin")))
notifier = TelegramNotifier(
    enabled=bool(config.get("telegram_enabled")),
    notify_all=bool(config.get("telegram_notify_all")),
    debounce_seconds=positive_int(config.get("telegram_debounce_seconds"), 3, 0, 30),
)
manager = CaptureManager(
    os.environ.get("CAPTURE_DIR", "captures"),
    pool=pool,
    retry_window=positive_int(config.get("retry_window"), 120),
    disk_limit_mb=positive_int(config.get("disk_limit_mb"), 512),
    notifier=notifier,
    post_capture_seconds=positive_int(config.get("post_capture_seconds"), 45, 5, 600),
)
campaign = Campaign(
    manager,
    pool,
    scan_networks,
    scan_seconds=positive_int(config.get("scan_seconds"), 15, 3, 120),
)

scan_state = {
    "running": False,
    "networks": [],
    "output": "",
    "interface": None,
    "band": "auto",
    "seconds": 0,
    "started_at": None,
    "error": None,
}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/interfaces")
def api_interfaces():
    return jsonify({"interfaces": pool.refresh(force=True)})


@app.route("/api/pool")
def api_pool():
    return jsonify(
        {"adapters": pool.snapshot(), "queue": manager.queue_status()}
    )


@app.route("/api/health")
def api_health():
    return jsonify(health_snapshot())


@app.route("/api/config")
def api_config_get():
    return jsonify(config.all())


@app.route("/api/config", methods=["POST"])
def api_config_post():
    values = request.get_json(silent=True) or {}
    updated = config.update(values)
    pool.set_preference(bool(updated.get("prefer_builtin")))
    manager.retry_window = positive_int(updated.get("retry_window"), 120)
    manager.disk_limit_mb = positive_int(updated.get("disk_limit_mb"), 512)
    notifier.set_enabled(bool(updated.get("telegram_enabled")))
    notifier.set_notify_all(bool(updated.get("telegram_notify_all")))
    notifier.set_debounce(updated.get("telegram_debounce_seconds", 3))
    log_path = updated.get("event_log")
    if log_path:
        events.set_log_path(
            log_path if os.path.isabs(log_path) else os.path.join(os.getcwd(), log_path)
        )
    retention = manager.enforce_retention()
    events.add("info", "Configuration updated", "system")
    return jsonify({"ok": True, "config": updated, "retention": retention})


@app.route("/api/telegram/status")
def api_telegram_status():
    return jsonify(notifier.status())


@app.route("/api/telegram/test", methods=["POST"])
def api_telegram_test():
    queued = notifier.send_test()
    return jsonify(
        {
            "ok": queued,
            "error": None if queued else "Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID first",
        }
    )


@app.route("/api/monitor", methods=["POST"])
def api_monitor():
    payload = request.get_json(silent=True) or {}
    return jsonify(start_monitor_mode(payload.get("interface")))


@app.route("/api/prepare", methods=["POST"])
def api_prepare():
    result = ensure_monitor_interfaces(
        max_adapters=positive_int(config.get("max_monitor_adapters"), 2, 1, 8),
        management=(config.get("management_interface") or "").strip() or None,
        kill_interfering=True,
        prefer_builtin=bool(config.get("prefer_builtin")),
    )
    pool.refresh(force=True)
    return jsonify(result)


def _resolve_scan_interface(band):
    """Pick a ready (monitor-mode, not busy) adapter for a scan, or None."""
    adapters = pool.refresh(force=True)
    monitors = [a for a in adapters if a.get("mode") == "monitor" and not a.get("busy")]
    if not monitors:
        return None

    def rank(a):
        band_miss = band in ("2.4", "5") and band not in (a.get("bands") or [])
        return (band_miss, a.get("source") != "built-in", a["name"])

    monitors.sort(key=rank)
    return monitors[0]["name"]


@app.route("/api/scan", methods=["POST"])
def api_scan():
    global scan_state
    payload = request.get_json(silent=True) or {}
    if scan_state["running"]:
        return jsonify({"ok": False, "error": "A scan is already running"}), 409

    band = payload.get("band", "auto")
    if band not in ("auto", "2.4", "5"):
        band = "auto"

    interface = (payload.get("interface") or "").strip()
    if not interface or interface == "auto":
        interface = _resolve_scan_interface(band)
        if not interface:
            return jsonify({"ok": False, "error": "No monitor adapter ready. Click \u201cPrepare adapters\u201d first."}), 409
    seconds = positive_int(payload.get("seconds"), positive_int(config.get("scan_seconds"), 15), 3, 120)

    scan_state = {
        "running": True,
        "networks": [],
        "output": "",
        "interface": interface,
        "band": band,
        "seconds": seconds,
        "started_at": time.time(),
        "error": None,
    }
    threading.Thread(
        target=_run_scan, args=(interface, seconds, band), daemon=True
    ).start()
    return jsonify({"ok": True})


def _run_scan(interface, seconds, band):
    global scan_state
    events.add("info", "Scanning %s [%s] for %ds" % (interface, band, seconds), "scanner")
    try:
        result = scan_networks(interface, seconds, band)
        scan_state["networks"] = result["networks"]
        scan_state["output"] = (result.get("output") or "")[:8000]
        events.add(
            "ok" if result["networks"] else "warn",
            "Scan found %d network(s)" % len(result["networks"]),
            "scanner",
        )
    except Exception as exc:
        scan_state["error"] = str(exc)
        events.add("error", "Scan failed: %s" % exc, "scanner")
    finally:
        scan_state["running"] = False


@app.route("/api/networks")
def api_networks():
    return jsonify(scan_state)


@app.route("/api/campaign/start", methods=["POST"])
def api_campaign_start():
    payload = request.get_json(silent=True) or {}
    networks = payload.get("networks") or []
    timeout = positive_int(payload.get("timeout"), positive_int(config.get("capture_timeout"), 300), 30, 3600)
    scan_interval = positive_int(
        payload.get("scan_interval"),
        positive_int(config.get("campaign_scan_interval"), 1800),
        60, 86400,
    )
    perpetual = bool(payload.get("perpetual", True))
    return jsonify(campaign.start(networks, timeout, scan_interval, perpetual))


@app.route("/api/campaign/stop", methods=["POST"])
def api_campaign_stop():
    return jsonify(campaign.stop())


@app.route("/api/campaign")
def api_campaign():
    return jsonify(campaign.status())


@app.route("/api/capture/start", methods=["POST"])
def api_capture_start():
    payload = request.get_json(silent=True) or {}
    networks = payload.get("networks") or []
    interface = payload.get("interface")
    if interface in (None, "", "auto"):
        interface = None
    band = payload.get("band", "auto")
    timeout = positive_int(payload.get("timeout"), positive_int(config.get("capture_timeout"), 300), 30, 3600)
    retries = positive_int(payload.get("retries"), positive_int(config.get("retry_count"), 0), 0, 10)
    if not networks:
        return jsonify({"ok": False, "error": "No networks selected"}), 400

    results = []
    for network in networks:
        selected = dict(network)
        selected.setdefault("band", band)
        results.append(
            manager.start(
                selected,
                interface,
                timeout,
                band=band,
                retry_left=retries,
            )
        )
    return jsonify({"ok": True, "results": results})


@app.route("/api/captures")
def api_captures():
    return jsonify({"captures": manager.status()})


@app.route("/api/captures/archive")
def api_archive():
    captures = manager.status()
    for capture in captures:
        files = []
        for name in capture["cap_files"]:
            path = os.path.join(manager.capture_dir, name)
            files.append(
                {
                    "name": name,
                    "size": os.path.getsize(path) if os.path.isfile(path) else 0,
                    "url": "/api/captures/files/" + quote(name),
                }
            )
        capture["files"] = files
    return jsonify({"captures": captures})


@app.route("/api/captures/files/<path:filename>")
def api_download_file(filename):
    return send_from_directory(manager.capture_dir, filename, as_attachment=True)


@app.route("/api/captures/download-all")
def api_download_all():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        if os.path.isfile(manager.index_path):
            archive.write(manager.index_path, arcname="index.json")
        for capture in manager.status():
            for name in capture["cap_files"]:
                path = os.path.join(manager.capture_dir, name)
                if os.path.isfile(path):
                    archive.write(path, arcname=name)
    buffer.seek(0)
    return send_file(
        buffer,
        mimetype="application/zip",
        as_attachment=True,
        download_name="wifi-captures.zip",
    )


@app.route("/api/captures/export", methods=["GET", "POST"])
def api_export():
    payload = {}
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
    ids = set(payload.get("ids") or [])
    captures = [
        capture
        for capture in manager.status()
        if not ids or capture["id"] in ids
    ]
    bundle = build_export(
        captures,
        manager.capture_dir,
        manager.index_path,
        config.get("wordlist_path"),
    )
    return send_file(
        bundle,
        mimetype="application/zip",
        as_attachment=True,
        download_name="wifi-capture-export.zip",
    )


@app.route("/api/capture/<capture_id>/pause", methods=["POST"])
def api_capture_pause(capture_id):
    return jsonify(manager.pause(capture_id))


@app.route("/api/capture/<capture_id>/resume", methods=["POST"])
def api_capture_resume(capture_id):
    return jsonify(manager.resume(capture_id))


@app.route("/api/capture/<capture_id>/stop", methods=["POST"])
def api_capture_stop(capture_id):
    return jsonify(manager.stop(capture_id))


@app.route("/api/capture/<capture_id>/verify", methods=["POST"])
def api_capture_verify(capture_id):
    return jsonify(manager.verify(capture_id))


@app.route("/api/captures/stop", methods=["POST"])
def api_captures_stop_all():
    return jsonify(manager.stop_all())


@app.route("/api/capture/<capture_id>/delete", methods=["POST"])
def api_capture_delete(capture_id):
    return jsonify(manager.delete(capture_id))


@app.route("/api/captures/delete", methods=["POST"])
def api_captures_delete():
    payload = request.get_json(silent=True) or {}
    ids = payload.get("ids")
    if payload.get("scope") == "incomplete":
        ids = [
            capture["id"]
            for capture in manager.status()
            if capture["status"] not in ("captured", "running", "queued")
        ]
    deleted, skipped = [], []
    for capture_id in ids or []:
        result = manager.delete(capture_id)
        (deleted if result.get("ok") else skipped).append(capture_id)
    return jsonify({"ok": True, "deleted": deleted, "skipped": skipped})


@app.route("/api/events")
def api_events():
    return jsonify({"events": events.list()})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
