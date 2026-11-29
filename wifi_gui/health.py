"""Health snapshot for the Pi dashboard."""

import os
import shutil
import time

from .utils import run_command

DEPENDENCIES = [
    "airodump-ng",
    "airmon-ng",
    "aircrack-ng",
    "tmux",
    "tshark",
    "iw",
    "ethtool",
]


def _read_first(paths):
    for path in paths:
        try:
            with open(path) as handle:
                return handle.read().strip()
        except OSError:
            continue
    return None


def health_snapshot():
    dependencies = {name: bool(shutil.which(name)) for name in DEPENDENCIES}

    disk = shutil.disk_usage(os.getcwd())
    disk_info = {
        "total": disk.total,
        "used": disk.used,
        "free": disk.free,
        "percent": round(100 * disk.used / disk.total, 1) if disk.total else 0,
    }

    cpu_temp = None
    raw_temp = _read_first(
        [
            "/sys/class/thermal/thermal_zone0/temp",
            "/sys/devices/virtual/thermal/thermal_zone0/temp",
        ]
    )
    if raw_temp and raw_temp.isdigit():
        cpu_temp = round(int(raw_temp) / 1000, 1)

    uptime = None
    raw_uptime = _read_first(["/proc/uptime"])
    if raw_uptime:
        try:
            uptime = int(float(raw_uptime.split()[0]))
        except (ValueError, IndexError):
            pass

    throttled = None
    if shutil.which("vcgencmd"):
        rc, out, _ = run_command(["vcgencmd", "get_throttled"], timeout=5)
        if rc == 0:
            throttled = out.strip()

    tmux_version = None
    if dependencies["tmux"]:
        rc, out, err = run_command(["tmux", "-V"], timeout=5)
        if rc == 0:
            tmux_version = (out or err).strip()

    return {
        "checked_at": time.time(),
        "dependencies": dependencies,
        "missing": [name for name, ok in dependencies.items() if not ok],
        "disk": disk_info,
        "cpu_temp_c": cpu_temp,
        "uptime_s": uptime,
        "throttled": throttled,
        "tmux_version": tmux_version,
    }
