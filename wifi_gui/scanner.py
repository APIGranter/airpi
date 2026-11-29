"""Interface discovery, monitor mode, and airodump-ng network discovery."""

import glob
import os
import re
import shutil
import tempfile
import time

from .events import events
from .utils import is_mac, run_command, to_int

_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def list_interfaces():
    """Return interface metadata, including supported bands and likely origin.

    Band detection uses `iw phy <phy> info` (Band 1 = 2.4 GHz, Band 2 = 5 GHz).
    Origin is inferred from the driver: brcmfmac is the Raspberry Pi's built-in
    chip; anything else with a driver is treated as a USB adapter.
    """
    rc, out, err = run_command(["iw", "dev"])
    names = []
    phy_for = {}
    current_phy = None
    for line in out.splitlines():
        phy_match = re.match(r"\s*phy#(\d+)", line)
        if phy_match:
            current_phy = "phy" + phy_match.group(1)
        iface_match = re.search(r"\s*Interface\s+(\S+)", line)
        if iface_match:
            name = iface_match.group(1)
            names.append(name)
            phy_for[name] = current_phy

    result = []
    for name in names:
        _, info, _ = run_command(["iw", "dev", name, "info"])
        mode_match = re.search(r"^\s*type\s+(\S+)", info, re.M)
        mode = mode_match.group(1) if mode_match else "unknown"

        bands = set()
        phy = phy_for.get(name)
        if phy:
            _, phy_info, _ = run_command(["iw", "phy", phy, "info"])
            if re.search(r"Band\s+1:", phy_info) or re.search(r"\b24\d\d\s*MHz", phy_info):
                bands.add("2.4")
            if re.search(r"Band\s+2:", phy_info) or re.search(r"\b5\d{3}\s*MHz", phy_info):
                bands.add("5")
        if not bands:
            _, frequencies, _ = run_command(["iwlist", name, "frequency"])
            if re.search(r"2\.4\d*\s*GHz|Channel:0?[1-9]\b|Channel:1[0-4]\b", frequencies):
                bands.add("2.4")
            if re.search(r"5\.\d\s*GHz|Channel:(3[6-9]|[4-9]\d|1\d\d)\b", frequencies):
                bands.add("5")

        driver = ""
        _, ethtool, _ = run_command(["ethtool", "-i", name])
        driver_match = re.search(r"^driver:\s*(\S+)", ethtool, re.M)
        if driver_match:
            driver = driver_match.group(1)
        if driver in ("brcmfmac", "bcm43xx", "brcmsmac"):
            source = "built-in"
        elif driver:
            source = "usb"
        else:
            source = "unknown"

        band_label = "+".join(sorted(bands)) if bands else "?"
        origin_label = {"built-in": "Built-in", "usb": "USB", "unknown": "WiFi"}[source]
        result.append(
            {
                "name": name,
                "mode": mode,
                "phy": phy,
                "bands": sorted(bands),
                "driver": driver,
                "source": source,
                "label": "%s %s GHz (%s)" % (origin_label, band_label, name),
            }
        )

    if rc != 0 and not names:
        events.add("error", "Could not list interfaces: %s" % (err or out).strip(), "scanner")
    return result


def start_monitor_mode(interface):
    if not interface:
        return {"ok": False, "message": "No interface selected"}

    rc, out, err = run_command(["airmon-ng", "start", interface], timeout=30)
    text = (out + "\n" + err).strip()
    match = re.search(r"monitor mode (?:enabled|visible) on\s+(\S+)", text, re.I)
    monitor = match.group(1) if match else None
    if not monitor:
        candidates = [
            item["name"]
            for item in list_interfaces()
            if item["name"].startswith(interface) and "mon" in item["name"]
        ]
        monitor = candidates[0] if candidates else None

    ok = rc == 0 or monitor is not None
    message = "airmon-ng start %s: %s" % (interface, text[:240] or "(no output)")
    events.add("info" if ok else "error", message, "scanner")
    return {"ok": ok, "monitor_interface": monitor, "output": text}


def management_interface():
    """Name of the interface holding the default route, or None.

    Used as the link we must never put into monitor mode. On the intended
    setup the Pi is managed over Ethernet, so this returns eth0 (not a WiFi
    device) and every WiFi adapter is fair game.
    """
    _, out, _ = run_command(["ip", "-o", "route", "show", "default"])
    match = re.search(r"\bdev\s+(\S+)", out)
    return match.group(1) if match else None


def ensure_monitor_interfaces(max_adapters=2, management=None,
                              kill_interfering=True, prefer_builtin=True,
                              settle_seconds=2.0):
    """Put WiFi adapters into monitor mode automatically and safely.

    Rules:
    - Never touch the management link (the default-route interface). If that
      link is itself a WiFi radio, it is protected and `airmon-ng check kill`
      is skipped so connectivity is not cut.
    - Bring adapters up one at a time, built-in radio first, with a short
      settle delay between each to avoid a USB inrush current spike.
    - Honour `max_adapters` as the total monitor-interface budget (adapters
      already in monitor mode count toward it).
    - Refuse (rather than guess) when no safe adapter is available.
    """
    adapters = list_interfaces()
    wifi_names = [a["name"] for a in adapters]

    mgmt = management or management_interface()
    mgmt_is_wifi = mgmt in wifi_names
    allow_kill = bool(kill_interfering) and not mgmt_is_wifi
    protected = {mgmt} if mgmt_is_wifi else set()

    existing = [a["name"] for a in adapters if a["mode"] == "monitor"]

    def rank(a):
        return (prefer_builtin and a["source"] != "built-in", a["name"])

    managed = sorted(
        (a for a in adapters
         if a["mode"] != "monitor" and a["name"] not in protected),
        key=rank,
    )

    if not existing and not managed:
        message = "No WiFi adapter available for monitor mode"
        if mgmt_is_wifi:
            message += " (the only radio is the management link)"
        events.add("warn", message, "scanner")
        return {"ok": False, "refused": True, "monitors": [], "prepared": [],
                "skipped": sorted(protected), "management": mgmt,
                "killed": False, "capped_at": int(max_adapters), "message": message}

    if allow_kill:
        run_command(["airmon-ng", "check", "kill"], timeout=20)
        events.add("info", "airmon-ng check kill (management on %s)" % (mgmt or "?"), "scanner")

    monitors = list(existing)
    prepared = []
    slots = max(0, int(max_adapters) - len(monitors))
    to_enable = managed[:slots]
    for index, adapter in enumerate(to_enable):
        result = start_monitor_mode(adapter["name"])
        mon = result.get("monitor_interface")
        if mon:
            monitors.append(mon)
            prepared.append({"from": adapter["name"], "monitor": mon})
        else:
            prepared.append({"from": adapter["name"], "monitor": None,
                             "error": result.get("message")})
        if index < len(to_enable) - 1 and settle_seconds > 0:
            time.sleep(settle_seconds)  # stagger adapter power-up

    ok = bool(monitors)
    message = "Ready: %s" % (", ".join(monitors) if monitors else "none")
    events.add("ok" if ok else "warn", "Prepare adapters -> " + message, "scanner")
    return {"ok": ok, "refused": False, "monitors": monitors, "prepared": prepared,
            "skipped": sorted(protected), "management": mgmt, "killed": allow_kill,
            "capped_at": int(max_adapters), "message": message}


def parse_airodump_csv(path):
    """Parse the AP section of an airodump-ng CSV into a list of dicts."""
    networks = []
    clients = {}
    section = None
    with open(path, "r", errors="replace") as handle:
        for raw in handle:
            line = raw.strip()
            if not line:
                continue
            if line.startswith("BSSID,"):
                section = "ap"
                continue
            if line.startswith("Station MAC,"):
                section = "station"
                continue
            if line.startswith("#"):
                continue
            parts = [part.strip() for part in line.split(",")]
            if section == "ap":
                if len(parts) < 14 or not is_mac(parts[0]):
                    continue
                channel = parts[3]
                networks.append(
                    {
                        "bssid": parts[0].upper(),
                        "essid": parts[13] or "<hidden>",
                        "channel": int(channel) if channel.isdigit() else channel,
                        "first_seen": parts[1],
                        "last_seen": parts[2],
                        "privacy": parts[5],
                        "cipher": parts[6],
                        "auth": parts[7],
                        "power": parts[8],
                        "beacons": parts[9],
                        "ivs": parts[10],
                    }
                )
            elif section == "station":
                # Station MAC, First, Last, Power, # packets, BSSID, Probes
                if len(parts) < 6 or not is_mac(parts[5]):
                    continue
                ap = parts[5].upper()
                clients[ap] = clients.get(ap, 0) + 1

    # Keep one row per BSSID - the one with the strongest signal.
    best = {}
    for network in networks:
        current = best.get(network["bssid"])
        if current is None or to_int(network["power"]) > to_int(current["power"]):
            best[network["bssid"]] = network
    result = sorted(best.values(), key=lambda n: to_int(n["power"]), reverse=True)
    for network in result:
        network["clients"] = clients.get(network["bssid"], 0)
    return result


def scan_networks(interface, seconds=15, band="auto"):
    """Run a timed airodump-ng sweep and return the parsed AP list."""
    if not interface:
        raise ValueError("No interface selected")

    seconds = max(3, min(int(seconds), 120))
    tmpdir = tempfile.mkdtemp(prefix="wifi-scan-")
    base = os.path.join(tmpdir, "scan")
    try:
        command = [
            "timeout",
            str(seconds),
            "airodump-ng",
            "--write",
            base,
            "--write-interval",
            "1",
            "--output-format",
            "csv",
        ]
        if band == "2.4":
            command += ["--band", "bg"]
        elif band == "5":
            command += ["--band", "a"]
        command.append(interface)
        # airodump-ng redraws the terminal continuously; capturing that stream
        # buffers hundreds of MB in RAM and poisons /api/networks. We only need
        # the CSV it writes to disk, so discard its output.
        rc, out, err = run_command(command, timeout=seconds + 15, capture=False)
        # airodump-ng writes "<base>-01.csv" (and -02, ... on reruns), never "<base>.csv".
        matches = sorted(glob.glob(base + "*.csv"))
        networks = parse_airodump_csv(matches[-1]) if matches else []
        raw = _ANSI_ESCAPE.sub("", (out + "\n" + err)).strip()
        output = raw[-4000:] if raw else "airodump-ng exited rc=%d (%d networks)" % (rc, len(networks))
        return {
            "networks": networks,
            "output": output,
            "returncode": rc,
        }
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
