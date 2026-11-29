"""Builds a self-contained ZIP for cracking on a more powerful machine."""

import io
import os
import time
import zipfile


def _manifest(captures, wordlist_path):
    lines = [
        "WiFi Capture Console - capture bundle",
        "Generated: %s" % time.strftime("%Y-%m-%d %H:%M:%S"),
        "",
        "These files were captured on the Raspberry Pi. Run dictionary attacks here,",
        "not on the Pi. Only test networks you are authorized to test.",
        "",
        "Suggested wordlist: %s" % wordlist_path,
        "",
        "Captures:",
    ]
    if not captures:
        lines.append("  (none)")
    for capture in captures:
        files = ", ".join(capture.get("cap_files", [])) or "no capture file"
        lines.append(
            "  - %s [%s] ch=%s band=%s complete=%s verified=%s duration=%ss files=%s"
            % (
                capture.get("essid"),
                capture.get("bssid"),
                capture.get("channel"),
                capture.get("band"),
                capture.get("complete"),
                capture.get("verified"),
                capture.get("duration"),
                files,
            )
        )
    lines += [
        "",
        "Commands (run from the directory you unzip this into):",
        '  aircrack-ng -w "%s" <capture.cap>' % wordlist_path,
        "  # hashcat alternative (requires hcxtools):",
        "  cap2hccapx <capture.cap> capture.hccapx",
        "  hashcat -m 2500 capture.hccapx <wordlist.txt>",
        "",
        "crack.sh loops over every .cap with the wordlist given as $1.",
    ]
    return "\n".join(lines) + "\n"


def _crack_script(wordlist_path):
    return """#!/usr/bin/env bash
set -u
WORDLIST="${1:-%s}"
shopt -s nullglob
for cap in *.cap; do
  echo "=== $cap ==="
  aircrack-ng -w "$WORDLIST" "$cap"
done
""" % wordlist_path


def build_export(captures, capture_dir, index_path, wordlist_path):
    """Return a BytesIO ZIP containing captures, index, manifest and helper script."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for capture in captures:
            for name in capture.get("cap_files", []):
                path = os.path.join(capture_dir, name)
                if os.path.isfile(path):
                    archive.write(path, arcname=name)
        if index_path and os.path.isfile(index_path):
            archive.write(index_path, arcname="index.json")
        archive.writestr("README.txt", _manifest(captures, wordlist_path))
        archive.writestr("crack.sh", _crack_script(wordlist_path))
    buffer.seek(0)
    return buffer
