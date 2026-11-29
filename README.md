# WiFi Capture Console

A Flask web UI for automating `aircrack-ng` captures on a Raspberry Pi 5. The Pi does the
light work (discovery, capture, storage); dictionary cracking stays on your main PC.

- Adapter pool with automatic assignment and queueing when radios are busy
- 2.4 / 5 GHz band-aware scanning and per-network channel-locked capture
- Pause / resume / cancel, plus optional automatic retries after timeout
- EAPOL detection with `aircrack-ng` verification
- Persisted capture history with completion state and durations
- Export bundles (captures + commands) for cracking on your PC
- Pi health panel, disk retention, JSON config, event log

For internals (module-by-module design, data flows, capture lifecycle, verification scoring),
see `ARCHITECTURE.md`.

## Authorized use only

This tool is for networks you own or have explicit written permission to test. Capturing
handshakes from networks you do not control may be illegal. Do not use it against third-party
networks.

## Pi 5 setup

Your Pi is on ethernet, which is ideal: SSH and the web UI use ethernet, leaving both WiFi
adapters free for capture.

```bash
cd /path/to/wifi-capture-gui
chmod +x deploy/install.sh
./deploy/install.sh
```

The installer adds `aircrack-ng`, `tshark`, `tmux`, `iw`, `wireless-tools`, `ethtool`, creates
a virtual environment, and enables a systemd service bound to `127.0.0.1:5000`.

```bash
sudo systemctl status wifi-capture
sudo journalctl -u wifi-capture -f
hostname -I   # find the Pi's ethernet IP
```

### Connecting by shell from your main PC

```bash
ssh -L 5000:127.0.0.1:5000 pi@<pi-ethernet-ip>
```

Keep that shell open and browse to **http://127.0.0.1:5000** on your PC. Nothing is exposed on
the Pi's LAN. If you prefer shell-only checks:

```bash
ssh pi@<pi-ethernet-ip> 'curl -s http://127.0.0.1:5000/api/health'
```

### Manual run

```bash
sudo apt install -y aircrack-ng tshark tmux iw wireless-tools ethtool python3-flask
sudo python3 app.py
```

## How it works

### Adapter pool and queue

Each running capture reserves one adapter, because a single radio cannot listen on multiple
channels at once. Select **Auto (adapter pool)** to let the app choose a free adapter that
supports the target band (built-in brcmfmac preferred), or pick a specific one.

If more networks are selected than there are free matching adapters, the extras go into a
**queued** state and start automatically when an adapter is released. The Adapter pool panel
shows which adapter is busy with which network and what is waiting.

### Bands and scanning

Adapters are labelled by origin and band, e.g. `Built-in 2.4+5 GHz (wlan0)` or
`USB 2.4 GHz (wlan1)`. Scan with **Auto**, **2.4 GHz** (`--band bg`), or **5 GHz**
(`--band a`), then select networks from the table. Search and "WPA only" filters help narrow
large lists. Captures use the channel discovered during the scan.

### Sessions

- **Pause** sends `SIGSTOP` to airodump-ng; the file, terminal and timer state are preserved.
- **Resume** sends `SIGCONT`; paused time does not count toward the timeout or duration.
- **Cancel** kills the tmux session (resuming first if paused) and keeps partial data.
- **Retries** re-queue a timed-out network for another short window. Set count and window in
  Settings or on the selection card. Each attempt is recorded separately.

### Completion and verification

Detection combines several signals, each weighted into a **confidence score**:

| Signal | Points |
|---|---|
| airodump-ng printed `WPA handshake: <BSSID>` | 35 |
| ≥2 EAPOL frames with `wlan.bssid == <target>` (tshark) | 20 |
| ≥2 distinct EAPOL-Key replay counters | 15 |
| ≥2 distinct nonces | 10 |
| `aircrack-ng` confirmed a handshake | 20 |

Capture files are optionally cleaned with `wpaclean` before `aircrack-ng` checks them with a
one-line temporary wordlist. A result is **verified** only when aircrack-ng confirms it;
otherwise the UI shows **review** with the score. Expand **Evidence** on any capture to see
the exact tshark lines that led to the decision. **Verify** re-runs the check at any time.

Confidence is a signal, not proof — the only definitive check is actually cracking the
capture. False positives are reduced by matching the BSSID and requiring distinct replay
counters/nonces rather than counting raw EAPOL frames.

### Telegram notifications

Set two environment variables on the Pi (they are never written to config or export bundles):

```bash
export TELEGRAM_BOT_TOKEN="123456:ABC..."
export TELEGRAM_CHAT_ID="your-chat-id"
```

Create a bot with `@BotFather`, get your chat ID from `@userinfobot`, then enable
**Telegram on capture** in Settings (or `telegram_enabled` in `config.json`). Notifications
are queued by a background worker, coalesced over a short debounce window, and retried with
backoff if the Pi has no internet at that moment.

Each message includes ESSID, BSSID, channel/band, adapter, duration, confidence verdict and
capture filename. **Notify on all endings** adds expired/failed/cancelled events too. Use
**Send Telegram test** in the Pi health panel to confirm the setup.

If you run the systemd service, shell `export`s are not inherited. Add a drop-in instead:

```bash
sudo mkdir -p /etc/systemd/system/wifi-capture.service.d
sudo tee /etc/systemd/system/wifi-capture.service.d/telegram.conf > /dev/null <<'EOF'
[Service]
Environment=TELEGRAM_BOT_TOKEN=123456:ABC...
Environment=TELEGRAM_CHAT_ID=your-chat-id
EOF
sudo chmod 600 /etc/systemd/system/wifi-capture.service.d/telegram.conf
sudo systemctl daemon-reload
sudo systemctl restart wifi-capture
```

### Storage

Captures live in `captures/` with metadata in `captures/index.json`, so history survives
restarts. A session that was live during a restart is marked `interrupted`. The `disk_limit_mb`
setting deletes oldest captures above the limit; `event_log` keeps a JSONL log on disk.

### Taking captures to your PC

Use **Export bundle (.zip)**. It contains:

- every `.cap` file
- `index.json` metadata
- `README.txt` with per-network status, duration, verification, and suggested commands
- `crack.sh` which loops over the `.cap` files with a wordlist you pass in

On your PC:

```bash
unzip wifi-capture-export.zip
./crack.sh /usr/share/wordlists/rockyou.txt
# or directly:
aircrack-ng -w /usr/share/wordlists/rockyou.txt <capture.cap>
# hashcat alternative (needs hcxtools):
cap2hccapx <capture.cap> capture.hccapx
hashcat -m 2500 capture.hccapx <wordlist.txt>
```

**Raw files (.zip)** downloads only the captures and index. Per-file download and delete are
available in the Stored captures table.

### Health and settings

The Pi health card shows dependency availability, disk, CPU temperature, uptime and
`vcgencmd get_throttled` output. Settings can be edited in the UI or copied from
`config.example.json` to `config.json`.

## API

| Endpoint | Purpose |
|---|---|
| `GET /api/interfaces`, `/api/pool` | adapters and queue |
| `GET /api/health`, `/api/config` | health and settings |
| `POST /api/config` | update settings |
| `POST /api/scan`, `GET /api/networks` | discovery |
| `POST /api/monitor` | `airmon-ng start` |
| `POST /api/capture/start` | start or queue captures |
| `POST /api/capture/<id>/{pause,resume,stop,verify,delete}` | session control |
| `GET /api/captures`, `/api/captures/archive` | status and download URLs |
| `GET /api/captures/export`, `/api/captures/download-all` | offline bundles |
| `GET /api/telegram/status`, `POST /api/telegram/test` | notification setup |
| `GET /api/events` | event log |

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Notes

- Capture is passive: no deauthentication or injection. A handshake is only captured when a
  client naturally associates or reconnects.
- The Pi's built-in adapter can monitor but may not inject; passive capture still works.
- `airodump-ng` may name files `*-01.cap`; whatever it writes is listed.
- Override locations with `CAPTURE_DIR` and `WIFI_CONFIG` environment variables.
