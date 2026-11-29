# AirPi / WiFi Capture Console — technical reference

This document describes the internal design of the application so a reader (or an AI assistant)
can answer detailed questions about how it works without guessing. It complements `README.md`,
which covers installation and day-to-day use.

**Purpose:** passively discover 802.11 networks, capture WPA/WPA2 handshakes on a Raspberry Pi 5
using `airodump-ng` in `tmux`, verify the captures, and export them to a more powerful PC for
dictionary cracking. There is **no deauthentication, injection, or active attack** anywhere in
the codebase. Authorized-use-only.

---

## 1. File map

| Path | Role |
|---|---|
| `app.py` | Flask application, all HTTP routes, global singleton objects, scan thread |
| `wifi_gui/adapters.py` | `AdapterPool`: detects and reserves wireless interfaces |
| `wifi_gui/capture_manager.py` | `CaptureManager`: capture lifecycle, queue, tmux, detection, verification, persistence |
| `wifi_gui/config.py` | `Config`: JSON-backed settings with defaults; `positive_int` clamp helper |
| `wifi_gui/events.py` | `EventLog`: thread-safe bounded in-memory log + JSONL file |
| `wifi_gui/exporter.py` | `build_export`: builds the ZIP bundle for offline cracking |
| `wifi_gui/health.py` | `health_snapshot`: Pi dependency/disk/temp/uptime/throttle snapshot |
| `wifi_gui/notifier.py` | `TelegramNotifier`: queued Telegram messages via HTTP API |
| `wifi_gui/scanner.py` | Interface/band discovery, airodump CSV parsing, scan and monitor-mode commands |
| `wifi_gui/utils.py` | `run_command` (never-raises subprocess wrapper), MAC check, shell quoting, helpers |
| `templates/index.html` | Dashboard markup (numbered sections) |
| `static/app.js` | All client-side logic: API calls, rendering, polling, action buttons |
| `static/style.css` | Dark theme styling |
| `deploy/install.sh` | Pi installer: apt packages, venv, config copy, systemd service |
| `deploy/wifi-capture.service` | systemd unit: runs `.venv/bin/python app.py`, binds `127.0.0.1:5000` |
| `config.example.json` | Template copied to `config.json` by the installer |
| `tests/test_wifi_gui.py` | 14 unit tests (unittest) |
| `README.md` | User-facing setup, UI explanation, API table, cracking instructions |

---

## 2. Runtime model

- Flask dev server, `app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)`.
  Only localhost is exposed; remote access is via `ssh -L 5000:127.0.0.1:5000 <user>@<pi-ip>`.
- Module-level singletons created at import time in `app.py`:
  - `config = Config()` — path from `WIFI_CONFIG` env or `<repo>/config.json`.
  - `events` — global `EventLog`, file path from `event_log` config.
  - `pool = AdapterPool(prefer_builtin=...)`.
  - `notifier = TelegramNotifier(...)` — reads Telegram config flags; credentials from env only.
  - `manager = CaptureManager(CAPTURE_DIR or "captures", pool=..., retry_window=..., disk_limit_mb=..., notifier=...)`.
  - `scan_state` — plain dict describing the current/last scan.
- Background threads (all daemon):
  - one per capture: `CaptureManager._monitor` (poll every 2 s);
  - one in `TelegramNotifier` (`_worker`);
  - one per scan: `app._run_scan`.
- Thread safety: `CaptureManager` and `AdapterPool` use `threading.RLock`; `Config` and
  `EventLog` use `threading.Lock`/`RLock`. `scan_state` is accessed without a lock (single writer).

---

## 3. `app.py` — HTTP API

| Method + path | Behaviour |
|---|---|
| `GET /` | Renders `templates/index.html`. |
| `GET /api/interfaces` | `pool.refresh(force=True)` — forces re-detection via `iw dev`. |
| `GET /api/pool` | `{"adapters": pool.snapshot(), "queue": manager.queue_status()}`. |
| `GET /api/health` | `health_snapshot()`. |
| `GET /api/config` | All config key/values. |
| `POST /api/config` | Updates known keys only; pushes changes into `pool`, `manager`, `notifier`, event log path; runs retention; logs "Configuration updated". |
| `GET /api/telegram/status` | `{"enabled", "configured", "notify_all", "debounce_seconds", "queued"}`. |
| `POST /api/telegram/test` | Queues a test message; `ok=false` with error text if creds missing. |
| `POST /api/monitor` | `start_monitor_mode(interface)` → `airmon-ng start`. |
| `POST /api/scan` | Rejects `auto`/missing interface (400) or concurrent scan (409); validates band and clamps seconds (3–120); starts `_run_scan` thread. |
| `GET /api/networks` | Returns the `scan_state` dict verbatim. |
| `POST /api/capture/start` | Accepts `networks[]`, `interface`, `band`, `timeout`, `retries`; calls `manager.start()` for each; returns per-network results. |
| `GET /api/captures` | `manager.status()` — all capture records (live + finished). |
| `GET /api/captures/archive` | Same records plus `files[{name,size,url}]` for each `.cap`. |
| `GET /api/captures/files/<filename>` | `send_from_directory(capture_dir, ..., as_attachment=True)`. |
| `GET /api/captures/download-all` | ZIP of `index.json` + all `.cap` files. |
| `GET|POST /api/captures/export` | Optional `ids[]` filter; `build_export()` bundle. |
| `POST /api/capture/<id>/pause|resume|stop|verify` | Delegates to `CaptureManager`. |
| `POST /api/captures/stop` | `manager.stop_all()`. |
| `POST /api/capture/<id>/delete` | `manager.delete()`. |
| `GET /api/events` | Last 100 events (newest first). |

`_run_scan()` calls `scan_networks()`, stores the result in `scan_state`, and writes an event
("Scan found N network(s)"). On exception it stores `scan_state["error"]`.

---

## 4. `config.py`

`DEFAULTS`:

| Key | Default | Meaning |
|---|---|---|
| `scan_seconds` | 15 | Default scan duration |
| `capture_timeout` | 300 | Default per-capture timeout (s) |
| `band` | auto | Stored band preference (UI sends its own value) |
| `retry_count` | 0 | Default retries on expiry |
| `retry_window` | 120 | Timeout used for retry attempts |
| `disk_limit_mb` | 512 | Retention threshold for stored captures |
| `wordlist_path` | `/usr/share/wordlists/rockyou.txt` | Written into export bundle only (path on the PC) |
| `event_log` | `logs/events.jsonl` | JSONL event log path (relative to CWD) |
| `prefer_builtin` | true | Favour built-in adapter when acquiring |
| `telegram_enabled` | false | Notify on capture |
| `telegram_notify_all` | false | Notify on all endings |
| `telegram_debounce_seconds` | 3 | Message coalescing window (0–30) |

`Config.load()` only imports keys present in `DEFAULTS` (unknown JSON keys ignored). Writes are
atomic via a `.tmp` file + `os.replace`. `positive_int(value, default, min, max)` clamps and
falls back to `default` on bad input.

Environment variables: `WIFI_CONFIG` (config path), `CAPTURE_DIR` (capture directory),
`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`.

---

## 5. `scanner.py`

### `list_interfaces()`
1. `iw dev` → collects interface names and their `phy#N`.
2. For each interface: `iw dev <name> info` → current `type` (`managed`, `monitor`, ...).
3. `iw phy <phy> info` → looks for `Band 1:`/`Band 2:` or frequency patterns to add `"2.4"`
   and/or `"5"` to `bands`.
4. If no bands found, falls back to `iwlist <name> frequency`.
5. `ethtool -i <name>` → driver. `brcmfmac`/`bcm43xx`/`brcmsmac` ⇒ `source="built-in"`,
   any other driver ⇒ `"usb"`, none ⇒ `"unknown"`.
6. Returns dicts: `name`, `mode`, `phy`, `bands`, `driver`, `source`,
   `label` (e.g. `"USB 2.4+5 GHz (wlan2)"`).

### `scan_networks(interface, seconds, band)`
- Clamps seconds 3–120. Uses a temp dir and prefix `scan`.
- Command: `timeout <s> airodump-ng --write <base> --write-interval 1 --output-format csv`
  plus `--band bg` for `2.4`, `--band a` for `5`, nothing for `auto` (airodump's default hop
  across all channels the adapter supports), then the interface name.
- A 5 GHz-only band on a 2.4 GHz-only adapter yields no results — hardware limits apply.
- Parses the CSV with `parse_airodump_csv`, which keeps only the AP section, requires ≥14
  columns and a valid MAC, converts channel to int when numeric, and deduplicates by BSSID
  keeping the row with the strongest power. Sorted by power descending.

### `start_monitor_mode(interface)`
`airmon-ng start <interface>`; parses "monitor mode enabled/visible on <name>", else looks for
an interface starting with the given name containing `mon`. Returns
`{"ok", "monitor_interface", "output"}` and logs an event.

---

## 6. `adapters.py` — `AdapterPool`

- `refresh(force=False)` re-lists interfaces at most every 8 s (`refresh_ttl`), unless forced.
  Assignments whose adapter disappeared are dropped.
- `acquire(band, interface, capture_id)`:
  - candidates = adapters not currently assigned;
  - if `interface` given, restrict to that exact name;
  - if `band` is `2.4` or `5`, keep adapters whose `bands` include it, plus adapters with
    unknown bands (`[]`) as fallback;
  - sort by: non-monitor first, non-built-in first when `prefer_builtin`, then name;
  - reserve the winner and return its name, or `None` if none free.
- `release(capture_id)` frees all adapters owned by that capture.
- `snapshot()` returns adapters with `busy` and `assigned_to` fields.
- `set_preference(prefer_builtin)` flips the sort preference at runtime.

**Rationale:** one radio can only listen on one channel, so each running capture holds an
exclusive reservation. Excess captures are queued by `CaptureManager`.

---

## 7. `wifi_gui/capture_manager.py` — core lifecycle

### Record shape (`_build_record`)
`id` (`cap_<bssid-no-colons>_<timestamp>_<4hex>`), `bssid`, `essid` (falls back to BSSID),
`channel`, `band`, `network`, `interface`, `requested_interface`, `adapter`, `session`,
`command`, `base` (`<capture_dir>/<id>_handshake`), `timeout` (clamped 30–3600), timestamps,
`status`, `reason`, `evidence`, `evidence_lines`, `signals`, `confidence`, `verified`,
`needs_review`, `cap_files`, pause fields, `retry_left`, `retry_window`, `attempt`, `parent`,
`queued_at`.

Band fallback: `_band_for(channel)` returns `"5"` for channel ≥ 36, `"2.4"` otherwise.

### States
`queued → running → captured | expired | failed | stopped | interrupted`.
Paused is a flag (`paused_at`) on a `running` record, not a separate status.

### `start()` / `_launch()` / `_drain_queue()`
- Validates BSSID with `is_mac`.
- Tries `pool.acquire(band, requested_interface, id)`. If none, status stays `queued`,
  `queued_at` set, id appended to `_queue`.
- `_launch()` builds the command:
  `airodump-ng --bssid <BSSID> [-c <channel>] -w <base> --write-interval 1 --output-format csv <adapter>`
  and runs `tmux new-session -d -s wificap_<last8bssid>_<6hex> <shell-quoted command>`.
- On tmux failure: record marked `failed`, adapter released.
- On success: status `running`, timestamps/command/session stored, `_monitor` thread started.
- `_drain_queue()` is called after any capture finishes/stops; it retries queued records in
  order, acquiring an adapter with the record's band and requested interface.

### `_monitor()` loop
Every 2 s, for a `running` record:
1. Skip while paused.
2. `tmux has-session -t <session>` → alive?
3. `_detect()` → found / evidence / verified / confidence / evidence lines / signals.
4. If found → kill tmux, `_finish("captured", ...)`.
5. Else if session dead → `_finish("failed", ...)`.
6. Else if `now >= started_at + timeout + paused_total` → kill, `_finish("expired", ...)`.

### Detection (`_detect`)
- `tmux capture-pane -p -t <session>`; regex `(?i)WPA handshake:\s*<BSSID>` sets
  `signals["airodump"]=True` and `found=True`.
- `_eapol_evidence()` runs tshark per `.cap`:
  display filter `eapol && wlan.bssid == <target>`, fields `frame.number`,
  `eapol_key.replay_counter`, `eapol_key.nonce`. Distinct replay counters and nonces are
  collected into sets. If tshark rejects the fields, it retries with only `frame.number`.
  Up to 8 raw lines are retained for the Evidence panel (prefixed `tshark:`).
- `found` also becomes true at ≥2 BSSID-matched EAPOL frames (`MIN_EAPOL_FRAMES = 2`).
- If found, calls `_verify_capture`.

### Verification (`_verify_capture`)
- Uses `glob.glob(base + "*.cap")` (or stored `cap_files` as fallback).
- If `wpaclean` is installed, runs it into a temp `.cap` and uses the cleaned file.
- Creates a temp wordlist containing one line: `verification-only`.
- For each file: `aircrack-ng -w <wordlist> <target>`; regex `(\d+)\s+handshake` ⇒ count,
  or `handshake\s+found` ⇒ verified. Returns `(True, detail, lines)` on first success.
- All temp files are removed in `finally`. This checks that a handshake is *usable*, not that
  the password was cracked.

### Confidence (`_confidence`)
Additive score capped at 100:

| Signal | Points |
|---|---|
| airodump printed `WPA handshake: <BSSID>` | 35 |
| ≥2 BSSID-matched EAPOL frames | 20 |
| ≥2 distinct replay counters | 15 |
| ≥2 distinct nonces | 10 |
| aircrack-ng confirmed | 20 |

`VERIFIED_THRESHOLD = 70`. `needs_review = not verified or confidence < 70`.
`verified` is set **only** when aircrack-ng confirms; otherwise the UI shows `review` or
`unverified` with the score. Confidence is a heuristic, not proof — only cracking proves it.

### `_finish()`
- Sets status/reason/evidence/confidence/verdict/signals/evidence_lines/finished_at,
  clears pause fields and pids, refreshes `cap_files`.
- Releases the pool reservation.
- If status is `expired` and `retry_left > 0`, builds a new record (same network, requested
  interface, band, `retry_window` as timeout, `retry_left-1`, `attempt+1`, `parent`) and queues
  it with reason "Retry after expiry".
- Saves index, drains queue, logs event, calls `notifier.notify_capture(public)`.

### Control operations
- `pause`: finds airodump PIDs via `tmux list-panes -F #{pane_pid}` plus recursive children
  from `/proc/<pid>/task/<pid>/children`, sends `SIGSTOP`, records `paused_at`.
- `resume`: `SIGCONT`, adds paused duration to `paused_total`, clears pause fields.
- `stop`: kills tmux (resuming first if paused), finalises as `stopped`, releases adapter,
  drains queue. `stop_all` does this for every running/queued capture.
- `delete`: removes `.cap` files and record; refuses for running/queued captures.
- `verify`: re-runs `_verify_capture` on a finished capture and recomputes confidence.
- `enforce_retention`: deletes oldest finished `.cap` files (sorted by finished/started time)
  until total ≤ `disk_limit_mb`; never touches running/queued captures.

### Persistence
- `index.json` in `capture_dir`, written atomically via temp file + `os.replace`; caller holds
  the lock.
- On load, defaults are backfilled for older records, and any record still `running`/`queued`/
  `paused` is marked `interrupted` ("App restarted; tmux session no longer available").
- `cap_files` are re-globbed from disk on load.

### `_public(capture)`
Serialises a record for the UI/API: identity, network details, adapter/session/command, status,
`paused`, `complete` (status == `captured`), verdict fields (`verified`, `confidence`,
`needs_review`, `signals`), reason/evidence/evidence_lines, timestamps, `elapsed` (wall time
minus all paused time), `duration` (elapsed only when finished), `paused_total`, `timeout`,
`attempt`, `retry_left`.

---

## 8. `wifi_gui/notifier.py`

- Credentials come **only** from `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` environment
  variables (`credentials()`, `is_configured()`). Never stored in config or exports.
- `build_message(capture)` produces plain text with title (EAPOL captured / Capture ended),
  ESSID, BSSID, channel/band, adapter, duration, confidence + verdict, reason, first cap file.
- `TelegramNotifier`:
  - `notify_capture(capture)` queues only `status == "captured"` unless `notify_all`; requires
    `enabled` and credentials.
  - background `_worker` batches up to 10 unique messages over `debounce_seconds`, joins with
    blank lines, and POSTs to `https://api.telegram.org/bot<token>/sendMessage` via
    `urllib.request` with `chat_id`, `text`, `disable_web_page_preview`.
  - Failures are re-queued (up to `max_attempts`, default 4) with exponential backoff
    (`2**attempt`, capped at 30 s). Capabilities: no extra Python dependency.
  - `send_test()` queues a fixed AirPi test message.
  - `status()` reports enabled/configured/notify_all/debounce/queued count.

Systemd note: since the service does not inherit shell exports, credentials must be in a drop-in
`/etc/systemd/system/wifi-capture.service.d/telegram.conf` with `Environment=...` lines, then
`daemon-reload` + `restart`. See `README.md`.

---

## 9. Support modules

- `events.py`: `EventLog` is a `deque(maxlen=400)`; `add(level, message, source)` prepends an
  entry `{id,time,epoch,level,source,message}`, optionally appends JSONL to `log_path` and
  rotates to `.1` above 2 MB. `list(limit=100)` strips `epoch`.
- `health.py`: checks `shutil.which` for `airodump-ng, airmon-ng, aircrack-ng, tmux, tshark,
  iw, ethtool`; disk usage of CWD; CPU temp from sysfs thermal zone; uptime from `/proc/uptime`;
  throttled string via `vcgencmd get_throttled`; tmux version.
- `exporter.py`: `build_export()` returns a `BytesIO` ZIP with all `.cap` files, `index.json`,
  `README.txt` (per-capture status/duration/verification + suggested aircrack/hashcat commands),
  and `crack.sh` (loops `aircrack-ng -w "$WORDLIST" "$cap"` over `*.cap`). No secrets included.
- `utils.py`: `run_command(args, timeout)` uses `subprocess.run` with captured text output and
  **never raises** — returns `(rc, stdout, stderr)`, with 127 for missing binary and 124 for
  timeout. Also `is_mac`, `shell_join` (`shlex.quote`), `ensure_dir`, `to_int`.

---

## 10. Frontend (`templates/index.html` + `static/app.js`)

Sections in order: (1) Adapter & discovery, Adapter pool + Queue, (2) Select networks,
(3) Live sessions, (4) Stored captures, Pi health + Telegram, Settings, Event log.

Client behaviour:
- `loadInterfaces()` fetches `/api/interfaces` and populates both adapter dropdowns; choosing a
  single-band adapter auto-adjusts the Band dropdown.
- `startScan()` POSTs `/api/scan`, then polls `/api/networks` every 1 s until `running` is false.
- `renderNetworks()` applies search + WPA-only filters; selection is a `Set` of BSSIDs.
- `startCaptures()` POSTs selected networks with adapter/band/timeout/retries.
- `refresh()` runs at load and every **2000 ms**, fetching `/api/captures`, `/api/captures/archive`,
  `/api/events`, `/api/pool`, `/api/health`, `/api/telegram/status` in parallel, then re-renders
  everything. Adapter pool metadata itself refreshes server-side at most every 8 s.
- Live session cards render status/verdict/confidence badges, metadata, expandable Evidence, cap
  file names, and context-sensitive Pause/Resume/Cancel/Verify buttons.
- Settings are generated from `SETTING_FIELDS` in `app.js` and saved via `POST /api/config`.
- Telegram test button calls `POST /api/telegram/test` and shows a toast.
- All dynamic text is escaped with `esc()` to avoid HTML injection from ESSIDs.

---

## 11. End-to-end flows

**Discovery:** user picks scan adapter + band + seconds → `POST /api/scan` → thread runs timed
`airodump-ng` writing CSV to a temp dir → parse/deduplicate APs → `GET /api/networks` returns the
list → table renders.

**Capture:** user checks networks → `POST /api/capture/start` → for each, `CaptureManager.start`
reserves an adapter (or queues) → `_launch` starts a detached tmux session running channel-locked
`airodump-ng` → `_monitor` polls every 2 s → detection triggers `_finish` → record persisted,
adapter released, queue drained, Telegram notified.

**Verification:** `_detect`/`verify` → tshark BSSID-filtered EAPOL fields → optional `wpaclean`
→ `aircrack-ng` with a one-line wordlist → verdict + confidence + evidence lines stored.

**Export:** `GET /api/captures/export` (optional ids) → ZIP with captures, index, README, crack
script → user copies to PC and runs dictionary attacks there.

---

## 12. Limitations and caveats

- Passive only: no deauth/injection; a handshake appears only when a client naturally
  associates/reconnects.
- Flask development server; intended for localhost access over an SSH tunnel, not LAN exposure.
- A capture's band is metadata used for adapter selection; once launched, `airodump-ng -c` locks
  the radio to a single channel.
- Verified ≠ cracked. Confidence is a weighted heuristic; `needs_review` flags anything not
  confirmed by aircrack-ng or below 70 points.
- `wpaclean` is optional (used if present). tshark field availability varies by version; there
  is a fallback to frame numbers only.
- `scan_state` is not locked and holds only the most recent scan; concurrent scans are rejected.
- The event log is capped in memory (400) and rotated on disk at 2 MB.
- `telegram_debounce_seconds` is clamped 0–30; notification failures retry in background and do
  not block capture detection.
- Tests: `python3 -m unittest discover -s tests -v` (14 tests covering pool, queue, retention,
  persistence, retry, confidence/notification, config, export, health, notifier, scanner parsing).
