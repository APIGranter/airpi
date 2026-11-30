const $ = (selector) => document.querySelector(selector);

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[char]));
}

async function api(path, options = {}) {
  const response = await fetch(path, options);
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error || response.statusText);
  return body;
}

function post(path, payload) {
  return api(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  });
}

function notify(message, level = "info") {
  const toast = document.createElement("div");
  toast.className = `toast ${level}`;
  toast.textContent = message;
  $("#toasts").appendChild(toast);
  setTimeout(() => toast.remove(), 5000);
}

function formatDuration(seconds) {
  if (seconds === null || seconds === undefined) return "-";
  const total = Number(seconds);
  const minutes = Math.floor(total / 60);
  const remainder = total % 60;
  return minutes ? `${minutes}m ${remainder}s` : `${remainder}s`;
}

function humanSize(bytes) {
  if (!bytes) return "0 KB";
  if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function formatUptime(seconds) {
  if (!seconds && seconds !== 0) return "-";
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return `${hours}h ${minutes}m`;
}

function formatEta(seconds) {
  const total = Math.max(0, Math.round(Number(seconds) || 0));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${s}s`;
  return `${s}s`;
}

// ---------------------------------------------------------------- adapters
let lastAdapters = [];
let captureAdapterCount = 1;

async function loadInterfaces() {
  try {
    const data = await api("/api/interfaces");
    lastAdapters = data.interfaces;
    const captureSelect = $("#iface");
    const scanSelect = $("#scan-iface");
    const previousCapture = captureSelect.value || "auto";
    const previousScan = scanSelect.value;

    const options = data.interfaces.map((iface) =>
      `<option value="${esc(iface.name)}">${esc(iface.label)} &middot; ${esc(iface.mode)}</option>`
    ).join("");
    captureSelect.innerHTML = '<option value="auto">Auto (adapter pool)</option>' + options;
    scanSelect.innerHTML = '<option value="">Auto (ready monitor)</option>' + options;

    captureSelect.value = [...captureSelect.options].some((o) => o.value === previousCapture)
      ? previousCapture : "auto";
    scanSelect.value = [...scanSelect.options].some((o) => o.value === previousScan)
      ? previousScan : "";
  } catch (error) {
    notify(`Adapter list failed: ${error.message}`, "error");
  }
}

// ---------------------------------------------------------------- scanning
let scanTimer = null;

async function startScan() {
  const status = $("#scan-status");
  const button = $("#scan-btn");
  const interfaceName = $("#scan-iface").value;  // "" = auto-resolve a ready monitor
  const band = $("#band").value;
  const seconds = Number($("#scan-seconds").value);

  button.disabled = true;
  status.textContent = "Starting scan...";

  try {
    await post("/api/scan", { interface: interfaceName || "auto", band, seconds });
  } catch (error) {
    status.textContent = error.message;
    button.disabled = false;
    notify(error.message, "error");
    return;
  }

  clearInterval(scanTimer);
  let failures = 0;
  const deadline = Date.now() + (seconds + 30) * 1000;
  scanTimer = setInterval(async () => {
    let state;
    try {
      state = await api("/api/networks");
      failures = 0;
    } catch (error) {
      // A single blip while the Pi is busy must NOT orphan the scan: keep polling.
      if (++failures < 8 && Date.now() < deadline) {
        status.textContent = "Scanning\u2026 (waiting for the Pi)";
        return;
      }
      clearInterval(scanTimer);
      button.disabled = false;
      status.textContent = `Lost contact with the scanner: ${error.message}`;
      return;
    }
    if (state.running && Date.now() < deadline) {
      status.textContent = `Scanning ${state.interface} [${state.band}]\u2026`;
      return;
    }
    clearInterval(scanTimer);
    button.disabled = false;
    status.textContent = state.error ? `Scan failed: ${state.error}` : `Found ${state.networks.length} network(s)`;
    $("#scan-output").textContent = state.output || "";
    lastNetworks = state.networks || [];
    renderNetworks();
  }, 1000);
}

// ---------------------------------------------------------------- networks
let lastNetworks = [];
const selectedNetworks = new Set();
let sortField = null;
let sortDir = 1;

function visibleNetworks() {
  const query = $("#network-search").value.trim().toLowerCase();
  const wpaOnly = $("#wpa-only").checked;
  return lastNetworks.filter((network) => {
    if (wpaOnly && !/wpa/i.test(network.privacy || "")) return false;
    if (!query) return true;
    return `${network.essid} ${network.bssid}`.toLowerCase().includes(query);
  });
}

function renderNetworks() {
  const body = $("#network-body");
  let networks = visibleNetworks();
  if (sortField) {
    const numeric = sortField === "channel" || sortField === "power";
    networks = networks.slice().sort((a, b) => {
      if (numeric) return ((parseFloat(a[sortField]) || 0) - (parseFloat(b[sortField]) || 0)) * sortDir;
      return String(a[sortField] ?? "").localeCompare(String(b[sortField] ?? "")) * sortDir;
    });
  }
  $("#network-count").textContent = `${networks.length} shown / ${lastNetworks.length} found`;
  if (!networks.length) {
    body.innerHTML = '<tr><td colspan="8" class="muted">No matching networks.</td></tr>';
    return;
  }
  body.innerHTML = networks.map((network) => {
    const c = Number(network.clients || 0);
    const act = c > 0
      ? `<span class="act active" title="${esc(c)} client(s) seen on this AP - more likely to hand over a handshake">${esc(c)} \u25cf</span>`
      : `<span class="act idle" title="No clients seen yet - a handshake only happens when a device (re)connects">0</span>`;
    return `
    <tr>
      <td class="check"><input class="net-check" type="checkbox"
        data-bssid="${esc(network.bssid)}" title="Select this network as a capture target"
        ${selectedNetworks.has(network.bssid) ? "checked" : ""}></td>
      <td>${esc(network.essid)}</td>
      <td>${esc(network.bssid)}</td>
      <td>${esc(network.channel)}</td>
      <td>${esc(network.power)}</td>
      <td>${act}</td>
      <td>${esc(network.privacy)}</td>
      <td>${esc(network.cipher)}</td>
    </tr>`;
  }).join("");

  body.querySelectorAll(".net-check").forEach((box) => {
    box.addEventListener("change", () => {
      if (box.checked) selectedNetworks.add(box.dataset.bssid);
      else selectedNetworks.delete(box.dataset.bssid);
    });
  });
}

async function startCaptures() {
  const networks = lastNetworks.filter((network) => selectedNetworks.has(network.bssid));
  if (!networks.length) return notify("Select at least one network.", "error");

  try {
    const result = await post("/api/capture/start", {
      networks: networks.map((network) => ({
        bssid: network.bssid,
        essid: network.essid,
        channel: network.channel,
      })),
      interface: $("#iface").value,
      band: $("#band").value,
      timeout: Number($("#capture-timeout").value),
      retries: Number($("#retry-count").value),
    });
    const failures = (result.results || []).filter((item) => !item.ok);
    const queued = (result.results || []).filter((item) => item.queued).length;
    if (failures.length) notify(failures.map((item) => item.error).join("\n"), "error");
    else notify(`Started ${(result.results || []).length} capture(s)${queued ? `, ${queued} queued` : ""}.`, "ok");
    await refresh();
  } catch (error) {
    notify(error.message, "error");
  }
}

// ---------------------------------------------------------------- campaign
async function startCampaign() {
  const networks = lastNetworks.filter((n) => selectedNetworks.has(n.bssid));
  if (!networks.length) return notify("Select target networks first.", "error");
  try {
    const result = await post("/api/campaign/start", {
      networks: networks.map((n) => ({ bssid: n.bssid, essid: n.essid, channel: n.channel, clients: n.clients || 0 })),
      timeout: Number($("#capture-timeout").value),
      perpetual: $("#campaign-perpetual") ? $("#campaign-perpetual").checked : true,
    });
    if (result.ok) notify(`Campaign started over ${result.targets} target(s).`, "ok");
    else notify(result.error || "Could not start campaign.", "error");
    await refresh();
  } catch (error) { notify(error.message, "error"); }
}

async function stopCampaign() {
  if (!confirm("Stop the campaign? Any running captures will finish on their own.")) return;
  try {
    const result = await post("/api/campaign/stop");
    notify(result.stopped ? "Campaign stopped." : "No campaign was running.", "ok");
    await refresh();
  } catch (error) { notify(error.message, "error"); }
}

function renderCampaign(data) {
  const summary = $("#campaign-summary");
  const body = $("#campaign-body");
  const stopBtn = $("#campaign-stop");
  const s = (data && data.summary) || {};
  if (summary) {
    summary.textContent = data && data.active
      ? `running \u00b7 ${s.parked}/${s.total} captured \u00b7 ${s.capturing} active, ${s.pending} waiting`
      : (s.total ? `idle \u00b7 ${s.parked}/${s.total} captured` : "");
  }
  if (stopBtn) stopBtn.hidden = !(data && data.active);
  if (!body) return;
  const targets = (data && data.targets) || [];
  if (!targets.length) {
    body.innerHTML = '<tr><td colspan="6" class="muted">No campaign running.</td></tr>';
    return;
  }
  const badge = { parked: "verified", capturing: "running", pending: "queued" };
  body.innerHTML = targets.map((t) => `
    <tr>
      <td>${esc(t.essid)}</td>
      <td>${esc(t.bssid)}</td>
      <td><span class="badge ${badge[t.state] || "queued"}">${esc(t.state)}</span></td>
      <td>${esc(t.clients)}</td>
      <td>${esc(t.attempts)}</td>
      <td>${t.confidence ? esc(t.confidence) + "%" : "-"}</td>
    </tr>`).join("");
}

// ---------------------------------------------------------------- dashboard
function statusBadges(capture) {
  const label = capture.paused ? "paused" : capture.status;
  let badges = `<span class="badge ${esc(capture.paused ? "paused" : capture.status)}">${esc(label)}</span>`;
  if (capture.complete) {
    badges += capture.verified
      ? '<span class="badge verified">verified</span>'
      : capture.needs_review
        ? '<span class="badge review">review</span>'
        : '<span class="badge unverified">unverified</span>';
    badges += `<span class="badge ${capture.confidence >= 70 ? "verified" : "review"}">${esc(capture.confidence)}%</span>`;
  }
  return badges;
}

function evidenceBlock(capture) {
  if (!capture.evidence_lines?.length) return "";
  const lines = capture.evidence_lines.map(esc).join("\n");
  return `<details class="evidence"><summary>Evidence</summary><pre>${lines}</pre></details>`;
}

async function refresh() {
  try {
    const [captures, archive, eventsData, poolData, healthData, telegramData, campaignData] = await Promise.all([
      api("/api/captures"),
      api("/api/captures/archive"),
      api("/api/events"),
      api("/api/pool"),
      api("/api/health"),
      api("/api/telegram/status"),
      api("/api/campaign"),
    ]);
    renderCaptures(captures.captures);
    renderArchive(archive.captures);
    renderEvents(eventsData.events);
    renderPool(poolData, captures.captures);
    renderHealth(healthData);
    renderCampaign(campaignData);
    $("#telegram-status").textContent = telegramData.configured
      ? `${telegramData.enabled ? "enabled" : "disabled"} · ${telegramData.queued} queued`
      : "set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID";
  } catch (error) {
    // Keep polling on transient errors.
  }
}

let captureSortField = null;
let captureSortDir = 1;

function captureActions(c) {
  let html = "";
  if (c.status === "running" && !c.paused) html += `<button class="ghost small" type="button" data-pause="${esc(c.id)}">Pause</button>`;
  if (c.status === "running" && c.paused) html += `<button class="ghost small" type="button" data-resume="${esc(c.id)}">Resume</button>`;
  if (["running", "queued"].includes(c.status)) html += `<button class="ghost danger small" type="button" data-stop="${esc(c.id)}">Cancel</button>`;
  if (["captured", "failed", "expired", "stopped", "interrupted"].includes(c.status) && c.cap_files.length) html += `<button class="ghost small" type="button" data-verify="${esc(c.id)}">Verify</button>`;
  return html || '<span class="muted">-</span>';
}

function cmpCapture(a, b, field) {
  if (field === "channel" || field === "confidence") return (parseFloat(a[field]) || 0) - (parseFloat(b[field]) || 0);
  if (field === "left") {
    const la = a.status === "running" ? Math.max(0, (a.timeout || 0) - (a.elapsed || 0)) : -1;
    const lb = b.status === "running" ? Math.max(0, (b.timeout || 0) - (b.elapsed || 0)) : -1;
    return la - lb;
  }
  return String(a[field] ?? "").localeCompare(String(b[field] ?? ""));
}

function renderCaptures(captures) {
  const list = $("#capture-list");
  const etaEl = $("#capture-eta");
  const running = captures.filter((c) => c.status === "running");
  const queued = captures.filter((c) => c.status === "queued");
  if (etaEl) {
    if (running.length || queued.length) {
      const lanes = Math.max(1, captureAdapterCount);
      let work = 0;
      running.forEach((c) => { work += Math.max(0, (c.timeout || 0) - (c.elapsed || 0)); });
      queued.forEach((c) => { work += (c.timeout || 0); });
      const longest = running.reduce((m, c) => Math.max(m, Math.max(0, (c.timeout || 0) - (c.elapsed || 0))), 0);
      const wall = Math.max(longest, Math.ceil(work / lanes));
      etaEl.textContent = `~${formatEta(wall)} left \u00b7 ${running.length} running${queued.length ? `, ${queued.length} queued` : ""}`;
    } else {
      etaEl.textContent = "";
    }
  }
  if (!captures.length) {
    list.innerHTML = '<p class="muted">No captures started yet.</p>';
    return;
  }

  const rows = captures.slice();
  if (captureSortField) rows.sort((a, b) => cmpCapture(a, b, captureSortField) * captureSortDir);
  else rows.sort((a, b) => (a.started_at || a.queued_at || 0) - (b.started_at || b.queued_at || 0));

  const cols = [
    ["essid", "Network"], ["channel", "Ch"], ["status", "Status"],
    ["adapter", "Adapter"], ["left", "Progress"], ["confidence", "Conf"], [null, ""],
  ];
  const head = cols.map(([f, label]) => {
    if (!f) return `<th>${label}</th>`;
    const arrow = captureSortField === f ? (captureSortDir > 0 ? " \u2191" : " \u2193") : "";
    return `<th class="sortable" data-sort="${f}">${label}${arrow}</th>`;
  }).join("");

  const body = rows.map((c) => {
    const progress = c.status === "running"
      ? esc(formatEta(Math.max(0, (c.timeout || 0) - (c.elapsed || 0)))) + " left"
      : esc(c.elapsed) + "s / " + esc(c.timeout) + "s";
    const title = c.reason ? ` title="${esc(c.reason)}"` : "";
    return `<tr${title}>
      <td><span class="capdot ${esc(c.status)}"></span>${esc(c.essid)} <span class="muted">${esc(c.bssid)}</span></td>
      <td>${esc(c.channel)}</td>
      <td>${statusBadges(c)}</td>
      <td>${esc(c.adapter || "waiting")}</td>
      <td>${progress}</td>
      <td>${c.complete || c.confidence ? esc(c.confidence) + "%" : "-"}</td>
      <td class="cap-actions">${captureActions(c)}</td>
    </tr>`;
  }).join("");

  const prevScroll = (list.querySelector(".table-wrap") || {}).scrollTop || 0;
  list.innerHTML = `<div class="table-wrap"><table class="cap-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
  const wrap = list.querySelector(".table-wrap");
  if (wrap) wrap.scrollTop = prevScroll;

  list.querySelectorAll("th.sortable").forEach((th) => {
    th.addEventListener("click", () => {
      const f = th.dataset.sort;
      if (captureSortField === f) captureSortDir = -captureSortDir;
      else { captureSortField = f; captureSortDir = 1; }
      renderCaptures(captures);
    });
  });

  bindCaptureButton("#capture-list", "data-pause", "/pause", "Pause failed");
  bindCaptureButton("#capture-list", "data-resume", "/resume", "Resume failed");
  bindCaptureButton("#capture-list", "data-stop", "/stop", "Cancel failed");
  bindCaptureButton("#capture-list", "data-verify", "/verify", "Verify failed");
}

function bindCaptureButton(rootSelector, attribute, suffix, errorMessage) {
  $(rootSelector).querySelectorAll(`[${attribute}]`).forEach((button) => {
    button.addEventListener("click", async () => {
      const id = button.getAttribute(attribute);
      try {
        await post(`/api/capture/${encodeURIComponent(id)}${suffix}`);
        await refresh();
      } catch (error) {
        notify(`${errorMessage}: ${error.message}`, "error");
      }
    });
  });
}

const selectedArchive = new Set();

function archiveVisible(captures) {
  const filter = $("#archive-status")?.value || "all";
  return captures.filter((capture) => {
    if (filter === "all") return true;
    if (filter === "complete") return capture.status === "captured";
    if (filter === "incomplete") return !["captured", "running", "queued"].includes(capture.status);
    return capture.status === filter;  // specific status: failed / stopped / expired
  });
}

function updateArchiveCount(shownCount) {
  const count = $("#archive-count");
  if (count) count.textContent = `${selectedArchive.size} selected / ${shownCount} shown`;
}

function renderArchive(captures) {
  const body = $("#archive-body");
  const present = new Set(captures.map((c) => c.id));
  [...selectedArchive].forEach((id) => { if (!present.has(id)) selectedArchive.delete(id); });

  const shown = archiveVisible(captures).slice().sort(
    (a, b) => (b.finished_at || b.started_at || 0) - (a.finished_at || a.started_at || 0)
  );
  updateArchiveCount(shown.length);

  if (!shown.length) {
    body.innerHTML = '<tr><td colspan="7" class="muted">No stored captures.</td></tr>';
    return;
  }
  body.innerHTML = shown.map((capture) => {
    const files = capture.files?.length
      ? capture.files.map((file) => `<a href="${esc(file.url)}" download>${esc(file.name)}</a> (${humanSize(file.size)})`).join("<br>")
      : '<span class="muted">No capture file</span>';
    const manageable = !["running", "queued"].includes(capture.status);
    return `
      <tr>
        <td class="check">${manageable
          ? `<input class="arch-check" type="checkbox" data-id="${esc(capture.id)}" ${selectedArchive.has(capture.id) ? "checked" : ""}>`
          : ""}</td>
        <td>${esc(capture.essid)}</td>
        <td>${esc(capture.bssid)}</td>
        <td>${statusBadges(capture)}</td>
        <td>${formatDuration(capture.duration)}</td>
        <td>${files}${evidenceBlock(capture)}</td>
        <td>${manageable
          ? `<button class="ghost danger small" type="button" data-delete="${esc(capture.id)}">Delete</button>` : ""}</td>
      </tr>`;
  }).join("");

  body.querySelectorAll(".arch-check").forEach((box) => {
    box.addEventListener("change", () => {
      if (box.checked) selectedArchive.add(box.dataset.id);
      else selectedArchive.delete(box.dataset.id);
      updateArchiveCount(shown.length);
    });
  });

  body.querySelectorAll("[data-delete]").forEach((button) => {
    button.addEventListener("click", async () => {
      if (!confirm("Delete this capture from the Pi?")) return;
      try {
        await post(`/api/capture/${encodeURIComponent(button.dataset.delete)}/delete`);
        await refresh();
      } catch (error) {
        notify(error.message, "error");
      }
    });
  });
}

function renderEvents(events) {
  $("#event-list").innerHTML = events.map((event) => `
    <div class="event ${esc(event.level)}">
      <time>${esc(event.time)}</time>
      <span class="source">${esc(event.source)}</span>
      <span class="message">${esc(event.message)}</span>
    </div>`).join("");
}

function renderPool(poolData, captures) {
  const adapters = poolData.adapters || [];
  captureAdapterCount = Math.max(1, adapters.length);
  $("#pool-summary").textContent = `${adapters.filter((a) => !a.busy).length} free / ${adapters.length} total`;

  const ready = $("#ready-status");
  if (ready && !ready.classList.contains("working")) {
    const monitors = adapters.filter((a) => a.mode === "monitor");
    if (monitors.length) {
      ready.textContent = `Monitor adapters ready: ${monitors.map((a) => a.name).join(", ")}`;
      ready.className = "ready ok";
    } else {
      ready.textContent = "No monitor adapters yet \u2014 click \u201cPrepare adapters\u201d.";
      ready.className = "ready warn";
    }
  }
  $("#pool-list").innerHTML = adapters.length ? adapters.map((adapter) => {
    const owner = captures.find((capture) => capture.id === adapter.assigned_to);
    return `
      <div class="pool-row">
        <span>${esc(adapter.label)}</span>
        <span class="badge ${adapter.busy ? "running" : "captured"}">${adapter.busy ? "busy" : "free"}</span>
        ${owner ? `<span class="muted">${esc(owner.essid)}</span>` : ""}
      </div>`;
  }).join("") : '<p class="muted">No adapters detected.</p>';

  const queue = poolData.queue || [];
  $("#queue-list").innerHTML = queue.length ? queue.map((capture) => `
    <div class="queue-row">
      ${esc(capture.essid)} &middot; attempt ${esc(capture.attempt)}
      &middot; ${esc(capture.band)} GHz &middot; ${esc(capture.reason || "waiting for adapter")}
    </div>`).join("") : '<p class="muted">Nothing queued.</p>';
}

function renderHealth(health) {
  const deps = Object.entries(health.dependencies || {}).map(([name, ok]) =>
    `<span class="dep ${ok ? "ok" : "missing"}">${esc(name)}</span>`).join("");
  const disk = health.disk || {};
  $("#health").innerHTML = `
    <div class="health-row"><span>Dependencies</span><div class="deps">${deps}</div></div>
    <div class="health-row"><span>Disk free</span><span>${humanSize(disk.free)} / ${humanSize(disk.total)} (${esc(disk.percent)}%)</span></div>
    <div class="health-row"><span>CPU temp</span><span>${health.cpu_temp_c ? esc(health.cpu_temp_c) + " &deg;C" : "-"}</span></div>
    <div class="health-row"><span>Uptime</span><span>${formatUptime(health.uptime_s)}</span></div>
    <div class="health-row"><span>Throttled</span><span>${health.throttled ? esc(health.throttled) : "-"}</span></div>`;
  $("#health-updated").textContent = health.checked_at ? new Date(health.checked_at * 1000).toLocaleTimeString() : "";
}

const SETTING_FIELDS = [
  ["scan_seconds", "Scan seconds", "number"],
  ["capture_timeout", "Capture timeout (s)", "number"],
  ["retry_count", "Retries", "number"],
  ["retry_window", "Retry window (s)", "number"],
  ["post_capture_seconds", "Grace after handshake (s)", "number"],
  ["disk_limit_mb", "Capture limit (MB)", "number"],
  ["wordlist_path", "PC wordlist path", "text"],
  ["event_log", "Event log path", "text"],
  ["prefer_builtin", "Prefer built-in adapter", "checkbox"],
  ["max_monitor_adapters", "Max monitor adapters", "number"],
  ["management_interface", "Management iface (blank = auto)", "text"],
  ["telegram_enabled", "Telegram on capture", "checkbox"],
  ["telegram_notify_all", "Notify on all endings", "checkbox"],
  ["telegram_debounce_seconds", "Telegram debounce (s)", "number"],
];

async function loadSettings() {
  try {
    const config = await api("/api/config");
    $("#settings").innerHTML = SETTING_FIELDS.map(([key, label, type]) => {
      const value = config[key];
      if (type === "checkbox") {
        return `<label class="inline"><input id="setting-${key}" type="checkbox" ${value ? "checked" : ""}> ${esc(label)}</label>`;
      }
      return `<label>${esc(label)}<input id="setting-${key}" type="${type}" value="${esc(value)}"></label>`;
    }).join("");
  } catch (error) {
    notify(`Settings failed: ${error.message}`, "error");
  }
}

async function saveSettings() {
  const values = {};
  SETTING_FIELDS.forEach(([key, , type]) => {
    const element = $(`#setting-${key}`);
    if (!element) return;
    values[key] = type === "checkbox" ? element.checked
      : type === "number" ? Number(element.value) : element.value;
  });
  try {
    await post("/api/config", values);
    notify("Settings saved.", "ok");
    await refresh();
  } catch (error) {
    notify(error.message, "error");
  }
}

// ---------------------------------------------------------------- listeners
$("#refresh-ifaces").addEventListener("click", async () => {
  await loadInterfaces();
  await refresh();
});
$("#iface").addEventListener("change", (event) => {
  const adapter = lastAdapters.find((a) => a.name === event.target.value);
  if (!adapter) return;
  const match = adapter.label.match(/(2\.4\+?5|2\.4|5)\s*GHz/);
  if (match) $("#band").value = match[1].includes("+") ? "auto" : match[1];
});
$("#monitor-btn").addEventListener("click", async () => {
  const output = $("#monitor-output");
  const interfaceName = $("#scan-iface").value || $("#iface").value;
  if (!interfaceName || interfaceName === "auto") return notify("Pick a specific adapter first.", "error");
  output.textContent = "Starting monitor mode...";
  try {
    const result = await post("/api/monitor", { interface: interfaceName });
    output.textContent = result.output || result.message;
    if (result.monitor_interface) await loadInterfaces();
  } catch (error) {
    output.textContent = error.message;
  }
});

$("#prepare-btn").addEventListener("click", async () => {
  const button = $("#prepare-btn");
  const status = $("#ready-status");
  button.disabled = true;
  status.textContent = "Preparing adapters \u2014 bringing them up one at a time\u2026";
  status.className = "ready working";
  try {
    const result = await post("/api/prepare");
    if (result.monitors && result.monitors.length) {
      status.textContent = `Monitor adapters ready: ${result.monitors.join(", ")}`
        + (result.killed ? " \u00b7 interfering services stopped" : "");
      status.className = "ready ok";
      notify(`Prepared ${result.monitors.length} monitor adapter(s).`, "ok");
    } else {
      status.className = "ready warn";
      status.textContent = result.message || "No adapters prepared.";
      notify(result.message || "No adapters prepared.", "error");
    }
  } catch (error) {
    status.className = "ready warn";
    status.textContent = error.message;
    notify(error.message, "error");
  } finally {
    button.disabled = false;
    await loadInterfaces();
    await refresh();
  }
});

$("#scan-btn").addEventListener("click", startScan);
$("#start-btn").addEventListener("click", startCaptures);
$("#campaign-btn")?.addEventListener("click", startCampaign);
$("#campaign-stop")?.addEventListener("click", stopCampaign);
$("#select-all").addEventListener("change", (event) => {
  visibleNetworks().forEach((network) => {
    if (event.target.checked) selectedNetworks.add(network.bssid);
    else selectedNetworks.delete(network.bssid);
  });
  renderNetworks();
});
$("#network-search").addEventListener("input", renderNetworks);
$("#wpa-only").addEventListener("change", renderNetworks);
$("#stop-all-btn").addEventListener("click", async () => {
  if (!confirm("Cancel every running or queued capture?")) return;
  try { await post("/api/captures/stop"); await refresh(); } catch (error) { notify(error.message, "error"); }
});
$("#archive-status").addEventListener("change", refresh);
$("#archive-select-all").addEventListener("change", (event) => {
  const boxes = document.querySelectorAll("#archive-body .arch-check");
  boxes.forEach((box) => {
    box.checked = event.target.checked;
    if (event.target.checked) selectedArchive.add(box.dataset.id);
    else selectedArchive.delete(box.dataset.id);
  });
  updateArchiveCount(boxes.length);
});
$("#select-incomplete").addEventListener("click", async () => {
  $("#archive-status").value = "incomplete";
  await refresh();
  const boxes = document.querySelectorAll("#archive-body .arch-check");
  boxes.forEach((box) => { box.checked = true; selectedArchive.add(box.dataset.id); });
  updateArchiveCount(boxes.length);
});
$("#archive-delete").addEventListener("click", async () => {
  const ids = [...selectedArchive];
  if (!ids.length) return notify("Select captures to delete first.", "error");
  if (!confirm(`Delete ${ids.length} capture(s) from the Pi? This cannot be undone.`)) return;
  try {
    const result = await post("/api/captures/delete", { ids });
    selectedArchive.clear();
    const skipped = result.skipped?.length ? `, ${result.skipped.length} skipped (still active)` : "";
    notify(`Deleted ${result.deleted?.length || 0} capture(s)${skipped}.`, "ok");
    await refresh();
  } catch (error) {
    notify(error.message, "error");
  }
});
$("#save-config").addEventListener("click", saveSettings);
$("#telegram-test").addEventListener("click", async () => {
  try {
    const result = await post("/api/telegram/test");
    notify(result.ok ? "Test message queued." : result.error, result.ok ? "ok" : "error");
  } catch (error) {
    notify(error.message, "error");
  }
});

// Clear the scanned-targets list on demand (no piling up across scans)
(function () {
  const row = document.querySelector(".filter-row");
  if (!row || document.getElementById("clear-networks")) return;
  const btn = document.createElement("button");
  btn.id = "clear-networks";
  btn.type = "button";
  btn.className = "ghost small";
  btn.textContent = "Clear";
  btn.addEventListener("click", () => {
    lastNetworks = [];
    selectedNetworks.clear();
    $("#scan-output").textContent = "";
    $("#scan-status").textContent = "";
    renderNetworks();
  });
  row.insertBefore(btn, document.getElementById("network-count"));
})();

// Click a column header to sort the targets table (toggles asc/desc)
(function () {
  const body = $("#network-body");
  const table = body && body.closest("table");
  if (!table) return;
  const ths = table.querySelectorAll("thead th");
  const fields = [null, "essid", "bssid", "channel", "power", "clients", "privacy", "cipher"];
  ths.forEach((th, i) => {
    const field = fields[i];
    if (!field) return;
    th.style.cursor = "pointer";
    th.dataset.base = th.textContent;
    th.title = "Sort by " + th.textContent;
    th.addEventListener("click", () => {
      if (sortField === field) sortDir = -sortDir;
      else { sortField = field; sortDir = 1; }
      ths.forEach((h, j) => {
        if (!fields[j]) return;
        h.textContent = h.dataset.base + (sortField === fields[j] ? (sortDir > 0 ? " \u2191" : " \u2193") : "");
      });
      renderNetworks();
    });
  });
})();

loadInterfaces();
loadSettings();
refresh();
setInterval(refresh, 2000);
