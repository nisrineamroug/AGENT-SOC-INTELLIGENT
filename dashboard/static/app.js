/* Agent SOC Intelligent - web console */
(function () {
  "use strict";
  const { esc, fmt } = Charts;
  const view = document.getElementById("view");
  const titleEl = document.getElementById("page-title");

  const ATTACK_COLORS = {
    "Brute Force": "var(--c-brute)", "DoS/DDoS": "var(--c-dos)", "Web Attack": "var(--c-web)",
    "Port Scan": "var(--c-scan)", "Botnet": "var(--c-bot)", "Infiltration": "var(--c-infil)", "Benign": "var(--c-benign)",
  };
  const ATTACK_ORDER = ["Brute Force", "DoS/DDoS", "Web Attack", "Port Scan", "Botnet", "Infiltration"];
  const SEVERITIES = ["Critical", "High", "Medium", "Low"];
  const SEV_COLORS = { Critical: "var(--s-critical)", High: "var(--s-high)", Medium: "var(--s-medium)", Low: "var(--s-low)" };
  const STATUSES = ["Open", "Investigating", "Resolved", "Closed"];
  const state = { replayTimer: null, summary: null };

  // ------------------------------------------------------------ helpers
  async function api(path, options = {}) {
    const response = await fetch(path, options);
    if (!response.ok) {
      let detail = `${response.status} ${response.statusText}`;
      try {
        const body = await response.json();
        detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
      } catch (_) { /* not JSON */ }
      throw new Error(detail);
    }
    const type = response.headers.get("content-type") || "";
    return type.includes("application/json") ? response.json() : response;
  }
  function toast(message, kind = "") {
    const node = document.createElement("div");
    node.className = `toast ${kind}`;
    node.textContent = message;
    document.getElementById("toasts").appendChild(node);
    setTimeout(() => node.remove(), kind === "error" ? 7000 : 4000);
  }
  const pct = (v, d = 1) => (v === null || v === undefined ? "–" : `${(v * 100).toFixed(d)}%`);
  const sevBadge = (s) => `<span class="badge sev-${esc(s)}"><span class="dot"></span>${esc(s)}</span>`;
  const attackChip = (a) => `<span class="chip"><span class="swatch" style="background:${ATTACK_COLORS[a] || "var(--accent)"}"></span>${esc(a)}</span>`;
  const shortTime = (t) => (t ? esc(String(t).replace("T", " ").replace("Z", "")) : "–");
  const analyst = () => document.getElementById("analyst-name").value.trim();
  function needAnalyst() {
    if (analyst()) return true;
    toast("Enter your analyst name (top right) before approving or changing anything.", "error");
    document.getElementById("analyst-name").focus();
    return false;
  }
  function setLoading(html = "Loading…") { view.innerHTML = `<div class="empty"><span class="spinner"></span> ${esc(html)}</div>`; }
  function legend(items) {
    return `<div class="legend">${items.map((i) => `<span class="chip"><span class="swatch" style="background:${i.color}"></span>${esc(i.label)}</span>`).join("")}</div>`;
  }

  // ------------------------------------------------------------- status
  async function refreshStatus() {
    try {
      const s = await api("/summary");
      state.summary = s;
      const engine = document.getElementById("engine-status");
      engine.innerHTML = `
        <div><span class="dot ${s.model_ready ? "ok" : "off"}"></span>Detection model ${s.model_ready ? "loaded" : "missing"}</div>
        <div><span class="dot ${s.llm_enabled ? "ok" : "warn"}"></span>${s.llm_enabled ? `AI analyst: ${esc(s.llm_model)}` : "AI analyst: rule-based fallback"}</div>`;
      return s;
    } catch (error) {
      document.getElementById("engine-status").innerHTML = `<div><span class="dot off"></span>API unreachable</div>`;
      throw error;
    }
  }

  // ------------------------------------------------------------ overview
  async function renderOverview() {
    titleEl.textContent = "Overview";
    setLoading();
    const [s, top, model] = await Promise.all([refreshStatus(), api("/incidents?limit=6&order=priority"), api("/model")]);
    const open = (s.status_counts.Open || 0) + (s.status_counts.Investigating || 0);
    const hold = model.holdout_demo_evaluation;
    view.innerHTML = `
      <div class="grid cols-5">
        <div class="tile"><div class="label">Flows analysed</div><div class="value">${fmt(s.alert_count)}</div><div class="hint">each flow scored by the model</div></div>
        <div class="tile"><div class="label">Malicious alerts</div><div class="value">${fmt(s.malicious_alert_count)}</div><div class="hint">${s.alert_count ? pct(s.malicious_alert_count / s.alert_count) : "–"} of flows</div></div>
        <div class="tile"><div class="label">Open incidents</div><div class="value">${fmt(open)}</div><div class="hint">${fmt(s.incident_count)} total, ${fmt(s.analysed_incidents)} analysed</div></div>
        <div class="tile"><div class="label">Critical incidents</div><div class="value">${fmt(s.severity_counts.Critical)}</div><div class="hint">engine severity</div></div>
        <div class="tile"><div class="label">Attack detection rate</div><div class="value">${hold ? pct(hold.attack_detection_rate) : "–"}</div><div class="hint">on held-out traffic · false alarms ${hold ? pct(hold.false_alarm_rate, 2) : "–"}</div></div>
      </div>
      ${s.alert_count === 0 ? `<div class="notice" style="margin-top:16px">The workspace is empty. Go to <a href="#/live">Live detection</a> to replay held-out CIC-IDS2017 traffic or upload a CSV of flows.</div>` : ""}
      <div class="grid cols-3" style="margin-top:16px">
        <div class="card span-2">
          <h2>Malicious alerts per capture hour (UTC)</h2>
          <p class="sub">Stacked by predicted attack type. Hover a column for counts.</p>
          ${legend(ATTACK_ORDER.map((a) => ({ label: a, color: ATTACK_COLORS[a] })))}
          <div id="timeline"></div>
        </div>
        <div class="card">
          <h2>Benign vs malicious flows</h2>
          <p class="sub">Model predictions on all analysed flows.</p>
          <div id="benign-split"></div>
          <div class="row small muted" style="margin-top:8px">
            <span class="chip"><span class="swatch" style="background:var(--c-benign)"></span>Benign ${fmt(s.benign_alert_count)}</span>
            <span class="chip"><span class="swatch" style="background:var(--s-critical)"></span>Malicious ${fmt(s.malicious_alert_count)}</span>
          </div>
          <div class="section-title" style="margin-top:18px">Incidents by severity</div>
          <div id="sev-bars"></div>
        </div>
      </div>
      <div class="grid cols-3" style="margin-top:16px">
        <div class="card">
          <h2>Attack distribution</h2>
          <p class="sub">Malicious alerts by predicted type.</p>
          <div id="attack-bars"></div>
        </div>
        <div class="card">
          <h2>Top attacking sources</h2>
          <p class="sub">Source IPs with the most malicious alerts.</p>
          <div class="table-wrap"><table class="data"><thead><tr><th>Source IP</th><th>Types</th><th class="num">Alerts</th></tr></thead><tbody>
          ${s.top_sources.map((r) => `<tr><td class="mono">${esc(r.ip)}</td><td class="small">${esc((r.attack_types || "").split(",").join(", "))}</td><td class="num">${fmt(r.alerts)}</td></tr>`).join("") || `<tr><td colspan="3" class="empty">No malicious sources</td></tr>`}
          </tbody></table></div>
        </div>
        <div class="card">
          <h2>Highest-priority incidents</h2>
          <p class="sub">Priority score 0–100 from the incident engine.</p>
          <table class="data"><tbody>
          ${top.incidents.map((i) => `<tr class="click" data-href="#/incidents/${esc(i.incident_id)}"><td class="mono">${esc(i.incident_id)}</td><td>${attackChip(i.attack_type)}</td><td>${sevBadge(i.severity)}</td><td class="num"><b>${i.priority_score}</b></td></tr>`).join("") || `<tr><td class="empty">No incidents</td></tr>`}
          </tbody></table>
        </div>
      </div>`;
    bindRowLinks();

    const hours = {};
    s.timeline.forEach((r) => {
      if (r.attack_type === "Benign" || !r.hour) return;
      (hours[r.hour] ||= {})[r.attack_type] = r.count;
    });
    const bins = Object.keys(hours).sort().map((h) => {
      const d = new Date(h + ":00:00Z");
      return {
        key: h,
        label: `${d.toUTCString().slice(0, 11)} ${h.slice(11)}:00 UTC`,
        group: d.toUTCString().slice(0, 11),
        tick: h.slice(11),
        parts: hours[h],
      };
    });
    Charts.stackedColumns(document.getElementById("timeline"), bins, ATTACK_ORDER.map((a) => ({ key: a, color: ATTACK_COLORS[a] })), { title: "Malicious alerts per hour" });
    Charts.segmentBar(document.getElementById("benign-split"), [
      { label: "Benign", value: s.benign_alert_count, color: "var(--c-benign)" },
      { label: "Malicious", value: s.malicious_alert_count, color: "var(--s-critical)" },
    ]);
    Charts.hbars(document.getElementById("sev-bars"), SEVERITIES.map((sv) => ({ label: sv, value: s.severity_counts[sv] || 0, color: SEV_COLORS[sv] })), { labelWidth: 80, empty: "No incidents" });
    Charts.hbars(document.getElementById("attack-bars"), ATTACK_ORDER.filter((a) => s.attack_distribution[a]).map((a) => ({ label: a, value: s.attack_distribution[a], color: ATTACK_COLORS[a] })), { labelWidth: 100, empty: "No malicious alerts" });
  }

  function bindRowLinks() {
    view.querySelectorAll("tr[data-href]").forEach((row) => row.addEventListener("click", () => { location.hash = row.dataset.href; }));
  }

  // ---------------------------------------------------------------- live
  async function renderLive() {
    titleEl.textContent = "Live detection";
    const s = await refreshStatus();
    const replay = s.replay || { cursor: 0, total: 0 };
    view.innerHTML = `
      <div class="grid cols-2">
        <div class="card">
          <div class="card-head"><div><h2>Replay held-out traffic</h2>
          <p class="sub">Streams real CIC-IDS2017 flows from the test period (never seen in training) through model → alerts → incident engine, batch by batch.</p></div></div>
          <div class="row"><button class="btn primary" id="replay-toggle">${state.replayTimer ? "Pause" : "Start replay"}</button>
            <label class="small muted">Batch <select id="batch-size"><option>50</option><option selected>150</option><option>400</option></select> flows / 2 s</label>
            <span class="spacer"></span>
            <button class="btn danger sm" id="reset-btn">Reset workspace</button></div>
          ${replay.done ? `<div class="notice" style="margin-top:12px">The whole held-out week (${fmt(replay.total)} flows) has already been processed. Click <b>Reset workspace</b>, then <b>Start replay</b> to watch it stream in live.</div>` : ""}
          <div style="margin-top:14px" class="small muted row"><span id="replay-text">${fmt(replay.cursor)} / ${fmt(replay.total)} flows replayed</span><span class="spacer"></span><span id="replay-window"></span></div>
          <div class="progress" style="margin-top:6px"><div id="replay-bar" style="width:${replay.total ? (replay.cursor / replay.total) * 100 : 0}%"></div></div>
          <div class="grid cols-3" style="margin-top:14px">
            <div class="tile"><div class="label">Batch accuracy</div><div class="value" id="live-acc">–</div><div class="hint">vs dataset labels</div></div>
            <div class="tile"><div class="label">Malicious in batch</div><div class="value" id="live-mal">–</div></div>
            <div class="tile"><div class="label">Incidents touched</div><div class="value" id="live-inc">–</div></div>
          </div>
        </div>
        <div class="card">
          <h2>Upload flows (CSV)</h2>
          <p class="sub">CICFlowMeter / CIC-IDS2017 format, up to 5,000 rows. If a <code>Label</code> column is present, the app also measures accuracy on your file.</p>
          <div class="drop" id="drop"><input type="file" id="file" accept=".csv" hidden>
            <b>Drop a CSV here</b> or click to choose a file</div>
          <div class="row small" style="margin-top:8px"><a href="/demo/sample.csv?rows=300" download>Download a 300-flow sample CSV</a><span class="muted">(random held-out flows)</span></div>
          <div id="upload-result" style="margin-top:12px"></div>
        </div>
      </div>
      <div class="card" style="margin-top:16px">
        <h2>Incident feed</h2><p class="sub">Most recently updated incidents.</p>
        <div class="feed" id="feed"></div>
      </div>`;
    document.getElementById("replay-toggle").onclick = toggleReplay;
    const reset = document.getElementById("reset-btn");
    reset.onclick = async () => {
      if (reset.dataset.armed !== "1") { reset.dataset.armed = "1"; reset.textContent = "Click again to confirm"; setTimeout(() => { reset.dataset.armed = ""; reset.textContent = "Reset workspace"; }, 3000); return; }
      stopReplay();
      await api("/demo/reset", { method: "POST" });
      toast("Workspace cleared. Start the replay to stream traffic again.", "ok");
      renderLive();
    };
    const drop = document.getElementById("drop"), file = document.getElementById("file");
    drop.onclick = () => file.click();
    file.onchange = () => file.files[0] && upload(file.files[0]);
    drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
    drop.ondragleave = () => drop.classList.remove("over");
    drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("over"); e.dataTransfer.files[0] && upload(e.dataTransfer.files[0]); };
    refreshFeed();
  }

  async function refreshFeed() {
    const feed = document.getElementById("feed");
    if (!feed) return;
    const data = await api("/incidents?order=recent&limit=12");
    const seen = state.feedSeen || (state.feedSeen = new Set());
    const firstLoad = seen.size === 0;
    feed.innerHTML = data.incidents.map((i) => {
      const key = `${i.incident_id}:${i.alert_count}`;
      const fresh = !firstLoad && !seen.has(key);
      seen.add(key);
      return `
      <a class="feed-item${fresh ? " new" : ""}" href="#/incidents/${esc(i.incident_id)}" style="color:inherit;text-decoration:none">
        <span class="mono">${esc(i.incident_id)}</span>${sevBadge(i.severity)}${attackChip(i.attack_type)}
        <span class="muted small">${fmt(i.alert_count)} alerts · priority ${i.priority_score}</span><span class="spacer"></span>
        <span class="muted small">${shortTime(i.updated_at)}</span></a>`;
    }).join("") || `<div class="empty">No incidents yet.</div>`;
  }

  function stopReplay() { clearInterval(state.replayTimer); state.replayTimer = null; const b = document.getElementById("replay-toggle"); if (b) b.textContent = "Start replay"; }
  function toggleReplay() {
    if (state.replayTimer) { stopReplay(); return; }
    if (state.summary?.replay?.done) { toast("All held-out flows are already processed. Reset the workspace first."); return; }
    document.getElementById("replay-toggle").textContent = "Pause";
    const tick = async () => {
      const size = document.getElementById("batch-size")?.value || 150;
      try {
        const r = await api(`/demo/replay?batch_size=${size}`, { method: "POST" });
        if (!document.getElementById("replay-bar")) { stopReplay(); return; }
        document.getElementById("replay-bar").style.width = `${r.total ? (r.cursor / r.total) * 100 : 0}%`;
        document.getElementById("replay-text").textContent = `${fmt(r.cursor)} / ${fmt(r.total)} flows replayed`;
        if (r.window && r.window.from) document.getElementById("replay-window").textContent = `capture time ${r.window.from.replace("T", " ").replace("Z", "")} → ${r.window.to.replace("T", " ").replace("Z", "")} UTC`;
        if (r.processed) {
          document.getElementById("live-acc").textContent = r.evaluation ? pct(r.evaluation.accuracy) : "–";
          document.getElementById("live-mal").textContent = fmt(r.malicious_count);
          document.getElementById("live-inc").textContent = fmt(r.incident_count);
          refreshFeed();
        }
        if (state.summary?.replay) state.summary.replay.done = r.done;
        if (r.done) { stopReplay(); toast("Replay finished: all held-out flows processed.", "ok"); refreshStatus(); }
      } catch (error) { stopReplay(); toast(`Replay stopped: ${error.message}`, "error"); }
    };
    tick();
    state.replayTimer = setInterval(tick, 2000);
  }

  async function upload(file) {
    const out = document.getElementById("upload-result");
    out.innerHTML = `<span class="spinner"></span> Scoring ${esc(file.name)}…`;
    const body = new FormData();
    body.append("file", file);
    try {
      const r = await api("/flows/predict", { method: "POST", body });
      const ev = r.evaluation;
      out.innerHTML = `
        <div class="notice">${fmt(r.input_row_count)} rows · <b>${fmt(r.malicious_count)}</b> malicious · ${fmt(r.benign_count)} benign · ${fmt(r.incident_count)} incidents created/updated
        ${r.rejected_records.length ? `<br>${fmt(r.rejected_records.length)} rows rejected (missing IP or timestamp)` : ""}
        ${r.errors.length ? `<br>${fmt(r.errors.length)} alerts rejected by validation` : ""}</div>
        ${ev ? `<div class="grid cols-3" style="margin-top:10px">
          <div class="tile"><div class="label">Accuracy</div><div class="value">${pct(ev.accuracy)}</div><div class="hint">${fmt(ev.labelled_rows)} labelled rows</div></div>
          <div class="tile"><div class="label">Attacks detected</div><div class="value">${pct(ev.attack_detection_rate)}</div></div>
          <div class="tile"><div class="label">False alarms</div><div class="value">${pct(ev.false_alarm_rate, 2)}</div></div></div>` : ""}`;
      toast(`${file.name}: ${r.malicious_count} malicious flows detected`, "ok");
      refreshFeed();
      refreshStatus();
    } catch (error) {
      out.innerHTML = `<div class="notice warn">${esc(error.message)}</div>`;
    }
  }

  // -------------------------------------------------------------- alerts
  const alertFilters = { prediction: "", attack_type: "", search: "", min_confidence: "", offset: 0 };
  async function renderAlerts() {
    titleEl.textContent = "Alerts";
    view.innerHTML = `
      <div class="card">
        <div class="row" style="margin-bottom:12px">
          <input type="search" id="f-search" placeholder="Search alert ID or IP" value="${esc(alertFilters.search)}" style="width:220px">
          <select id="f-pred"><option value="">All predictions</option><option ${alertFilters.prediction === "Malicious" ? "selected" : ""}>Malicious</option><option ${alertFilters.prediction === "Benign" ? "selected" : ""}>Benign</option></select>
          <select id="f-type"><option value="">All types</option>${["Benign", ...ATTACK_ORDER].map((a) => `<option ${alertFilters.attack_type === a ? "selected" : ""}>${a}</option>`).join("")}</select>
          <label class="small muted">Min confidence <input type="number" id="f-conf" min="0" max="1" step="0.05" value="${esc(alertFilters.min_confidence)}" style="width:80px"></label>
          <span class="spacer"></span>
          <a class="btn sm" href="/alerts/export?format=csv">Export CSV</a><a class="btn sm" href="/alerts/export?format=json">Export JSON</a>
        </div>
        <div class="table-wrap" id="alert-table"></div>
      </div>`;
    const apply = () => { alertFilters.offset = 0; loadAlerts(); };
    let timer;
    document.getElementById("f-search").oninput = (e) => { alertFilters.search = e.target.value.trim(); clearTimeout(timer); timer = setTimeout(apply, 300); };
    document.getElementById("f-pred").onchange = (e) => { alertFilters.prediction = e.target.value; apply(); };
    document.getElementById("f-type").onchange = (e) => { alertFilters.attack_type = e.target.value; apply(); };
    document.getElementById("f-conf").onchange = (e) => { alertFilters.min_confidence = e.target.value; apply(); };
    loadAlerts();
  }
  async function loadAlerts() {
    const params = new URLSearchParams({ limit: 50, offset: alertFilters.offset });
    for (const k of ["prediction", "attack_type", "search", "min_confidence"]) if (alertFilters[k] !== "") params.set(k, alertFilters[k]);
    const box = document.getElementById("alert-table");
    try {
      const data = await api(`/alerts?${params}`);
      box.innerHTML = `<table class="data"><thead><tr><th>Alert</th><th>Time (UTC)</th><th>Source</th><th>Destination</th><th>Prediction</th><th>Type</th><th class="num">Confidence</th><th>Dataset label</th></tr></thead><tbody>
        ${data.alerts.map((a, i) => {
          const sf = a.source_fields || {};
          const truth = sf.Label ?? sf.label;
          return `<tr class="click" data-i="${i}"><td class="mono">${esc(a.alert_id)}</td><td>${shortTime(a.timestamp)}</td>
          <td class="mono">${esc(a.source_ip)}${sf["Source Port"] !== undefined ? `:${esc(sf["Source Port"])}` : ""}</td>
          <td class="mono">${esc(a.destination_ip)}${sf["Destination Port"] !== undefined ? `:${esc(sf["Destination Port"])}` : ""}</td>
          <td>${a.prediction === "Malicious" ? '<span class="tag bad">Malicious</span>' : '<span class="tag">Benign</span>'}</td>
          <td>${attackChip(a.attack_type)}</td><td class="num">${(a.confidence * 100).toFixed(1)}%</td><td class="small muted">${esc(truth ?? "–")}</td></tr>`;
        }).join("") || `<tr><td colspan="8" class="empty">No alerts match these filters.</td></tr>`}
        </tbody></table>
        <div class="pager"><span>${fmt(data.total)} alerts · showing ${data.total ? data.offset + 1 : 0}–${data.offset + data.alerts.length}</span>
        <button class="btn sm" id="prev" ${data.offset === 0 ? "disabled" : ""}>‹ Prev</button><button class="btn sm" id="next" ${data.offset + data.alerts.length >= data.total ? "disabled" : ""}>Next ›</button></div>`;
      document.getElementById("prev").onclick = () => { alertFilters.offset = Math.max(0, alertFilters.offset - 50); loadAlerts(); };
      document.getElementById("next").onclick = () => { alertFilters.offset += 50; loadAlerts(); };
      box.querySelectorAll("tr[data-i]").forEach((row) => row.onclick = () => alertDrawer(data.alerts[Number(row.dataset.i)]));
    } catch (error) { box.innerHTML = `<div class="notice warn">${esc(error.message)}</div>`; }
  }
  function alertDrawer(alert) {
    const bg = document.createElement("div");
    bg.className = "drawer-bg";
    const top = (alert.model_output || {}).top_classes || {};
    bg.innerHTML = `<aside class="drawer" role="dialog" aria-label="Alert details">
      <div class="row"><h2 style="margin:0">${esc(alert.alert_id)}</h2><span class="spacer"></span><button class="btn sm" id="close">Close</button></div>
      <p>${attackChip(alert.attack_type)} · ${alert.prediction === "Malicious" ? '<span class="tag bad">Malicious</span>' : '<span class="tag">Benign</span>'}</p>
      <dl class="kv"><dt>Timestamp</dt><dd>${shortTime(alert.timestamp)} UTC</dd><dt>Source IP</dt><dd class="mono">${esc(alert.source_ip)}</dd>
      <dt>Destination IP</dt><dd class="mono">${esc(alert.destination_ip)}</dd><dt>Confidence</dt><dd>${(alert.confidence * 100).toFixed(2)}%</dd></dl>
      <div class="section-title">Model class probabilities</div>
      ${Object.entries(top).map(([k, v]) => `<div class="probbar"><span style="width:90px">${esc(k)}</span><div class="bar"><div style="width:${v * 100}%"></div></div><span>${(v * 100).toFixed(1)}%</span></div>`).join("") || '<p class="muted">Not available</p>'}
      <div class="section-title">Original source fields</div>
      <dl class="kv">${Object.entries(alert.source_fields || {}).map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono">${esc(v)}</dd>`).join("")}</dl>
      <div class="section-title">Raw alert (contract JSON)</div><pre class="mono small" style="white-space:pre-wrap;background:var(--surface-2);padding:10px;border-radius:7px">${esc(JSON.stringify(alert, null, 2))}</pre></aside>`;
    document.body.appendChild(bg);
    const close = () => bg.remove();
    bg.querySelector("#close").onclick = close;
    bg.onclick = (e) => { if (e.target === bg) close(); };
  }

  // ----------------------------------------------------------- incidents
  const incFilters = { severity: "", status: "", attack_type: "" };
  async function renderIncidents() {
    titleEl.textContent = "Incidents";
    const params = new URLSearchParams({ limit: 500 });
    for (const [k, v] of Object.entries(incFilters)) if (v) params.set(k, v);
    setLoading();
    const data = await api(`/incidents?${params}`);
    view.innerHTML = `
      <div class="card">
        <div class="row" style="margin-bottom:12px">
          <select id="i-sev"><option value="">All severities</option>${SEVERITIES.map((s) => `<option ${incFilters.severity === s ? "selected" : ""}>${s}</option>`).join("")}</select>
          <select id="i-status"><option value="">All statuses</option>${STATUSES.map((s) => `<option ${incFilters.status === s ? "selected" : ""}>${s}</option>`).join("")}</select>
          <select id="i-type"><option value="">All types</option>${ATTACK_ORDER.map((s) => `<option ${incFilters.attack_type === s ? "selected" : ""}>${s}</option>`).join("")}</select>
          <span class="muted small">${fmt(data.incidents.length)} incidents, sorted by priority</span><span class="spacer"></span>
          <a class="btn sm" href="/incidents/export?format=csv">Export CSV</a>
        </div>
        <div class="table-wrap"><table class="data"><thead><tr><th>Incident</th><th>Type</th><th>Severity</th><th class="num">Priority</th><th class="num">Alerts</th><th>Status</th><th>Window (UTC)</th><th>AI</th><th>Description</th></tr></thead><tbody>
        ${data.incidents.map((i) => `<tr class="click" data-href="#/incidents/${esc(i.incident_id)}"><td class="mono">${esc(i.incident_id)}</td><td>${attackChip(i.attack_type)}</td><td>${sevBadge(i.severity)}</td>
          <td class="num"><b>${i.priority_score}</b></td><td class="num">${fmt(i.alert_count)}</td><td>${esc(i.status)}</td><td class="small">${shortTime(i.created_at)}<br>${shortTime(i.updated_at)}</td>
          <td>${i.analysed ? '<span class="tag good">analysed</span>' : '<span class="tag">–</span>'}</td><td class="small muted" style="max-width:380px">${esc(i.description)}</td></tr>`).join("") || `<tr><td colspan="9" class="empty">No incidents match.</td></tr>`}
        </tbody></table></div>
      </div>`;
    bindRowLinks();
    const bind = (id, key) => { document.getElementById(id).onchange = (e) => { incFilters[key] = e.target.value; renderIncidents(); }; };
    bind("i-sev", "severity"); bind("i-status", "status"); bind("i-type", "attack_type");
  }

  async function renderIncident(id) {
    titleEl.textContent = `Incident ${id}`;
    setLoading();
    const d = await api(`/incidents/${encodeURIComponent(id)}`);
    const inc = d.incident;
    const ports = {}, sources = {};
    d.alerts.forEach((a) => {
      const p = (a.source_fields || {})["Destination Port"];
      if (p !== undefined) ports[p] = (ports[p] || 0) + 1;
      sources[a.source_ip] = (sources[a.source_ip] || 0) + 1;
    });
    const conf = d.alerts.map((a) => a.confidence);
    view.innerHTML = `
      <p><a href="#/incidents">‹ All incidents</a></p>
      <div class="card">
        <div class="row"><h2 style="font-size:20px;margin:0">${esc(inc.incident_id)}</h2>${attackChip(inc.attack_type)}${sevBadge(inc.severity)}
          <span class="badge">Priority <b>&nbsp;${inc.priority_score}</b>/100</span><span class="spacer"></span>
          <label class="small muted">Status <select id="status">${STATUSES.map((s) => `<option ${inc.status === s ? "selected" : ""}>${s}</option>`).join("")}</select></label>
          <a class="btn sm" href="/reports/${esc(inc.incident_id)}?format=pdf">PDF report</a></div>
        <p class="muted" style="margin:10px 0 0">${esc(inc.description)}</p>
      </div>
      <div class="grid cols-3" style="margin-top:16px">
        <div class="tile"><div class="label">Related alerts</div><div class="value">${fmt(d.alert_total)}</div><div class="hint">${shortTime(inc.created_at)} → ${shortTime(inc.updated_at)}</div></div>
        <div class="tile"><div class="label">Model confidence (mean)</div><div class="value">${conf.length ? pct(conf.reduce((a, b) => a + b, 0) / conf.length) : "–"}</div><div class="hint">min ${conf.length ? pct(Math.min(...conf)) : "–"}</div></div>
        <div class="tile"><div class="label">Destination ports</div><div class="value" style="font-size:20px">${Object.keys(ports).slice(0, 4).map(esc).join(", ") || "–"}</div><div class="hint">${Object.keys(sources).length} source IP(s)</div></div>
      </div>
      <div class="grid cols-2" style="margin-top:16px">
        <div class="card"><div class="card-head"><div><h2>AI analyst</h2><p class="sub">Explanation grounded only in this incident's stored alerts. It cannot change severity or priority, and its actions need your approval.</p></div>
          <button class="btn primary" id="analyze">${d.analysis ? "Re-analyse" : "Analyse incident"}</button></div>
          <div id="analysis"></div></div>
        <div class="card"><h2>Related alerts</h2><p class="sub">${d.alert_total > d.alerts.length ? `First ${d.alerts.length} of ${fmt(d.alert_total)}` : "Evidence used by the analyst"}</p>
          <div class="table-wrap" style="max-height:620px;overflow-y:auto"><table class="data"><thead><tr><th>Alert</th><th>Time</th><th>Source</th><th>Destination</th><th class="num">Conf.</th></tr></thead><tbody>
          ${d.alerts.map((a) => { const sf = a.source_fields || {}; return `<tr><td class="mono">${esc(a.alert_id)}</td><td class="small">${shortTime(a.timestamp)}</td><td class="mono small">${esc(a.source_ip)}:${esc(sf["Source Port"] ?? "")}</td><td class="mono small">${esc(a.destination_ip)}:${esc(sf["Destination Port"] ?? "")}</td><td class="num">${(a.confidence * 100).toFixed(1)}%</td></tr>`; }).join("")}
          </tbody></table></div></div>
      </div>`;
    document.getElementById("status").onchange = async (e) => {
      if (!needAnalyst()) { e.target.value = inc.status; return; }
      await api(`/incidents/${encodeURIComponent(id)}/status`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ status: e.target.value, analyst: analyst() }) });
      toast(`${id} marked ${e.target.value}`, "ok");
    };
    document.getElementById("analyze").onclick = () => runAnalysis(id, Boolean(d.analysis));
    renderAnalysis(id, d.analysis);
  }

  async function runAnalysis(id, refresh) {
    const box = document.getElementById("analysis");
    const button = document.getElementById("analyze");
    button.disabled = true;
    box.innerHTML = `<div class="empty"><span class="spinner"></span> Analysing evidence…</div>`;
    try {
      const a = await api(`/analyze/${encodeURIComponent(id)}?refresh=${refresh}`, { method: "POST" });
      if (a.cooldown_seconds) toast(`Analysis was just generated; try again in ${Math.ceil(a.cooldown_seconds)} s.`);
      renderAnalysis(id, a);
      button.textContent = "Re-analyse";
    } catch (error) { box.innerHTML = `<div class="notice warn">${esc(error.message)}</div>`; }
    button.disabled = false;
  }

  function renderAnalysis(id, a) {
    const box = document.getElementById("analysis");
    if (!a) { box.innerHTML = `<div class="empty">No analysis yet. Click <b>Analyse incident</b>.</div>`; return; }
    const g = a.guardrails || {};
    const list = (items) => `<ul>${(items || []).map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`;
    box.innerHTML = `<div class="analysis">
      <div class="row small" style="margin-bottom:8px">
        ${a.engine === "llm" ? `<span class="tag good">LLM · ${esc(a.model)}</span>` : `<span class="tag warn">Rule-based analyst</span>`}
        <span class="muted">generated ${shortTime(a.generated_at)} UTC</span></div>
      ${a.fallback_reason ? `<div class="notice warn" style="margin-bottom:10px">Fallback used: ${esc(a.fallback_reason)}</div>` : ""}
      <p><b>${esc(a.summary)}</b></p>
      <div class="section-title">What happened</div><p>${esc(a.what_happened)}</p>
      <div class="section-title">Why it is suspicious</div><p>${esc(a.why_suspicious)}</p>
      <div class="section-title">Evidence</div>${list(a.evidence)}
      <div class="section-title">Severity (incident engine)</div><p>${sevBadge(a.severity.level)} priority <b>${a.severity.priority_score}</b>/100. <span class="muted small">${esc(a.severity.source)}</span></p>
      <div class="section-title">Potential impact</div><p>${esc(a.potential_impact)}</p>
      <div class="section-title">Investigation steps</div>${list(a.investigation_steps)}
      <div class="section-title">Recommended actions: your decision</div>
      ${a.recommended_actions.map((act) => `<div class="action"><div class="text">${esc(act.action)}
          ${act.review ? `<div class="small muted">${esc(act.status)} by ${esc(act.review.analyst)} · ${shortTime(act.review.at)}${act.review.note ? ` · “${esc(act.review.note)}”` : ""}</div>` : `<div class="small muted">Pending review · never executed automatically</div>`}</div>
          ${act.status === "Approved" ? '<span class="tag good">Approved</span>' : act.status === "Rejected" ? '<span class="tag bad">Rejected</span>' : ""}
          <button class="btn sm ok" data-act="${esc(act.id)}" data-d="Approved">Approve</button><button class="btn sm danger" data-act="${esc(act.id)}" data-d="Rejected">Reject</button></div>`).join("")}
      ${a.mitre_attack?.length ? `<div class="section-title">MITRE ATT&amp;CK</div><p>${a.mitre_attack.map((m) => `<span class="tag">${esc(m.id)}</span> ${esc(m.name)}`).join(" &nbsp; ")}</p>` : ""}
      <div class="section-title">Limits / missing information</div>${list(a.data_gaps)}
      <div class="section-title">Guardrails</div>
      <p class="small muted">Unverified IPs removed: ${esc((g.removed_unverified_ips || []).join(", ") || "none")} · instruction-like input: ${esc((g.prompt_injection_suspected_in || []).join(", ") || "none")} · masked invalid IP fields: ${esc((g.masked_invalid_ip_fields || []).length)}</p>
    </div>`;
    box.querySelectorAll("button[data-act]").forEach((b) => b.onclick = async () => {
      if (!needAnalyst()) return;
      try {
        await api(`/incidents/${encodeURIComponent(id)}/actions/${b.dataset.act}`, {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ decision: b.dataset.d, analyst: analyst() }),
        });
        toast(`${b.dataset.act} ${b.dataset.d.toLowerCase()} and logged (not executed).`, "ok");
        const fresh = await api(`/incidents/${encodeURIComponent(id)}`);
        renderAnalysis(id, fresh.analysis);
      } catch (error) { toast(error.message, "error"); }
    });
  }

  // --------------------------------------------------------------- model
  async function renderModel() {
    titleEl.textContent = "Model & evaluation";
    setLoading();
    const m = await api("/model");
    const ev = m.evaluation, hold = m.holdout_demo_evaluation, unseen = m.unseen_days_stress_test;
    if (!ev) { view.innerHTML = `<div class="notice warn">No evaluation report found. Train the model first.</div>`; return; }
    const t = ev.test;
    const crit = [
      { name: "Macro F1, chronological test split", value: t.macro_f1, target: 0.9, higher: true },
      { name: "Attack detection rate, held-out traffic", value: hold?.attack_detection_rate, target: 0.95, higher: true },
      { name: "False alarm rate, held-out benign flows", value: hold?.false_alarm_rate, target: 0.02, higher: false },
    ];
    view.innerHTML = `
      <div class="grid cols-3">${crit.map((c) => {
        const ok = c.value !== undefined && c.value !== null && (c.higher ? c.value >= c.target : c.value <= c.target);
        return `<div class="tile"><div class="label">${esc(c.name)}</div><div class="value">${pct(c.value, c.higher ? 1 : 2)}</div>
          <div class="hint">target ${c.higher ? "≥" : "≤"} ${pct(c.target, 0)} · ${ok ? '<span class="tag good">✓ met</span>' : '<span class="tag bad">✗ not met</span>'}</div></div>`;
      }).join("")}</div>
      <div class="grid cols-2" style="margin-top:16px">
        <div class="card"><h2>3 random cases from the test set</h2>
          <p class="sub">Draws flows at random from the held-out period and shows the model's decision live. Nothing is stored.</p>
          <div class="row"><button class="btn primary" id="draw">Draw 3 random cases</button><label class="small muted"><input type="checkbox" id="attacks-only"> attacks only</label></div>
          <div id="cases" class="stack" style="margin-top:12px"></div></div>
        <div class="card"><h2>Confusion matrix: held-out traffic</h2>
          <p class="sub">${hold ? `${fmt(hold.rows)} raw flows from the test period, duplicates of training flows removed. Rows = true class, columns = predicted.` : ""}</p>
          <div id="cm"></div>
          <div class="section-title">Most frequent errors</div>
          <table class="data"><tbody>${(hold?.top_errors || []).map((e) => `<tr><td>${attackChip(e.true)}</td><td class="muted">predicted as</td><td>${attackChip(e.predicted)}</td><td class="num">${e.count}</td></tr>`).join("")}</tbody></table>
        </div>
      </div>
      <div class="grid cols-2" style="margin-top:16px">
        <div class="card"><h2>Per-class results: chronological test split</h2>
          <p class="sub">${esc(ev.split_method)} · ${fmt(ev.train_rows)} training / ${fmt(ev.test_rows)} test flows · selected: <b>${esc(ev.best_model)}</b> (validation macro F1: ${Object.entries(ev.validation_macro_f1).map(([k, v]) => `${esc(k)} ${v}`).join(", ")})</p>
          <table class="data"><thead><tr><th>Class</th><th class="num">Precision</th><th class="num">Recall</th><th class="num">F1</th><th class="num">FPR</th><th class="num">Support</th></tr></thead><tbody>
          ${Object.entries(t.per_class).map(([k, v]) => `<tr><td>${k === "Benign" ? esc(k) : attackChip(k)}</td><td class="num">${v.precision.toFixed(3)}</td><td class="num">${v.recall.toFixed(3)}</td><td class="num"><b>${v.f1.toFixed(3)}</b></td><td class="num">${pct(v.false_positive_rate, 2)}</td><td class="num">${fmt(v.support)}</td></tr>`).join("")}
          <tr><td><b>Overall</b></td><td class="num">${t.macro_precision.toFixed(3)}</td><td class="num">${t.macro_recall.toFixed(3)}</td><td class="num"><b>${t.macro_f1.toFixed(3)}</b></td><td></td><td class="num">acc ${pct(t.accuracy)}</td></tr>
          </tbody></table></div>
        <div class="card"><h2>Most important features</h2><p class="sub">Gain-based importance from the trained model.</p><div id="fi"></div></div>
      </div>
      ${unseen ? `<div class="card" style="margin-top:16px"><h2>Stress test: unseen attack days</h2>
        <p class="sub">${esc(unseen.split_method)}. In CIC-IDS2017 each attack family was recorded on one day only, so this split tests attack families the model never saw.</p>
        <div class="row"><div class="tile"><div class="label">Accuracy</div><div class="value">${pct(unseen.test.accuracy)}</div></div>
        <div class="tile"><div class="label">Macro F1</div><div class="value">${unseen.test.macro_f1.toFixed(3)}</div></div>
        <div class="notice warn" style="flex:1">Limitation: a supervised flow classifier does not generalise to attack families absent from training. Unseen attacks are mostly labelled Benign or as the closest known class. A real deployment needs anomaly detection alongside it and regular retraining.</div></div></div>` : ""}`;
    if (hold) document.getElementById("cm").innerHTML = confusionTable(hold.labels, hold.confusion_matrix);
    Charts.hbars(document.getElementById("fi"), m.feature_importance.map((f) => ({ label: f.feature, value: f.importance, color: "var(--accent)" })), { labelWidth: 170, format: (v) => v.toFixed(3) });
    document.getElementById("draw").onclick = drawCases;
  }

  function confusionTable(labels, matrix) {
    const max = Math.max(...matrix.flat(), 1);
    return `<div class="table-wrap"><table class="heat"><thead><tr><th></th>${labels.map((l) => `<th>${esc(l)}</th>`).join("")}</tr></thead><tbody>
      ${matrix.map((row, i) => `<tr><th class="rowh">${esc(labels[i])}</th>${row.map((v, j) => {
        const share = v / max, diag = i === j;
        const bg = v === 0 ? "var(--surface-2)" : diag ? `rgba(51,140,237,${0.18 + 0.75 * Math.sqrt(share)})` : `rgba(220,60,61,${0.25 + 0.7 * Math.sqrt(share)})`;
        return `<td style="background:${bg}" title="true ${esc(labels[i])} → predicted ${esc(labels[j])}: ${v}">${v}</td>`;
      }).join("")}</tr>`).join("")}</tbody></table></div>
      <div class="legend" style="margin-top:6px"><span class="chip"><span class="swatch" style="background:rgba(51,140,237,.8)"></span>correct</span><span class="chip"><span class="swatch" style="background:rgba(220,60,61,.8)"></span>error</span></div>`;
  }

  async function drawCases() {
    const box = document.getElementById("cases");
    box.innerHTML = `<span class="spinner"></span>`;
    try {
      const r = await api(`/model/test-cases?count=3&attacks_only=${document.getElementById("attacks-only").checked}`, { method: "POST" });
      box.innerHTML = r.cases.map((c, i) => `
        <div class="case ${c.correct ? "right" : "wrong"}">
          <h3>Case ${i + 1} ${c.correct ? '<span class="tag good">✓ correct</span>' : '<span class="tag bad">✗ wrong</span>'}<span class="spacer"></span><span class="small muted">${shortTime(c.flow.timestamp)} UTC</span></h3>
          <div class="small mono">${esc(c.flow.source)} → ${esc(c.flow.destination)} · proto ${esc(c.flow.protocol)}</div>
          <div class="row small" style="margin:6px 0"><span>True: <b>${esc(c.true_label)}</b></span><span>Predicted: <b>${esc(c.predicted)}</b> (${pct(c.confidence)})</span></div>
          ${Object.entries(c.top_classes).map(([k, v]) => `<div class="probbar"><span style="width:90px">${esc(k)}</span><div class="bar"><div style="width:${v * 100}%"></div></div><span>${(v * 100).toFixed(1)}%</span></div>`).join("")}
          <details class="small" style="margin-top:6px"><summary class="muted">Key flow features</summary><dl class="kv">${Object.entries(c.flow.features).map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono">${esc(v)}</dd>`).join("")}</dl></details>
        </div>`).join("");
    } catch (error) { box.innerHTML = `<div class="notice warn">${esc(error.message)}</div>`; }
  }

  // ------------------------------------------------------------- reports
  async function renderReports() {
    titleEl.textContent = "Reports";
    setLoading();
    const data = await api("/incidents?limit=500");
    view.innerHTML = `<div class="card"><h2>Incident reports</h2>
      <p class="sub">Each report holds the incident ID, time window, attack type, severity, priority, related alerts, AI explanation, impact, recommended actions with your decisions, and guardrail results. If an incident has not been analysed yet, generating its report runs the analysis first.</p>
      <div class="table-wrap"><table class="data"><thead><tr><th>Incident</th><th>Type</th><th>Severity</th><th class="num">Priority</th><th>Status</th><th>AI analysis</th><th></th></tr></thead><tbody>
      ${data.incidents.map((i) => `<tr><td class="mono"><a href="#/incidents/${esc(i.incident_id)}">${esc(i.incident_id)}</a></td><td>${attackChip(i.attack_type)}</td><td>${sevBadge(i.severity)}</td><td class="num">${i.priority_score}</td><td>${esc(i.status)}</td>
        <td>${i.analysed ? '<span class="tag good">ready</span>' : '<span class="tag">generated on download</span>'}</td>
        <td class="row" style="justify-content:flex-end"><a class="btn sm primary" href="/reports/${esc(i.incident_id)}?format=pdf">PDF</a><a class="btn sm" href="/reports/${esc(i.incident_id)}?format=json" target="_blank" rel="noopener">JSON</a></td></tr>`).join("") || `<tr><td colspan="7" class="empty">No incidents yet.</td></tr>`}
      </tbody></table></div></div>`;
  }

  // --------------------------------------------------------------- audit
  async function renderAudit() {
    titleEl.textContent = "Audit log";
    setLoading();
    const data = await api("/audit?limit=300");
    view.innerHTML = `<div class="card"><h2>Audit log</h2>
      <p class="sub">Every detection run, AI analysis, action decision, status change and report is recorded. The AI analyst never executes actions: approvals are recorded, not carried out.</p>
      <div class="table-wrap"><table class="data"><thead><tr><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>Details</th></tr></thead><tbody>
      ${data.entries.map((e) => `<tr><td class="small">${shortTime(e.at)}</td><td>${esc(e.actor)}</td><td><span class="tag">${esc(e.action)}</span></td><td class="mono">${e.target ? `<a href="#/incidents/${esc(e.target)}">${esc(e.target)}</a>` : "–"}</td>
        <td class="small muted mono" style="max-width:520px;overflow-wrap:anywhere">${esc(JSON.stringify(e.details))}</td></tr>`).join("") || `<tr><td colspan="5" class="empty">No entries yet.</td></tr>`}
      </tbody></table></div></div>`;
  }

  // -------------------------------------------------------------- router
  const routes = { overview: renderOverview, live: renderLive, alerts: renderAlerts, incidents: renderIncidents, model: renderModel, reports: renderReports, audit: renderAudit };
  async function route() {
    const [, page = "overview", id] = location.hash.replace(/^#/, "").split("/");
    if (page !== "live" && state.replayTimer) stopReplay();
    document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.route === page));
    Charts.hideTip();
    try {
      if (page === "incidents" && id) await renderIncident(decodeURIComponent(id));
      else await (routes[page] || renderOverview)();
    } catch (error) {
      view.innerHTML = `<div class="notice warn">Could not load this page: ${esc(error.message)}</div>`;
    }
    view.focus({ preventScroll: true });
  }

  const nameInput = document.getElementById("analyst-name");
  nameInput.value = localStorage.getItem("soc-analyst") || "";
  nameInput.addEventListener("change", () => localStorage.setItem("soc-analyst", nameInput.value.trim()));
  window.addEventListener("hashchange", route);
  refreshStatus().catch(() => {});
  route();
})();
