/* Minimal SVG charts for the SOC console (no dependencies). */
(function () {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";
  const tipEl = () => document.getElementById("tooltip");

  function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  function el(name, attrs, parent) {
    const node = document.createElementNS(NS, name);
    for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, v);
    if (parent) parent.appendChild(node);
    return node;
  }
  function fmt(n) { return Number(n).toLocaleString("en-US"); }

  function showTip(event, html) {
    const tip = tipEl();
    tip.innerHTML = html;
    tip.hidden = false;
    const pad = 14;
    let x = event.clientX + pad, y = event.clientY + pad;
    const rect = tip.getBoundingClientRect();
    if (x + rect.width > window.innerWidth - 8) x = event.clientX - rect.width - pad;
    if (y + rect.height > window.innerHeight - 8) y = event.clientY - rect.height - pad;
    tip.style.left = x + "px";
    tip.style.top = y + "px";
  }
  function hideTip() { tipEl().hidden = true; }
  function bindTip(node, htmlFn, group) {
    node.addEventListener("mousemove", (e) => {
      showTip(e, htmlFn());
      if (group) group.forEach((m) => m.classList.toggle("dim", !m.dataset.key || m.dataset.key !== node.dataset.key));
    });
    node.addEventListener("mouseleave", () => { hideTip(); if (group) group.forEach((m) => m.classList.remove("dim")); });
  }

  // Bar whose data end is rounded (4px) and whose baseline end is square.
  function barPath(x, y, w, h, r) {
    r = Math.min(r, w, h / 2);
    if (w <= 0) return "";
    return `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h - r}Q${x + w},${y + h} ${x + w - r},${y + h}H${x}Z`;
  }
  function colPath(x, y, w, h, r) {
    r = Math.min(r, h, w / 2);
    if (h <= 0) return "";
    return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
  }

  /** Horizontal bars, one series: items = [{label, value, color, tip}] */
  function hbars(container, items, options = {}) {
    container.innerHTML = "";
    if (!items.length) { container.innerHTML = `<div class="empty">${esc(options.empty || "No data yet")}</div>`; return; }
    const labelW = options.labelWidth || 110, rowH = 26, barH = 12, valueW = 56;
    const width = Math.max(260, Math.round(container.clientWidth || 520));
    const height = items.length * rowH + 4;
    const max = Math.max(...items.map((i) => i.value), 1);
    const svg = el("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": options.title || "bar chart" });
    container.classList.add("chart");
    container.appendChild(svg);
    const plotW = width - labelW - valueW;
    const marks = [];
    items.forEach((item, i) => {
      const y = i * rowH + (rowH - barH) / 2;
      const t = el("text", { x: labelW - 10, y: y + barH / 2 + 4, "text-anchor": "end" }, svg);
      t.textContent = item.label;
      el("line", { x1: labelW, x2: labelW, y1: i * rowH + 3, y2: i * rowH + rowH - 3, stroke: "var(--axis)" }, svg);
      const w = Math.max(2, (item.value / max) * plotW);
      const mark = el("path", { d: barPath(labelW, y, w, barH, 4), fill: item.color || "var(--accent)", class: "mark" }, svg);
      mark.dataset.key = item.label;
      marks.push(mark);
      const v = el("text", { x: labelW + w + 6, y: y + barH / 2 + 4, class: "value-label" }, svg);
      v.textContent = options.format ? options.format(item.value) : fmt(item.value);
      const hit = el("rect", { x: 0, y: i * rowH, width, height: rowH, class: "hit" }, svg);
      hit.dataset.key = item.label;
      bindTip(hit, () => item.tip || `<div class="tt-title">${esc(item.label)}</div>${options.format ? options.format(item.value) : fmt(item.value)}`, marks);
    });
  }

  /** Stacked columns: bins = [{key, label, parts: {series: n}}], series = [{key, color}] */
  function stackedColumns(container, bins, series, options = {}) {
    container.innerHTML = "";
    if (!bins.length) { container.innerHTML = `<div class="empty">${esc(options.empty || "No data yet")}</div>`; return; }
    container.classList.add("chart");
    const width = Math.max(420, Math.round(container.clientWidth || 760)), height = 230, left = 40, right = 8, top = 10, bottom = 34;
    const plotW = width - left - right, plotH = height - top - bottom;
    const totals = bins.map((b) => series.reduce((s, ser) => s + (b.parts[ser.key] || 0), 0));
    const niceMax = niceCeil(Math.max(...totals, 1));
    const svg = el("svg", { viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": options.title || "stacked column chart" });
    container.appendChild(svg);
    const grid = el("g", { class: "grid" }, svg);
    for (let i = 0; i <= 4; i++) {
      const v = (niceMax / 4) * i, y = top + plotH - (v / niceMax) * plotH;
      el("line", { x1: left, x2: width - right, y1: y, y2: y }, grid);
      const t = el("text", { x: left - 6, y: y + 4, "text-anchor": "end" }, svg);
      t.textContent = fmt(Math.round(v));
    }
    el("line", { x1: left, x2: width - right, y1: top + plotH, y2: top + plotH, stroke: "var(--axis)" }, svg);
    const step = plotW / bins.length;
    const colW = Math.max(3, Math.min(26, step * 0.68));
    let lastGroup = null;
    bins.forEach((bin, i) => {
      const x = left + i * step + (step - colW) / 2;
      let y = top + plotH;
      const visible = series.filter((s) => (bin.parts[s.key] || 0) > 0);
      visible.forEach((s, j) => {
        const h = ((bin.parts[s.key] || 0) / niceMax) * plotH;
        const gap = j > 0 ? 2 : 0;
        const segH = Math.max(1, h - gap);
        y -= h;
        if (j === visible.length - 1) el("path", { d: colPath(x, y, colW, segH, 4), fill: s.color, class: "mark" }, svg);
        else el("rect", { x, y: y + gap, width: colW, height: segH, fill: s.color, class: "mark" }, svg);
      });
      if (bin.group !== lastGroup) {
        const t = el("text", { x: left + i * step, y: height - 16 }, svg);
        t.textContent = bin.group;
        if (i > 0) el("line", { x1: left + i * step, x2: left + i * step, y1: top, y2: top + plotH, stroke: "var(--grid)", "stroke-dasharray": "2 3" }, svg);
        lastGroup = bin.group;
      }
      if (bin.tick) { const t = el("text", { x: x + colW / 2, y: height - 2, "text-anchor": "middle", "font-size": "10" }, svg); t.textContent = bin.tick; }
      const hit = el("rect", { x: left + i * step, y: top, width: step, height: plotH, class: "hit" }, svg);
      bindTip(hit, () => {
        const rows = series.filter((s) => bin.parts[s.key]).map((s) =>
          `<div class="tt-row"><span class="chip"><span class="swatch" style="background:${s.color}"></span>${esc(s.key)}</span><b>${fmt(bin.parts[s.key])}</b></div>`).join("");
        return `<div class="tt-title">${esc(bin.label)}</div>${rows || "No alerts"}<div class="tt-row muted"><span>Total</span><b>${fmt(totals[i])}</b></div>`;
      });
    });
  }

  function niceCeil(v) {
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
    return 10 * p;
  }

  /** One segmented bar (part-to-whole), labelled by an external legend. */
  function segmentBar(container, parts) {
    const total = parts.reduce((s, p) => s + p.value, 0);
    container.innerHTML = "";
    container.classList.add("chart");
    if (!total) { container.innerHTML = '<div class="empty">No incidents yet</div>'; return; }
    const width = Math.max(200, Math.round(container.clientWidth || 520)), h = 16;
    const svg = el("svg", { viewBox: `0 0 ${width} ${h}`, role: "img", "aria-label": "share by category" });
    container.appendChild(svg);
    let x = 0;
    const visible = parts.filter((p) => p.value > 0);
    visible.forEach((p, i) => {
      const w = (p.value / total) * width - (i < visible.length - 1 ? 2 : 0);
      const r = el("rect", { x, y: 0, width: Math.max(1, w), height: h, rx: 4, fill: p.color, class: "mark" }, svg);
      r.dataset.key = p.label;
      bindTip(r, () => `<div class="tt-title">${esc(p.label)}</div>${fmt(p.value)} (${Math.round((p.value / total) * 100)}%)`);
      x += w + 2;
    });
  }

  window.Charts = { hbars, stackedColumns, segmentBar, showTip, hideTip, bindTip, esc, fmt };
})();
