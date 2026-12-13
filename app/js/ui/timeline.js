// Timeline under the topology: transport controls, a zoomable traffic histogram with range
// selection, seek by time, and the playback status (time, elapsed / remaining, processed).
// It drives the player (core/player.js); it never touches packets itself.

import { el, fill, fmtNum, cssVar } from "./dom.js";
import { SPEEDS, latestOnly, STALE } from "../core/playback.js";

const MODES = [
  ["all", "Whole capture"],
  ["window", "Active in window"],
  ["progressive", "As first observed"],
];

export function createTimelineView(root, { request, player, getFilter, onRange, onMode, onStep, onEvent }) {
  const st = {
    info: null, firstAbs: 0, view: [0, 1], range: null, hist: null, hover: null, mode: "all",
    status: null, note: "", noteUntil: 0, collapsed: false,
  };

  // ------------------------------------------------------------------ DOM
  const btn = (label, title, onclick, extra = {}) => el("button", { class: "btn small tl-btn", title, "aria-label": title, onclick, ...extra }, label);
  const playBtn = btn("▶", "Play (Space)", () => player.toggle(), { class: "btn small tl-btn primary tl-play" });
  const speedSel = el("select", { "aria-label": "Playback speed", title: "Playback speed (capture seconds per second)" },
    SPEEDS.map((s) => el("option", { value: String(s), selected: s === 1 }, `${s}×`)));
  speedSel.addEventListener("change", () => player.setSpeed(Number(speedSel.value)));
  const skipBox = el("input", { type: "checkbox", checked: true });
  skipBox.addEventListener("change", () => player.setSkipIdle(skipBox.checked));
  const modeSel = el("select", { "aria-label": "Topology over time", title: "What the topology shows while you move through time" },
    MODES.map(([v, l]) => el("option", { value: v }, l)));
  modeSel.addEventListener("change", () => { st.mode = modeSel.value; onMode?.(st.mode); });
  // What "next / previous event" jumps to. New flows are frequent (often most packets), so the
  // default is the first observation of an endpoint.
  const eventSel = el("select", { "aria-label": "Events to jump to", title: "What ⇤ / ⇥ jump to: the first packet in this capture involving a new endpoint (device or address), optionally also the first packet of each new flow" },
    el("option", { value: "1" }, "Events: new endpoints"), el("option", { value: "3" }, "Events: endpoints + flows"));
  const seekIn = el("input", { type: "text", class: "tl-seek", spellcheck: "false", placeholder: "Go to… 12.5 · 1:02:03 · 2023-11-14 22:13:45", "aria-label": "Go to a time" });
  seekIn.addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    const t = parseTime(seekIn.value);
    if (t === null) { seekIn.classList.add("invalid"); return; }
    seekIn.classList.remove("invalid"); seekIn.value = "";
    player.seek(t);
  });
  const nowEl = el("div", { class: "tl-now" });
  const countsEl = el("div", { class: "tl-counts" });
  const canvas = el("canvas", { class: "tl-hist", tabindex: "0", "aria-label": "Traffic over time. Click to seek, drag to select a range, scroll to zoom, double-click to reset zoom. Arrow keys step 1% of the view." });
  const axis = el("div", { class: "tl-axis" });
  const noteEl = el("div", { class: "tl-note", role: "status" });
  const rangeEl = el("div", { class: "tl-range" });
  const collapseBtn = el("button", { class: "btn small", title: "Hide the histogram", "aria-expanded": "true" }, "▾");
  const body = el("div", { class: "tl-body" }, el("div", { class: "tl-histwrap" }, canvas), axis, el("div", { class: "tl-foot" }, noteEl, rangeEl));
  const controls = el("div", { class: "tl-controls" },
    btn("⏮", "Restart", () => player.restart()),
    btn("⇤", "Previous event (first observation of an endpoint or flow)", () => onEvent(-1)),
    btn("◀︎|", "Previous packet", () => onStep(-1)),
    playBtn,
    btn("|▶︎", "Next packet", () => onStep(1)),
    btn("⇥", "Next event (first observation of an endpoint or flow)", () => onEvent(1)),
    eventSel,
    speedSel,
    el("label", { class: "tl-check", title: "Jump over silent stretches longer than 1.5 s of playback, and say how long was skipped" }, skipBox, "Skip idle"),
    modeSel, seekIn, el("div", { class: "spacer" }), nowEl, countsEl, collapseBtn);
  const view = el("section", { class: "tl", "aria-label": "Timeline" }, controls, body);
  fill(root, view);
  collapseBtn.addEventListener("click", () => {
    st.collapsed = !st.collapsed;
    body.hidden = st.collapsed;
    collapseBtn.textContent = st.collapsed ? "▴" : "▾";
    collapseBtn.setAttribute("aria-expanded", String(!st.collapsed));
    if (!st.collapsed) draw();
  });

  // ------------------------------------------------------------------ data
  const histQ = latestOnly((body) => request("hist", body));
  let histT = 0;
  function loadHist() {
    clearTimeout(histT);
    histT = setTimeout(async () => {
      if (!st.info?.timed) return;
      const w = Math.max(50, canvas.clientWidth);
      const bins = Math.max(20, Math.min(1200, Math.floor(w / 3)));
      const f = getFilter();
      const res = await histQ({ t0: st.view[0], t1: st.view[1], bins, protos: f.protos, expr: f.expr });
      if (res === STALE || !res?.hist) return;
      st.hist = res.hist;
      draw();
    }, 60);
  }

  function load(summary) {
    const tl = summary.timeline;
    st.info = tl;
    st.firstAbs = summary.time.first ?? 0;
    st.range = null;
    st.hist = null;
    const pad = Math.max(1e-3, (tl.end - tl.start) * 0.01);
    st.view = [tl.start - pad, tl.end + pad];
    view.classList.toggle("disabled", !tl.timed);
    modeSel.value = st.mode = "all";
    rangeEl.textContent = "";
    if (!tl.timed) note("This capture has no timestamps, so there is nothing to play back.", 1e12);
    else if (tl.untimed) note(`${fmtNum(tl.untimed)} packets have no timestamp (PCAPNG Simple Packet Blocks): they're in the table but not on the timeline.`, 15000);
    else if (!tl.sortedOnInput) note(`${fmtNum(summary.time.outOfOrder)} packets were out of order in the file; playback follows their timestamps (packet numbers are kept).`, 15000);
    else note("", 0);
    loadHist();
  }
  function refresh() { loadHist(); }

  // ------------------------------------------------------------------ status
  let statusRaf = 0;
  function onStatus(s) {
    st.status = s;
    if (statusRaf) return;
    statusRaf = requestAnimationFrame(() => { statusRaf = 0; renderStatus(); drawPlayhead(); });
  }
  function renderStatus() {
    const s = st.status;
    if (!s || !st.info) return;
    playBtn.textContent = s.playing ? "❚❚" : "▶";
    playBtn.title = s.playing ? "Pause (Space)" : "Play (Space)";
    playBtn.setAttribute("aria-label", playBtn.title);
    fill(nowEl, el("strong", null, absTime(st.firstAbs + s.t)), el("span", { class: "muted" }, ` +${fmtSpan(s.t - st.info.start)}`));
    countsEl.title = "Packets with timestamps at or before the playhead. 'Animated' counts every packet the playhead passed since the last seek, by what happened to it.";
    const tl = s.tallies;
    fill(countsEl,
      el("span", null, `Elapsed ${fmtSpan(s.t - s.a)} · left ${fmtSpan(Math.max(0, s.b - s.t))}`),
      el("span", null, `Packets ${fmtNum(s.processed)} / ${fmtNum(st.info.timed)}`),
      tl.packets ? el("span", { class: "muted", title: `Packets the playhead passed since the last seek: ${fmtNum(tl.packets)}. ` +
        `Drawn as moving dots: ${fmtNum(tl.drawn)} (high-volume stretches arrive as labelled "×N" aggregates: ${fmtNum(tl.aggregated)} packets). ` +
        `Endpoint hidden by "Show" filters or not yet observed: ${fmtNum(tl.hidden)}. Too many in flight to animate (counted, not drawn): ${fmtNum(tl.overflow)}. ` +
        `No drawable endpoint: ${fmtNum(tl.unplaced)}. Within one node: ${fmtNum(tl.sameNode)}. Hidden by filters: ${fmtNum(tl.filteredOut)}. All are in the packet table.` },
        `drawn ${fmtNum(tl.drawn)}${tl.overflow ? ` · not animated ${fmtNum(tl.overflow)}` : ""}${tl.hidden ? ` · hidden ${fmtNum(tl.hidden)}` : ""}${tl.unplaced ? ` · no endpoint ${fmtNum(tl.unplaced)}` : ""}${tl.filteredOut ? ` · filtered ${fmtNum(tl.filteredOut)}` : ""}`) : null,
      s.waiting ? el("span", { class: "muted" }, "loading…") : null);
    if (s.lastSkip && s.lastSkip !== st.shownSkip) {
      st.shownSkip = s.lastSkip;
      note(`Skipped ${fmtSpan(s.lastSkip.seconds)} with no ${getFilter().protos.length || getFilter().expr ? "matching " : ""}packets (${absTime(st.firstAbs + s.lastSkip.from)} → ${absTime(st.firstAbs + s.lastSkip.to)}).`, 6000);
    }
    if (st.noteUntil && performance.now() > st.noteUntil) { st.noteUntil = 0; noteEl.textContent = ""; }
  }
  function note(text, ms) { noteEl.textContent = text; st.noteUntil = text ? performance.now() + ms : 0; }

  // ------------------------------------------------------------------ drawing
  const ctx = canvas.getContext("2d");
  let W = 0, H = 0, dpr = 1;
  const ro = new ResizeObserver(() => { sizeCanvas(); loadHist(); });
  ro.observe(canvas);
  function sizeCanvas() {
    dpr = window.devicePixelRatio || 1;
    W = canvas.clientWidth; H = canvas.clientHeight;
    canvas.width = Math.max(1, Math.round(W * dpr)); canvas.height = Math.max(1, Math.round(H * dpr));
    draw();
  }
  const xOf = (t) => ((t - st.view[0]) / (st.view[1] - st.view[0])) * W;
  const tOf = (x) => st.view[0] + (x / Math.max(1, W)) * (st.view[1] - st.view[0]);

  function draw() {
    if (!W || st.collapsed) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    const h = st.hist;
    const accent = cssVar("--accent"), faint = cssVar("--faint"), text = cssVar("--muted"), bar = cssVar("--p-tcp");
    // capture extent
    if (st.info?.timed) {
      ctx.fillStyle = cssVar("--panel-2");
      const x0 = xOf(st.info.start), x1 = xOf(st.info.end);
      ctx.fillRect(Math.max(0, x0), 0, Math.min(W, x1) - Math.max(0, x0), H);
    }
    if (h && h.t0 === st.view[0] && h.t1 === st.view[1]) {
      let max = 0;
      for (const v of h.pkts) if (v > max) max = v;
      const bw = W / h.bins;
      ctx.fillStyle = bar;
      for (let b = 0; b < h.bins; b++) {
        const v = h.pkts[b];
        if (!v) continue;
        const bh = Math.max(1.5, Math.sqrt(v / max) * (H - 6));
        ctx.fillRect(b * bw + (bw > 3 ? 0.5 : 0), H - bh, Math.max(1, bw - (bw > 3 ? 1 : 0)), bh);
      }
      ctx.fillStyle = text;
      ctx.font = "10px system-ui, sans-serif"; ctx.textAlign = "right"; ctx.textBaseline = "top";
      ctx.fillText(`max ${fmtNum(max)} / bar · 1 bar = ${fmtSpan(h.width)} · √ scale`, W - 4, 2);
    }
    // range selection
    if (st.range) {
      const a = xOf(st.range[0]), b = xOf(st.range[1]);
      ctx.fillStyle = withAlpha(accent, 0.16);
      ctx.fillRect(a, 0, b - a, H);
      ctx.strokeStyle = accent; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.moveTo(a + 0.5, 0); ctx.lineTo(a + 0.5, H); ctx.moveTo(b - 0.5, 0); ctx.lineTo(b - 0.5, H); ctx.stroke();
    }
    if (st.drag?.moved) {
      const a = xOf(Math.min(st.drag.t0, st.drag.t1)), b = xOf(Math.max(st.drag.t0, st.drag.t1));
      ctx.fillStyle = withAlpha(accent, 0.25); ctx.fillRect(a, 0, b - a, H);
    }
    // hover
    if (st.hover !== null) {
      ctx.strokeStyle = faint; ctx.setLineDash([2, 3]);
      ctx.beginPath(); ctx.moveTo(st.hover + 0.5, 0); ctx.lineTo(st.hover + 0.5, H); ctx.stroke(); ctx.setLineDash([]);
    }
    drawPlayhead(true);
    renderAxis();
  }
  let lastHead = null;
  function drawPlayhead(full = false) {
    if (!W || st.collapsed || !st.status) return;
    if (!full) { draw(); return; }
    const x = xOf(st.status.t);
    lastHead = x;
    ctx.strokeStyle = cssVar("--warn"); ctx.lineWidth = 2;
    ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke();
  }
  function renderAxis() {
    const [v0, v1] = st.view, span = v1 - v0;
    const step = niceStep(span / 6);
    const ticks = [];
    for (let t = Math.ceil(v0 / step) * step; t <= v1 && ticks.length < 12; t += step) ticks.push(t);
    fill(axis, ticks.map((t) => el("span", { style: { left: `${(xOf(t) / Math.max(1, W)) * 100}%` } }, `+${fmtSpan(t - (st.info?.start ?? 0), step)}`)));
  }

  // ------------------------------------------------------------------ interaction
  canvas.addEventListener("wheel", (e) => {
    e.preventDefault();
    if (!st.info?.timed) return;
    const [v0, v1] = st.view, span = v1 - v0;
    if (e.shiftKey || Math.abs(e.deltaX) > Math.abs(e.deltaY)) {
      const d = ((e.shiftKey ? e.deltaY : e.deltaX) / Math.max(1, W)) * span;
      setView(v0 + d, v1 + d);
      return;
    }
    const x = e.offsetX, tc = tOf(x);
    const k = Math.exp(e.deltaY * 0.0018);
    const ns = Math.max(1e-4, Math.min((st.info.end - st.info.start) * 1.2 + 1e-3, span * k));
    const f = x / Math.max(1, W);
    setView(tc - f * ns, tc - f * ns + ns);
  }, { passive: false });
  canvas.addEventListener("pointerdown", (e) => {
    if (!st.info?.timed) return;
    canvas.setPointerCapture(e.pointerId);
    st.drag = { x: e.offsetX, t0: tOf(e.offsetX), t1: tOf(e.offsetX), moved: false };
  });
  canvas.addEventListener("pointermove", (e) => {
    st.hover = e.offsetX;
    if (st.drag) {
      st.drag.t1 = tOf(e.offsetX);
      if (Math.abs(e.offsetX - st.drag.x) > 4) st.drag.moved = true;
    }
    hoverTip(e.offsetX);
    draw();
  });
  canvas.addEventListener("pointerleave", () => { st.hover = null; canvas.title = ""; draw(); });
  canvas.addEventListener("pointerup", () => {
    const d = st.drag; st.drag = null;
    if (!d) return;
    if (d.moved) {
      const a = Math.max(st.info.start, Math.min(d.t0, d.t1)), b = Math.min(st.info.end, Math.max(d.t0, d.t1));
      if (b > a) setRange(a, b);
    } else player.seek(d.t0);
    draw();
  });
  canvas.addEventListener("dblclick", () => resetZoom());
  canvas.addEventListener("keydown", (e) => {
    const span = st.view[1] - st.view[0];
    if (e.key === "ArrowRight") { e.preventDefault(); player.seek(st.status.t + span / 100); }
    if (e.key === "ArrowLeft") { e.preventDefault(); player.seek(st.status.t - span / 100); }
    if (e.key === "+" || e.key === "=") { const c = st.status.t, ns = span / 1.5; setView(c - ns / 2, c + ns / 2); }
    if (e.key === "-") { const c = st.status.t, ns = span * 1.5; setView(c - ns / 2, c + ns / 2); }
  });
  function hoverTip(x) {
    const h = st.hist;
    if (!h) return;
    const b = Math.floor((x / Math.max(1, W)) * h.bins);
    if (b < 0 || b >= h.bins) return;
    const t = h.t0 + b * h.width;
    canvas.title = `${absTime(st.firstAbs + t)} (+${fmtSpan(t - st.info.start)}) · ${fmtNum(h.pkts[b])} packets in ${fmtSpan(h.width)}`;
  }
  function setView(a, b) {
    const ext = [st.info.start - (st.info.end - st.info.start) * 0.1 - 1, st.info.end + (st.info.end - st.info.start) * 0.1 + 1];
    if (a < ext[0]) { b += ext[0] - a; a = ext[0]; }
    if (b > ext[1]) { a -= b - ext[1]; b = ext[1]; }
    st.view = [a, b];
    draw();
    loadHist();
  }
  function resetZoom() {
    const pad = Math.max(1e-3, (st.info.end - st.info.start) * 0.01);
    setView(st.info.start - pad, st.info.end + pad);
  }
  function setRange(a, b) {
    st.range = a === null ? null : [a, b];
    player.setRange(a, b);
    fill(rangeEl, st.range ? [
      el("span", null, `Range ${absTime(st.firstAbs + a)} → ${absTime(st.firstAbs + b)} (${fmtSpan(b - a)})`), " ",
      el("button", { class: "btn small", onclick: () => setView(a - (b - a) * 0.05, b + (b - a) * 0.05) }, "Zoom to range"), " ",
      el("button", { class: "btn small", onclick: () => setRange(null) }, "Clear range"),
    ] : []);
    onRange?.(st.range);
    draw();
  }

  // ------------------------------------------------------------------ time parsing
  /** "12.5" / "+12.5" (seconds), "1:02:03.5" (h:m:s), or "YYYY-MM-DD HH:MM:SS[.fff]" (UTC). */
  function parseTime(s) {
    s = String(s).trim();
    if (!s) return null;
    if (/^\+?-?\d+(\.\d+)?$/.test(s)) return st.info.start + Number(s.replace("+", ""));
    if (/^\d+(:\d{1,2}){1,2}(\.\d+)?$/.test(s)) {
      const parts = s.split(":").map(Number);
      const sec = parts.reduce((acc, v) => acc * 60 + v, 0);
      return st.info.start + sec;
    }
    const iso = s.replace(" ", "T").replace(/(UTC|Z)?$/, "Z");
    const ms = Date.parse(iso);
    if (Number.isFinite(ms)) return ms / 1000 - st.firstAbs;
    return null;
  }

  return {
    load, refresh, onStatus, setRange,
    get mode() { return st.mode; },
    get eventMask() { return Number(eventSel.value); },
    get range() { return st.range; },
    note,
    focusTime(t) { if (st.info && (t < st.view[0] || t > st.view[1])) { const span = st.view[1] - st.view[0]; setView(t - span / 2, t + span / 2); } },
    parseTime,
    dispose() { ro.disconnect(); clearTimeout(histT); histQ.bump(); },
  };
}

// ------------------------------------------------------------------ formatting
export function absTime(sec) {
  if (!Number.isFinite(sec)) return "–";
  const d = new Date(Math.floor(sec * 1000));
  if (Number.isNaN(d.getTime())) return `${sec.toFixed(3)} s`;
  const frac = sec - Math.floor(sec);
  return `${d.toISOString().slice(0, 19).replace("T", " ")}.${String(Math.floor(frac * 1000)).padStart(3, "0")} UTC`;
}
/** Human duration that works from microseconds to weeks. */
export function fmtSpan(s, step = null) {
  if (!Number.isFinite(s)) return "–";
  const neg = s < 0; s = Math.abs(s);
  let out;
  if (s < 1e-3) out = `${(s * 1e6).toFixed(0)} µs`;
  else if (s < 1) out = `${(s * 1000).toFixed(step !== null && step < 0.01 ? 1 : 0)} ms`;
  else if (s < 60) out = `${s.toFixed(step !== null && step < 1 ? 2 : s < 10 ? 2 : 1)} s`;
  else if (s < 3600) out = `${Math.floor(s / 60)} min ${Math.floor(s % 60)} s`;
  else if (s < 86400) out = `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  else out = `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`;
  return neg ? `-${out}` : out;
}
function niceStep(x) {
  const steps = [1e-6, 2e-6, 5e-6, 1e-5, 2e-5, 5e-5, 1e-4, 2e-4, 5e-4, 1e-3, 2e-3, 5e-3, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800];
  return steps.find((s) => s >= x) || 604800 * Math.ceil(x / 604800);
}
function withAlpha(color, a) {
  const m = /^#([0-9a-f]{6})$/i.exec(color.trim());
  if (!m) return color;
  const n = parseInt(m[1], 16);
  return `rgba(${n >> 16}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
}
