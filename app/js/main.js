// PacketLens Analyzer: UI bootstrap, workspaces (toolbar), dialogs and the worker client.

import { fill, $, el, fmtBytes, fmtNum, plural } from "./ui/dom.js";
import { createPacketsView } from "./ui/packets.js";
import { createGraphView, GRAPH_PREF_KEY } from "./ui/graphview.js";
import { renderOverview, renderConversations, renderDeviceList, renderCaptureDetails } from "./ui/views.js";
import { createTimelineView, absTime } from "./ui/timeline.js";
import { createPlayer } from "./core/player.js";
import { latestOnly, STALE, particleFilter, timeFilter } from "./core/playback.js";

const SETTINGS_KEY = "packetlens.settings";
const DEFAULTS = { localSubnets: "", maxPackets: 3000000, maxLocal: 150, maxExternal: 50, theme: "dark" };

// ------------------------------------------------------------------------- settings
function loadSettings() {
  try { return { ...DEFAULTS, ...JSON.parse(localStorage.getItem(SETTINGS_KEY) || "{}") }; } catch { return { ...DEFAULTS }; }
}
let settings = loadSettings();
document.documentElement.dataset.theme = settings.theme;
function engineSettings() {
  return {
    localSubnets: settings.localSubnets.split(/[\s,]+/).filter(Boolean),
    maxPackets: Math.max(1000, Number(settings.maxPackets) || DEFAULTS.maxPackets),
    topExternal: graphLimits().maxExternal,
  };
}
function graphLimits() {
  const clamp = (v, d, lo, hi) => Math.max(lo, Math.min(hi, Number.isFinite(Number(v)) && v !== "" ? Number(v) : d));
  return { maxLocal: clamp(settings.maxLocal, DEFAULTS.maxLocal, 1, 2000), maxExternal: clamp(settings.maxExternal, DEFAULTS.maxExternal, 0, 2000) };
}

// --------------------------------------------------------------------------- worker
class Engine {
  constructor() { this.worker = null; this.seq = 0; this.pending = new Map(); }
  start() {
    this.stop();
    this.worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
    this.worker.onmessage = (e) => {
      const m = e.data, p = this.pending.get(m.id);
      if (!p) return;
      if (m.type === "progress") return p.onProgress?.(m);
      this.pending.delete(m.id);
      if (m.type === "error") p.reject(new Error(m.message)); else p.resolve(m);
    };
    this.worker.onerror = (e) => { for (const p of this.pending.values()) p.reject(new Error(e.message || "Worker error")); this.pending.clear(); };
  }
  stop() {
    if (this.worker) this.worker.terminate();
    for (const p of this.pending.values()) p.reject(new Error("cancelled"));
    this.pending.clear();
    this.worker = null;
  }
  request(type, body = {}, onProgress) {
    if (!this.worker) return Promise.reject(new Error("No capture loaded"));
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, onProgress });
      this.worker.postMessage({ id, type, ...body });
    });
  }
}
const engine = new Engine();
const request = (type, body) => engine.request(type, body);

// ------------------------------------------------------------------------- app state
const app = { summary: null, file: null, isSample: false, view: "welcome", ws: "topology", overviewDone: false, playExpr: "", quietSelect: null };
const views = { welcome: $("view-welcome"), progress: $("view-progress"), error: $("view-error"), workspace: $("view-workspace"), overview: $("view-overview") };
const wsEl = $("view-workspace");

const packets = createPacketsView($("ws-packets"), {
  request,
  onSelect: (no) => { if (app.ws === "split") graph.highlightPacket(no); syncTimeToPacket(no); },
  // The typed filter also filters playback and the timeline histogram.
  onFilterApplied: (expr) => { if (expr !== app.playExpr) { app.playExpr = expr; player.queryChanged(); timeline.refresh(); } },
  onChipRemoved: (key) => { if (key === "graph") graph.clear(); if (key === "time") timeline.setRange(null); },
});
const graph = createGraphView($("ws-graph"), {
  request,
  getLimits: graphLimits,
  getExpr: () => packets.filter,
  onPacket: (no) => goPacket(no),
  openDialog,
  // Selecting a node / edge adds a filter chip to the packet table when both are on screen
  // (Split). The typed filter is left alone.
  onSelect: (expr, label) => {
    if (app.ws !== "split") return;
    packets.setChip("graph", expr || null, label);
  },
  onShowPackets: (expr, label) => { setWorkspace("split"); packets.setChip("graph", expr, label); },
  onParticle: (p) => showParticle(p),
  onQueryChange: () => { player.queryChanged(); timeline.refresh(); },
});

// ----------------------------------------------------------------- Time Machine
const player = createPlayer({
  request: (type, body) => request(type, body).catch(() => null),
  getQuery: () => graph.playQuery(),
  onFrame: () => graph.frame(),
  onStatus: (s) => { timeline.onStatus(s); graph.setPlayhead(s.t); },
  isShown: (a, b) => graph.isShown(a, b),
  raf: (f) => requestAnimationFrame(f), caf: (id) => cancelAnimationFrame(id), now: () => performance.now(),
});
graph.setPlayer(player);
const timeline = createTimelineView($("ws-timeline"), {
  request, player,
  getFilter: () => ({ protos: graph.playQuery().protos, expr: packets.filter }),
  onRange: (r) => {
    graph.setTimeRange(r);
    if (!r) return packets.setChip("time", null);
    packets.setChip("time", timeFilter(r[0], r[1]), `Time ${absTime(app.summary.time.first + r[0]).slice(11, 23)} → ${absTime(app.summary.time.first + r[1]).slice(11, 23)}`);
  },
  onMode: (m) => graph.setTimeMode(m),
  onStep: (dir) => stepPacket(dir),
  onEvent: (dir) => jumpEvent(dir),
});

const stepQ = latestOnly((body) => request("step", body));
const eventQ = latestOnly((body) => request("event", body));
const timeQ = latestOnly((body) => request("packetTime", body));
let cursor = null;     // {pos, t}: the packet last stepped to, so duplicates step one by one

async function stepPacket(dir) {
  player.pause();
  const q = graph.playQuery();
  const t = player.clock.t;
  const pos = cursor && cursor.t === t ? cursor.pos : undefined;
  const res = await stepQ({ pos, t, dir, limits: q.limits, expanded: q.expanded, pinned: q.pinned, protos: q.protos, expr: q.expr }).catch(() => null);
  if (res === STALE || !res) return;
  if (!res.packet) { timeline.note(dir > 0 ? "No later packet matches the current filters." : "No earlier packet matches the current filters.", 4000); return; }
  player.seek(res.packet.t);
  cursor = { pos: res.packet.pos, t: player.clock.t };
  timeline.focusTime(res.packet.t);
  await showPacket(res.packet.no);
}
async function jumpEvent(dir) {
  player.pause();
  const pos = cursor && cursor.t === player.clock.t ? cursor.pos : undefined;
  const res = await eventQ({ t: player.clock.t, pos, dir, mask: timeline.eventMask }).catch(() => null);
  if (res === STALE || !res) return;
  if (!res.event) { timeline.note(dir > 0 ? "No later first observations." : "No earlier first observations.", 4000); return; }
  const ev = res.event;
  player.seek(ev.t);
  cursor = { pos: ev.pos, t: player.clock.t };
  timeline.focusTime(ev.t);
  timeline.note(`${absTime(app.summary.time.first + ev.t)} · packet ${fmtNum(ev.no)}: ${ev.text}`, 12000);
  await showPacket(ev.no);
}
/** Show one packet everywhere: a particle on the topology, highlighted ends, the table row. */
async function showPacket(no) {
  const pn = await request("packetNodes", { no }).catch(() => null);
  if (!pn) return;
  if (pn.src && pn.dst && pn.src !== pn.dst && graph.isShown(pn.src, pn.dst)) {
    player.flash({ s: pn.src, d: pn.dst, proto: pn.proto, len: pn.len, no, firstNo: no, lastNo: no, t: pn.t, tEnd: pn.t });
  }
  graph.highlightPacket(no);
  if (app.ws === "split" || app.ws === "packets") { app.quietSelect = no; await packets.locate(no, false); }
}
/** A packet selected in the table moves the (paused) playhead to its timestamp. */
async function syncTimeToPacket(no) {
  if (app.quietSelect === no) { app.quietSelect = null; return; }
  if (player.clock.playing || !app.summary?.timeline?.timed) return;
  const r = await timeQ({ no }).catch(() => null);
  if (r === STALE || !r || r.t === null || r.t === player.clock.t) return;
  player.seek(r.t);
  cursor = { pos: r.pos, t: player.clock.t };
  timeline.focusTime(r.t);
}
/** Clicking a particle: one packet opens it; an aggregate lists exactly the packets it stands for. */
function showParticle(p) {
  player.pause();
  if (p.count === 1) { setWorkspace(app.ws === "topology" ? "split" : app.ws); showPacket(p.no || p.firstNo); return; }
  setWorkspace("split");
  packets.setChip("graph", particleFilter(p), `${fmtNum(p.count)} ${p.proto} packets (aggregate)`);
}

function goFilter(expr) { closeDialog(); setWorkspace(app.ws === "split" ? "split" : "packets"); packets.setFilter(expr); }
function goPacket(no) { closeDialog(); setWorkspace(app.ws === "split" ? "split" : "packets"); packets.locate(no); }

// --------------------------------------------------------------------------- views
function show(key) {
  if (!app.summary && !["welcome", "progress", "error"].includes(key)) key = "welcome";
  for (const [k, v] of Object.entries(views)) v.hidden = k !== key;
  app.view = key;
  if (key === "overview" && !app.overviewDone) {
    renderOverview(views.overview, app.summary, { onFilter: goFilter, onPacket: goPacket, fileName: app.file.name, isSample: app.isSample });
    app.overviewDone = true;
  }
  renderToolbar();
  $("main").scrollTop = 0;
}

/** Topology / Split / Packets share one container (the views stay alive); Overview is separate. */
function setWorkspace(ws) {
  // Leaving the topology stops the animation (it would run unseen).
  if (ws === "overview" || ws === "packets") player.pause();
  if (ws === "overview") { app.ws = app.ws || "topology"; show("overview"); app.view = "overview"; renderToolbar(); return; }
  app.ws = ws;
  wsEl.dataset.ws = ws;
  show("workspace");
  requestAnimationFrame(() => { graph.show(); packets.refresh(); timeline.refresh(); });
}

function renderToolbar() {
  const loaded = !!app.summary;
  for (const b of document.querySelectorAll("#toolbar > button[data-ws]")) {
    b.hidden = !loaded;
    const current = app.view === "overview" ? b.dataset.ws === "overview" : app.view === "workspace" && b.dataset.ws === app.ws;
    if (current) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  }
  for (const b of document.querySelectorAll("#tools-menu [data-needs-capture]")) b.hidden = !loaded;
}
for (const b of document.querySelectorAll("#toolbar > button[data-ws]")) b.addEventListener("click", () => setWorkspace(b.dataset.ws));

// Drag the divider between topology and packets in Split.
$("ws-split").addEventListener("pointerdown", (e) => {
  e.preventDefault();
  const bar = $("ws-split"), r = wsEl.getBoundingClientRect();
  const vertical = getComputedStyle(wsEl).gridTemplateRows.split(" ").length > 1 && wsEl.dataset.ws === "split" && window.innerWidth <= 900;
  bar.classList.add("drag");
  const move = (ev) => {
    const f = vertical ? (ev.clientY - r.top) / r.height : (ev.clientX - r.left) / r.width;
    wsEl.style.setProperty("--split", `${Math.round(Math.max(0.2, Math.min(0.8, f)) * 100)}%`);
  };
  const up = () => { bar.classList.remove("drag"); window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); graph.show(); packets.refresh(); };
  window.addEventListener("pointermove", move);
  window.addEventListener("pointerup", up);
});

// ------------------------------------------------------------------------ tools menu
const toolsBtn = $("tools-btn"), toolsMenu = $("tools-menu");
function setMenu(open) { toolsMenu.hidden = !open; toolsBtn.setAttribute("aria-expanded", String(open)); if (open) toolsMenu.querySelector("button:not([hidden])")?.focus(); }
toolsBtn.addEventListener("click", (e) => { e.stopPropagation(); setMenu(toolsMenu.hidden); });
document.addEventListener("click", (e) => { if (!toolsMenu.hidden && !toolsMenu.contains(e.target)) setMenu(false); });
toolsMenu.addEventListener("keydown", (e) => {
  const items = [...toolsMenu.querySelectorAll("button:not([hidden])")], i = items.indexOf(document.activeElement);
  if (e.key === "ArrowDown") { e.preventDefault(); items[(i + 1) % items.length].focus(); }
  if (e.key === "ArrowUp") { e.preventDefault(); items[(i - 1 + items.length) % items.length].focus(); }
  if (e.key === "Escape") { setMenu(false); toolsBtn.focus(); }
});
for (const b of toolsMenu.querySelectorAll("button[data-tool]")) b.addEventListener("click", () => { setMenu(false); tool(b.dataset.tool); });

function tool(name) {
  const S = app.summary, body = el("div");
  if (name === "conversations") { renderConversations(body, S, { onFilter: goFilter }); openDialog("Conversations & flows", body); }
  if (name === "devices") {
    renderDeviceList(body, S, { onSelect: (d) => { closeDialog(); if (app.view !== "workspace" || app.ws === "packets") setWorkspace("topology"); graph.selectDevice(d.id); } });
    openDialog("Devices", body);
  }
  if (name === "capture") { renderCaptureDetails(body, S, { onPacket: goPacket, onFilter: goFilter, fileName: app.file.name }); openDialog("Capture file", body); }
  if (name === "settings") { renderSettings(body); openDialog("Settings", body, { narrow: true }); }
}

// --------------------------------------------------------------------------- dialog
const dlg = $("dlg");
function openDialog(title, body, { narrow = false } = {}) {
  if (!title) return closeDialog();
  $("dlg-title").textContent = title;
  fill($("dlg-body"), body);
  dlg.classList.toggle("narrow", narrow);
  if (!dlg.open) dlg.showModal();
}
function closeDialog() { if (dlg.open) dlg.close(); }
$("dlg-close").addEventListener("click", closeDialog);
dlg.addEventListener("click", (e) => { if (e.target === dlg) closeDialog(); });

// ------------------------------------------------------------------------- settings
function renderSettings(root) {
  const subnets = el("textarea", { spellcheck: "false", placeholder: "e.g. 192.168.1.0/24, fd00::/8" }, settings.localSubnets);
  const maxPackets = el("input", { type: "number", min: "1000", step: "100000", value: settings.maxPackets });
  const maxLocal = el("input", { type: "number", min: "1", max: "2000", value: graphLimits().maxLocal });
  const maxExternal = el("input", { type: "number", min: "0", max: "2000", value: graphLimits().maxExternal });
  const theme = el("select", null, ["dark", "light"].map((t) => el("option", { value: t, selected: settings.theme === t }, t)));
  const saved = el("span", { class: "muted" });
  fill(root, el("div", { class: "form" },
    el("label", null, el("span", null, "Local subnets (CIDR). Decides what counts as internal. Leave empty to use what DHCP announces, or private address ranges."), subnets),
    el("label", null, el("span", null, "Maximum packets to index. Measured: about 130 MB of memory per million packets (docs/BENCHMARKS.md); beyond the limit, analysis stops with a notice."), maxPackets),
    el("label", null, el("span", null, "Topology: local devices and addresses drawn individually (by traffic; the rest are grouped and counted)"), maxLocal),
    el("label", null, el("span", null, "Topology: external addresses drawn individually"), maxExternal),
    el("label", null, el("span", null, "Theme"), theme),
    el("div", null,
      el("button", { class: "btn primary", onclick: () => {
        const reanalyse = app.file && (subnets.value.trim() !== settings.localSubnets || Number(maxPackets.value) !== Number(settings.maxPackets));
        const regraph = Number(maxLocal.value) !== graphLimits().maxLocal || Number(maxExternal.value) !== graphLimits().maxExternal;
        settings = { ...settings, localSubnets: subnets.value.trim(), maxPackets: Number(maxPackets.value), maxLocal: Number(maxLocal.value), maxExternal: Number(maxExternal.value), theme: theme.value };
        localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
        document.documentElement.dataset.theme = settings.theme;
        graph.retheme();
        if (reanalyse) { closeDialog(); openFile(app.file, { sample: app.isSample }); return; }
        if (regraph && app.summary) graph.rebuild();
        saved.textContent = " Saved.";
      } }, "Save"), saved),
    el("section", { class: "card" }, el("h3", null, "Privacy and local data"),
      el("p", null, "Captures are analysed in this tab and are never uploaded or stored. PacketLens keeps only these settings and the 2D/3D choice, in this browser's local storage."),
      el("button", { class: "btn", onclick: () => {
        localStorage.removeItem(SETTINGS_KEY);
        localStorage.removeItem(GRAPH_PREF_KEY);
        settings = { ...DEFAULTS };
        document.documentElement.dataset.theme = settings.theme;
        closeCapture();
        closeDialog();
      } }, "Clear all local data and close the capture"))));
}

function closeCapture() {
  player.stop(); engine.stop(); graph.dispose();
  app.summary = null; app.file = null; app.overviewDone = false;
  $("capture-chip").hidden = true;
  show("welcome");
}

// ---------------------------------------------------------------------- open files
async function openFile(file, { sample = false } = {}) {
  // Replacing a capture: stop playback and drop every pending answer before the new worker starts.
  player.stop(); cursor = null;
  for (const q of [stepQ, eventQ, timeQ]) q.bump();
  engine.start();
  graph.dispose();
  app.summary = null; app.overviewDone = false; app.file = file; app.isSample = sample; app.playExpr = "";
  $("capture-chip").hidden = true;
  $("progress-title").textContent = `Analysing ${file.name}`;
  $("progress-bar").style.width = "0%";
  $("progress-text").textContent = `0 of ${fmtBytes(file.size)}`;
  show("progress");
  const t0 = performance.now();
  try {
    const { summary } = await engine.request("open", { file, settings: engineSettings() }, (p) => {
      $("progress-bar").style.width = `${p.total ? Math.round((p.bytes / p.total) * 100) : 0}%`;
      $("progress-text").textContent = `${fmtBytes(p.bytes)} of ${fmtBytes(p.total)} · ${fmtNum(p.packets)} packets`;
    });
    if (!summary.packets && summary.capture.error) return showError(summary.capture.error.message, summary.capture.error.offset);
    app.summary = summary;
    summary.timing.totalMs = Math.round(performance.now() - t0);
    renderChip(file, summary, sample);
    await packets.load();
    timeline.load(summary);
    setWorkspace("topology");
    await graph.load(summary);
    player.load(summary.timeline);
  } catch (err) {
    if (err.message === "cancelled") return show("welcome");
    showError(`Unexpected error while analysing: ${err.message}`);
  }
}

function renderChip(file, S, sample) {
  const chip = $("capture-chip");
  fill(chip, 
    el("strong", { title: file.name }, file.name),
    sample ? el("span", { class: "badge demo", title: "Synthetic capture made for PacketLens; not real traffic" }, "Synthetic sample") : null,
    el("span", null, `${plural(S.packets, "packet")} · ${fmtBytes(S.capture.fileSize)}`),
    el("span", { class: "mono faint", title: `SHA-256 ${S.capture.sha256}` }, `sha256 ${S.capture.sha256.slice(0, 12)}…`));
  chip.hidden = false;
}

function showError(message, offset) {
  $("error-text").textContent = message;
  $("error-offset").textContent = offset ? `At byte offset ${fmtNum(offset)}.` : "";
  engine.stop();
  app.summary = null;
  show("error");
}

$("cancel-btn").addEventListener("click", () => { engine.stop(); app.file = null; show("welcome"); });
$("error-back").addEventListener("click", () => show("welcome"));
const fileInput = $("file-input");
const pick = () => { fileInput.value = ""; fileInput.click(); };
$("open-btn").addEventListener("click", pick);
$("choose-btn").addEventListener("click", pick);
fileInput.addEventListener("change", () => { if (fileInput.files[0]) openFile(fileInput.files[0]); });
$("sample-btn").addEventListener("click", async () => {
  try {
    const res = await fetch("samples/demo.pcap");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const blob = await res.blob();
    openFile(new File([blob], "packetlens-synthetic-sample.pcap"), { sample: true });
  } catch (err) { showError(`Couldn't load the sample capture (${err.message}).`); }
});

// Drag and drop anywhere on the page
let dragDepth = 0;
const overlay = $("drop-overlay");
const hasFiles = (e) => [...(e.dataTransfer?.types || [])].includes("Files");
window.addEventListener("dragenter", (e) => { if (!hasFiles(e)) return; e.preventDefault(); dragDepth++; overlay.hidden = false; $("dropzone").classList.add("over"); });
window.addEventListener("dragover", (e) => { if (hasFiles(e)) e.preventDefault(); });
window.addEventListener("dragleave", () => { if (--dragDepth <= 0) { dragDepth = 0; overlay.hidden = true; $("dropzone").classList.remove("over"); } });
window.addEventListener("drop", (e) => {
  if (!hasFiles(e)) return;
  e.preventDefault(); dragDepth = 0; overlay.hidden = true; $("dropzone").classList.remove("over");
  const files = [...e.dataTransfer.files];
  if (files.length > 1) alert("PacketLens opens one capture at a time; opening the first one.");
  if (files[0]) openFile(files[0]);
});

window.addEventListener("keydown", (e) => {
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName) || dlg.open;
  if (e.key === " " && !typing && app.summary && app.view === "workspace" && app.ws !== "packets" && !document.activeElement?.closest?.("button, .vt")) {
    e.preventDefault(); player.toggle();
  }
  if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName) && app.summary) {
    e.preventDefault(); if (app.view !== "workspace" || app.ws === "topology") setWorkspace("packets"); packets.focusFilter();
  }
});

show("welcome");
