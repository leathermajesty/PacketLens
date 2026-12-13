// PacketLens Analyzer: UI bootstrap, workspaces (toolbar), dialogs and the worker client.

import { fill, $, el, fmtBytes, fmtNum, plural } from "./ui/dom.js";
import { createPacketsView } from "./ui/packets.js";
import { createGraphView, GRAPH_PREF_KEY } from "./ui/graphview.js";
import { renderOverview, renderConversations, renderDeviceList, renderCaptureDetails } from "./ui/views.js";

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
const app = { summary: null, file: null, isSample: false, view: "welcome", ws: "topology", overviewDone: false, graphFilter: null };
const views = { welcome: $("view-welcome"), progress: $("view-progress"), error: $("view-error"), workspace: $("view-workspace"), overview: $("view-overview") };
const wsEl = $("view-workspace");

const packets = createPacketsView($("ws-packets"), {
  request,
  onSelect: (no) => { if (app.ws === "split") graph.highlightPacket(no); },
});
const graph = createGraphView($("ws-graph"), {
  request,
  getLimits: graphLimits,
  onPacket: (no) => goPacket(no),
  openDialog,
  // Selecting a node / edge filters the packet table when both are on screen (Split).
  onSelect: (expr) => {
    if (app.ws !== "split") return;
    if (expr) { app.graphFilter = expr; packets.setFilter(expr); }
    else if (app.graphFilter && packets.filter === app.graphFilter) { app.graphFilter = null; packets.setFilter(""); }
  },
  onShowPackets: (expr) => { setWorkspace("split"); app.graphFilter = expr; packets.setFilter(expr); },
});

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
  if (ws === "overview") { app.ws = app.ws || "topology"; show("overview"); app.view = "overview"; renderToolbar(); return; }
  app.ws = ws;
  wsEl.dataset.ws = ws;
  show("workspace");
  requestAnimationFrame(() => { graph.show(); packets.refresh(); });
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
  engine.stop(); graph.dispose();
  app.summary = null; app.file = null; app.overviewDone = false;
  $("capture-chip").hidden = true;
  show("welcome");
}

// ---------------------------------------------------------------------- open files
async function openFile(file, { sample = false } = {}) {
  engine.start();
  graph.dispose();
  app.summary = null; app.overviewDone = false; app.file = file; app.isSample = sample; app.graphFilter = null;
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
    setWorkspace("topology");
    await graph.load(summary);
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
  if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName) && app.summary) {
    e.preventDefault(); if (app.view !== "workspace" || app.ws === "topology") setWorkspace("packets"); packets.focusFilter();
  }
});

show("welcome");
