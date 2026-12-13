// PacketLens Analyzer: UI bootstrap, navigation and the worker client.

import { fill, $, el, fmtBytes, fmtNum, plural } from "./ui/dom.js";
import { createPacketsView } from "./ui/packets.js";
import { createTopologyView } from "./ui/topology.js";
import { renderOverview, renderConversations, renderDevices } from "./ui/views.js";

const SETTINGS_KEY = "packetlens.settings";
const DEFAULTS = { localSubnets: "", maxPackets: 3000000, topExternal: 25, theme: "dark" };

const NAV = [
  { group: "Analyse" },
  { key: "overview", label: "Overview" },
  { key: "timemachine", label: "Time Machine", phase: 2 },
  { key: "topology", label: "Network Topology" },
  { key: "packets", label: "Packets" },
  { key: "conversations", label: "Conversations" },
  { group: "Investigate" },
  { key: "threats", label: "Threat Detection", phase: 3 },
  { key: "investigation", label: "Investigation", phase: 4 },
  { key: "compare", label: "Compare Captures", phase: 5 },
  { key: "devices", label: "Device Profiles" },
  { key: "journeys", label: "Protocol Journeys", phase: 8 },
  { group: "Assess" },
  { key: "privacy", label: "Privacy Analysis", phase: 7 },
  { key: "visibility", label: "Capture Visibility", phase: 6 },
  { key: "reports", label: "Reports", phase: 11 },
  { group: "Learn" },
  { key: "labs", label: "Investigation Labs", phase: 12 },
  { group: "" },
  { key: "settings", label: "Settings", always: true },
];
const PLANNED = {
  timemachine: ["Replay the capture on its own timestamps: play, pause, seek, change speed and step through events.", "Packets animate between devices, coloured by protocol and aggregated at high rates.", "Devices appear when they're first observed. That's when they were first seen, not proof they had just joined."],
  threats: ["Passive, offline detection: network and port scans, ARP anomalies, rogue DHCP, IP conflicts, failed connections, unusual DNS, beaconing, possible exfiltration, plaintext protocols.", "Every alert has its evidence packets, a confidence level, legitimate explanations, next steps and limitations."],
  investigation: ["Related alerts correlated into possible incidents, with a timeline, an evidence graph, notes, bookmarks, status and false-positive marking.", "Correlation in time is shown as correlation, not as proof of cause."],
  compare: ["Two or more captures side by side: devices, destinations, protocols, normalised rates, DNS, encryption metadata and findings.", "Caveats about observation point and completeness are part of the result."],
  journeys: ["Sequence diagrams for a conversation: ARP, DHCP, DNS, the TCP handshake and teardown, the TLS handshake, HTTP and ICMP, each step linked to its packet.", "Missing steps are shown as missing, never invented."],
  privacy: ["What an observer could learn: addresses, names, DNS, SNI, service discovery, timing and plaintext fields (flagged, never shown in reports).", "Sanitised export with pseudonymised identifiers."],
  visibility: ["A Capture Visibility Report: what's directly observable, inferred, partially observable, encrypted, unknown, or lacking evidence.", "The Overview's Capture quality card already lists truncation, malformed and unsupported packets, gaps and drops."],
  reports: ["Summary, security, incident, comparison, privacy and visibility reports as JSON, CSV, HTML and print/PDF, with the file hash, engine version, settings, evidence references and limitations."],
  labs: ["Guided investigations on bundled synthetic captures: The Unknown Device, The Silent Scanner, The Encrypted Network, The Missing Packets, …", "Questions, hints, evidence selection and answer checking."],
};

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
    topExternal: Math.max(1, Math.min(200, Number(settings.topExternal) || DEFAULTS.topExternal)),
  };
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
const app = { summary: null, file: null, isSample: false, view: "welcome", rendered: new Set() };
const views = {
  welcome: $("view-welcome"), progress: $("view-progress"), error: $("view-error"), overview: $("view-overview"),
  topology: $("view-topology"), packets: $("view-packets"), conversations: $("view-conversations"),
  devices: $("view-devices"), settings: $("view-settings"), planned: $("view-planned"),
};

const packets = createPacketsView(views.packets, { request });
const topology = createTopologyView(views.topology, {
  onFilter: (expr) => goFilter(expr), onDevice: (id) => show("devices", { focus: id }), onPacket: (no) => goPacket(no),
});

function goFilter(expr) { show("packets"); packets.setFilter(expr); }
function goPacket(no) { show("packets"); packets.locate(no); }

// ------------------------------------------------------------------------------ nav
function renderNav() {
  const nav = $("nav");
  fill(nav, ...NAV.map((item) => {
    if (item.group !== undefined) return el("h4", null, item.group);
    const enabled = item.always || (!item.phase && app.summary);
    return el("button", {
      disabled: !(enabled || item.phase) ? true : null,
      "aria-current": app.view === item.key || (item.phase && app.view === "planned" && app.planned === item.key) ? "page" : null,
      title: item.phase ? `Planned: Phase ${item.phase} of the roadmap` : enabled ? null : "Open a capture first",
      onclick: () => (item.phase ? showPlanned(item) : show(item.key)),
    }, el("span", null, item.label), item.phase ? el("span", { class: "phase" }, `Phase ${item.phase}`) : null);
  }));
}

function show(key, opts = {}) {
  if (!app.summary && !["welcome", "progress", "error", "settings", "planned"].includes(key)) key = "welcome";
  for (const [k, v] of Object.entries(views)) v.hidden = k !== key;
  app.view = key;
  const S = app.summary;
  if (key === "overview" && !app.rendered.has("overview")) {
    renderOverview(views.overview, S, { onFilter: goFilter, onPacket: goPacket, fileName: app.file.name, isSample: app.isSample });
    app.rendered.add("overview");
  }
  if (key === "conversations" && !app.rendered.has("conversations")) { renderConversations(views.conversations, S, { onFilter: goFilter }); app.rendered.add("conversations"); }
  if (key === "devices" && (!app.rendered.has("devices") || opts.focus !== undefined)) {
    renderDevices(views.devices, S, { onFilter: goFilter, onPacket: goPacket, onTopology: (id) => { show("topology"); topology.focusDevice(id); }, focus: opts.focus });
    app.rendered.add("devices");
  }
  if (key === "topology") topology.show();
  if (key === "settings") renderSettings();
  renderNav();
  $("main").scrollTop = 0;
}

function showPlanned(item) {
  app.planned = item.key;
  const v = views.planned;
  fill(v, el("div", { class: "planned" },
    el("h2", null, item.label),
    el("div", { class: "notice info" }, el("strong", null, `Planned for Phase ${item.phase}. `), "Not built yet: nothing on this page is a placeholder result."),
    el("ul", null, (PLANNED[item.key] || []).map((t) => el("li", null, t))),
    el("p", { class: "muted" }, "See ROADMAP.md in the repository for the full plan and status.")));
  show("planned");
}

// ------------------------------------------------------------------------- settings
function renderSettings() {
  const subnets = el("textarea", { spellcheck: "false", placeholder: "e.g. 192.168.1.0/24, fd00::/8" }, settings.localSubnets);
  const maxPackets = el("input", { type: "number", min: "1000", step: "100000", value: settings.maxPackets });
  const topExternal = el("input", { type: "number", min: "1", max: "200", value: settings.topExternal });
  const theme = el("select", null, ["dark", "light"].map((t) => el("option", { value: t, selected: settings.theme === t }, t)));
  const saved = el("span", { class: "muted" });
  fill(views.settings, el("h2", null, "Settings"), el("div", { class: "form" },
    el("label", null, el("span", null, "Local subnets (CIDR). Decides what counts as internal. Leave empty to use what DHCP announces, or private address ranges."), subnets),
    el("label", null, el("span", null, "Maximum packets to index. Measured: about 130 MB of memory per million packets (docs/BENCHMARKS.md); beyond the limit, analysis stops with a notice."), maxPackets),
    el("label", null, el("span", null, "External hosts drawn individually on the topology (the rest are grouped)"), topExternal),
    el("label", null, el("span", null, "Theme"), theme),
    el("div", null,
      el("button", { class: "btn primary", onclick: () => {
        settings = { ...settings, localSubnets: subnets.value.trim(), maxPackets: Number(maxPackets.value), topExternal: Number(topExternal.value), theme: theme.value };
        localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
        document.documentElement.dataset.theme = settings.theme;
        saved.textContent = app.file ? " Saved. Re-analysing…" : " Saved.";
        if (app.file) openFile(app.file, { sample: app.isSample });
      } }, app.file ? "Save and re-analyse" : "Save"), saved),
    el("section", { class: "card" }, el("h3", null, "Privacy and local data"),
      el("p", null, "Captures are analysed in this tab and are never uploaded or stored. The only thing PacketLens keeps is these settings, in this browser's local storage."),
      el("button", { class: "btn", onclick: () => {
        localStorage.removeItem(SETTINGS_KEY);
        settings = { ...DEFAULTS };
        document.documentElement.dataset.theme = settings.theme;
        engine.stop(); app.summary = null; app.file = null; app.rendered.clear();
        $("capture-chip").hidden = true;
        show("welcome");
      } }, "Clear all local data and close the capture"))));
}

// ---------------------------------------------------------------------- open files
async function openFile(file, { sample = false } = {}) {
  engine.start();
  app.summary = null; app.rendered.clear(); app.file = file; app.isSample = sample;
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
    topology.load(summary);
    await packets.load();
    show("overview");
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
  if (files.length > 1) alert("Comparing several captures is planned for Phase 5; opening the first one.");
  if (files[0]) openFile(files[0]);
});

window.addEventListener("keydown", (e) => {
  if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName) && app.summary) {
    e.preventDefault(); show("packets"); packets.focusFilter();
  }
});

renderNav();
show("welcome");
