// Topology view: the communication graph in 2D (canvas) or 3D (WebGL via the vendored
// 3d-force-graph), with search, filters, a node / edge details panel and synchronised selection.
//
// Data comes from the worker ("graph" query, bounded by explicit limits); positions come from
// the layout worker and are fixed, so nothing moves unless the user drags it. Rendering happens
// only when something changed (2D) or while the camera moves (3D); both stop when idle.
//
// Time Machine: packets are drawn as particles from source to destination node at the moment
// the playback clock passes their recorded timestamp (core/player.js decides what and when; this
// file only draws). Node positions and the camera never change because of playback.

import { el, fill, fmtBytes, fmtNum, fmtDuration, plural, protoVar, cssVar, dataTable } from "./dom.js";
import { deviceProfile } from "./views.js";
import { latestOnly, STALE } from "../core/playback.js";

const PREF_KEY = "packetlens.graph";

export function createGraphView(root, { request, onSelect, onShowPackets, onPacket, openDialog, getLimits, onParticle, onQueryChange, getExpr }) {
  const prefs = loadPrefs();
  const st = {
    summary: null, graph: null, base: null,       // base = unfiltered graph (structure); graph = what's drawn (maybe filtered)
    expanded: {}, pinned: [], protos: new Set(), scopes: { internal: true, external: true, group: true },
    pos: { 2: new Map(), 3: new Map() },          // node id -> [x, y, z]
    sel: null,                                    // {type: "node"|"edge", id} | {type: "packet", no, a, b}
    hover: null, mode: prefs.mode, gen: 0, layoutMs: null,
    time: { mode: "all", t: 0, range: null, sig: "" },   // Time Machine: what the topology shows over time
  };
  let player = null;           // set by setPlayer(); provides particles + progress()
  const graphQ = latestOnly((body) => request("graph", body));

  // ------------------------------------------------------------------ DOM
  const stage = el("div", { class: "gv-stage" });
  const overlay = el("canvas", { class: "gv-overlay", "aria-hidden": "true" });
  const tipEl = el("div", { class: "gv-tip gv-box", hidden: true });
  const note = el("div", { class: "gv-note gv-box", hidden: true, role: "status" });
  const searchIn = el("input", { type: "search", placeholder: "Find IP, MAC or name…", "aria-label": "Find a node by IP, MAC or name", spellcheck: "false", autocomplete: "off" });
  const results = el("div", { class: "gv-results gv-box", hidden: true, role: "listbox" });
  const modeSeg = el("div", { class: "seg gv-box", role: "group", "aria-label": "Graph mode" });
  const popBtn = el("button", { class: "btn small", "aria-expanded": "false" }, "Filters");
  const pop = el("div", { class: "gv-pop gv-box", hidden: true });
  const fitBtn = el("button", { class: "btn small", title: "Fit everything in view (F)" }, "Fit");
  const listBtn = el("button", { class: "btn small", title: "All nodes as a keyboard-accessible table" }, "List");
  const fsBtn = el("button", { class: "btn small", title: "Full screen" }, "⛶");
  const status = el("div", { class: "gv-status gv-box" });
  const panelBody = el("div", { class: "gv-panel-body" });
  const panelToggle = el("button", { class: "btn small", "aria-expanded": "true", title: "Collapse details" }, "–");
  const panel = el("aside", { class: "gv-panel gv-box", hidden: true, "aria-label": "Selection details" },
    el("div", { class: "gv-panel-head" }, el("strong", null, "Details"), panelToggle,
      el("button", { class: "btn small", title: "Clear selection (Esc)", onclick: () => select(null) }, "✕")),
    panelBody);
  const view = el("div", { class: "gv", tabindex: "-1" }, stage,
    el("div", { class: "gv-labels" }, overlay),
    el("div", { class: "gv-top" }, el("div", { class: "gv-search" }, searchIn, results), modeSeg, popBtn, fitBtn, listBtn, fsBtn),
    pop, note, status, panel, tipEl);
  fill(root, view);

  panelToggle.addEventListener("click", () => {
    const c = panel.classList.toggle("collapsed");
    panelToggle.textContent = c ? "+" : "–";
    panelToggle.setAttribute("aria-expanded", String(!c));
  });
  popBtn.addEventListener("click", () => { pop.hidden = !pop.hidden; popBtn.setAttribute("aria-expanded", String(!pop.hidden)); });
  fitBtn.addEventListener("click", () => renderer?.fit());
  listBtn.addEventListener("click", showList);
  fsBtn.addEventListener("click", () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else view.requestFullscreen?.().catch(() => {});
  });
  document.addEventListener("fullscreenchange", () => renderer?.resize());
  view.addEventListener("keydown", (e) => {
    if (e.target.tagName === "INPUT") return;
    if (e.key === "Escape") { select(null); pop.hidden = true; }
    if (e.key === "f" || e.key === "F") renderer?.fit();
  });

  // --------------------------------------------------------------- search
  let searchT = null, searchGen = 0;
  searchIn.addEventListener("input", () => { clearTimeout(searchT); searchT = setTimeout(runSearch, 180); });
  searchIn.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { searchIn.value = ""; results.hidden = true; }
    if (e.key === "Enter") results.querySelector("button")?.click();
    if (e.key === "ArrowDown") { e.preventDefault(); results.querySelector("button")?.focus(); }
  });
  results.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); document.activeElement.nextElementSibling?.focus(); }
    if (e.key === "ArrowUp") { e.preventDefault(); (document.activeElement.previousElementSibling || searchIn).focus(); }
    if (e.key === "Escape") { results.hidden = true; searchIn.focus(); }
  });
  async function runSearch() {
    const q = searchIn.value.trim();
    const g = ++searchGen;
    if (!q) { results.hidden = true; return; }
    const { results: list } = await request("search", { q });
    if (g !== searchGen) return;
    fill(results, list.length ? list.map((r) => el("button", { role: "option", onclick: () => pick(r) },
      el("span", null, r.label), el("small", null, `${r.what} · ${r.match}${r.node?.startsWith("g:") ? " · grouped" : ""}`)))
      : el("div", { class: "muted", style: { padding: "6px 8px" } }, "No device, address or name matches."));
    results.hidden = false;
  }
  async function pick(r) {
    results.hidden = true;
    if (r.what === "member") {
      // A group member: look its address up to learn its unit, then draw it individually.
      const { results: list } = await request("search", { q: r.q });
      r = list.find((x) => x.ip === r.q || x.match.toLowerCase() === r.q.toLowerCase()) || list[0];
      if (!r) return;
    }
    if (r.node?.startsWith("g:") && r.unit) {
      // Grouped: draw it individually (pinned) so it can be inspected; existing nodes stay put.
      st.pinned = [...new Set([...st.pinned, r.unit])];
      await rebuild();
      select({ type: "node", id: r.unit });
    } else if (r.node) select({ type: "node", id: r.node });
    renderer?.focus(st.sel?.id);
  }

  // --------------------------------------------------------------- mode
  const webgl = hasWebGL();
  function renderModeSeg() {
    fill(modeSeg, [2, 3].map((d) => el("button", {
      "aria-pressed": String(st.mode === d), disabled: d === 3 && !webgl ? true : null,
      title: d === 3 && !webgl ? "3D needs WebGL, which isn't available in this browser" : `${d}D view`,
      onclick: () => setMode(d),
    }, `${d}D`)));
  }
  async function setMode(d) {
    if (d === st.mode && renderer) return;
    st.mode = d; prefs.mode = d; savePrefs(prefs);
    renderModeSeg();
    await relayout();
    await mount();
  }

  // ------------------------------------------------------------ loading
  let renderer = null;
  let layoutWorker = null, layoutSeq = 0;
  const layoutPending = new Map();

  async function load(summary) {
    dispose();
    st.summary = summary;
    st.expanded = {}; st.pinned = []; st.protos = new Set(); st.sel = null;
    st.scopes = { internal: true, external: true, group: true };
    st.pos = { 2: new Map(), 3: new Map() };
    if (st.mode === 3 && !webgl) st.mode = 2;
    renderModeSeg();
    layoutWorker = new Worker(new URL("../layout-worker.js", import.meta.url), { type: "module" });
    layoutWorker.onmessage = (e) => { const p = layoutPending.get(e.data.id); if (p) { layoutPending.delete(e.data.id); p(e.data); } };
    panel.hidden = true;
    await rebuild();
  }

  /** Fetch the structural graph (unfiltered), lay out new nodes, then apply filters. */
  async function rebuild() {
    const gen = ++st.gen;
    note.hidden = false; note.textContent = "Building graph…";
    const res = await request("graph", { limits: getLimits(), expanded: st.expanded, pinned: st.pinned });
    if (gen !== st.gen) return;
    st.base = res.graph;
    st.mapKey = res.mapKey;
    st.ids = res.ids;
    note.textContent = "Laying out…";
    await relayout();
    if (gen !== st.gen) return;
    await applyFilters(false);
    renderPop();
    await mount();
    note.hidden = true;
    onQueryChange?.();
  }

  async function relayout() {
    const g = st.base; if (!g) return;
    const dims = st.mode;
    const known = st.pos[dims];
    if (g.nodes.every((n) => known.has(n.id))) return;
    const ids = g.nodes.map((n) => n.id);
    const idx = new Map(ids.map((id, i) => [id, i]));
    const radius = Float32Array.from(g.nodes, nodeRadius);
    const links = new Uint32Array(g.edges.length * 2), weight = new Float32Array(g.edges.length);
    g.edges.forEach((e, k) => { links[2 * k] = idx.get(e.a); links[2 * k + 1] = idx.get(e.b); weight[k] = Math.min(1.5, Math.log10(1 + e.pkts) / 3); });
    const groupMask = Float32Array.from(g.nodes, (n) => (n.kind === "group" ? 1 : 0));
    let init = null, pinned = null;
    if (known.size) {
      init = new Float32Array(ids.length * dims).fill(NaN);
      pinned = new Uint8Array(ids.length);
      ids.forEach((id, i) => { const p = known.get(id); if (p) { for (let k = 0; k < dims; k++) init[i * dims + k] = p[k]; pinned[i] = 1; } });
    }
    const id = ++layoutSeq;
    const out = await new Promise((resolve) => {
      layoutPending.set(id, resolve);
      layoutWorker.postMessage({ id, graph: { ids, radius, links, weight, groupMask }, dims, init, pinned });
    });
    if (out.error) throw new Error(out.error);
    st.layoutMs = out.ms;
    ids.forEach((nid, i) => { if (!known.has(nid)) known.set(nid, [out.pos[i * dims], out.pos[i * dims + 1], dims === 3 ? out.pos[i * dims + 2] : 0]); });
  }

  /** Protocol filter and time window → worker query with the same node ids (positions stay);
   *  scope filter and progressive time → hidden nodes / edges, decided here. */
  async function applyFilters(redraw = true) {
    const range = timeWindow();
    let g = st.base;
    if (st.protos.size || range) {
      const res = await graphQ({ limits: getLimits(), expanded: st.expanded, pinned: st.pinned, protos: st.protos.size ? [...st.protos] : undefined, range: range || undefined });
      if (res === STALE || !res.graph) return;
      if (res.mapKey !== st.mapKey) return;       // built for an older mapping: a newer rebuild is on its way
      g = res.graph;
    }
    st.graph = g;
    g.byId = new Map(g.nodes.map((n) => [n.id, n]));
    g.adj = new Map(g.nodes.map((n) => [n.id, []]));
    for (const e of g.edges) { g.adj.get(e.a).push(e); g.adj.get(e.b).push(e); }
    g.maxBytes = Math.max(1, ...g.nodes.map((n) => n.bytes));
    g.maxEdge = Math.max(1, ...g.edges.map((e) => e.pkts));
    g.range = range;
    computeVisible();
    if (st.sel?.type === "node" && !g.byId.has(st.sel.id)) st.sel = null;
    if (redraw) { renderer?.update(); renderPanel(); }
  }

  /** Which nodes / edges are drawn: scope checkboxes, protocol / window counts, progressive time. */
  function computeVisible() {
    const g = st.graph; if (!g) return false;
    const scopeOk = (n) => st.scopes[n.scope === "group" ? "group" : n.scope === "external" ? "external" : "internal"];
    const needTraffic = st.protos.size || g.range;
    const prog = st.time.mode === "progressive", t = st.time.t;
    const seen = (x) => x.first !== null && x.first <= t;
    g.visible = new Set(g.nodes.filter((n) => scopeOk(n) && (n.pkts > 0 || !needTraffic) && (!prog || seen(n))).map((n) => n.id));
    g.edgeVisible = new Set(g.edges.filter((e) => e.pkts && g.visible.has(e.a) && g.visible.has(e.b) && (!prog || seen(e))).map((e) => e.id));
    const sig = `${g.visible.size}/${g.edgeVisible.size}`;
    const changed = sig !== st.time.sig;
    st.time.sig = sig;
    renderStatus();
    return changed;
  }

  /** The time window the topology is restricted to ("Active in window" mode), or null. */
  function timeWindow() {
    if (st.time.mode !== "window") return null;
    if (st.time.range) return st.time.range;
    const tl = st.summary?.timeline; if (!tl) return null;
    const w = trailing();
    return [st.time.t - w, st.time.t];
  }
  function trailing() {
    const tl = st.summary.timeline;
    return Math.max(1, (tl.end - tl.start) / 50);
  }

  // Throttled time updates: progressive mode is decided here (cheap); window mode asks the worker.
  let winT = 0, winLast = 0, progLast = 0, progT = 0;
  function onTime() {
    if (!st.graph) return;
    if (st.time.mode === "progressive") {
      const now = performance.now();
      clearTimeout(progT);
      const run = () => { progLast = performance.now(); if (computeVisible()) { renderer?.update(); renderPanel(); } };
      if (now - progLast > 200) run(); else progT = setTimeout(run, 200);
    } else if (st.time.mode === "window" && !st.time.range) {
      const now = performance.now();
      clearTimeout(winT);
      const run = () => { winLast = performance.now(); applyFilters(); };
      if (now - winLast > 300) run(); else winT = setTimeout(run, 300);
    }
  }

  async function mount() {
    if (!st.graph) return;
    const want = st.mode === 3 ? "3d" : "2d";
    if (renderer?.kind !== want) {
      renderer?.dispose();
      renderer = null;
      if (want === "3d") {
        try { renderer = await create3D(); } catch (err) {
          console.warn("3D view unavailable:", err);
          st.mode = 2; renderModeSeg();
          note.hidden = false; note.textContent = "3D view couldn't start here; showing 2D.";
          setTimeout(() => { note.hidden = true; }, 4000);
          await relayout();
          renderer = create2D();
        }
      } else renderer = create2D();
      renderer.update();
      renderer.fit(true);
    } else renderer.update();
    renderPanel();
  }

  function dispose() {
    graphQ.bump(); st.gen++;
    renderer?.dispose(); renderer = null;
    layoutWorker?.terminate(); layoutWorker = null; layoutPending.clear();
    st.graph = st.base = null;
  }

  // ------------------------------------------------------------ selection
  function select(sel, { silent = false } = {}) {
    st.sel = sel;
    renderer?.update();
    renderPanel();
    if (!silent) onSelect?.(sel && sel.type !== "packet" ? filterFor(sel) : null, labelFor(sel));
  }
  function labelFor(sel) {
    const g = st.graph;
    if (!sel || !g) return "";
    if (sel.type === "node") return `Topology: ${g.byId.get(sel.id)?.label || sel.id}`;
    const e = g.edges.find((x) => x.id === sel.id);
    return e ? `Topology: ${g.byId.get(e.a)?.label} ↔ ${g.byId.get(e.b)?.label}` : "Topology selection";
  }
  function filterFor(sel) {
    if (!sel) return "";
    if (sel.type === "node") return `node==${sel.id}`;
    const e = st.graph.edges.find((x) => x.id === sel.id);
    return e ? `node==${e.a} and node==${e.b}` : "";
  }
  /** Highlight the two ends of a packet (from the packet table), without changing filters. */
  async function highlightPacket(no) {
    if (!st.graph) return;
    const { src, dst } = await request("packetNodes", { no });
    if (!src && !dst) return;
    st.sel = { type: "packet", no, a: src, b: dst };
    renderer?.update();
    renderPanel();
  }

  /** Is this node / edge emphasised by the current selection? null = nothing selected. */
  function focusSets() {
    const s = st.sel, g = st.graph;
    if (!s || !g) return null;
    const nodes = new Set(), edges = new Set();
    if (s.type === "node") {
      nodes.add(s.id);
      for (const e of g.adj.get(s.id) || []) { edges.add(e.id); nodes.add(e.a); nodes.add(e.b); }
    } else if (s.type === "edge") {
      const e = g.edges.find((x) => x.id === s.id);
      if (e) { edges.add(e.id); nodes.add(e.a); nodes.add(e.b); }
    } else if (s.type === "packet") {
      if (s.a) nodes.add(s.a);
      if (s.b) nodes.add(s.b);
      const e = s.a && s.b && g.edges.find((x) => (x.a === s.a && x.b === s.b) || (x.a === s.b && x.b === s.a));
      if (e) edges.add(e.id);
    }
    return { nodes, edges, primary: s.type === "node" ? s.id : null };
  }

  // ------------------------------------------------------------- colours
  let pal = null;
  function palette() {
    pal = {
      bg: cssVar("--bg"), text: cssVar("--text"), muted: cssVar("--muted"), faint: cssVar("--faint"),
      panel: cssVar("--panel"), border: cssVar("--border"), warn: cssVar("--warn"), accent: cssVar("--accent"),
      proto: (p) => cssVar(protoVar(p)) || cssVar("--p-other"),
    };
    pal.cache = new Map();
    return pal;
  }
  const protoCol = (p) => { if (!pal.cache.has(p)) pal.cache.set(p, pal.proto(p)); return pal.cache.get(p); };
  function bodyColor(n) {
    if (n.kind === "group") return pal.faint;
    if (n.scope === "external") return pal.muted;
    if (n.scope === "group") return pal.faint;
    return pal.text;
  }
  const edgeColor = (e) => protoCol(e.protos[0]?.[0] === "Other" ? "" : e.protos[0]?.[0]);

  function nodeRadius(n) {
    const r = 4 + 2.6 * Math.log10(1 + n.bytes / 200);
    return n.kind === "group" ? Math.max(9, r) : Math.max(3.5, Math.min(22, r));
  }

  /** Which labels to draw: selection first, then gateways, then by traffic until `budget`. */
  function labelOrder(budget) {
    const g = st.graph, f = focusSets();
    const out = [];
    if (f) for (const id of f.nodes) out.push(id);
    const rest = g.nodes.filter((n) => g.visible.has(n.id) && !(f && f.nodes.has(n.id)))
      .sort((a, b) => (b.gateway ? 1 : 0) - (a.gateway ? 1 : 0) || (b.kind === "group") - (a.kind === "group") || b.bytes - a.bytes);
    for (const n of rest) { if (out.length >= budget) break; out.push(n.id); }
    return out;
  }

  // ======================================================================= 2D renderer
  function create2D() {
    palette();
    stage.className = "gv-stage c2d";
    const canvas = el("canvas", { tabindex: "0", "aria-label": "Communication graph. Use the List button for a keyboard-accessible table of nodes." });
    stage.replaceChildren(canvas);
    overlay.hidden = true;
    const screen = canvas.getContext("2d");
    // The graph itself is drawn to an offscreen layer only when it changes; animation frames
    // copy that layer and draw the particles on top.
    const layer = document.createElement("canvas");
    const ctx = layer.getContext("2d");
    const cam = { x: 0, y: 0, k: 1 };
    let W = 0, H = 0, dpr = 1, raf = 0, dirty = true;
    const P = () => st.pos[2];

    function resize() {
      const r = stage.getBoundingClientRect();
      dpr = window.devicePixelRatio || 1;
      W = Math.max(1, r.width); H = Math.max(1, r.height);
      canvas.width = layer.width = Math.round(W * dpr); canvas.height = layer.height = Math.round(H * dpr);
      canvas.style.width = `${W}px`; canvas.style.height = `${H}px`;
      draw();
    }
    const ro = new ResizeObserver(resize);
    ro.observe(stage);

    const toScreen = (x, y) => [(x - cam.x) * cam.k + W / 2, (y - cam.y) * cam.k + H / 2];
    const toWorld = (sx, sy) => [(sx - W / 2) / cam.k + cam.x, (sy - H / 2) / cam.k + cam.y];
    function draw() { dirty = true; schedule(); }
    function schedule() { cancelAnimationFrame(raf); raf = requestAnimationFrame(compose); }
    function compose() {
      if (dirty) { dirty = false; paint(); }
      screen.setTransform(1, 0, 0, 1, 0, 0);
      screen.clearRect(0, 0, canvas.width, canvas.height);
      screen.drawImage(layer, 0, 0);
      screen.setTransform(dpr, 0, 0, dpr, 0, 0);
      const pos = P();
      drawParticles(screen, (id) => { const p = pos.get(id); return p ? toScreen(p[0], p[1]) : null; }, W, H);
    }

    function paint() {
      const g = st.graph; if (!g) return;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      const f = focusSets();
      const pos = P();
      // edges
      ctx.lineCap = "round";
      for (const e of g.edges) {
        if (!g.edgeVisible.has(e.id)) continue;
        const pa = pos.get(e.a), pb = pos.get(e.b);
        if (!pa || !pb) continue;
        const on = !f || f.edges.has(e.id);
        const [x1, y1] = toScreen(pa[0], pa[1]), [x2, y2] = toScreen(pb[0], pb[1]);
        ctx.globalAlpha = on ? (f ? 0.9 : 0.45) : 0.06;
        ctx.strokeStyle = edgeColor(e);
        ctx.lineWidth = (0.6 + 2.2 * Math.log10(1 + e.pkts) / Math.log10(1 + g.maxEdge)) * (f && on ? 1.4 : 1);
        ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
      }
      // nodes
      const zs = Math.max(0.55, Math.min(1.8, Math.sqrt(cam.k)));
      for (const n of g.nodes) {
        if (!g.visible.has(n.id)) continue;
        const p = pos.get(n.id); if (!p) continue;
        const [x, y] = toScreen(p[0], p[1]);
        const r = nodeRadius(n) * zs;
        if (x < -r - 10 || y < -r - 10 || x > W + r + 10 || y > H + r + 10) continue;
        const on = !f || f.nodes.has(n.id);
        ctx.globalAlpha = on ? 1 : 0.13;
        drawNode2D(ctx, n, x, y, r, f?.primary === n.id || st.hover === n.id);
      }
      // labels
      ctx.globalAlpha = 1;
      ctx.font = "11px system-ui, sans-serif";
      ctx.textAlign = "center"; ctx.textBaseline = "top";
      const occupied = [];
      const budget = Math.round(Math.min(400, 12 * cam.k * cam.k + 8));
      for (const id of labelOrder(budget)) {
        const n = g.byId.get(id), p = pos.get(id);
        if (!n || !p || !g.visible.has(id)) continue;
        const [x, y] = toScreen(p[0], p[1]);
        const r = nodeRadius(n) * zs;
        const text = shortLabel(n);
        const w = ctx.measureText(text).width, bx = x - w / 2 - 2, by = y + r + 3;
        if (bx > W || by > H || bx + w < 0 || by < -14) continue;
        if (occupied.some((o) => bx < o[2] && bx + w + 4 > o[0] && by < o[3] && by + 14 > o[1])) continue;
        occupied.push([bx, by, bx + w + 4, by + 14]);
        ctx.lineWidth = 3; ctx.strokeStyle = pal.bg; ctx.strokeText(text, x, by);
        ctx.fillStyle = f && !f.nodes.has(id) ? pal.faint : pal.text;
        ctx.fillText(text, x, by);
      }
    }

    function drawNode2D(c, n, x, y, r, strong) {
      // body
      c.beginPath(); c.arc(x, y, r, 0, Math.PI * 2);
      if (n.kind === "group") {
        c.fillStyle = pal.panel; c.fill();
        c.setLineDash([3, 3]); c.lineWidth = 1.5; c.strokeStyle = pal.muted; c.stroke(); c.setLineDash([]);
        c.fillStyle = pal.muted; c.font = "600 10px system-ui, sans-serif"; c.textAlign = "center"; c.textBaseline = "middle";
        c.fillText(n.members > 999 ? `${Math.round(n.members / 1000)}k` : String(n.members), x, y);
      } else if (n.kind === "host") {
        c.fillStyle = pal.panel; c.fill();
        c.lineWidth = 2; c.strokeStyle = bodyColor(n); c.stroke();
      } else {
        c.fillStyle = bodyColor(n); c.fill();
      }
      // protocol ring: arcs proportional to each protocol's share of the node's packets
      const total = n.protos.reduce((s, [, k]) => s + k, 0);
      if (total) {
        let a0 = -Math.PI / 2;
        const rr = r + 3.2;
        c.lineWidth = 2.6;
        for (const [p, k] of n.protos) {
          const a1 = a0 + (k / total) * Math.PI * 2;
          c.beginPath(); c.arc(x, y, rr, a0 + 0.04, Math.max(a0 + 0.05, a1 - 0.04));
          c.strokeStyle = protoCol(p === "Other" ? "" : p); c.stroke();
          a0 = a1;
        }
      }
      if (n.gateway) {
        c.beginPath(); c.arc(x, y, r + 7.5, 0, Math.PI * 2);
        c.lineWidth = 1.5; c.strokeStyle = pal.warn;
        if (n.gateway === "inferred") c.setLineDash([2, 3]);
        c.stroke(); c.setLineDash([]);
      }
      if (strong) {
        c.beginPath(); c.arc(x, y, r + (n.gateway ? 11 : 7), 0, Math.PI * 2);
        c.lineWidth = 2; c.strokeStyle = pal.accent; c.stroke();
      }
    }

    function hit(sx, sy) {
      const g = st.graph, pos = P(); if (!g) return null;
      const ph = hitParticle(sx, sy);
      if (ph) return ph;
      const zs = Math.max(0.55, Math.min(1.8, Math.sqrt(cam.k)));
      let best = null, bestD = Infinity;
      for (const n of g.nodes) {
        if (!g.visible.has(n.id)) continue;
        const p = pos.get(n.id); if (!p) continue;
        const [x, y] = toScreen(p[0], p[1]);
        const d = Math.hypot(x - sx, y - sy), r = nodeRadius(n) * zs + 5;
        if (d < r && d < bestD) { best = { type: "node", id: n.id }; bestD = d; }
      }
      if (best) return best;
      // edges: distance to segment
      for (const e of g.edges) {
        if (!g.edgeVisible.has(e.id)) continue;
        const pa = pos.get(e.a), pb = pos.get(e.b);
        const [x1, y1] = toScreen(pa[0], pa[1]), [x2, y2] = toScreen(pb[0], pb[1]);
        const dx = x2 - x1, dy = y2 - y1, L2 = dx * dx + dy * dy || 1;
        const t = Math.max(0, Math.min(1, ((sx - x1) * dx + (sy - y1) * dy) / L2));
        const d = Math.hypot(sx - (x1 + t * dx), sy - (y1 + t * dy));
        if (d < 4 && d < bestD) { best = { type: "edge", id: e.id }; bestD = d; }
      }
      return best;
    }

    // pan / zoom / drag / click
    let drag = null, lastClick = { t: 0, id: null };
    canvas.addEventListener("pointerdown", (e) => {
      canvas.setPointerCapture(e.pointerId);
      const r = canvas.getBoundingClientRect(), sx = e.clientX - r.left, sy = e.clientY - r.top;
      const h = hit(sx, sy);
      drag = { sx, sy, x: cam.x, y: cam.y, moved: false, node: h?.type === "node" ? h.id : null, hit: h };
      if (!drag.node) canvas.classList.add("panning");
    });
    canvas.addEventListener("pointermove", (e) => {
      const r = canvas.getBoundingClientRect(), sx = e.clientX - r.left, sy = e.clientY - r.top;
      if (drag) {
        if (Math.hypot(sx - drag.sx, sy - drag.sy) > 3) drag.moved = true;
        if (!drag.moved) return;
        if (drag.node) {
          const [wx, wy] = toWorld(sx, sy);
          const p = P().get(drag.node); p[0] = wx; p[1] = wy;
        } else { cam.x = drag.x - (sx - drag.sx) / cam.k; cam.y = drag.y - (sy - drag.sy) / cam.k; }
        tipEl.hidden = true;
        draw();
        return;
      }
      const h = hit(sx, sy);
      const id = h?.type === "node" ? h.id : null;
      canvas.classList.toggle("over", !!h);
      if (id !== st.hover) { st.hover = id; draw(); }
      showTip(h, sx, sy);
    });
    canvas.addEventListener("pointerup", (e) => {
      const d = drag; drag = null;
      canvas.classList.remove("panning");
      if (!d || d.moved) return;
      if (d.hit?.type === "particle") { onParticle?.(d.hit.p); return; }
      const now = performance.now(), id = d.hit?.id || null;
      if (id && lastClick.id === id && now - lastClick.t < 350) { focus(id); lastClick = { t: 0, id: null }; return; }
      lastClick = { t: now, id };
      select(d.hit || null);
    });
    canvas.addEventListener("pointerleave", () => { tipEl.hidden = true; if (st.hover) { st.hover = null; draw(); } });
    canvas.addEventListener("wheel", (e) => {
      e.preventDefault();
      const r = canvas.getBoundingClientRect(), sx = e.clientX - r.left, sy = e.clientY - r.top;
      const [wx, wy] = toWorld(sx, sy);
      cam.k = Math.max(0.05, Math.min(12, cam.k * Math.exp(-e.deltaY * 0.0015)));
      cam.x = wx - (sx - W / 2) / cam.k; cam.y = wy - (sy - H / 2) / cam.k;
      draw();
    }, { passive: false });
    canvas.addEventListener("keydown", (e) => {
      const step = 60 / cam.k;
      const keys = { ArrowLeft: [-step, 0], ArrowRight: [step, 0], ArrowUp: [0, -step], ArrowDown: [0, step] };
      if (keys[e.key]) { e.preventDefault(); cam.x += keys[e.key][0]; cam.y += keys[e.key][1]; draw(); }
      if (e.key === "+" || e.key === "=") { cam.k = Math.min(12, cam.k * 1.25); draw(); }
      if (e.key === "-") { cam.k = Math.max(0.05, cam.k / 1.25); draw(); }
    });

    function bounds(ids) {
      const pos = P();
      let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
      for (const id of ids) { const p = pos.get(id); if (!p) continue; x0 = Math.min(x0, p[0]); y0 = Math.min(y0, p[1]); x1 = Math.max(x1, p[0]); y1 = Math.max(y1, p[1]); }
      return Number.isFinite(x0) ? [x0, y0, x1, y1] : null;
    }
    function fitTo(ids, maxK = 3) {
      const b = bounds(ids); if (!b) return;
      const r = stage.getBoundingClientRect();
      W = r.width || W; H = r.height || H;
      const padR = panel.hidden || panel.classList.contains("collapsed") ? 0 : 340;
      const w = Math.max(40, b[2] - b[0]), h = Math.max(40, b[3] - b[1]);
      cam.k = Math.min(maxK, Math.min((W - padR - 80) / w, (H - 110) / h));
      cam.x = (b[0] + b[2]) / 2 + padR / 2 / cam.k; cam.y = (b[1] + b[3]) / 2 + 10 / cam.k;
      draw();
    }
    function focus(id) {
      if (!id) return;
      const g = st.graph;
      const ids = [id, ...(g.adj.get(id) || []).flatMap((e) => [e.a, e.b])];
      if (!st.sel || st.sel.id !== id) select({ type: "node", id });
      fitTo(ids, 4);
    }

    resize();
    return {
      kind: "2d",
      update() { palette(); draw(); },
      frame() { schedule(); },
      fit() { fitTo(st.graph ? [...st.graph.visible] : []); },
      focus,
      resize,
      dispose() { cancelAnimationFrame(raf); ro.disconnect(); stage.replaceChildren(); },
    };
  }

  // ======================================================================= 3D renderer
  async function create3D() {
    await loadScript("vendor/3d-force-graph.min.js");
    if (typeof window.ForceGraph3D !== "function") throw new Error("3d-force-graph didn't load");
    palette();
    stage.className = "gv-stage c3d";
    const box = el("div", { style: { position: "absolute", inset: "0" } });
    stage.replaceChildren(box);
    overlay.hidden = false;
    const octx = overlay.getContext("2d");
    const r0 = stage.getBoundingClientRect();
    const fg = window.ForceGraph3D({ controlType: "orbit" })(box)
      .width(r0.width).height(r0.height)
      .backgroundColor(pal.bg)
      .showNavInfo(false)
      .nodeLabel(() => "").linkLabel(() => "")          // the library's labels use innerHTML; ours use canvas text
      .nodeId("id").linkSource("source").linkTarget("target")
      .nodeRelSize(1)
      .nodeVal((n) => Math.pow(nodeRadius(n.d) * R3D, 3))
      .nodeResolution(12)
      .cooldownTicks(0).warmupTicks(0)                  // positions are fixed; never run its simulation
      .enableNodeDrag(false)
      .enablePointerInteraction(false)                  // picking is ours: works while the render loop is paused
      .linkDirectionalParticles(0);
    const objs = { nodes: [], links: [] };
    let raf = 0, idleT = 0, running = true;

    function data() {
      const g = st.graph, pos = st.pos[3];
      objs.nodes = g.nodes.filter((n) => g.visible.has(n.id)).map((n) => {
        const p = pos.get(n.id) || [0, 0, 0];
        return { id: n.id, d: n, x: p[0], y: p[1], z: p[2], fx: p[0], fy: p[1], fz: p[2] };
      });
      const vis = new Set(objs.nodes.map((n) => n.id));
      objs.links = g.edges.filter((e) => g.edgeVisible.has(e.id) && vis.has(e.a) && vis.has(e.b)).map((e) => ({ id: e.id, source: e.a, target: e.b, e }));
      fg.graphData({ nodes: objs.nodes, links: objs.links });
    }
    function styles() {
      const f = focusSets();
      fg.nodeColor((o) => (f && !f.nodes.has(o.id) ? pal.border : o.d.gateway ? pal.warn : o.d.kind === "host" ? (o.d.scope === "internal" ? pal.muted : pal.faint) : bodyColor(o.d)))
        .nodeOpacity(0.95)
        .linkColor((o) => (f && !f.edges.has(o.id) ? pal.border : edgeColor(o.e)))
        .linkOpacity(f ? 0.55 : 0.35)
        .linkWidth((o) => (f && f.edges.has(o.id) ? 1.2 : 0));
      wake();
    }

    // Picking from our own projected positions (the library only picks inside its render loop,
    // which is paused when idle; that made the first click after a pause miss).
    let lastClick = { t: 0, id: null }, down = null;
    function clickThing(h) {
      if (h.type === "particle") { onParticle?.(h.p); return; }
      const now = performance.now();
      if (lastClick.id === h.id && now - lastClick.t < 350) { focus(h.id); lastClick = { t: 0, id: null }; return; }
      lastClick = { t: now, id: h.id };
      select(h);
    }
    const local = (e) => { const r = box.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
    box.addEventListener("pointerdown", (e) => { down = { p: local(e), moved: false }; }, { capture: true });
    box.addEventListener("pointermove", (e) => {
      const [x, y] = local(e);
      if (down) { if (Math.hypot(x - down.p[0], y - down.p[1]) > 4) down.moved = true; tipEl.hidden = true; return; }
      const h = pick3(x, y);
      const id = h?.type === "node" ? h.id : null;
      box.style.cursor = h ? "pointer" : "";
      if (id !== st.hover) { st.hover = id; paintOverlay(); }
      showTip(h, x, y);
    }, { capture: true });
    box.addEventListener("pointerup", (e) => {
      const d = down; down = null;
      if (!d || d.moved || e.button !== 0) return;
      const [x, y] = local(e);
      const h = pick3(x, y);
      if (h) clickThing(h); else select(null);
    }, { capture: true });
    box.addEventListener("pointerleave", () => { tipEl.hidden = true; if (st.hover) { st.hover = null; paintOverlay(); } });
    let proj = new Map();
    function project() {
      const r = stage.getBoundingClientRect();
      const cam = fg.camera(), cp = cam.position;
      const focal = r.height / 2 / Math.tan((cam.fov * Math.PI) / 360);
      const m = cam.matrixWorld.elements, dir = [-m[8], -m[9], -m[10]];   // viewing direction
      proj = new Map();
      for (const o of objs.nodes) {
        const s = fg.graph2ScreenCoords(o.x, o.y, o.z);
        const dist = Math.hypot(o.x - cp.x, o.y - cp.y, o.z - cp.z);
        if (!Number.isFinite(s.x) || dist < 1) continue;
        if ((o.x - cp.x) * dir[0] + (o.y - cp.y) * dir[1] + (o.z - cp.z) * dir[2] <= 0) continue;   // behind the camera
        proj.set(o.id, { x: s.x, y: s.y, rr: (nodeRadius(o.d) * R3D * focal) / dist, dist });
      }
      return proj;
    }
    function pick3(x, y) {
      const ph = hitParticle(x, y);
      if (ph) return ph;
      if (running) project();
      let best = null, bestD = Infinity;
      for (const [id, p] of proj) {
        const d = Math.hypot(p.x - x, p.y - y);
        if (d < Math.max(6, p.rr + 4) && p.dist < bestD) { best = { type: "node", id }; bestD = p.dist; }
      }
      if (best) return best;
      let bd = 5;
      for (const o of objs.links) {
        const a = proj.get(o.source.id ?? o.source), b = proj.get(o.target.id ?? o.target);
        if (!a || !b) continue;
        const dx = b.x - a.x, dy = b.y - a.y, L2 = dx * dx + dy * dy || 1;
        const t = Math.max(0, Math.min(1, ((x - a.x) * dx + (y - a.y) * dy) / L2));
        const d = Math.hypot(x - (a.x + t * dx), y - (a.y + t * dy));
        if (d < bd) { bd = d; best = { type: "edge", id: o.id }; }
      }
      return best;
    }

    // Rings and labels: drawn on a 2D overlay from projected positions, only while something changes.
    function paintOverlay(reuse = false) {
      const g = st.graph; if (!g) return;
      const r = stage.getBoundingClientRect(), dpr = window.devicePixelRatio || 1;
      if (overlay.width !== Math.round(r.width * dpr) || overlay.height !== Math.round(r.height * dpr)) {
        overlay.width = Math.round(r.width * dpr); overlay.height = Math.round(r.height * dpr);
        overlay.style.width = `${r.width}px`; overlay.style.height = `${r.height}px`;
      }
      octx.setTransform(dpr, 0, 0, dpr, 0, 0);
      octx.clearRect(0, 0, r.width, r.height);
      const f = focusSets();
      if (!reuse || !proj.size) project();
      // protocol rings for nodes that are large enough on screen
      for (const o of objs.nodes) {
        const p = proj.get(o.id); if (!p || p.rr < 2.5) continue;
        const on = !f || f.nodes.has(o.id);
        octx.globalAlpha = on ? 0.95 : 0.12;
        const total = o.d.protos.reduce((s, [, k]) => s + k, 0);
        let a0 = -Math.PI / 2;
        octx.lineWidth = Math.max(1.5, Math.min(3, p.rr / 4));
        for (const [pr, k] of o.d.protos) {
          const a1 = a0 + (k / total) * Math.PI * 2;
          octx.beginPath(); octx.arc(p.x, p.y, p.rr + 3, a0 + 0.04, Math.max(a0 + 0.05, a1 - 0.04));
          octx.strokeStyle = protoCol(pr === "Other" ? "" : pr); octx.stroke();
          a0 = a1;
        }
        if (o.d.kind === "group" || f?.primary === o.id || st.hover === o.id) {
          octx.beginPath(); octx.arc(p.x, p.y, p.rr + (f?.primary === o.id || st.hover === o.id ? 7 : 0.5), 0, Math.PI * 2);
          octx.lineWidth = 1.5; octx.strokeStyle = o.d.kind === "group" && f?.primary !== o.id ? pal.muted : pal.accent;
          if (o.d.kind === "group" && f?.primary !== o.id) octx.setLineDash([3, 3]);
          octx.stroke(); octx.setLineDash([]);
        }
      }
      // labels, nearest first within the budget
      octx.globalAlpha = 1;
      octx.font = "11px system-ui, sans-serif"; octx.textAlign = "center"; octx.textBaseline = "top";
      const occupied = [];
      for (const id of labelOrder(30)) {
        const p = proj.get(id), n = g.byId.get(id);
        if (!p || !n) continue;
        const text = shortLabel(n), w = octx.measureText(text).width;
        const bx = p.x - w / 2 - 2, by = p.y + p.rr + 5;
        if (occupied.some((q) => bx < q[2] && bx + w + 4 > q[0] && by < q[3] && by + 14 > q[1])) continue;
        occupied.push([bx, by, bx + w + 4, by + 14]);
        octx.lineWidth = 3; octx.strokeStyle = pal.bg; octx.strokeText(text, p.x, by);
        octx.fillStyle = f && !f.nodes.has(id) ? pal.faint : pal.text; octx.fillText(text, p.x, by);
      }
      drawParticles(octx, (id) => { const p = proj.get(id); return p ? [p.x, p.y] : null; }, r.width, r.height);
    }

    // Render loop control: run while the user interacts or the camera animates, then pause.
    let frames = 0;
    function wake(ms = 1500) {
      // Set the flag first: resuming ticks the controls, which emit "change" and call wake() again.
      if (!running) { running = true; fg.resumeAnimation(); }
      frames = 0;
      clearTimeout(idleT);
      const idle = () => {
        // Only pause after the library has really drawn a few frames (in a background tab
        // animation frames don't run, and pausing then would leave a stale picture).
        if (frames < 3) { idleT = setTimeout(idle, 300); return; }
        fg.pauseAnimation(); running = false;
        try { fg.renderer().render(fg.scene(), fg.camera()); } catch { /* context lost */ }   // final frame
        paintOverlay();
      };
      idleT = setTimeout(idle, ms);
      cancelAnimationFrame(raf);
      const loop = () => { frames++; paintOverlay(); if (running) raf = requestAnimationFrame(loop); };
      raf = requestAnimationFrame(loop);
    }
    for (const ev of ["pointerdown", "wheel", "keydown", "pointermove"]) box.addEventListener(ev, () => wake(ev === "pointermove" ? 600 : 1500), { passive: true, capture: true });
    fg.controls().addEventListener?.("change", () => wake());

    const ro = new ResizeObserver(() => { const r = stage.getBoundingClientRect(); fg.width(r.width).height(r.height); wake(); });
    ro.observe(stage);
    // If the GPU context goes away (driver reset, too many contexts), fall back to 2D; playback
    // doesn't depend on the renderer, so it carries on.
    const gl = fg.renderer().domElement;
    const onLost = (e) => { e.preventDefault(); contextLost(); };
    gl.addEventListener("webglcontextlost", onLost);

    /** Frame these nodes: bounding sphere from our own positions, distance from the field of view. */
    function fitTo(ids, ms = 600) {
      const pos = st.pos[3], pts = ids.map((id) => pos.get(id)).filter(Boolean);
      if (!pts.length) return;
      const c = [0, 1, 2].map((k) => (Math.min(...pts.map((p) => p[k])) + Math.max(...pts.map((p) => p[k]))) / 2);
      const rad = Math.max(30, ...pts.map((p) => Math.hypot(p[0] - c[0], p[1] - c[1], p[2] - c[2]))) + 20;
      const cam = fg.camera(), r = stage.getBoundingClientRect();
      const vHalf = (cam.fov * Math.PI) / 360, hHalf = Math.atan(Math.tan(vHalf) * (r.width / Math.max(1, r.height)));
      const dist = rad / Math.sin(Math.min(vHalf, hHalf)) * 1.05;
      // Keep the current viewing direction; start from the front if the camera sits on the centre.
      const cp = cam.position;
      let d = [cp.x - c[0], cp.y - c[1], cp.z - c[2]];
      const len = Math.hypot(...d);
      d = len > 1 ? d.map((v) => v / len) : [0, 0, 1];
      fg.cameraPosition({ x: c[0] + d[0] * dist, y: c[1] + d[1] * dist, z: c[2] + d[2] * dist }, { x: c[0], y: c[1], z: c[2] }, ms);
      wake(ms + 900);
    }
    function focus(id) {
      if (!id) return;
      if (!st.sel || st.sel.id !== id) select({ type: "node", id });
      const g = st.graph;
      if (st.sel?.type === "node") fitTo([id, ...(g.adj.get(id) || []).flatMap((e) => [e.a, e.b])]);
      else { const e = g.edges.find((x) => x.id === id); if (e) fitTo([e.a, e.b]); }
    }

    data(); styles();
    // The library applies settings in a deferred digest (and sets its own initial camera there);
    // let that happen before the caller fits the camera.
    await new Promise((r) => setTimeout(r, 60));
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    return {
      kind: "3d",
      update() { palette(); fg.backgroundColor(pal.bg); data(); styles(); },
      fit(instant) { fitTo(objs.nodes.map((o) => o.id), instant ? 0 : 600); },
      focus,
      // A playback frame: if the camera is still, reuse the last projection (no WebGL render).
      frame() { if (!running) { cancelAnimationFrame(raf); raf = requestAnimationFrame(() => paintOverlay(true)); } },
      resize() { const r = stage.getBoundingClientRect(); fg.width(r.width).height(r.height); wake(); },
      loseContext() { fg.renderer().getContext().getExtension("WEBGL_lose_context")?.loseContext(); },
      dispose() {
        gl.removeEventListener("webglcontextlost", onLost);
        clearTimeout(idleT); cancelAnimationFrame(raf); ro.disconnect();
        fg.pauseAnimation();
        try { fg._destructor?.(); } catch { /* best effort */ }
        try { fg.renderer().dispose(); fg.renderer().forceContextLoss?.(); } catch { /* best effort */ }
        stage.replaceChildren();
        octx.clearRect(0, 0, overlay.width, overlay.height);
        overlay.hidden = true;
      },
    };
  }

  // ---------------------------------------------------------------- particles
  // Each particle is a recorded packet (or a labelled aggregate of several) travelling from its
  // source node to its destination node. Hit-boxes from the last drawn frame serve clicks.
  let particleHits = [];
  function drawParticles(c, scr, W, H) {
    particleHits = [];
    const list = player?.particles;
    if (!list?.length || !st.graph) return;
    const g = st.graph, f = focusSets();
    const aggs = [];
    for (const p of list) {
      if (!g.visible.has(p.s) || !g.visible.has(p.d)) continue;
      const a = scr(p.s), b = scr(p.d);
      if (!a || !b) continue;
      const u = player.progress(p);
      const x = a[0] + (b[0] - a[0]) * u, y = a[1] + (b[1] - a[1]) * u;
      if (x < -20 || y < -20 || x > W + 20 || y > H + 20) continue;
      const agg = p.count > 1;
      const r = agg ? 3.2 + Math.min(5, Math.log2(p.count)) : 2.7;
      c.globalAlpha = f && !(f.nodes.has(p.s) && f.nodes.has(p.d)) ? 0.18 : 0.95;
      c.beginPath(); c.arc(x, y, r, 0, Math.PI * 2);
      c.fillStyle = protoCol(p.proto === "Other" ? "" : p.proto); c.fill();
      if (agg) { c.lineWidth = 1.2; c.strokeStyle = pal.text; c.stroke(); aggs.push({ x, y, r, p }); }
      particleHits.push({ x, y, r, p });
    }
    // Aggregates say so: "×N" next to the largest ones (a few, to stay readable).
    c.globalAlpha = 1;
    c.font = "600 10px system-ui, sans-serif"; c.textAlign = "left"; c.textBaseline = "middle";
    aggs.sort((m, n) => n.p.count - m.p.count);
    for (const a of aggs.slice(0, 16)) {
      const t = `×${fmtNum(a.p.count)}`;
      c.lineWidth = 3; c.strokeStyle = pal.bg; c.strokeText(t, a.x + a.r + 3, a.y);
      c.fillStyle = pal.text; c.fillText(t, a.x + a.r + 3, a.y);
    }
  }
  function hitParticle(x, y) {
    let best = null, bd = Infinity;
    for (const h of particleHits) {
      const d = Math.hypot(h.x - x, h.y - y);
      if (d < h.r + 4 && d < bd) { bd = d; best = h; }
    }
    return best ? { type: "particle", p: best.p } : null;
  }
  /** Lost the WebGL context (e.g. GPU reset): continue in 2D without touching playback. */
  async function contextLost() {
    if (renderer?.kind !== "3d") return;
    renderer.dispose(); renderer = null;
    st.mode = 2; renderModeSeg();
    note.hidden = false; note.textContent = "The 3D graphics context was lost; switched to 2D. Playback continues.";
    setTimeout(() => { note.hidden = true; }, 6000);
    await relayout();
    await mount();
  }

  // ------------------------------------------------------------------ tooltip
  function showTip(h, sx, sy) {
    const g = st.graph;
    if (!h || !g) { tipEl.hidden = true; return; }
    if (h.type === "particle") {
      const p = h.p, a = g.byId.get(p.s), b = g.byId.get(p.d);
      tipEl.textContent = p.count > 1
        ? `Aggregate: ${fmtNum(p.count)} ${p.proto} packets (${fmtBytes(p.len)}), ${a?.label || "?"} → ${b?.label || "?"}, packets ${fmtNum(p.firstNo)}–${fmtNum(p.lastNo)} · click for the list`
        : `Packet ${fmtNum(p.no || p.firstNo)} · ${p.proto} · ${fmtNum(p.len)} bytes · ${a?.label || "?"} → ${b?.label || "?"} · click to open`;
    } else if (h.type === "node") {
      const n = g.byId.get(h.id);
      tipEl.textContent = `${n.label}${n.sub && n.sub !== n.label ? ` · ${n.sub}` : ""} · ${plural(n.pkts, "packet")}`;
    } else {
      const e = g.edges.find((x) => x.id === h.id);
      if (!e) { tipEl.hidden = true; return; }
      tipEl.textContent = `${g.byId.get(e.a).label} ↔ ${g.byId.get(e.b).label} · ${plural(e.pkts, "packet")} · ${e.protos.map(([p]) => p).join(", ")}`;
    }
    tipEl.hidden = false;
    const vr = view.getBoundingClientRect();
    tipEl.style.left = `${Math.min(sx + 14, vr.width - tipEl.offsetWidth - 8)}px`;
    tipEl.style.top = `${Math.min(sy + 14, vr.height - 30)}px`;
  }

  // -------------------------------------------------------------- status bar
  function renderStatus() {
    const g = st.graph, s = g.stats;
    const tot = s.totals.local + s.totals.external + s.totals.mcast;
    const shown = s.shown.local + s.shown.external + s.shown.mcast;
    const grouped = tot - shown;
    const hidden = g.nodes.length - g.visible.size;
    fill(status,
      el("span", null, `${fmtNum(shown)} of ${fmtNum(tot)} endpoints drawn`, grouped ? ` · ${fmtNum(grouped)} in groups` : "",
        hidden ? ` · ${fmtNum(hidden)} hidden by filters` : ""),
      s.unplacedPkts ? el("span", { title: "Packets with neither a MAC nor an IP endpoint to draw (e.g. some cooked or malformed frames). They're still in the packet table." }, `${plural(s.unplacedPkts, "packet")} without a drawable endpoint`) : null,
      st.protos.size ? el("span", null, `Protocols: ${[...st.protos].join(", ")} (${plural(s.considered, "packet")})`) : null,
      timeStatus(g),
      el("span", { class: "legend" },
        el("span", null, el("i", { style: { background: "var(--text)" } }), "Device (MAC)"),
        el("span", null, el("i", { class: "ring", style: { borderStyle: "solid", borderColor: "var(--muted)" } }), "IP endpoint"),
        el("span", null, el("i", { class: "ring" }), "Group"),
        el("span", null, el("i", { class: "ring", style: { borderStyle: "solid", borderColor: "var(--warn)" } }), "Gateway"),
        el("span", { title: "Coloured arcs around a node show its protocol mix; edges take their main protocol's colour." }, "Rings = protocols")));
  }

  function timeStatus(g) {
    const m = st.time.mode;
    if (m === "progressive") {
      const all = g.nodes.filter((n) => n.first !== null).length;
      return el("span", { class: "tm", title: "A node appears when the capture first shows traffic from or to it. That is the first observation in this capture, not proof that a device joined the network then." },
        `As first observed: ${fmtNum(g.visible.size)} of ${fmtNum(all)} nodes so far (first seen in this capture, not necessarily joining)`);
    }
    if (m === "window" && g.range) {
      const [a, b] = g.range;
      return el("span", { class: "tm", title: "Only nodes and edges with packets in this time window are drawn; edge counts are for the window." },
        st.time.range ? `Active in the selected range (${fmtDuration(b - a)}): ${plural(g.stats.considered, "packet")}` : `Active in the last ${fmtDuration(b - a)} before the playhead: ${plural(g.stats.considered, "packet")}`);
    }
    return null;
  }

  // ------------------------------------------------------------ filters popover
  function renderPop() {
    const S = st.summary, g = st.base;
    const protos = (S.protocols || []).filter((p) => !p.other).map((p) => p.name).slice(0, 14);
    const s = g.stats;
    const grp = (id, label, total, shown) => {
      const n = g.nodes.find((x) => x.id === id);
      if (!n) return null;
      const step = s.limits.expandStep;
      return el("div", null, `${label}: ${fmtNum(shown)} of ${fmtNum(total)} drawn, ${fmtNum(n.members)} grouped `,
        el("button", { class: "btn small", onclick: () => expand(id) }, `Show ${fmtNum(Math.min(step, n.members))} more`));
    };
    fill(pop,
      el("div", null, el("h4", null, "Protocols"),
        protos.map((p) => el("label", null, el("input", { type: "checkbox", checked: st.protos.has(p), onchange: (e) => { if (e.target.checked) st.protos.add(p); else st.protos.delete(p); applyFilters(); onQueryChange?.(); } }),
          el("span", { class: "sw", style: { background: `var(${protoVar(p)})`, width: "10px", height: "10px", borderRadius: "50%", display: "inline-block" } }), p)),
        el("div", { class: "prov" }, "None ticked = all traffic. Nodes with no matching packets are hidden.")),
      el("div", null, el("h4", null, "Show"),
        [["internal", "Internal devices & addresses"], ["external", "External addresses"], ["group", "Multicast & broadcast"]].map(([k, label]) =>
          el("label", null, el("input", { type: "checkbox", checked: st.scopes[k], onchange: (e) => { st.scopes[k] = e.target.checked; applyFilters(); } }), label))),
      el("div", null, el("h4", null, "Limits"),
        el("div", { class: "prov" }, `Drawn individually: up to ${s.limits.maxLocal} local and ${s.limits.maxExternal} external endpoints by traffic (gateways and DHCP servers first); the rest are grouped and still counted. Change the limits in Settings.`),
        grp("g:local", "Local", s.totals.local, s.shown.local),
        grp("g:ext", "External", s.totals.external, s.shown.external),
        grp("g:mcast", "Multicast/broadcast", s.totals.mcast, s.shown.mcast),
        st.pinned.length || Object.keys(st.expanded).length ? el("button", { class: "btn small", onclick: () => { st.expanded = {}; st.pinned = []; rebuild(); } }, "Collapse groups again") : null,
        el("div", { class: "prov" }, st.layoutMs !== null ? `Last layout: ${st.layoutMs} ms in a background worker.` : "")));
  }
  async function expand(groupId) {
    st.expanded = { ...st.expanded, [groupId]: (st.expanded[groupId] || 0) + 1 };
    await rebuild();
  }

  // -------------------------------------------------------------- details panel
  async function renderPanel() {
    const g = st.graph, s = st.sel;
    if (!g || !s) { panel.hidden = true; tipEl.hidden = true; return; }
    panel.hidden = false;
    if (s.type === "packet") {
      const a = s.a && g.byId.get(s.a), b = s.b && g.byId.get(s.b);
      fill(panelBody, el("div", { class: "title" }, `Packet ${fmtNum(s.no)}`),
        el("div", null, a ? a.label : "?", " → ", b ? b.label : "?"),
        el("div", { class: "prov" }, "Highlighted: the two ends of the packet selected in the table."),
        el("div", { class: "actions" }, a ? el("button", { class: "btn small", onclick: () => select({ type: "node", id: a.id }) }, `Inspect ${short(a.label, 18)}`) : null,
          b ? el("button", { class: "btn small", onclick: () => select({ type: "node", id: b.id }) }, `Inspect ${short(b.label, 18)}`) : null));
      return;
    }
    if (s.type === "edge") {
      const e = g.edges.find((x) => x.id === s.id);
      if (!e) { panel.hidden = true; return; }
      const a = g.byId.get(e.a), b = g.byId.get(e.b);
      fill(panelBody,
        el("div", null, el("div", { class: "title" }, `${a.label} ↔ ${b.label}`), el("div", { class: "sub" }, `${a.sub || a.id} ↔ ${b.sub || b.id}`)),
        el("dl", { class: "kv" },
          el("dt", null, "Packets"), el("dd", null, `${fmtNum(e.pkts)} (${fmtNum(e.pktsAB)} → · ${fmtNum(e.pktsBA)} ←)`),
          el("dt", null, "Bytes"), el("dd", null, fmtBytes(e.bytes)),
          e.first !== null ? [el("dt", null, "Active"), el("dd", null, `${e.first.toFixed(3)} s → ${e.last.toFixed(3)} s (${fmtDuration(e.last - e.first)})`)] : null,
          el("dt", null, "Conversations"), el("dd", null, e.convIds.length >= 50 ? "50 or more" : fmtNum(e.convIds.length))),
        minibars(e.protos),
        el("div", { class: "actions" },
          el("button", { class: "btn small primary", onclick: () => onShowPackets(filterFor(s), labelFor(s)) }, "Show packets"),
          e.convIds.length === 1 ? el("button", { class: "btn small", onclick: () => onShowPackets(`conv==${e.convIds[0]}`, `Conversation #${e.convIds[0]}`) }, "The conversation") : null,
          el("button", { class: "btn small", onclick: () => select({ type: "node", id: a.id }) }, short(a.label, 16)),
          el("button", { class: "btn small", onclick: () => select({ type: "node", id: b.id }) }, short(b.label, 16))),
        st.protos.size ? el("div", { class: "prov" }, `Counts are for the selected protocols only (${[...st.protos].join(", ")}).`) : null);
      return;
    }
    const n = g.byId.get(s.id);
    if (!n) { panel.hidden = true; return; }
    const peers = (g.adj.get(n.id) || []).filter((e) => e.pkts).sort((x, y) => y.bytes - x.bytes);
    const tags = [
      el("span", { class: "kindtag" }, n.kind === "device" ? "Device (MAC)" : n.kind === "group" ? "Group" : n.scope === "group" ? "Multicast / broadcast" : "IP endpoint"),
      n.kind !== "group" ? el("span", { class: "kindtag" }, n.scope) : null,
      n.gateway ? el("span", { class: "kindtag gw", title: n.gateway === "observed" ? "Announced as the default gateway in DHCP" : "Inferred: external addresses use this MAC as their Ethernet hop" }, `Gateway (${n.gateway})`) : null,
      n.dhcp ? el("span", { class: "kindtag" }, "DHCP server") : null,
    ];
    const blocks = [
      el("div", null, el("div", { class: "title" }, n.label), el("div", { class: "sub" }, n.kind === "device" ? [n.mac, n.ips?.length ? ` · ${n.ips.join(", ")}` : ""].join("") : n.sub || ""), el("div", { style: { marginTop: "6px" } }, tags)),
      el("dl", { class: "kv" },
        el("dt", null, "Packets"), el("dd", null, fmtNum(n.pkts)),
        el("dt", null, "Sent / received"), el("dd", null, `${fmtBytes(n.bytesOut)} / ${fmtBytes(n.bytesIn)}`),
        n.first !== null ? [el("dt", null, "Active"), el("dd", null, `${n.first.toFixed(3)} s → ${n.last.toFixed(3)} s`)] : null,
        el("dt", null, "Peers"), el("dd", null, fmtNum(peers.length))),
      minibars(n.protos),
      el("div", { class: "actions" },
        el("button", { class: "btn small primary", onclick: () => onShowPackets(filterFor(s), labelFor(s)) }, "Show packets"),
        el("button", { class: "btn small", onclick: () => renderer?.focus(n.id) }, "Focus"),
        n.kind === "group" && n.members ? el("button", { class: "btn small", onclick: () => expand(n.id) }, `Show ${fmtNum(Math.min(st.base.stats.limits.expandStep, n.members))} more`) : null),
    ];
    if (peers.length) {
      blocks.push(el("details", { open: true }, el("summary", null, `Talks with (${fmtNum(peers.length)})`),
        el("div", { class: "peers" }, peers.slice(0, 40).map((e) => {
          const other = g.byId.get(e.a === n.id ? e.b : e.a);
          return el("button", { onclick: () => select({ type: "edge", id: e.id }), title: other.sub || other.label },
            el("span", null, other.label), el("span", null, `${fmtBytes(e.bytes)} · ${e.protos[0]?.[0] || ""}`));
        }), peers.length > 40 ? el("div", { class: "prov" }, `+${fmtNum(peers.length - 40)} more; use Show packets for all.`) : null)));
    }
    if (n.kind === "device") {
      const d = st.summary.devices.find((x) => x.id === n.deviceId);
      if (d) blocks.push(el("details", null, el("summary", null, "Device profile & evidence"), deviceProfile(d, { onPacket })));
    }
    if (n.kind === "group") {
      const holder = el("div", { class: "muted" }, "Loading members…");
      blocks.push(el("details", { open: true }, el("summary", null, `Members (${fmtNum(n.members)})`), holder));
      request("groupMembers", { groupId: n.id }).then(({ members }) => {
        fill(holder, el("div", { class: "peers" }, members.map((m) => el("button", {
          title: "Draw this one individually",
          onclick: () => pick({ what: "member", q: m.ip || m.mac }),
        }, el("span", null, m.label), el("span", null, `${m.ip || m.mac || ""}`)))),
          members.length < n.members ? el("div", { class: "prov" }, `Showing the largest ${fmtNum(members.length)}. Use search to find others.`) : null);
        holder.className = "";
      });
    }
    if (st.protos.size) blocks.push(el("div", { class: "prov" }, `Counts are for the selected protocols only (${[...st.protos].join(", ")}).`));
    fill(panelBody, blocks);
  }
  function minibars(protos) {
    const total = protos.reduce((s, [, k]) => s + k, 0) || 1;
    return el("div", { class: "minibars" }, protos.flatMap(([p, k]) => [
      el("span", null, p), el("div", { class: "track" }, el("div", { style: { width: `${(k / total) * 100}%`, background: `var(${p === "Other" ? "--p-other" : protoVar(p)})` } })),
      el("span", { class: "muted" }, fmtNum(k))]));
  }

  // ---------------------------------------------------------------- node list
  function showList() {
    const g = st.graph; if (!g) return;
    const body = el("div");
    fill(body, el("p", { class: "lede" }, "Every node currently drawn, including groups. Choose one to select it on the graph."),
      dataTable([
        { key: "label", label: "Node", render: (n) => n.label },
        { key: "kind", label: "Kind", sort: (n) => n.kind, render: (n) => (n.kind === "device" ? "Device" : n.kind === "group" ? `Group (${fmtNum(n.members)})` : "IP endpoint") },
        { key: "sub", label: "Address", render: (n) => el("span", { class: "mono" }, n.sub || "") },
        { key: "scope", label: "Scope", render: (n) => n.scope },
        { key: "pkts", label: "Packets", num: true, render: (n) => fmtNum(n.pkts) },
        { key: "bytes", label: "Bytes", num: true, render: (n) => fmtBytes(n.bytes) },
      ], g.nodes.filter((n) => g.visible.has(n.id)), { onRow: (n) => { openDialog(null); select({ type: "node", id: n.id }); renderer?.focus(n.id); }, initialSort: { key: "bytes", dir: -1 } }));
    openDialog("Topology nodes", body);
  }

  return {
    load, show() { renderer?.resize(); }, highlightPacket,
    selectNode(id) { if (st.graph?.byId.has(id)) { select({ type: "node", id }); renderer?.focus(id); } },
    selectDevice(deviceId) { this.selectNode(`d${deviceId}`); },
    clear() { select(null, { silent: true }); },
    rebuild: () => (st.summary ? rebuild() : null),
    retheme() { renderer?.update(); },
    dispose,
    // ---- Time Machine
    setPlayer(p) { player = p; },
    /** What playback should ask the worker for: the same mapping, protocols and filters as drawn. */
    playQuery() {
      return { limits: getLimits(), expanded: st.expanded, pinned: st.pinned, protos: [...st.protos], expr: getExpr?.() || "", mapKey: st.mapKey, ids: st.ids || [] };
    },
    /** Is a packet between these nodes drawable right now? (hidden ones are counted, not drawn) */
    isShown(s, d) { const g = st.graph; return !!g && g.visible.has(s) && g.visible.has(d); },
    frame() { renderer?.frame?.(); },
    setTimeMode(mode) { st.time.mode = mode; st.time.sig = ""; applyFilters(); },
    setTimeRange(r) { st.time.range = r; if (st.time.mode === "window") applyFilters(); },
    setPlayhead(t) { st.time.t = t; onTime(); },
    get timeMode() { return st.time.mode; },
    loseContext() { renderer?.loseContext?.(); },
    get rendererKind() { return renderer?.kind || null; },
  };
}

// -------------------------------------------------------------------- helpers
const R3D = 0.6;   // 3D spheres are drawn smaller than the layout spacing assumes, for depth clarity

function shortLabel(n) {
  const s = n.kind === "group" ? `${n.label} (${fmtNum(n.members)})` : n.label;
  return short(s, 28);
}
function short(s, k) { s = String(s); return s.length > k ? `${s.slice(0, k - 1)}…` : s; }

function hasWebGL() {
  try {
    const c = document.createElement("canvas");
    return !!(c.getContext("webgl2") || c.getContext("webgl"));
  } catch { return false; }
}
let scriptPromise = null;
/**
 * Load the vendored 3D library. While its code evaluates, it appends three <style> elements to
 * <head> (tooltip and nav-info styles). Our CSP (style-src 'self') blocks them anyway, which only
 * produced console errors; the few rules we need are in css/app.css. So for the duration of the
 * evaluation, <style> elements appended to <head> are kept detached instead of being blocked.
 * The CSP itself is unchanged and the vendored file is not modified.
 */
function loadScript(src) {
  if (!scriptPromise) {
    scriptPromise = new Promise((resolve, reject) => {
      const head = document.head;
      const isStyle = (n) => n instanceof HTMLStyleElement;
      const append = head.appendChild, insert = head.insertBefore;
      head.appendChild = function (n) { return isStyle(n) ? n : append.call(this, n); };
      head.insertBefore = function (n, ref) { return isStyle(n) ? n : insert.call(this, n, ref); };
      const restore = () => { delete head.appendChild; delete head.insertBefore; };
      const s = document.createElement("script");
      s.src = src; s.async = true;
      s.onload = () => { restore(); resolve(); };
      s.onerror = () => { restore(); scriptPromise = null; reject(new Error(`Couldn't load ${src}`)); };
      head.append(s);
    });
  }
  return scriptPromise;
}
function loadPrefs() {
  try { return { mode: 3, ...JSON.parse(localStorage.getItem(PREF_KEY) || "{}") }; } catch { return { mode: 3 }; }
}
function savePrefs(p) { try { localStorage.setItem(PREF_KEY, JSON.stringify({ mode: p.mode })); } catch { /* storage unavailable */ } }
export const GRAPH_PREF_KEY = PREF_KEY;
