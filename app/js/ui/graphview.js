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
//
// Focus mode (core/focus.js): a single click on a node animates into its neighbourhood. Display
// positions and sizes are an overlay interpolated to and from the layout's own positions, which
// are never written, so leaving focus restores the layout exactly. The layout never re-runs.

import { el, fill, fmtBytes, fmtNum, fmtDuration, plural, protoVar, cssVar, dataTable } from "./dom.js";
import { deviceProfile } from "./views.js";
import { latestOnly, STALE } from "../core/playback.js";
import { neighbourhood, focusTargets, FocusMotion, FOCUS_MS, FOCUS_SCALE, FOCUS_LIMIT, reducedMotion, easeInOutCubic as ease } from "../core/focus.js";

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
    focus: null,                                  // {id, hops, isolate, limit, nb, targets} while focused
    investigate: null,                            // node id whose profile opens expanded (double click)
  };
  let player = null;           // set by setPlayer(); provides particles + progress()
  const graphQ = latestOnly((body) => request("graph", body));
  const nbQ = latestOnly((body) => request("neighbours", body));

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
  const resetBtn = el("button", { class: "btn small primary", hidden: true, title: "Leave focus and restore the graph (Esc)" }, "Reset view");
  const status = el("div", { class: "gv-status gv-box" });
  const panelBody = el("div", { class: "gv-panel-body" });
  const panelToggle = el("button", { class: "btn small", "aria-expanded": "true", title: "Collapse details" }, "–");
  const panel = el("aside", { class: "gv-panel gv-box", hidden: true, "aria-label": "Selection details" },
    el("div", { class: "gv-panel-head" }, el("strong", null, "Details"), panelToggle,
      el("button", { class: "btn small", title: "Clear selection (Esc)", onclick: () => select(null) }, "✕")),
    panelBody);
  const view = el("div", { class: "gv", tabindex: "-1" }, stage,
    el("div", { class: "gv-labels" }, overlay),
    el("div", { class: "gv-top" }, el("div", { class: "gv-search" }, searchIn, results), modeSeg, popBtn, fitBtn, listBtn, fsBtn, resetBtn),
    pop, note, status, panel, tipEl);
  fill(root, view);
  // Narrow (e.g. Split): the details panel becomes a bottom sheet so it doesn't cover the
  // middle of the graph; focus framing leaves room for it either way (panelPad).
  const isNarrow = () => view.clientWidth < 720;
  new ResizeObserver(() => view.classList.toggle("narrow", isNarrow())).observe(view);
  /** Room the details panel takes from the graph, in px: {r: right, b: bottom}. */
  function panelPad() {
    if (panel.hidden) return { r: 0, b: 0 };
    view.classList.toggle("narrow", isNarrow());     // the stage may be measured before the observer runs
    // The sheet grows to 45% of the height as its content loads; plan for that, so the framing
    // doesn't shift when the partner list arrives.
    if (isNarrow()) return { r: 0, b: (panel.classList.contains("collapsed") ? panel.offsetHeight : view.clientHeight * 0.45) + 10 };
    return { r: panel.classList.contains("collapsed") ? 0 : 340, b: 0 };
  }

  panelToggle.addEventListener("click", () => {
    const c = panel.classList.toggle("collapsed");
    panelToggle.textContent = c ? "+" : "–";
    panelToggle.setAttribute("aria-expanded", String(!c));
    if (st.focus?.targets) renderer?.focusCamera([...st.focus.targets.pos.values()], focusMs(300));   // reclaim / give back the room
  });
  popBtn.addEventListener("click", () => { pop.hidden = !pop.hidden; popBtn.setAttribute("aria-expanded", String(!pop.hidden)); });
  fitBtn.addEventListener("click", () => renderer?.fit());
  resetBtn.addEventListener("click", () => select(null));
  listBtn.addEventListener("click", showList);
  fsBtn.addEventListener("click", () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else view.requestFullscreen?.().catch(() => {});
  });
  document.addEventListener("fullscreenchange", () => renderer?.resize());
  view.addEventListener("keydown", (e) => {
    if (e.target.tagName === "INPUT") return;
    if (e.key === "Escape") { if (!pop.hidden) pop.hidden = true; else select(null); }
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
    if (redraw) { focusAfterChange(); renderer?.update(); renderPanel(); }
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
      const run = () => { progLast = performance.now(); if (computeVisible()) { focusAfterChange(); renderer?.update(); renderPanel(); } };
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
      motion = new FocusMotion(st.pos[st.mode]);
      renderer.update();
      renderer.fit(true);
      if (st.focus) retarget({ ms: 0, saveCamera: true });   // same focus, new renderer: no animation
    } else { focusAfterChange(); renderer.update(); }
    renderPanel();
  }

  function dispose() {
    graphQ.bump(); st.gen++;
    renderer?.dispose(); renderer = null;
    layoutWorker?.terminate(); layoutWorker = null; layoutPending.clear();
    st.graph = st.base = null;
    st.focus = null; st.sel = null; st.investigate = null;
    motion = new FocusMotion(st.pos[st.mode]);
    renderFocusBar();
  }

  // ------------------------------------------------------------ selection
  /** Change the selection. A node selection focuses on it (animated); nothing selected leaves
   *  focus; an edge inside the focused neighbourhood keeps the focus. */
  function select(sel, { silent = false, keepFocus = false } = {}) {
    if (sel?.type === "node" && !keepFocus && renderer && st.graph?.visible.has(sel.id)) { focusOn(sel.id, { silent }); return; }
    if (!keepFocus && st.focus && !(sel?.type === "edge" && st.focus.nb?.edges.has(sel.id))) leaveFocus();
    if (sel?.type !== "node" || sel.id !== st.investigate) st.investigate = null;
    st.sel = sel;
    renderer?.update();
    renderPanel();
    if (!silent) onSelect?.(sel && sel.type !== "packet" ? filterFor(sel) : null, labelFor(sel));
  }

  // ------------------------------------------------------------ focus mode
  let motion = new FocusMotion(st.pos[st.mode]);
  const posOf = (id) => motion.get(id);
  const scaleOf = (id) => motion.scale(id);
  const focusMs = (ms) => (reducedMotion() ? 0 : ms);

  /** Animate into `id`'s neighbourhood (or from one neighbourhood to the next). */
  function focusOn(id, { ms = FOCUS_MS, silent = false } = {}) {
    const g = st.graph;
    if (!g || !renderer || !g.visible.has(id)) return;
    const prev = st.focus;
    st.focus = { id, hops: prev?.hops || 1, isolate: prev?.isolate || false, limit: FOCUS_LIMIT };
    select({ type: "node", id }, { keepFocus: true, silent });
    retarget({ ms, saveCamera: !prev });
  }
  /** Recompute the neighbourhood and move there. The camera keeps its viewing direction. */
  function retarget({ ms = FOCUS_MS, camera = true, saveCamera = false } = {}) {
    const f = st.focus, g = st.graph;
    if (!f || !g || !renderer) return;
    if (!g.visible.has(f.id)) { leaveFocus(); return; }
    f.nb = neighbourhood(g, f.id, { hops: f.hops });
    f.targets = focusTargets(f.nb, st.pos[st.mode], { dims: st.mode, basis: renderer.basis?.() || null, limit: f.limit });
    f.sig = [...f.nb.nodes].sort().join(",");
    const t = focusMs(ms);
    if (saveCamera) renderer.saveCamera();
    motion.go(f.targets, { ms: t });
    if (camera) { f.camR = f.targets.radius; renderer.focusCamera([...f.targets.pos.values()], t); }
    renderer.animate(t);
    renderFocusBar();
    renderPanel();
    loadFullNeighbourhood();
  }
  /** The complete neighbourhood from the worker (every partner, grouped ones included, same
   *  protocol / time filters as the graph). The drawn rings stay within the graph's limits;
   *  this is what the panel accounts for. */
  async function loadFullNeighbourhood() {
    const f = st.focus; if (!f) return;
    const range = timeWindow();
    const res = await nbQ({ node: f.id, limits: getLimits(), expanded: st.expanded, pinned: st.pinned, protos: st.protos.size ? [...st.protos] : undefined, range: range || undefined });
    if (res === STALE || st.focus !== f || res.mapKey !== st.mapKey || res.node !== f.id) return;
    f.full = res;
    renderPanel();
  }
  /** Back to the layout and the camera from before focusing. */
  function leaveFocus({ ms = FOCUS_MS } = {}) {
    if (!st.focus) return;
    st.focus = null;
    const t = focusMs(ms);
    motion.go(null, { ms: t });
    renderer?.restoreCamera(t);
    renderer?.animate(t);
    renderFocusBar();
  }
  /** The drawn graph changed (filters, time window, progressive time): follow the new
   *  neighbourhood, gently; the camera only moves if the picture's size changed a lot. */
  function focusAfterChange() {
    const f = st.focus; if (!f || !st.graph) return;
    if (!st.graph.visible.has(f.id)) { st.sel = null; leaveFocus(); return; }
    const nb = neighbourhood(st.graph, f.id, { hops: f.hops });
    if ([...nb.nodes].sort().join(",") === f.sig) { f.nb = nb; loadFullNeighbourhood(); return; }
    const before = f.camR || 1;
    retarget({ ms: 400, camera: false });
    const r = f.targets.radius || 1;
    if (r > before * 1.25 || r < before * 0.6) { f.camR = r; renderer.focusCamera([...f.targets.pos.values()], focusMs(400)); }
  }
  /** The "+N" marker: give every partner its own place (more rings). */
  function showAllPartners() { if (!st.focus) return; st.focus.limit = Infinity; retarget({ ms: 450 }); renderPanel(); }
  function setFocusOpt(k, v) { if (!st.focus) return; st.focus[k] = v; if (k === "hops") st.focus.limit = FOCUS_LIMIT; retarget({ ms: 450 }); renderer?.update(); renderPanel(); }
  /** Double click: the device in detail: its packets in Split, its profile expanded. */
  function investigate(id) {
    if (st.focus?.id !== id) focusOn(id);
    st.investigate = id;
    renderPanel();
    const sel = { type: "node", id };
    onShowPackets(filterFor(sel), labelFor(sel));
  }
  function renderFocusBar() {
    resetBtn.hidden = !st.focus;
    if (st.graph) renderStatus();
  }
  /**
   * Draw a node label without overlapping earlier ones (`occupied` rectangles). Outside focus it
   * sits under the node, outlined. In focus it gets an address line and a translucent backing,
   * and ring members put it on the side facing away from the centre (`away`), so neighbours on a
   * ring don't collide; other spots are tried before a label is dropped.
   */
  const FONT = "11px system-ui, sans-serif", FONT_B = "600 12px system-ui, sans-serif", MONO = "10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
  function drawLabel(c, occupied, { x, y, r, text, sub = "", faint = false, bold = false, away = null, pill = false }) {
    c.font = bold ? FONT_B : FONT;
    const tw = c.measureText(text).width;
    let sw = 0;
    if (sub) { c.font = MONO; sw = c.measureText(sub).width; }
    const w = Math.max(tw, sw) + (pill ? 8 : 4), h = sub ? 28 : 15;
    const below = [x - w / 2, y + r + 4], above = [x - w / 2, y - r - 4 - h];
    const right = [x + r + 6, y - h / 2], left = [x - r - 6 - w, y - h / 2];
    let spots = [below, above, right, left];
    if (away) {
      const [dx, dy] = away;
      const first = Math.abs(dx) > Math.abs(dy) * 1.2 ? (dx > 0 ? right : left) : dy < 0 ? above : below;
      spots = [first, ...spots.filter((q) => q !== first)];
    }
    const free = (bx, by) => !occupied.some((o) => bx < o[2] && bx + w > o[0] && by < o[3] && by + h > o[1]);
    const spot = (pill ? spots : [below]).find(([bx, by]) => free(bx, by));
    if (!spot) return false;
    const [bx, by] = spot;
    occupied.push([bx, by, bx + w, by + h]);
    const cx = bx + w / 2;
    c.textAlign = "center"; c.textBaseline = "top";
    if (pill) {
      c.globalAlpha = 0.8; c.fillStyle = pal.bg;
      c.beginPath(); if (c.roundRect) c.roundRect(bx, by, w, h, 4); else c.rect(bx, by, w, h); c.fill();
      c.globalAlpha = 1;
    }
    c.font = bold ? FONT_B : FONT;
    if (!pill) { c.lineWidth = 3; c.strokeStyle = pal.bg; c.strokeText(text, cx, by + 1); }
    c.fillStyle = faint ? pal.faint : pal.text; c.fillText(text, cx, by + 1);
    if (sub) { c.font = MONO; c.fillStyle = pal.muted; c.fillText(sub, cx, by + 14); }
    return true;
  }
  /** One line of address under a focused node's name (IP if the name isn't one). */
  function addrLine(n) {
    if (n.kind === "group") return "";
    if (n.kind === "device") return n.ips?.length && n.ips[0] !== n.label ? n.ips[0] : n.mac !== n.label ? n.mac : "";
    return n.sub && n.sub !== n.label ? n.sub : "";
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
    if (!g) return null;
    if (st.focus?.nb) {
      const F = st.focus, nodes = new Set(F.nb.nodes), edges = new Set(F.nb.edges);
      let selEdge = null;
      if (s?.type === "edge") selEdge = s.id;
      if (s?.type === "packet") {
        if (s.a) nodes.add(s.a);
        if (s.b) nodes.add(s.b);
        const e = s.a && s.b && g.edges.find((x) => (x.a === s.a && x.b === s.b) || (x.a === s.b && x.b === s.a));
        if (e) { edges.add(e.id); selEdge = e.id; }
      }
      return { nodes, edges, primary: F.id, isolate: F.isolate, selEdge, focus: true };
    }
    if (!s) return null;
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
    if (st.focus?.targets) {
      const F = st.focus, L = F.targets.labelled;
      return [F.id, ...F.nb.hop1.map((p) => p.id), ...F.nb.hop2.map((p) => p.id)].filter((id) => L.has(id));
    }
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
    let camAnim = null, savedCam = null;
    const P = () => st.pos[2];

    function resize() {
      const r = stage.getBoundingClientRect();
      dpr = window.devicePixelRatio || 1;
      const changed = Math.abs(W - r.width) > 40 || Math.abs(H - r.height) > 40;
      W = Math.max(1, r.width); H = Math.max(1, r.height);
      canvas.width = layer.width = Math.round(W * dpr); canvas.height = layer.height = Math.round(H * dpr);
      canvas.style.width = `${W}px`; canvas.style.height = `${H}px`;
      // A much smaller or larger stage (Split, full screen): keep the focused neighbourhood framed.
      if (changed && st.focus?.targets) camTo(camFor([...st.focus.targets.pos.values()], 4, 190), 0);
      draw();
    }
    const ro = new ResizeObserver(resize);
    ro.observe(stage);

    const toScreen = (x, y) => [(x - cam.x) * cam.k + W / 2, (y - cam.y) * cam.k + H / 2];
    const toWorld = (sx, sy) => [(sx - W / 2) / cam.k + cam.x, (sy - H / 2) / cam.k + cam.y];
    function draw() { dirty = true; schedule(); }
    function schedule() { cancelAnimationFrame(raf); raf = requestAnimationFrame(compose); }
    function compose() {
      // Focus transitions: display positions and the camera ease towards their targets.
      let moving = false;
      if (camAnim) {
        const u = camAnim.ms ? Math.min(1, (performance.now() - camAnim.t0) / camAnim.ms) : 1, e = ease(u), a = camAnim.from, b = camAnim.to;
        cam.x = a.x + (b.x - a.x) * e; cam.y = a.y + (b.y - a.y) * e; cam.k = a.k * Math.pow(b.k / a.k, e);
        if (u >= 1) camAnim = null; else moving = true;
        dirty = true;
      }
      if (!motion.done) { motion.step(); dirty = true; if (!motion.done) moving = true; }
      if (dirty) { dirty = false; paint(); }
      screen.setTransform(1, 0, 0, 1, 0, 0);
      screen.clearRect(0, 0, canvas.width, canvas.height);
      screen.drawImage(layer, 0, 0);
      screen.setTransform(dpr, 0, 0, dpr, 0, 0);
      drawParticles(screen, (id) => { const p = posOf(id); return p ? toScreen(p[0], p[1]) : null; }, W, H);
      if (moving) raf = requestAnimationFrame(compose);
    }

    function paint() {
      const g = st.graph; if (!g) return;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      const f = focusSets();
      // edges
      ctx.lineCap = "round";
      for (const e of g.edges) {
        if (!g.edgeVisible.has(e.id)) continue;
        const on = !f || f.edges.has(e.id);
        if (!on && f?.isolate) continue;
        const pa = posOf(e.a), pb = posOf(e.b);
        if (!pa || !pb) continue;
        const [x1, y1] = toScreen(pa[0], pa[1]), [x2, y2] = toScreen(pb[0], pb[1]);
        ctx.globalAlpha = on ? (f ? 0.9 : 0.45) : f?.focus ? 0.04 : 0.06;
        ctx.strokeStyle = edgeColor(e);
        ctx.lineWidth = (0.6 + 2.2 * Math.log10(1 + e.pkts) / Math.log10(1 + g.maxEdge)) * (f && on ? 1.4 : 1) * (f?.selEdge === e.id ? 2 : 1);
        ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
      }
      // nodes
      const zs = Math.max(0.55, Math.min(1.8, Math.sqrt(cam.k)));
      for (const n of g.nodes) {
        if (!g.visible.has(n.id)) continue;
        const on = !f || f.nodes.has(n.id);
        if (!on && f?.isolate) continue;
        const sc = scaleOf(n.id); if (sc < 0.05) continue;
        const p = posOf(n.id); if (!p) continue;
        const [x, y] = toScreen(p[0], p[1]);
        const r = nodeRadius(n) * zs * sc;
        if (x < -r - 10 || y < -r - 10 || x > W + r + 10 || y > H + r + 10) continue;
        ctx.globalAlpha = on ? 1 : f?.focus ? 0.08 : 0.13;
        drawNode2D(ctx, n, x, y, r, f?.primary === n.id || st.hover === n.id);
      }
      // focus: partners folded into one "+N" marker (smallest traffic first to fold)
      const more = st.focus?.targets?.more;
      if (more) {
        const [x, y] = toScreen(more.at[0], more.at[1]);
        ctx.globalAlpha = 1;
        ctx.beginPath(); ctx.arc(x, y, 13, 0, Math.PI * 2);
        ctx.fillStyle = pal.panel; ctx.fill();
        ctx.setLineDash([3, 3]); ctx.lineWidth = 1.5; ctx.strokeStyle = pal.accent; ctx.stroke(); ctx.setLineDash([]);
        ctx.fillStyle = pal.text; ctx.font = "600 10px system-ui, sans-serif"; ctx.textAlign = "center"; ctx.textBaseline = "middle";
        ctx.fillText(`+${fmtNum(more.count)}`, x, y);
      }
      // labels
      ctx.globalAlpha = 1;
      ctx.font = "11px system-ui, sans-serif";
      ctx.textAlign = "center"; ctx.textBaseline = "top";
      const occupied = [];
      const budget = Math.round(Math.min(400, 12 * cam.k * cam.k + 8));
      const focused = !!st.focus;
      const ids = labelOrder(budget);
      const scr = (id) => { const p = posOf(id); return p ? toScreen(p[0], p[1]) : null; };
      const c0 = focused ? scr(st.focus.id) : null;
      if (focused) {
        // The focused node's label first (it must always show), then the other labels keep off
        // the focused nodes themselves.
        const n = g.byId.get(st.focus.id);
        if (c0 && n) drawLabel(ctx, occupied, { x: c0[0], y: c0[1], r: nodeRadius(n) * zs * scaleOf(n.id), text: shortLabel(n), sub: addrLine(n), bold: true, pill: true });
        for (const id of ids) {
          const q = scr(id), m = g.byId.get(id); if (!q || !m || scaleOf(id) < 0.05) continue;
          const r = nodeRadius(m) * zs * scaleOf(id);
          occupied.push([q[0] - r, q[1] - r, q[0] + r, q[1] + r]);
        }
      }
      for (const id of ids) {
        if (focused && id === st.focus.id) continue;
        const n = g.byId.get(id), q = scr(id);
        if (!n || !q || !g.visible.has(id) || scaleOf(id) < 0.05) continue;
        const [x, y] = q;
        const r = nodeRadius(n) * zs * scaleOf(id);
        if (x < -60 || y < -30 || x > W + 60 || y > H + 30) continue;
        drawLabel(ctx, occupied, {
          x, y, r, text: shortLabel(n), sub: focused ? addrLine(n) : "", faint: !!(f && !f.nodes.has(id)),
          bold: focused && id === st.focus.id, pill: focused, away: c0 && id !== st.focus.id ? [x - c0[0], y - c0[1]] : null,
        });
      }
      ctx.font = FONT;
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
      const g = st.graph; if (!g) return null;
      const ph = hitParticle(sx, sy);
      if (ph) return ph;
      const more = st.focus?.targets?.more;
      if (more) { const [x, y] = toScreen(more.at[0], more.at[1]); if (Math.hypot(x - sx, y - sy) < 16) return { type: "more" }; }
      const f = focusSets(), iso = f?.isolate;
      const zs = Math.max(0.55, Math.min(1.8, Math.sqrt(cam.k)));
      let best = null, bestD = Infinity;
      for (const n of g.nodes) {
        if (!g.visible.has(n.id) || (iso && !f.nodes.has(n.id)) || scaleOf(n.id) < 0.05) continue;
        const p = posOf(n.id); if (!p) continue;
        const [x, y] = toScreen(p[0], p[1]);
        const d = Math.hypot(x - sx, y - sy), r = nodeRadius(n) * zs * scaleOf(n.id) + 5;
        if (d < r && d < bestD) { best = { type: "node", id: n.id }; bestD = d; }
      }
      if (best) return best;
      // edges: distance to segment
      for (const e of g.edges) {
        if (!g.edgeVisible.has(e.id) || (iso && !f.edges.has(e.id))) continue;
        const pa = posOf(e.a), pb = posOf(e.b);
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
      drag = { sx, sy, x: cam.x, y: cam.y, moved: false, node: h?.type === "node" && !st.focus ? h.id : null, hit: h };
      camAnim = null;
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
      if (d.hit?.type === "more") { showAllPartners(); return; }
      // Double click = the same spot twice: the first click already starts the camera moving, so
      // what's under the pointer can change between the two clicks.
      const now = performance.now(), id = d.hit?.type === "node" ? d.hit.id : null;
      if (lastClick.id && now - lastClick.t < 400 && Math.hypot(d.sx - lastClick.x, d.sy - lastClick.y) < 8) { investigate(lastClick.id); lastClick = { t: 0, id: null }; return; }
      lastClick = { t: now, id, x: d.sx, y: d.sy };
      select(d.hit || null);
    });
    canvas.addEventListener("pointerleave", () => { tipEl.hidden = true; if (st.hover) { st.hover = null; draw(); } });
    canvas.addEventListener("wheel", (e) => {
      e.preventDefault();
      const r = canvas.getBoundingClientRect(), sx = e.clientX - r.left, sy = e.clientY - r.top;
      const [wx, wy] = toWorld(sx, sy);
      camAnim = null;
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

    function bounds(pts) {
      let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
      for (const p of pts) { if (!p) continue; x0 = Math.min(x0, p[0]); y0 = Math.min(y0, p[1]); x1 = Math.max(x1, p[0]); y1 = Math.max(y1, p[1]); }
      return Number.isFinite(x0) ? [x0, y0, x1, y1] : null;
    }
    /** The camera that frames these points, leaving room for the details panel and labels. */
    function camFor(pts, maxK = 3, margin = 80) {
      const b = bounds(pts); if (!b) return null;
      const r = stage.getBoundingClientRect();
      W = r.width || W; H = r.height || H;
      let { r: padR, b: padB } = panelPad();
      const padT = 44;                                   // the search / mode toolbar overlays the top
      if (W - padR < 220) padR = 0;
      if (H - padB - padT < 160) padB = 0;
      const w = Math.max(40, b[2] - b[0]), h = Math.max(40, b[3] - b[1]);
      const mx = Math.min(margin, (W - padR) / 3), my = Math.min(margin, (H - padB - padT) / 3);
      const padS = padB ? 0 : 50;                        // the status line (+ a label), unless the sheet covers it
      const k = Math.max(0.05, Math.min(maxK, Math.min((W - padR - mx) / w, (H - padB - padT - padS - my) / h)));
      return { k, x: (b[0] + b[2]) / 2 + padR / 2 / k, y: (b[1] + b[3]) / 2 + (padB + padS - padT) / 2 / k };
    }
    function camTo(c, ms) {
      if (!c) return;
      if (ms > 0) camAnim = { from: { ...cam }, to: c, t0: performance.now(), ms };
      else { camAnim = null; Object.assign(cam, c); }
      draw();
    }

    resize();
    return {
      kind: "2d",
      update() { palette(); draw(); },
      frame() { schedule(); },
      fit(instant) { camTo(camFor(st.graph ? [...st.graph.visible].filter((id) => scaleOf(id) >= 0.05).map(posOf) : []), instant ? 0 : focusMs(450)); },
      saveCamera() { savedCam = { ...(camAnim ? camAnim.to : cam) }; },
      restoreCamera(ms) { if (savedCam) camTo(savedCam, ms); savedCam = null; },
      // Labels with an address line need more room around the outer ring.
      focusCamera(pts, ms) { camTo(camFor(pts, 4, 190), ms); },
      animate() { draw(); },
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
      const g = st.graph;
      objs.nodes = g.nodes.filter((n) => g.visible.has(n.id)).map((n) => {
        const p = posOf(n.id) || [0, 0, 0];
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
        .linkWidth((o) => (f && f.edges.has(o.id) ? (f.selEdge === o.id ? 2.4 : 1.2) : 0))
        .nodeVisibility((o) => !f?.isolate || f.nodes.has(o.id))
        .linkVisibility((o) => !f?.isolate || f.edges.has(o.id));
      wake();
    }
    /** Copy the focus display positions and sizes onto the scene. The library's engine is only
     *  asked to sync object positions: with cooldownTicks(0) it stops before any layout tick. */
    function applyMotion() {
      for (const o of objs.nodes) {
        const p = posOf(o.id);
        o.x = o.fx = p[0]; o.y = o.fy = p[1]; o.z = o.fz = p[2];
        o.__threeObj?.scale.setScalar(Math.max(1e-4, scaleOf(o.id)));
      }
      fg.d3ReheatSimulation();
    }

    // Picking from our own projected positions (the library only picks inside its render loop,
    // which is paused when idle; that made the first click after a pause miss).
    let lastClick = { t: 0, id: null }, down = null;
    function clickThing(h, x, y) {
      const now = performance.now();
      if (lastClick.id && now - lastClick.t < 400 && Math.hypot(x - lastClick.x, y - lastClick.y) < 8) { investigate(lastClick.id); lastClick = { t: 0, id: null }; return; }
      if (!h) { lastClick = { t: 0, id: null }; select(null); return; }
      if (h.type === "particle") { onParticle?.(h.p); return; }
      if (h.type === "more") { showAllPartners(); return; }
      lastClick = { t: now, id: h.type === "node" ? h.id : null, x, y };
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
      clickThing(pick3(x, y), x, y);
    }, { capture: true });
    box.addEventListener("pointerleave", () => { tipEl.hidden = true; if (st.hover) { st.hover = null; paintOverlay(); } });
    let proj = new Map();
    function project() {
      const r = stage.getBoundingClientRect();
      const cam = fg.camera(), cp = cam.position;
      const focal = r.height / 2 / Math.tan((cam.fov * Math.PI) / 360);
      const m = cam.matrixWorld.elements, dir = [-m[8], -m[9], -m[10]];   // viewing direction
      proj = new Map();
      const f = focusSets();
      for (const o of objs.nodes) {
        const sc = scaleOf(o.id);
        if (sc < 0.05 || (f?.isolate && !f.nodes.has(o.id))) continue;
        const s = fg.graph2ScreenCoords(o.x, o.y, o.z);
        const dist = Math.hypot(o.x - cp.x, o.y - cp.y, o.z - cp.z);
        if (!Number.isFinite(s.x) || dist < 1) continue;
        if ((o.x - cp.x) * dir[0] + (o.y - cp.y) * dir[1] + (o.z - cp.z) * dir[2] <= 0) continue;   // behind the camera
        proj.set(o.id, { x: s.x, y: s.y, rr: (nodeRadius(o.d) * R3D * sc * focal) / dist, dist });
      }
      return proj;
    }
    function pick3(x, y) {
      const ph = hitParticle(x, y);
      if (ph) return ph;
      if (running) project();
      const more = st.focus?.targets?.more;
      if (more) { const s = fg.graph2ScreenCoords(...more.at); if (Math.hypot(s.x - x, s.y - y) < 16) return { type: "more" }; }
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
      // focus: partners folded into one "+N" marker
      const more = st.focus?.targets?.more;
      if (more) {
        const s = fg.graph2ScreenCoords(...more.at);
        octx.globalAlpha = 1;
        octx.beginPath(); octx.arc(s.x, s.y, 13, 0, Math.PI * 2);
        octx.fillStyle = pal.panel; octx.fill();
        octx.setLineDash([3, 3]); octx.lineWidth = 1.5; octx.strokeStyle = pal.accent; octx.stroke(); octx.setLineDash([]);
        octx.fillStyle = pal.text; octx.font = "600 10px system-ui, sans-serif"; octx.textAlign = "center"; octx.textBaseline = "middle";
        octx.fillText(`+${fmtNum(more.count)}`, s.x, s.y);
      }
      // labels, nearest first within the budget; focused nodes get an address line
      octx.globalAlpha = 1;
      octx.textAlign = "center"; octx.textBaseline = "top";
      const occupied = [], focused = !!st.focus;
      const ids = labelOrder(30);
      const c0 = focused ? proj.get(st.focus.id) : null;
      if (focused) {
        const n = g.byId.get(st.focus.id);
        if (c0 && n) drawLabel(octx, occupied, { x: c0.x, y: c0.y, r: c0.rr + 1, text: shortLabel(n), sub: addrLine(n), bold: true, pill: true });
        for (const id of ids) { const p = proj.get(id); if (p) occupied.push([p.x - p.rr, p.y - p.rr, p.x + p.rr, p.y + p.rr]); }
      }
      for (const id of ids) {
        if (focused && id === st.focus.id) continue;
        const p = proj.get(id), n = g.byId.get(id);
        if (!p || !n) continue;
        drawLabel(octx, occupied, {
          x: p.x, y: p.y, r: p.rr + 1, text: shortLabel(n), sub: focused ? addrLine(n) : "", faint: !!(f && !f.nodes.has(id)),
          bold: focused && id === st.focus.id, pill: focused, away: c0 && id !== st.focus.id ? [p.x - c0.x, p.y - c0.y] : null,
        });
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
      const loop = () => {
        frames++;
        if (!motion.done) { motion.step(); applyMotion(); } else if (motion.displaced) applyMotion();
        paintOverlay();
        if (running) raf = requestAnimationFrame(loop);
      };
      raf = requestAnimationFrame(loop);
    }
    for (const ev of ["pointerdown", "wheel", "keydown", "pointermove"]) box.addEventListener(ev, () => wake(ev === "pointermove" ? 600 : 1500), { passive: true, capture: true });
    fg.controls().addEventListener?.("change", () => wake());

    let lastW = 0;
    const ro = new ResizeObserver(() => {
      const r = stage.getBoundingClientRect(); fg.width(r.width).height(r.height);
      if (lastW && Math.abs(r.width - lastW) > 40 && st.focus?.targets) fitPoints([...st.focus.targets.pos.values()], 0, { pad: 25, side: true });
      lastW = r.width; wake();
    });
    ro.observe(stage);
    // If the GPU context goes away (driver reset, too many contexts), fall back to 2D; playback
    // doesn't depend on the renderer, so it carries on.
    const gl = fg.renderer().domElement;
    const onLost = (e) => { e.preventDefault(); contextLost(); };
    gl.addEventListener("webglcontextlost", onLost);

    /** Frame these points: bounding sphere, distance from the field of view, keeping the current
     *  viewing direction. `side` shifts the picture left to leave room for the details panel. */
    function fitPoints(pts, ms = 600, { pad = 20, side = false } = {}) {
      pts = pts.filter(Boolean);
      if (!pts.length) return;
      const c = [0, 1, 2].map((k) => (Math.min(...pts.map((p) => p[k] || 0)) + Math.max(...pts.map((p) => p[k] || 0))) / 2);
      const rad = Math.max(30, ...pts.map((p) => Math.hypot(p[0] - c[0], p[1] - c[1], (p[2] || 0) - c[2]))) + pad;
      const cam = fg.camera(), r = stage.getBoundingClientRect();
      let { r: padR, b: padB } = side ? panelPad() : { r: 0, b: 0 };
      if (r.width - padR < 260) padR = 0;
      if (r.height - padB < 180) padB = 0;
      const vHalf0 = (cam.fov * Math.PI) / 360;
      const vHalf = Math.atan(Math.tan(vHalf0) * (Math.max(1, r.height - padB) / Math.max(1, r.height)));
      const hHalf = Math.atan(Math.tan(vHalf0) * (Math.max(1, r.width - padR) / Math.max(1, r.height)));
      const dist = rad / Math.sin(Math.min(vHalf, hHalf)) * 1.05;
      const cp = cam.position;
      let d = [cp.x - c[0], cp.y - c[1], cp.z - c[2]];
      const len = Math.hypot(...d);
      d = len > 1 ? d.map((v) => v / len) : [0, 0, 1];
      // Shift camera and target together along the screen's right axis: the picture moves left.
      const m = cam.matrixWorld.elements, focal = r.height / 2 / Math.tan(vHalf0);
      const shiftR = (padR / 2) * dist / focal, shiftDown = (padB / 2) * dist / focal;
      // right axis = matrix column 0, up axis = column 1: move the target right / down so the
      // picture sits left of / above the panel.
      const look = c.map((v, k) => v + m[k] * shiftR - m[4 + k] * shiftDown);
      fg.cameraPosition({ x: look[0] + d[0] * dist, y: look[1] + d[1] * dist, z: look[2] + d[2] * dist }, { x: look[0], y: look[1], z: look[2] }, ms);
      wake(ms + 900);
    }
    let saved = null;

    data(); styles();
    // The library applies settings in a deferred digest (and sets its own initial camera there);
    // let that happen before the caller fits the camera.
    await new Promise((r) => setTimeout(r, 60));
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
    return {
      kind: "3d",
      update() { palette(); fg.backgroundColor(pal.bg); data(); styles(); },
      fit(instant) { fitPoints(objs.nodes.filter((o) => scaleOf(o.id) >= 0.05).map((o) => posOf(o.id)), instant ? 0 : focusMs(600)); },
      /** Screen-facing axes (right, up) in world space: focus rings are laid out in this plane. */
      basis() { const m = fg.camera().matrixWorld.elements; return [[m[0], m[1], m[2]], [m[4], m[5], m[6]]]; },
      saveCamera() { const c = fg.camera().position, t = fg.controls().target; saved = { pos: { x: c.x, y: c.y, z: c.z }, look: { x: t.x, y: t.y, z: t.z } }; },
      restoreCamera(ms) { if (saved) { fg.cameraPosition(saved.pos, saved.look, ms); wake(ms + 900); } saved = null; },
      focusCamera(pts, ms) { fitPoints(pts, ms, { pad: 25, side: true }); },
      animate(ms) { wake(ms + 600); },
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
      const faded = !!(f && !(f.nodes.has(p.s) && f.nodes.has(p.d)));
      if (faded && f.isolate) continue;
      const r = agg ? 3.2 + Math.min(5, Math.log2(p.count)) : 2.7;
      c.globalAlpha = faded ? 0.18 : 0.95;
      c.beginPath(); c.arc(x, y, r, 0, Math.PI * 2);
      c.fillStyle = protoCol(p.proto === "Other" ? "" : p.proto); c.fill();
      if (agg) { c.lineWidth = 1.2; c.strokeStyle = pal.text; c.stroke(); if (!faded) aggs.push({ x, y, r, p }); }
      particleHits.push({ x, y, r, p });
    }
    // Aggregates say so: "×N" beside the largest. At high speed there can be hundreds, so: one
    // label per edge and direction (its largest), none for faded ones, no overlaps, at most 10.
    // Every aggregate is still outlined, and hovering or clicking any of them gives its count.
    c.globalAlpha = 1;
    c.font = "600 10px system-ui, sans-serif"; c.textAlign = "left"; c.textBaseline = "middle";
    aggs.sort((m, n) => n.p.count - m.p.count);
    const seenKey = new Set(), taken = [];
    let shown = 0;
    for (const a of aggs) {
      if (shown >= 10) break;
      const key = `${a.p.s}>${a.p.d}>${a.p.proto}`;
      if (seenKey.has(key)) continue;
      seenKey.add(key);
      const t = `×${compact(a.p.count)}`, w = c.measureText(t).width + 6, bx = a.x + a.r + 2, by = a.y - 7;
      if (taken.some((o) => bx < o[2] && bx + w > o[0] && by < o[3] && by + 14 > o[1])) continue;
      taken.push([bx, by, bx + w, by + 14]);
      c.globalAlpha = 0.8; c.fillStyle = pal.bg;
      c.beginPath(); if (c.roundRect) c.roundRect(bx, by, w, 14, 3); else c.rect(bx, by, w, 14); c.fill();
      c.globalAlpha = 1; c.fillStyle = pal.text; c.fillText(t, bx + 3, a.y);
      shown++;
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
      st.focus ? el("span", { class: "tm", title: "Focus view: node sizes are enlarged by the same factor for readability, so relative sizes still reflect traffic. Positions are arranged around the focused node; the layout itself is unchanged." },
        `Focus: ${short(g.byId.get(st.focus.id)?.label || "", 24)} · sizes ×${FOCUS_SCALE} for reading`) : null,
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
        st.focus?.id === n.id ? null : el("button", { class: "btn small", onclick: () => focusOn(n.id) }, "Focus"),
        n.kind === "group" && n.members ? el("button", { class: "btn small", onclick: () => expand(n.id) }, `Show ${fmtNum(Math.min(st.base.stats.limits.expandStep, n.members))} more`) : null),
    ];
    const focused = st.focus?.id === n.id && st.focus.nb;
    if (focused) blocks.splice(1, 0, focusBlock(n));
    if (focused && st.focus.full) blocks.push(partnersBlock(st.focus.full));
    else if (peers.length) {
      blocks.push(el("details", { open: true }, el("summary", null, `Talks with (${fmtNum(peers.length)})`),
        el("div", { class: "peers" }, peers.slice(0, 40).map((e) => {
          const other = g.byId.get(e.a === n.id ? e.b : e.a);
          return el("button", { onclick: () => select({ type: "edge", id: e.id }), title: other.sub || other.label },
            el("span", null, other.label), el("span", null, `${fmtBytes(e.bytes)} · ${e.protos[0]?.[0] || ""}`));
        }), peers.length > 40 ? el("div", { class: "prov" }, `+${fmtNum(peers.length - 40)} more; use Show packets for all.`) : null)));
    }
    if (n.kind === "device") {
      const d = st.summary.devices.find((x) => x.id === n.deviceId);
      if (d) blocks.push(el("details", { open: st.investigate === n.id }, el("summary", null, "Device profile & evidence"), deviceProfile(d, { onPacket })));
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
  /** Focus controls: neighbourhood depth, hide the rest, folded partners, and what the picture means. */
  function focusBlock(n) {
    const F = st.focus, more = F.targets?.more;
    const seg = el("div", { class: "seg", role: "group", "aria-label": "Neighbourhood depth" },
      [1, 2].map((h) => el("button", { "aria-pressed": String(F.hops === h), onclick: () => setFocusOpt("hops", h) }, h === 1 ? "1 hop" : "2 hops")));
    const src = st.time.mode === "window" && st.graph.range ? "packets in the current time window" : st.protos.size ? "the selected protocols in the whole capture" : "the whole capture";
    return el("div", { class: "focusbox" },
      el("div", { class: "row" }, seg,
        el("label", { title: "Hide everything outside the neighbourhood instead of fading it" },
          el("input", { type: "checkbox", checked: F.isolate, onchange: (e) => setFocusOpt("isolate", e.target.checked) }), " Hide others")),
      el("div", { class: "prov" },
        F.full ? `${partnersSummary(F.full)}, from ${src}. ` : `${plural(F.nb.hop1.length, "drawn partner")} from ${src}. `,
        F.hops > 1 ? `${plural(F.nb.hop2.length, "second-hop node")} drawn. ` : "",
        `Focused nodes are drawn ${FOCUS_SCALE}× larger and arranged around ${short(n.label, 24)} for reading; their sizes relative to each other still follow traffic. Esc or Reset view restores the layout.`),
      more ? el("div", { class: "prov" }, `${plural(more.count, "partner")} with the least traffic share one “+${fmtNum(more.count)}” marker. `,
        el("button", { class: "btn small", onclick: showAllPartners }, "Place all")) : null);
  }
  /** Every partner of the focused node, and why some aren't drawn on their own. */
  function partnersFrom(full) {
    const g = st.graph, prog = st.time.mode === "progressive";
    const why = (u) => {
      const shown = g.visible.has(u.node);
      if (u.grouped) return shown ? `in “${g.byId.get(u.node)?.label || u.node}”` : `in a group hidden by Show filters`;
      if (!shown) return prog ? "not yet observed at the playhead" : "hidden by Show filters";
      return "";
    };
    return full.units.map((u) => ({ ...u, why: why(u) }));
  }
  function partnersSummary(full) {
    const list = partnersFrom(full);
    const hidden = list.filter((u) => !u.grouped && u.why).length;
    const groups = Object.entries(full.groups).map(([gid, k]) => `${fmtNum(k)} in “${st.graph.byId.get(gid)?.label || gid}”`).join(", ");
    const parts = [`${plural(full.partners, "partner")} in total`];
    if (full.drawn - hidden) parts.push(`${fmtNum(full.drawn - hidden)} drawn individually`);
    if (full.grouped) parts.push(`${fmtNum(full.grouped)} inside groups (${groups}), shown through the group node`);
    if (hidden) parts.push(`${fmtNum(hidden)} hidden`);
    return parts.join(" · ");
  }
  function partnersBlock(full) {
    const list = partnersFrom(full);
    const pin = (unit) => { st.pinned = [...new Set([...st.pinned, unit])]; rebuild(); };
    const room = st.pinned.length < (st.base?.stats.limits.maxPinned ?? 100);
    return el("details", { open: true }, el("summary", null, `All partners (${fmtNum(full.partners)})`),
      el("div", { class: "peers" }, list.map((u) => el("div", { class: "peer" },
        el("button", {
          title: u.why ? `${u.sub || u.label}: ${u.why}` : u.sub || u.label,
          onclick: () => (!u.grouped && st.graph.visible.has(u.node) ? select({ type: "node", id: u.node }) : null),
        }, el("span", null, u.label, u.why ? el("small", { class: "muted" }, ` · ${u.why}`) : null), el("span", null, `${fmtBytes(u.bytes)} · ${plural(u.pkts, "pkt")}`)),
        u.grouped && room ? el("button", { class: "btn small", title: "Draw this partner individually (existing nodes stay where they are)", onclick: () => pin(u.unit) }, "Draw") : null))),
      full.units.length < full.partners ? el("div", { class: "prov" }, `Showing the ${fmtNum(full.units.length)} partners with the most traffic. Use Show packets for all.`) : null,
      full.unplacedPkts ? el("div", { class: "prov" }, `${plural(full.unplacedPkts, "packet")} whose other end has no drawable endpoint.`) : null,
      full.within ? el("div", { class: "prov" }, `${plural(full.within, "packet")} between members of this same node.`) : null);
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
      ], g.nodes.filter((n) => g.visible.has(n.id)), { onRow: (n) => { openDialog(null); select({ type: "node", id: n.id }); }, initialSort: { key: "bytes", dir: -1 } }));
    openDialog("Topology nodes", body);
  }

  return {
    load, show() { renderer?.resize(); }, highlightPacket,
    selectNode(id) { if (st.graph?.byId.has(id)) select({ type: "node", id }); },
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
    // ---- Focus mode (read-only state, also used by browser checks)
    get focusState() { const F = st.focus; return F ? { id: F.id, hops: F.hops, isolate: F.isolate, partners: F.nb?.hop1.length || 0, hop2: F.nb?.hop2.length || 0, folded: F.targets?.more?.count || 0, moving: !motion.done } : null; },
    displayPos(id) { return posOf(id); },
    layoutPos(id) { return st.pos[st.mode].get(id); },
  };
}

// -------------------------------------------------------------------- helpers
const R3D = 0.6;   // 3D spheres are drawn smaller than the layout spacing assumes, for depth clarity

function shortLabel(n) {
  const s = n.kind === "group" ? `${n.label} (${fmtNum(n.members)})` : n.label;
  return short(s, 28);
}
/** 1234 -> "1.2k": short counts for busy labels (tooltips keep the exact number). */
function compact(n) { return n < 1000 ? String(n) : n < 1e6 ? `${(n / 1000).toFixed(n < 1e4 ? 1 : 0)}k` : `${(n / 1e6).toFixed(1)}M`; }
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
