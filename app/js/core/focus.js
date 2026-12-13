// Device Focus Mode: which nodes form a device's neighbourhood, where they go while focused,
// and the eased transition between layouts. No DOM; the renderers only read the results.
//
// Rules this module keeps:
// - Partners come only from edges that exist in the graph as drawn (after protocol, time-window
//   and scope filters). No link is ever invented.
// - The layout's own positions are never modified: focus positions are a separate overlay that
//   is interpolated to and from, so leaving focus restores the exact original layout.
// - One transition at a time. A new target starts from wherever things are on screen right now.

export const FOCUS_SCALE = 1.6;      // focused nodes are drawn this much larger, all by the same factor
export const FOCUS_RINGS = 3;        // partners are arranged on at most this many rings...
export const FOCUS_RING_CAP = 22;    // ...with this many on the outer one (fewer further in)
export const FOCUS_MS = 600;         // transition length (400–800 ms)
export const FOCUS_LIMIT = 40;       // partners placed individually before the rest fold into "+N"

/**
 * The neighbourhood of `id` in a graph `{byId, adj, edgeVisible?, visible?}`.
 * @returns {{center, hop1: {id, edge, bytes, pkts}[], hop2: {id, via, edge, bytes}[], nodes: Set, edges: Set}}
 *   hop1 is sorted by traffic with `center` (largest first); hop2 (only if hops ≥ 2) by traffic
 *   with its hop-1 partner. Edges between partners are included in `edges` when both ends are in
 *   the neighbourhood, so the drawn picture is the real subgraph.
 */
export function neighbourhood(g, id, { hops = 1 } = {}) {
  const ok = (e) => !g.edgeVisible || g.edgeVisible.has(e.id);
  const shown = (n) => !g.visible || g.visible.has(n);
  const nodes = new Set([id]), edges = new Set();
  const hop1 = [];
  for (const e of g.adj.get(id) || []) {
    if (!ok(e) || !e.pkts) continue;
    const other = e.a === id ? e.b : e.a;
    if (other === id || !shown(other) || nodes.has(other)) continue;
    nodes.add(other); edges.add(e.id);
    hop1.push({ id: other, edge: e.id, bytes: e.bytes, pkts: e.pkts });
  }
  hop1.sort((x, y) => y.bytes - x.bytes || (x.id < y.id ? -1 : 1));
  const hop2 = [];
  if (hops >= 2) {
    for (const p of hop1) {
      for (const e of g.adj.get(p.id) || []) {
        if (!ok(e) || !e.pkts) continue;
        const other = e.a === p.id ? e.b : e.a;
        if (!shown(other) || nodes.has(other)) continue;
        nodes.add(other); edges.add(e.id);
        hop2.push({ id: other, via: p.id, edge: e.id, bytes: e.bytes });
      }
    }
    hop2.sort((x, y) => y.bytes - x.bytes || (x.id < y.id ? -1 : 1));
  }
  // Real edges among the neighbourhood (partner ↔ partner) are part of the picture too.
  for (const n of nodes) for (const e of g.adj.get(n) || []) if (ok(e) && e.pkts && nodes.has(e.a) && nodes.has(e.b)) edges.add(e.id);
  return { center: id, hop1, hop2, nodes, edges };
}

/** Ring sizes for `n` partners: inner rings hold fewer (they're shorter). Up to `rings` rings
 *  the outer ring holds `cap`; beyond that (everyone placed) rings are added further out with
 *  the same spacing. Returns the capacities, inner first; they always add up to at least n. */
export function ringPlan(n, { rings = FOCUS_RINGS, cap = FOCUS_RING_CAP } = {}) {
  if (n <= 0) return [];
  for (let m = 1; ; m++) {
    const outer = m <= rings ? cap : (cap * m) / rings;
    const caps = Array.from({ length: m }, (_, j) => Math.max(4, Math.round((outer * (j + 1)) / m)));
    if (caps.reduce((s, c) => s + c, 0) >= n) return caps;
  }
}

const angle = (a, b, ax) => Math.atan2(b[ax[1]] - a[ax[1]], b[ax[0]] - a[ax[0]]);

/**
 * Target positions for focusing on `nb.center`.
 * @param nb       result of neighbourhood()
 * @param base     Map id -> [x, y, z] (the layout; read only)
 * @param opts.dims 2 or 3
 * @param opts.basis for 3D: [right, up] unit vectors of the camera, so rings face the viewer
 * @param opts.limit at most this many hop-1 partners get their own place; the rest are folded
 *                   into one "+N more" marker (Infinity = everyone gets a place)
 * @returns {{pos: Map, scale: Map, more: null | {count, ids, at}, radius, labelled: Set}}
 *   `pos` holds a target for every node that moves (centre, partners, folded ones -> the marker);
 *   nodes not in it stay where the layout put them.
 */
export function focusTargets(nb, base, { dims = 2, basis = null, limit = FOCUS_LIMIT, hop2Limit = 40 } = {}) {
  const c = base.get(nb.center);
  const pos = new Map(), scale = new Map();
  if (!c) return { pos, scale, more: null, radius: 0, labelled: new Set() };
  const center = [c[0], c[1], c[2] || 0];
  pos.set(nb.center, center); scale.set(nb.center, FOCUS_SCALE);
  // A point at polar (r, a) in the ring plane (screen-facing in 3D).
  const right = basis ? basis[0] : [1, 0, 0], up = basis ? basis[1] : [0, 1, 0];
  const at = (r, a) => {
    const x = Math.cos(a) * r, y = Math.sin(a) * r;
    const p = [0, 1, 2].map((k) => center[k] + right[k] * x + up[k] * y);
    if (dims === 2) p[2] = 0;
    return p;
  };
  // Where each partner is in the layout, as an angle in the ring plane: keeps the mental map
  // (a partner on the left stays on the left).
  const dir = (id) => {
    const p = base.get(id); if (!p) return 0;
    const d = [p[0] - center[0], p[1] - center[1], (p[2] || 0) - center[2]];
    return Math.atan2(d[0] * up[0] + d[1] * up[1] + d[2] * up[2], d[0] * right[0] + d[1] * right[1] + d[2] * right[2]);
  };
  // Scale: the median layout distance of the partners, so the focused picture keeps the
  // graph's own proportions (the camera fits it to the screen anyway).
  const dists = nb.hop1.map((p) => { const q = base.get(p.id); return q ? Math.hypot(q[0] - c[0], q[1] - c[1], (q[2] || 0) - (c[2] || 0)) : 0; }).sort((a, b) => a - b);
  const R0 = Math.max(60, dists.length ? dists[dists.length >> 1] : 60);

  const placed = nb.hop1.slice(0, Math.min(nb.hop1.length, limit));
  const folded = nb.hop1.slice(placed.length);
  const slots = placed.length + (folded.length ? 1 : 0);
  const caps = ringPlan(slots);
  const m = caps.length;
  const R = R0 * Math.max(1, m / FOCUS_RINGS);      // extra rings go further out, same spacing
  let k = 0, more = null;
  const angleOf = new Map();
  caps.forEach((cap, j) => {
    const ring = placed.slice(k, k + cap);
    k += ring.length;
    const isLast = j === m - 1;
    const n = ring.length + (isLast && folded.length ? 1 : 0);
    if (!n) return;
    const r = (R * (j + 1)) / m;
    ring.sort((x, y) => dir(x.id) - dir(y.id));
    // Rotate the ring so its first member sits near where it was; stagger alternate rings.
    const off = ring.length ? dir(ring[0].id) : 0;
    ring.forEach((p, i) => {
      const a = off + (i * Math.PI * 2) / n + (j % 2 ? Math.PI / n : 0);
      pos.set(p.id, at(r, a)); scale.set(p.id, FOCUS_SCALE); angleOf.set(p.id, a);
    });
    if (isLast && folded.length) {
      const a = off + (ring.length * Math.PI * 2) / n + (j % 2 ? Math.PI / n : 0);
      more = { count: folded.length, ids: folded.map((p) => p.id), at: at(r, a) };
      for (const p of folded) { pos.set(p.id, more.at); scale.set(p.id, 0); }
    }
  });
  let radius = m ? R : 0;
  // Second hop: an outer band, each node near its hop-1 partner's direction.
  if (nb.hop2.length) {
    const r2 = R * 1.55;
    const keep = nb.hop2.slice(0, hop2Limit);
    const byVia = new Map();
    for (const p of keep) { if (!byVia.has(p.via)) byVia.set(p.via, []); byVia.get(p.via).push(p); }
    const step = Math.min(0.22, (Math.PI * 2) / Math.max(1, keep.length));
    for (const [via, list] of byVia) {
      const a0 = angleOf.get(via) ?? (more ? Math.atan2(more.at[1] - center[1], more.at[0] - center[0]) : 0);
      list.forEach((p, i) => { const a = a0 + (i - (list.length - 1) / 2) * step; pos.set(p.id, at(r2, a)); scale.set(p.id, 1); });
    }
    const extra = nb.hop2.slice(hop2Limit);
    if (extra.length) {
      if (!more) more = { count: 0, ids: [], at: at(r2, -Math.PI / 2) };
      more = { ...more, count: more.count + extra.length, ids: [...more.ids, ...extra.map((p) => p.id)] };
      for (const p of extra) { pos.set(p.id, more.at); scale.set(p.id, 0); }
    }
    radius = r2;
  }
  const labelled = new Set([nb.center, ...placed.map((p) => p.id), ...nb.hop2.slice(0, hop2Limit).map((p) => p.id)]);
  return { pos, scale, more, radius, labelled };
}

export const easeInOutCubic = (u) => (u < 0.5 ? 4 * u * u * u : 1 - Math.pow(-2 * u + 2, 3) / 2);

/**
 * Display positions and scales, animated between targets. The layout map is never written.
 * `get(id)` returns the current display position (or the layout one); `done` says whether a
 * transition is still running. Retargeting mid-way starts from the current display state.
 */
export class FocusMotion {
  constructor(base, { now = () => performance.now(), ms = FOCUS_MS } = {}) {
    this.base = base; this.now = now; this.ms = ms;
    this.from = new Map(); this.to = new Map(); this.fromS = new Map(); this.toS = new Map();
    this.cur = new Map(); this.curS = new Map();
    this.t0 = 0; this.dur = 0; this.done = true; this.active = false;
  }
  setBase(base) { this.base = base; }
  /** Move to `targets` ({pos, scale}); null = back to the layout. */
  go(targets, { ms = this.ms } = {}) {
    this.step();                                   // freeze the current display state
    const ids = new Set([...this.cur.keys(), ...(targets ? targets.pos.keys() : [])]);
    this.from = new Map(); this.fromS = new Map(); this.to = new Map(); this.toS = new Map();
    for (const id of ids) {
      const home = this.base.get(id); if (!home) continue;
      this.from.set(id, this.cur.get(id) || home);
      this.fromS.set(id, this.curS.get(id) ?? 1);
      this.to.set(id, targets?.pos.get(id) || home);
      this.toS.set(id, targets?.scale.get(id) ?? 1);
    }
    this.active = !!targets;
    this.t0 = this.now(); this.dur = Math.max(0, ms); this.done = false;
    this.step();
    return this;
  }
  /** Advance to now. Returns true while moving. */
  step() {
    if (this.done) return false;
    const u = this.dur ? Math.min(1, (this.now() - this.t0) / this.dur) : 1;
    const e = easeInOutCubic(u);
    this.cur = new Map(); this.curS = new Map();
    for (const [id, a] of this.from) {
      const b = this.to.get(id), sa = this.fromS.get(id), sb = this.toS.get(id);
      const home = this.base.get(id);
      const p = [a[0] + (b[0] - a[0]) * e, a[1] + (b[1] - a[1]) * e, (a[2] || 0) + ((b[2] || 0) - (a[2] || 0)) * e];
      const s = sa + (sb - sa) * e;
      // Back home and normal size: drop the override (exactly the layout position again).
      if (u >= 1 && home && b === home && sb === 1) continue;
      if (u >= 1) { this.cur.set(id, b); this.curS.set(id, sb); continue; }    // exactly the target
      this.cur.set(id, p); this.curS.set(id, s);
    }
    if (u >= 1) this.done = true;
    return !this.done;
  }
  get(id) { return this.cur.get(id) || this.base.get(id); }
  scale(id) { return this.curS.get(id) ?? 1; }
  /** Is anything displaced right now? */
  get displaced() { return this.cur.size > 0; }
}

/** Should transitions be instant (the user asked the system for reduced motion)? */
export function reducedMotion() {
  try { return !!globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches; } catch { return false; }
}
