// Device Focus Mode: neighbourhoods come only from real edges, focus positions never touch the
// layout, transitions are eased, retargetable without jumps, and restore the layout exactly.
import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeBlob } from "../../app/js/core/pipeline.js";
import { graphMapping, buildGraph } from "../../app/js/core/graph.js";
import { forceLayout } from "../../app/js/core/layout.js";
import { TimeIndex } from "../../app/js/core/timeline.js";
import { neighbourhood, focusTargets, ringPlan, FocusMotion, easeInOutCubic, FOCUS_SCALE } from "../../app/js/core/focus.js";
import { fixture } from "./helpers.mjs";

/** The view's graph shape: byId, adj, visible, edgeVisible. */
function viewGraph(g, { hideEdges = [] } = {}) {
  g.byId = new Map(g.nodes.map((n) => [n.id, n]));
  g.adj = new Map(g.nodes.map((n) => [n.id, []]));
  for (const e of g.edges) { g.adj.get(e.a).push(e); g.adj.get(e.b).push(e); }
  g.visible = new Set(g.nodes.map((n) => n.id));
  g.edgeVisible = new Set(g.edges.filter((e) => e.pkts && !hideEdges.includes(e.id)).map((e) => e.id));
  return g;
}
function layoutOf(g, dims = 2) {
  const ids = g.nodes.map((n) => n.id), idx = new Map(ids.map((id, i) => [id, i]));
  const links = new Uint32Array(g.edges.length * 2);
  g.edges.forEach((e, k) => { links[2 * k] = idx.get(e.a); links[2 * k + 1] = idx.get(e.b); });
  const pos = forceLayout({ ids, radius: new Float32Array(ids.length).fill(5), links, weight: new Float32Array(g.edges.length).fill(1), groupMask: new Float32Array(ids.length) }, dims);
  return new Map(ids.map((id, i) => [id, [pos[i * dims], pos[i * dims + 1], dims === 3 ? pos[i * dims + 2] : 0]]));
}
const clone = (m) => new Map([...m].map(([k, v]) => [k, [...v]]));
/** A star: centre "c" with n partners p0..p(n-1) of falling traffic, plus p0 ↔ p1 and p1 ↔ x. */
function star(n) {
  const nodes = [{ id: "c" }, { id: "x" }, ...Array.from({ length: n }, (_, i) => ({ id: `p${i}` }))];
  const edges = Array.from({ length: n }, (_, i) => ({ id: `e${i}`, a: "c", b: `p${i}`, pkts: 10, bytes: 1000 * (n - i) }));
  if (n > 1) edges.push({ id: "pp", a: "p0", b: "p1", pkts: 3, bytes: 50 }, { id: "px", a: "p1", b: "x", pkts: 2, bytes: 40 });
  const g = viewGraph({ nodes, edges });
  const base = new Map(nodes.map((nd, i) => [nd.id, [Math.cos(i) * 100 * (1 + i % 3), Math.sin(i) * 100, 0]]));
  return { g, base };
}

const { an } = await analyzeBlob(fixture("protocols.pcap"));
const G = viewGraph(buildGraph(an, { mapping: graphMapping(an) }));

test("neighbourhood: exactly the graph's own partners, by traffic, no invented links", () => {
  for (const n of G.nodes) {
    const nb = neighbourhood(G, n.id);
    const expect = new Set(G.edges.filter((e) => e.pkts && (e.a === n.id || e.b === n.id) && e.a !== e.b).map((e) => (e.a === n.id ? e.b : e.a)));
    assert.deepEqual(new Set(nb.hop1.map((p) => p.id)), expect, n.id);
    for (let i = 1; i < nb.hop1.length; i++) assert.ok(nb.hop1[i - 1].bytes >= nb.hop1[i].bytes, "largest first");
    const byId = new Map(G.edges.map((e) => [e.id, e]));
    for (const id of nb.edges) {
      const e = byId.get(id);
      assert.ok(e, "every highlighted edge exists in the graph");
      assert.ok(nb.nodes.has(e.a) && nb.nodes.has(e.b), "and joins two neighbourhood nodes");
    }
  }
});

test("neighbourhood: filters decide the partners (hidden edges and nodes are not partners)", () => {
  const { g } = star(5);
  assert.equal(neighbourhood(g, "c").hop1.length, 5);
  g.edgeVisible.delete("e2");
  assert.deepEqual(neighbourhood(g, "c").hop1.map((p) => p.id).sort(), ["p0", "p1", "p3", "p4"]);
  g.visible.delete("p4");
  assert.deepEqual(neighbourhood(g, "c").hop1.map((p) => p.id).sort(), ["p0", "p1", "p3"]);
  // Partner ↔ partner edges are part of the picture; second hop only on request.
  const nb1 = neighbourhood(g, "c");
  assert.ok(nb1.edges.has("pp"));
  assert.ok(!nb1.nodes.has("x"));
  const nb2 = neighbourhood(g, "c", { hops: 2 });
  assert.deepEqual(nb2.hop2.map((p) => p.id), ["x"]);
  assert.equal(nb2.hop2[0].via, "p1");
  assert.ok(nb2.edges.has("px"));
});

test("neighbourhood from a time window: only partners active in that window", async () => {
  const ti = new TimeIndex(an);
  const m = graphMapping(an);
  const whole = viewGraph(buildGraph(an, { mapping: m }));
  const win = viewGraph(buildGraph(an, { mapping: m, range: [0, ti.end / 3], timeIndex: ti }));
  let fewer = 0;
  for (const n of whole.nodes) {
    const a = new Set(neighbourhood(whole, n.id).hop1.map((p) => p.id));
    const b = neighbourhood(win, n.id).hop1.map((p) => p.id);
    for (const id of b) assert.ok(a.has(id), "a window partner is also a whole-capture partner");
    if (b.length < a.size) fewer++;
  }
  assert.ok(fewer > 0, "the window really restricts some neighbourhoods");
});

test("ring plan: inner rings hold fewer, at most the configured rings", () => {
  assert.deepEqual(ringPlan(0), []);
  assert.deepEqual(ringPlan(5), [22]);
  const p = ringPlan(30);
  assert.equal(p.length, 2);
  assert.ok(p[0] < p[1] && p[0] + p[1] >= 30);
  for (const n of [1, 41, 44, 45, 80, 300, 1000]) {
    const caps = ringPlan(n);
    assert.ok(caps.reduce((a, b) => a + b, 0) >= n, `room for ${n}`);
    for (let j = 1; j < caps.length; j++) assert.ok(caps[j] >= caps[j - 1], "outer rings hold more");
  }
});

test("focus targets: centre stays, partners get distinct places, the layout is not modified", () => {
  for (const dims of [2, 3]) {
    const base = layoutOf(G, dims), before = clone(base);
    for (const n of G.nodes) {
      const nb = neighbourhood(G, n.id);
      const basis = dims === 3 ? [[0.6, 0.8, 0], [-0.8, 0.6, 0]] : null;
      const t = focusTargets(nb, base, { dims, basis });
      assert.deepEqual(t.pos.get(n.id), [...base.get(n.id)].map((v, k) => (k === 2 && dims === 2 ? 0 : v)));
      assert.equal(t.scale.get(n.id), FOCUS_SCALE);
      const spots = nb.hop1.map((p) => t.pos.get(p.id).map((v) => v.toFixed(3)).join(","));
      assert.equal(new Set(spots).size, nb.hop1.length, "no two partners on the same spot");
      if (dims === 2) for (const p of nb.hop1) assert.equal(t.pos.get(p.id)[2], 0);
      for (const p of nb.hop1) assert.equal(t.scale.get(p.id), FOCUS_SCALE, "partners enlarged by the same factor");
      for (const p of nb.hop1) {
        const q = t.pos.get(p.id), c = t.pos.get(n.id);
        assert.ok(Math.hypot(q[0] - c[0], q[1] - c[1], q[2] - c[2]) <= t.radius + 1e-6);
      }
    }
    assert.deepEqual(base, before, "layout positions untouched");
  }
});

test("focus targets: many partners fold into one counted marker; placing all unfolds them", () => {
  const { g, base } = star(80);
  const nb = neighbourhood(g, "c");
  const t = focusTargets(nb, base);                       // default limit: 40 placed
  assert.equal(t.more.count, 40);
  assert.deepEqual(t.more.ids, nb.hop1.slice(40).map((p) => p.id), "the smallest-traffic partners fold");
  for (const id of t.more.ids) { assert.equal(t.pos.get(id), t.more.at); assert.equal(t.scale.get(id), 0); assert.ok(!t.labelled.has(id)); }
  assert.equal(t.labelled.size, 41);
  assert.equal(new Set(nb.hop1.slice(0, 40).map((p) => t.pos.get(p.id).join(","))).size, 40);
  const all = focusTargets(nb, base, { limit: Infinity });
  assert.equal(all.more, null);
  assert.equal(new Set(nb.hop1.map((p) => all.pos.get(p.id).join(","))).size, 80);
});

test("motion: eased, exact at the ends, retargets from the current spot, restores the layout", () => {
  let now = 0;
  const { g, base } = star(6);
  const before = clone(base);
  const m = new FocusMotion(base, { now: () => now, ms: 600 });
  const A = focusTargets(neighbourhood(g, "c"), base);
  m.go(A);
  assert.deepEqual(m.get("p0"), base.get("p0"), "starts where it is: no jump");
  now = 300; m.step();
  const mid = m.get("p0"), a = base.get("p0"), b = A.pos.get("p0");
  const e = easeInOutCubic(0.5);
  assert.ok(Math.abs(mid[0] - (a[0] + (b[0] - a[0]) * e)) < 1e-9);
  assert.ok(m.scale("p0") > 1 && m.scale("p0") < FOCUS_SCALE);
  // Rapid selection: a new target half-way starts from the current display state.
  const B = focusTargets(neighbourhood(g, "p1"), base);
  const here = [...m.get("p0")];
  m.go(B);
  assert.deepEqual(m.get("p0"), here, "retargeting does not jump");
  now = 450; m.step();
  assert.ok(!m.done);
  now = 900; m.step();
  assert.ok(m.done);
  assert.deepEqual(m.get("p1"), B.pos.get("p1"));
  assert.equal(m.scale("p1"), FOCUS_SCALE);
  // Untouched nodes keep their layout position (identity, not a copy).
  const untouched = [...base.keys()].find((id) => !B.pos.has(id) && !A.pos.has(id));
  if (untouched) assert.equal(m.get(untouched), base.get(untouched));
  // Leave: back to exactly the layout, nothing displaced, layout never written.
  m.go(null);
  now = 1500; m.step();
  assert.ok(m.done && !m.displaced);
  for (const id of base.keys()) { assert.equal(m.get(id), base.get(id)); assert.equal(m.scale(id), 1); }
  assert.deepEqual(base, before);
});

test("motion: reduced motion (0 ms) is instant; many rapid selections never overlap", () => {
  let now = 0;
  const { g, base } = star(10);
  const m = new FocusMotion(base, { now: () => now });
  const T = focusTargets(neighbourhood(g, "c"), base);
  m.go(T, { ms: 0 });
  assert.ok(m.done);
  assert.deepEqual(m.get("p3"), T.pos.get("p3"));
  // 20 selections, 30 ms apart: each starts from the previous display state; one transition at a time.
  const ids = ["c", "p0", "p1", "x"];
  let prev = null;
  for (let k = 0; k < 20; k++) {
    now += 30; m.step();
    const snapshot = new Map([...base.keys()].map((id) => [id, [...m.get(id)]]));
    m.go(focusTargets(neighbourhood(g, ids[k % 4]), base), { ms: 600 });
    for (const [id, p] of snapshot) assert.deepEqual(m.get(id), p, `no jump at selection ${k}`);
    prev = snapshot;
  }
  assert.ok(prev);
  m.go(null, { ms: 600 }); now += 600; m.step();
  for (const id of base.keys()) assert.equal(m.get(id), base.get(id));
});

// ---------------------------------------------------------------- complete neighbourhood (worker)
import { neighbourhoodOf, srcNode, dstNode } from "../../app/js/core/graph.js";

test("complete neighbourhood: grouped partners listed, every packet accounted, drawn part = drawn edges", async () => {
  const { makeCapture } = await import("../../tools/bench_graph.mjs");
  const { an: big } = await analyzeBlob(new Blob(makeCapture(6000, 60)));
  const m = graphMapping(big, { limits: { maxLocal: 10, maxExternal: 5 } });
  const g = viewGraph(buildGraph(big, { mapping: m }));
  let sawGrouped = 0;
  for (const n of g.nodes) {
    const nb = neighbourhoodOf(big, m, n.id, { limit: Infinity });
    assert.equal(nb.packets, n.pkts, `${n.id}: same packets as the graph node`);
    const listed = nb.units.reduce((s, u) => s + u.pkts, 0);
    assert.equal(listed + nb.within + nb.unplacedPkts, nb.packets, `${n.id}: every packet once`);
    assert.equal(nb.partners, nb.drawn + nb.grouped);
    assert.equal(Object.values(nb.groups).reduce((a, b) => a + b, 0), nb.grouped);
    // The individually drawn partners are exactly the drawn neighbours that aren't groups.
    const drawnNodes = new Set(nb.units.filter((u) => !u.grouped).map((u) => u.node));
    const fromEdges = new Set(neighbourhood(g, n.id).hop1.map((p) => p.id).filter((id) => !id.startsWith("g:")));
    drawnNodes.delete(n.id);
    assert.deepEqual(drawnNodes, fromEdges, n.id);
    for (const u of nb.units) if (u.grouped) assert.ok(u.node.startsWith("g:"));
    if (nb.grouped) sawGrouped++;
  }
  assert.ok(sawGrouped > 3, "limits really hid partners inside groups, and they were still counted");
});

test("complete neighbourhood: brute-force count, protocol and time filters", async () => {
  const ti = new TimeIndex(an);
  const m = graphMapping(an);
  for (const opts of [{}, { protos: ["DNS"] }, { range: [0, ti.end / 2], timeIndex: ti }]) {
    for (const id of m.ids) {
      const k = m.index.get(id);
      const nb = neighbourhoodOf(an, m, id, opts);
      let expect = 0;
      for (let i = 0; i < an.n; i++) {
        if (srcNode(an, m, i) !== k && dstNode(an, m, i) !== k) continue;
        if (opts.protos && an.strings.list[an.cols.proto[i]] !== "DNS") continue;
        if (opts.range) { const t = an.relTime(i); if (!(t >= opts.range[0] && t <= opts.range[1])) continue; }
        expect++;
      }
      assert.equal(nb.packets, expect, `${id} ${JSON.stringify(opts.protos || opts.range || "all")}`);
    }
  }
});
