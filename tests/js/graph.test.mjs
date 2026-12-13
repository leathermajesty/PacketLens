// Communication graph: attribution of every packet, explicit limits and grouping, stable ids,
// filtered graphs, search, the node== filter and the layout.
import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeBlob, filterIndices } from "../../app/js/core/pipeline.js";
import { graphMapping, buildGraph, searchGraph, groupMembers, srcNode, dstNode } from "../../app/js/core/graph.js";
import { forceLayout } from "../../app/js/core/layout.js";
import { fixture, bytesBlob, pcapHeader, pcapRecord, udpFrame } from "./helpers.mjs";

const { an } = await analyzeBlob(fixture("protocols.pcap"));
an.graphMap = graphMapping(an);
const G = buildGraph(an, { mapping: an.graphMap });
const node = (id) => G.nodes.find((n) => n.id === id);
const byMac = (mac) => G.nodes.find((n) => n.mac === mac);

test("every packet is attributed: edges + same-node + unplaced = all packets", () => {
  const onEdges = G.edges.reduce((s, e) => s + e.pkts, 0);
  assert.equal(onEdges + G.stats.selfPkts + G.stats.unplacedPkts, G.stats.packets);
  assert.equal(G.stats.considered, 36);
});

test("devices, external endpoints and the multicast group are distinct node kinds", () => {
  const gw = byMac("00:00:5e:00:53:01");
  assert.equal(gw.kind, "device");
  assert.equal(gw.gateway, "observed");          // announced by DHCP
  assert.ok(gw.dhcp);
  const web = G.nodes.find((n) => n.ip === "203.0.113.80");
  assert.equal(web.kind, "host"); assert.equal(web.scope, "external");
  assert.equal(web.label, "www.example.com");
  assert.ok(!G.nodes.some((n) => n.ip === "0.0.0.0"), "0.0.0.0 is attributed to the sending device, not drawn");
  assert.ok(G.nodes.some((n) => n.id === "g:mcast"), "multicast/broadcast destinations are grouped by default");
});

test("external traffic connects the internal endpoint directly, not through the gateway (no forced star)", () => {
  const pc = byMac("00:00:5e:00:53:10"), web = G.nodes.find((n) => n.ip === "203.0.113.80");
  const e = G.edges.find((x) => [x.a, x.b].sort().join() === [pc.id, web.id].sort().join());
  assert.ok(e && e.pkts >= 15);
  assert.ok(e.protos.some(([p]) => p === "TLS"));
});

test("non-IP traffic (ARP, LLDP) appears on edges between devices and groups", () => {
  const pc = byMac("00:00:5e:00:53:10"), gw = byMac("00:00:5e:00:53:01");
  const e = G.edges.find((x) => [x.a, x.b].sort().join() === [pc.id, gw.id].sort().join());
  assert.ok(e.protos.some(([p]) => p === "ARP"));
  assert.ok(G.edges.some((x) => x.b === "g:mcast" || x.a === "g:mcast"));
});

test("limits are explicit and grouping is counted", () => {
  const m = graphMapping(an, { limits: { maxLocal: 1, maxExternal: 1 } });
  const g = buildGraph(an, { mapping: m });
  assert.equal(g.stats.shown.local, 1);
  assert.equal(g.stats.totals.local, 3);
  assert.equal(g.stats.members["g:local"], 2);
  assert.equal(g.stats.shown.external, 1);
  assert.equal(g.stats.members["g:ext"], g.stats.totals.external - 1);
  assert.equal(g.nodes.find((n) => n.id === "g:local").members, 2);
  // The gateway/DHCP server is prioritised for the one local slot.
  assert.equal(g.nodes.find((n) => n.kind === "device").mac, "00:00:5e:00:53:01");
  const onEdges = g.edges.reduce((s, e) => s + e.pkts, 0);
  assert.equal(onEdges + g.stats.selfPkts + g.stats.unplacedPkts, g.stats.packets, "grouping never loses packets");
});

test("internal endpoints without a device can't bypass the budget (raw-IP capture)", async () => {
  const records = [];
  for (let k = 0; k < 40; k++) records.push(pcapRecord(udpFrame({ src: [10, 0, 0, 1 + k], dst: [10, 0, 1, 1], dport: 9 }).subarray(14)));
  const { an: raw } = await analyzeBlob(bytesBlob(pcapHeader({ linktype: 101 }), ...records));
  const m = graphMapping(raw, { limits: { maxLocal: 10 } });
  const g = buildGraph(raw, { mapping: m });
  assert.equal(g.nodes.filter((n) => n.kind !== "group").length, 10);
  assert.equal(g.stats.members["g:local"], 31);
  assert.equal(g.edges.reduce((s, e) => s + e.pkts, 0) + g.stats.selfPkts + g.stats.unplacedPkts, 40);
});

test("expanding a group reveals members and keeps existing ids", () => {
  const small = graphMapping(an, { limits: { maxExternal: 1, expandStep: 2 } });
  const big = graphMapping(an, { limits: { maxExternal: 1, expandStep: 2 }, expanded: { "g:ext": 1 } });
  assert.equal(big.shown.external, 3);
  for (const id of small.ids) if (id !== "g:ext") assert.ok(big.index.has(id), `${id} kept`);
});

test("mapping is deterministic", () => {
  const a = graphMapping(an), b = graphMapping(an);
  assert.deepEqual(a.ids, b.ids);
});

test("filtered graphs: by protocol, expression and time keep the same node ids", () => {
  const dns = buildGraph(an, { mapping: an.graphMap, protos: ["DNS"] });
  assert.equal(dns.stats.considered, 3);
  assert.deepEqual(dns.nodes.map((n) => n.id), G.nodes.map((n) => n.id));
  assert.ok(dns.nodes.filter((n) => n.pkts > 0).length < G.nodes.filter((n) => n.pkts > 0).length);
  const tls = buildGraph(an, { mapping: an.graphMap, expr: "tls" });
  assert.equal(tls.stats.considered, 2);
  const early = buildGraph(an, { mapping: an.graphMap, range: [0, 1.0] });
  assert.equal(early.stats.considered, 5);                    // packets at 0, .25, .5, .75, 1.0 s
  assert.throws(() => buildGraph(an, { mapping: an.graphMap, expr: "port ==" }));
});

test("node== filter matches packets drawn on that node, edges via two nodes", () => {
  const pc = byMac("00:00:5e:00:53:10"), web = G.nodes.find((n) => n.ip === "203.0.113.80");
  const e = G.edges.find((x) => [x.a, x.b].sort().join() === [pc.id, web.id].sort().join());
  const hits = filterIndices(an, `node==${pc.id} and node==${web.id}`);
  assert.equal(hits.length, e.pkts);
  assert.equal(filterIndices(an, "node==g:mcast").length, node("g:mcast").pkts);
  assert.throws(() => filterIndices(an, "node==nope"));
  for (const i of hits) assert.ok([srcNode(an, an.graphMap, i), dstNode(an, an.graphMap, i)].includes(an.graphMap.index.get(pc.id)));
});

test("search covers addresses and names that are grouped, and reports their node", () => {
  const m = graphMapping(an, { limits: { maxExternal: 0 } });
  const r = searchGraph(an, m, "example.com");
  assert.ok(r.some((x) => x.ip === "203.0.113.80" && x.node === "g:ext"));
  assert.ok(searchGraph(an, m, "53:20").some((x) => x.what === "device"));
  assert.deepEqual(searchGraph(an, m, ""), []);
  const hit = r.find((x) => x.ip === "203.0.113.80");
  const pinned = graphMapping(an, { limits: { maxExternal: 0 }, pinned: [hit.unit] });
  assert.ok(pinned.index.has(hit.unit), "a pinned search result is drawn individually");
  assert.equal(pinned.shown.external, 1);
  const members = groupMembers(an, m, "g:ext");
  assert.ok(members.some((x) => x.ip === "203.0.113.80"));
});

test("layout: deterministic, finite, no overlaps, pinned nodes stay put", () => {
  const ids = G.nodes.map((n) => n.id);
  const idx = new Map(ids.map((id, i) => [id, i]));
  const radius = Float32Array.from(G.nodes, (n) => 6 + Math.log10(1 + n.bytes));
  const links = Uint32Array.from(G.edges.flatMap((e) => [idx.get(e.a), idx.get(e.b)]));
  const weight = new Float32Array(G.edges.length).fill(1);
  const g = { ids, radius, links, weight };
  for (const dims of [2, 3]) {
    const p1 = forceLayout(g, dims), p2 = forceLayout(g, dims);
    assert.deepEqual([...p1], [...p2]);
    assert.ok(p1.every(Number.isFinite));
    for (let i = 0; i < ids.length; i++) for (let j = i + 1; j < ids.length; j++) {
      let d = 0; for (let k = 0; k < dims; k++) d += (p1[i * dims + k] - p1[j * dims + k]) ** 2;
      assert.ok(Math.sqrt(d) >= radius[i] + radius[j], `${ids[i]} overlaps ${ids[j]}`);
    }
    const pinned = new Uint8Array(ids.length).fill(1); pinned[0] = 0;
    const init = Float32Array.from(p1); init.fill(NaN, 0, dims);
    const p3 = forceLayout(g, dims, init, pinned);
    for (let k = dims; k < p1.length; k++) assert.equal(p3[k], p1[k]);
  }
});

test("expansion can't exceed the hard rendering cap", async () => {
  const records = [];
  for (let k = 0; k < 300; k++) records.push(pcapRecord(udpFrame({ src: [10, 0, k >> 8, k & 255], dst: [10, 1, 0, 1], dport: 9 }).subarray(14)));
  const { an: raw } = await analyzeBlob(bytesBlob(pcapHeader({ linktype: 101 }), ...records));
  const limits = { maxLocal: 10, maxExternal: 5, expandStep: 50, maxTotal: 60 };
  const m = graphMapping(raw, { limits, expanded: { "g:local": 999 } });
  assert.equal(m.shown.local, 60, "10 configured + 50 granted, then the cap");
  assert.ok(m.atCap);
  const g = buildGraph(raw, { mapping: m });
  assert.ok(g.nodes.filter((n) => n.kind !== "group").length <= 60);
  assert.equal(g.stats.members["g:local"], 301 - 60);
  assert.equal(g.edges.reduce((s, e) => s + e.pkts, 0) + g.stats.selfPkts + g.stats.unplacedPkts, 300, "still nothing lost");
});
