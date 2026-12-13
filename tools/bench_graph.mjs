// Benchmark the topology pipeline: analysis, graph mapping/aggregation, layout, search and the
// node== filter, on synthetic captures with many endpoints.
//
//   node --expose-gc tools/bench_graph.mjs [packets:internalHosts ...]
//   default: 10000:500 170000:5000 1000000:20000
//
// Captures use the raw-IP link type (no MAC addresses), so every internal address is an IP
// endpoint without a device: the case that used to bypass the topology budget. Addresses are
// private 10.0.0.0/8 (internal) and RFC 5737 documentation ranges (external); nothing is real.
// Prints measured numbers only.
import { openAsBlob, writeFileSync, unlinkSync } from "node:fs";
import { tmpdir, cpus } from "node:os";
import { join } from "node:path";
import { analyzeBlob, filterIndices } from "../app/js/core/pipeline.js";
import { graphMapping, buildGraph, searchGraph } from "../app/js/core/graph.js";
import { forceLayout } from "../app/js/core/layout.js";

const specs = (process.argv.slice(2).length ? process.argv.slice(2) : ["10000:500", "170000:5000", "1000000:20000"])
  .map((s) => s.split(":").map(Number));

export function makeCapture(n, internal) {
  let seed = 7;
  const rnd = (k) => ((seed = (seed * 1664525 + 1013904223) >>> 0) % k);
  const ext = [[192, 0, 2], [198, 51, 100], [203, 0, 113]];
  const chunks = [];
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(0xa1b2c3d4, 0); hdr.writeUInt16LE(2, 4); hdr.writeUInt16LE(4, 6); hdr.writeUInt32LE(65535, 16); hdr.writeUInt32LE(101, 20);
  chunks.push(hdr);
  let t = 1_700_000_000 * 1e6;
  for (let i = 0; i < n; i++) {
    t += 20 + rnd(500);
    // Skewed popularity: a few busy hosts, a long tail.
    const h = Math.floor(internal * Math.pow(rnd(10000) / 10000, 3));
    const a = [10, 1 + (h >> 16), (h >> 8) & 255, h & 255];
    const toExternal = rnd(100) < 70;
    const p = rnd(256 * 3);
    const b = toExternal ? [...ext[Math.floor(p / 256)], p % 256] : [10, 1, 0, 1 + rnd(20)];
    const udp = rnd(100) < 30;
    const l4 = Buffer.alloc(udp ? 8 + 40 : 20 + rnd(400));
    l4.writeUInt16BE(30000 + rnd(20000), 0); l4.writeUInt16BE(udp ? 53 : 443, 2);
    if (udp) l4.writeUInt16BE(l4.length, 4); else { l4[12] = 0x50; l4[13] = 0x18; }
    const ip = Buffer.alloc(20); ip[0] = 0x45; ip.writeUInt16BE(20 + l4.length, 2); ip[8] = 64; ip[9] = udp ? 17 : 6;
    const out = rnd(2) === 0;
    Buffer.from(out ? a : b).copy(ip, 12); Buffer.from(out ? b : a).copy(ip, 16);
    const frame = Buffer.concat([ip, l4]);
    const r = Buffer.alloc(16);
    r.writeUInt32LE(Math.floor(t / 1e6), 0); r.writeUInt32LE(t % 1e6, 4); r.writeUInt32LE(frame.length, 8); r.writeUInt32LE(frame.length, 12);
    chunks.push(r, frame);
  }
  return chunks;
}

if (import.meta.url === `file://${process.argv[1]}`) await main();

async function main() {
const time = (fn) => { const t = performance.now(); const v = fn(); return [v, performance.now() - t]; };
const rows = [];
for (const [n, internal] of specs) {
  const path = join(tmpdir(), `packetlens-graph-${n}.pcap`);
  writeFileSync(path, Buffer.concat(makeCapture(n, internal)));
  global.gc?.();
  const t0 = performance.now();
  const { an } = await analyzeBlob(await openAsBlob(path));
  const analyse = performance.now() - t0;
  const [m, tMap] = time(() => graphMapping(an));
  an.graphMap = m;
  const [g, tBuild] = time(() => buildGraph(an, { mapping: m }));
  const [, tProto] = time(() => buildGraph(an, { mapping: m, protos: ["DNS"] }));
  const ids = g.nodes.map((x) => x.id), idx = new Map(ids.map((id, i) => [id, i]));
  const graph = {
    ids, radius: Float32Array.from(g.nodes, (x) => 4 + 2.6 * Math.log10(1 + x.bytes / 200)),
    links: Uint32Array.from(g.edges.flatMap((e) => [idx.get(e.a), idx.get(e.b)])),
    weight: Float32Array.from(g.edges, (e) => Math.min(1.5, Math.log10(1 + e.pkts) / 3)),
  };
  const [, tL3] = time(() => forceLayout(graph, 3));
  const [, tL2] = time(() => forceLayout(graph, 2));
  const [, tSearch] = time(() => searchGraph(an, m, "10.1.0.7"));
  const [hits, tNode] = time(() => filterIndices(an, `node==${g.nodes[0].id}`));
  const placed = g.edges.reduce((s, e) => s + e.pkts, 0) + g.stats.selfPkts + g.stats.unplacedPkts;
  rows.push({ n, internal: an.hosts.length, nodes: g.nodes.length, edges: g.edges.length, grouped: g.stats.members, analyse, tMap, tBuild, tProto, tL3, tL2, tSearch, tNode, hits: hits.length, ok: placed === n });
  unlinkSync(path);
}
console.log(`Node ${process.version}, ${cpus()[0].model}\n`);
console.log("| Packets | IP endpoints | Drawn nodes | Edges | Grouped (local / ext) | Analyse | Mapping | Graph | Graph (DNS only) | Layout 3D | Layout 2D | Search | node== filter | All packets attributed |");
console.log("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:-:|");
const ms = (x) => (x < 1000 ? `${x.toFixed(0)} ms` : `${(x / 1000).toFixed(2)} s`);
for (const r of rows) {
  console.log(`| ${r.n.toLocaleString("en-US")} | ${r.internal.toLocaleString("en-US")} | ${r.nodes} | ${r.edges.toLocaleString("en-US")} | ${r.grouped["g:local"].toLocaleString("en-US")} / ${r.grouped["g:ext"].toLocaleString("en-US")} | ${ms(r.analyse)} | ${ms(r.tMap)} | ${ms(r.tBuild)} | ${ms(r.tProto)} | ${ms(r.tL3)} | ${ms(r.tL2)} | ${ms(r.tSearch)} | ${ms(r.tNode)} | ${r.ok ? "yes" : "NO"} |`);
}
}
