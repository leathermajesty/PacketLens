// Benchmark the Time Machine queries: time index build, memory, seeking, histograms, playback
// batches, event lookup and time-windowed graphs, on synthetic captures.
//
//   node --expose-gc tools/bench_timeline.mjs
//
// Captures: 10k / 170k / 1M packets (steady traffic), a 3-day capture with long idle gaps, and
// one with 10% of packets out of order. Raw-IP link type, private 10.0.0.0/8 and RFC 5737
// documentation addresses only; nothing is real. Prints measured numbers only.
import { openAsBlob, writeFileSync, unlinkSync } from "node:fs";
import { tmpdir, cpus } from "node:os";
import { join } from "node:path";
import { analyzeBlob, filterIndices } from "../app/js/core/pipeline.js";
import { graphMapping, buildGraph, srcNode, dstNode } from "../app/js/core/graph.js";
import { TimeIndex, playbackBatch } from "../app/js/core/timeline.js";

function makeCapture(n, internal, { gaps = 0, gapSec = 0, disorder = 0 } = {}) {
  let seed = 11;
  const rnd = (k) => ((seed = (seed * 1664525 + 1013904223) >>> 0) % k);
  const ext = [[192, 0, 2], [198, 51, 100], [203, 0, 113]];
  const chunks = [];
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(0xa1b2c3d4, 0); hdr.writeUInt16LE(2, 4); hdr.writeUInt16LE(4, 6); hdr.writeUInt32LE(65535, 16); hdr.writeUInt32LE(101, 20);
  chunks.push(hdr);
  let t = 1_700_000_000 * 1e6;
  const gapAt = gaps ? Math.floor(n / (gaps + 1)) : Infinity;
  for (let i = 0; i < n; i++) {
    t += 20 + rnd(500);
    if (i && i % gapAt === 0) t += gapSec * 1e6;                       // a silent stretch
    let ts = t;
    if (disorder && rnd(1000) < disorder * 1000) ts -= rnd(200_000);    // up to 200 ms early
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
    r.writeUInt32LE(Math.floor(ts / 1e6), 0); r.writeUInt32LE(ts % 1e6, 4); r.writeUInt32LE(frame.length, 8); r.writeUInt32LE(frame.length, 12);
    chunks.push(r, frame);
  }
  return chunks;
}

const specs = [
  { name: "10k", n: 10_000, internal: 500 },
  { name: "170k", n: 170_000, internal: 5000 },
  { name: "1M", n: 1_000_000, internal: 20000 },
  { name: "3 days, idle gaps", n: 200_000, internal: 2000, gaps: 5, gapSec: 12 * 3600 },
  { name: "10% out of order", n: 170_000, internal: 5000, disorder: 0.1 },
];

let seed = 3;
const rnd = () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 2 ** 32);
const stats = (xs) => { const s = [...xs].sort((a, b) => a - b); return { med: s[Math.floor(s.length / 2)], p95: s[Math.floor(s.length * 0.95)], max: s[s.length - 1] }; };
const time = (fn) => { const t = performance.now(); const v = fn(); return [v, performance.now() - t]; };
const f2 = (x) => (x < 0.1 ? x.toFixed(3) : x < 10 ? x.toFixed(2) : x.toFixed(0));

const rows = [];
for (const spec of specs) {
  const path = join(tmpdir(), `packetlens-timeline-${spec.n}-${spec.gaps || 0}-${spec.disorder || 0}.pcap`);
  writeFileSync(path, Buffer.concat(makeCapture(spec.n, spec.internal, spec)));
  global.gc?.();
  const { an } = await analyzeBlob(await openAsBlob(path));
  unlinkSync(path);
  global.gc?.();
  const heap0 = process.memoryUsage().heapUsed + process.memoryUsage().arrayBuffers;
  const ti = new TimeIndex(an);
  global.gc?.();
  const heap1 = process.memoryUsage().heapUsed + process.memoryUsage().arrayBuffers;
  const span = ti.end - ti.start;
  const at = () => ti.start + rnd() * span;

  // Seek: packets processed at a random time (binary search), 10 000 times.
  const seekUs = [];
  for (let k = 0; k < 10000; k++) { const x = at(); const t = performance.now(); ti.processedAt(x); seekUs.push((performance.now() - t) * 1000); }

  // Histograms: whole capture and a 1% zoom, 800 bins; then the same with a protocol filter.
  ti.cache.clear();
  const [, hAll] = time(() => ti.histogram(ti.start, ti.end, 800));
  const z0 = at();
  const [, hZoom] = time(() => ti.histogram(z0, z0 + span / 100, 800));
  const [, hCached] = time(() => ti.histogram(ti.start, ti.end, 800));
  const dns = new Set(filterIndices(an, "dns"));
  const [, hFilt] = time(() => ti.histogram(ti.start, ti.end, 800, { test: (i) => dns.has(i), key: "dns" }));

  // Playback batches: the window the player asks for (2 s of wall time × speed).
  const m = graphMapping(an); an.graphMap = m;
  const nodeOf = { src: (i) => srcNode(an, m, i), dst: (i) => dstNode(an, m, i) };
  const batch = {};
  for (const speed of [1, 10, 100]) {
    const ms = [], kept = [], modes = new Set();
    for (let k = 0; k < 40; k++) {
      const t0 = at();
      const [b, dt] = time(() => playbackBatch(an, ti, nodeOf, { t0, t1: t0 + 2 * speed, maxScan: 200_000 }));
      ms.push(dt); kept.push(b.kept); modes.add(b.mode);
    }
    batch[speed] = { ...stats(ms), kept: stats(kept).max, modes: [...modes].join("/") };
  }
  // Next / previous first-observation event.
  const evUs = [];
  for (let k = 0; k < 2000; k++) { const t = performance.now(); ti.event(at(), k % 2 ? 1 : -1); evUs.push((performance.now() - t) * 1000); }
  // Window-mode graph: 1% and 10% of the capture, via the index.
  const w0 = at();
  const [g1, gw1] = time(() => buildGraph(an, { mapping: m, range: [w0, w0 + span / 100], timeIndex: ti }));
  const [g10, gw10] = time(() => buildGraph(an, { mapping: m, range: [w0, w0 + span / 10], timeIndex: ti }));
  const [, gFull] = time(() => buildGraph(an, { mapping: m }));
  // Idle gaps found (≥ 1 h) — for the long capture.
  const [gp, tGaps] = time(() => ti.gaps(3600, 100));

  rows.push({ spec, n: an.n, span, sorted: ti.sortedOnInput, build: ti.buildMs, bytes: ti.bytes, heap: heap1 - heap0, events: ti.events.length,
    seek: stats(seekUs), hAll, hZoom, hCached, hFilt, batch, ev: stats(evUs), gw1, gw10, gFull, g1: g1.stats.considered, g10: g10.stats.considered, gaps: gp.length, tGaps });
}

console.log(`Node ${process.version} · ${cpus()[0].model} · ${cpus().length} cores\n`);
console.log("| Capture | Packets | Span | In order | Index build | Index size | Heap Δ | Seek med / p95 | Events |");
console.log("|---|---:|---:|:-:|---:|---:|---:|---:|---:|");
for (const r of rows) console.log(`| ${r.spec.name} | ${r.n.toLocaleString("en-US")} | ${r.span > 7200 ? `${(r.span / 86400).toFixed(2)} d` : `${r.span.toFixed(0)} s`} | ${r.sorted ? "yes" : "no"} | ${f2(r.build)} ms | ${(r.bytes / 1e6).toFixed(2)} MB (${(r.bytes / r.n).toFixed(1)} B/pkt) | ${(r.heap / 1e6).toFixed(1)} MB | ${f2(r.seek.med)} / ${f2(r.seek.p95)} µs | ${r.events.toLocaleString("en-US")} |`);
console.log("\n| Capture | Histogram whole (800 bins) | 1% zoom | cached | DNS-filtered whole | Event lookup med / p95 | Idle gaps ≥ 1 h |");
console.log("|---|---:|---:|---:|---:|---:|---:|");
for (const r of rows) console.log(`| ${r.spec.name} | ${f2(r.hAll)} ms | ${f2(r.hZoom)} ms | ${f2(r.hCached)} ms | ${f2(r.hFilt)} ms | ${f2(r.ev.med)} / ${f2(r.ev.p95)} µs | ${r.gaps} (${f2(r.tGaps)} ms) |`);
console.log("\n| Capture | Batch 1× (2 s) med / max | 10× (20 s) med / max | 100× (200 s) med / max | Max kept / mode at 100× | Window graph 1% / 10% / full |");
console.log("|---|---:|---:|---:|---:|---:|");
for (const r of rows) {
  const b = r.batch;
  console.log(`| ${r.spec.name} | ${f2(b[1].med)} / ${f2(b[1].max)} ms | ${f2(b[10].med)} / ${f2(b[10].max)} ms | ${f2(b[100].med)} / ${f2(b[100].max)} ms | ${b[100].kept} / ${b[100].modes} | ${f2(r.gw1)} / ${f2(r.gw10)} / ${f2(r.gFull)} ms |`);
}
