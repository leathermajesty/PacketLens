// Benchmark the analysis engine on synthetic captures of several sizes.
//
//   node --expose-gc tools/bench.mjs [packetCounts...]       default: 10000 100000 1000000
//
// Captures are generated (documentation addresses only) into the OS temp directory, read back
// through fs.openAsBlob (the same Blob slicing path the browser uses), then analysed and
// filtered. Prints a Markdown table of measured numbers; nothing is estimated.
import { openAsBlob, writeFileSync, unlinkSync } from "node:fs";
import { tmpdir, cpus, totalmem } from "node:os";
import { join } from "node:path";
import { analyzeBlob, filterIndices, packetRows } from "../app/js/core/pipeline.js";

const counts = process.argv.slice(2).map(Number).filter(Boolean);
if (!counts.length) counts.push(10_000, 100_000, 1_000_000);

// ---------------------------------------------------------------- capture generator
function makeCapture(n) {
  let seed = 42;
  const rnd = (k) => ((seed = (seed * 1664525 + 1013904223) >>> 0) % k);
  const chunks = [];
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(0xa1b2c3d4, 0); hdr.writeUInt16LE(2, 4); hdr.writeUInt16LE(4, 6); hdr.writeUInt32LE(262144, 16); hdr.writeUInt32LE(1, 20);
  chunks.push(hdr);
  const dnsQ = Buffer.from([0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 119, 119, 119, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1]);
  let t = 1_700_000_000 * 1e6;
  let bytes = 24;
  for (let i = 0; i < n; i++) {
    t += 50 + rnd(2000);
    const local = 10 + rnd(200), remote = rnd(250), kind = rnd(100);
    let l4, proto, payload;
    if (kind < 5) {                    // ARP request
      const f = Buffer.alloc(42);
      Buffer.from([255, 255, 255, 255, 255, 255, 0, 0, 0x5e, 0, 0x53, local]).copy(f, 0); f.writeUInt16BE(0x0806, 12);
      Buffer.from([0, 1, 8, 0, 6, 4, 0, 1, 0, 0, 0x5e, 0, 0x53, local, 192, 0, 2, local, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1]).copy(f, 14);
      push(f); continue;
    }
    if (kind < 20) { proto = 17; payload = dnsQ; dnsQ.writeUInt16BE(i & 0xffff, 0); l4 = udp(40000 + (i % 2000), 53, payload); }
    else if (kind < 30) { proto = 17; payload = Buffer.alloc(80 + rnd(1100)); payload[0] = 0x40; l4 = udp(50000 + (local % 1000), 443, payload); }
    else { proto = 6; payload = Buffer.alloc(kind < 60 ? 0 : 200 + rnd(1200)); l4 = tcp(30000 + ((local * 7 + remote) % 20000), 443, kind < 35 ? 0x02 : 0x18, payload); }
    const out = rnd(2) === 0;
    const a = [192, 0, 2, local], b = [203, 0, 113, remote];
    const ip = Buffer.alloc(20); ip[0] = 0x45; ip.writeUInt16BE(20 + l4.length, 2); ip[8] = 64; ip[9] = proto;
    Buffer.from(out ? a : b).copy(ip, 12); Buffer.from(out ? b : a).copy(ip, 16);
    const eth = Buffer.alloc(14);
    Buffer.from(out ? [0, 0, 0x5e, 0, 0x53, 1, 0, 0, 0x5e, 0, 0x53, local] : [0, 0, 0x5e, 0, 0x53, local, 0, 0, 0x5e, 0, 0x53, 1]).copy(eth, 0);
    eth.writeUInt16BE(0x0800, 12);
    push(Buffer.concat([eth, ip, l4]));
  }
  return { chunks, bytes };
  function push(frame) {
    const r = Buffer.alloc(16);
    r.writeUInt32LE(Math.floor(t / 1e6), 0); r.writeUInt32LE(t % 1e6, 4); r.writeUInt32LE(frame.length, 8); r.writeUInt32LE(frame.length, 12);
    chunks.push(r, frame); bytes += 16 + frame.length;
  }
  function udp(sp, dp, pl) { const h = Buffer.alloc(8); h.writeUInt16BE(sp, 0); h.writeUInt16BE(dp, 2); h.writeUInt16BE(8 + pl.length, 4); return Buffer.concat([h, pl]); }
  function tcp(sp, dp, flags, pl) { const h = Buffer.alloc(20); h.writeUInt16BE(sp, 0); h.writeUInt16BE(dp, 2); h.writeUInt32BE(1, 4); h[12] = 0x50; h[13] = flags; h.writeUInt16BE(65535, 14); return Buffer.concat([h, pl]); }
}

const mb = (x) => (x / 1048576).toFixed(0);
const rows = [];
for (const n of counts) {
  const file = join(tmpdir(), `packetlens-bench-${n}.pcap`);
  const { chunks, bytes } = makeCapture(n);
  writeFileSync(file, Buffer.concat(chunks));
  chunks.length = 0;
  globalThis.gc?.();
  const heap0 = process.memoryUsage().heapUsed;
  const blob = await openAsBlob(file);
  const t0 = performance.now();
  const { an, summary } = await analyzeBlob(blob, { maxPackets: 5_000_000 });
  const t1 = performance.now();
  globalThis.gc?.();
  const heap1 = process.memoryUsage().heapUsed, rss = process.memoryUsage().rss;
  const f0 = performance.now(); const hits = filterIndices(an, "tcp and ip==203.0.113.0/25 and not syn"); const f1 = performance.now();
  const r0 = performance.now(); await packetRows(blob, an, Array.from({ length: 200 }, (_, k) => Math.floor((k * an.n) / 200))); const r1 = performance.now();
  rows.push({ n, size: bytes, total: t1 - t0, parse: summary.timing.parseMs, finish: summary.timing.finishMs, heap: heap1 - heap0, rss, filter: f1 - f0, hits: hits.length, rowsMs: r1 - r0,
    devices: summary.counts.devices, hosts: summary.counts.hosts, flows: summary.counts.flows });
  unlinkSync(file);
}

console.log(`Node ${process.version}, ${cpus()[0].model}, ${cpus().length} cores, ${mb(totalmem())} MB RAM${globalThis.gc ? "" : " (run with --expose-gc for heap numbers)"}\n`);
console.log("| Packets | File | Analyse (total) | Rate | Heap retained | Process RSS | Filter | 200 table rows | Hosts / flows |");
console.log("|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
for (const r of rows) {
  console.log(`| ${r.n.toLocaleString("en")} | ${mb(r.size)} MB | ${(r.total / 1000).toFixed(2)} s (finish ${r.finish} ms) | ${Math.round(r.n / (r.total / 1000)).toLocaleString("en")} pkt/s | ${mb(r.heap)} MB | ${mb(r.rss)} MB | ${r.filter.toFixed(0)} ms (${r.hits.toLocaleString("en")} hits) | ${r.rowsMs.toFixed(0)} ms | ${r.hosts.toLocaleString("en")} / ${r.flows.toLocaleString("en")} |`);
}
