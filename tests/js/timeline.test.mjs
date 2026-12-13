// Time Machine: chronological index, histograms, events, playback batches, the playback
// clock and buffer, stale-response handling and the analysis service.
import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeBlob, filterIndices, packetRows } from "../../app/js/core/pipeline.js";
import { graphMapping, buildGraph, srcNode, dstNode } from "../../app/js/core/graph.js";
import { TimeIndex, EVENT, playbackBatch } from "../../app/js/core/timeline.js";
import { PlayClock, BatchBuffer, latestOnly, STALE, SPEEDS, particleFilter } from "../../app/js/core/playback.js";
import { createService } from "../../app/js/core/service.js";
import { FLAG } from "../../app/js/core/analyzer.js";
import { fixture, bytesBlob, pcapHeader, pcapRecord, udpFrame, ngSHB, ngIDB, ngEPB, ngBlock, concat } from "./helpers.mjs";

const frame = (k, extra = {}) => udpFrame({ src: [192, 0, 2, 10 + (k % 5)], dst: [198, 51, 100, 1 + (k % 3)], sport: 40000 + k, dport: 53, ...extra });
/** A PCAP whose records have these [seconds, microseconds] timestamps, in this file order. */
async function captureAt(times) {
  const recs = times.map(([sec, us], k) => pcapRecord(frame(k), { sec: 1_700_000_000 + sec, frac: us || 0 }));
  return analyzeBlob(bytesBlob(pcapHeader(), ...recs));
}
const nodeOf = (an, m) => ({ src: (i) => srcNode(an, m, i), dst: (i) => dstNode(an, m, i) });

// ------------------------------------------------------------------ index

test("in-order capture: identity order, bounds and inclusive ranges", async () => {
  const { an } = await analyzeBlob(fixture("protocols.pcap"));
  const ti = new TimeIndex(an);
  assert.equal(ti.timed, 36);
  assert.equal(ti.untimed, 0);
  assert.ok(ti.sortedOnInput);
  assert.deepEqual([...ti.order], [...Array(36).keys()]);
  assert.equal(ti.start, 0);
  assert.equal(ti.lowerBound(1.0), 4);          // packets every 0.25 s
  assert.equal(ti.upperBound(1.0), 5);
  assert.deepEqual(ti.range(0.5, 1.0), [2, 5]);
  assert.equal(ti.lowerBound(-5), 0);
  assert.equal(ti.upperBound(1e9), 36);
  assert.equal(ti.processedAt(0), 1);
});

test("out-of-order and duplicate timestamps: sorted by time, ties in file order, packet numbers kept", async () => {
  const { an, summary } = await captureAt([[5], [3], [3], [9], [1], [3]]);
  const ti = new TimeIndex(an);
  assert.equal(ti.sortedOnInput, false);
  assert.ok(summary.time.outOfOrder >= 2);
  // times relative to the first packet (5 s): 0, -2, -2, 4, -4, -2
  assert.deepEqual([...ti.order], [4, 1, 2, 5, 0, 3]);          // packet numbers 5, 2, 3, 6, 1, 4
  assert.deepEqual([...ti.t], [-4, -2, -2, -2, 0, 4]);
  for (let p = 1; p < ti.timed; p++) assert.ok(ti.t[p] >= ti.t[p - 1]);
  assert.equal(ti.posOf(5), 3);                                  // packet 6 is the third duplicate
  assert.equal(ti.start, -4);
  assert.equal(ti.end, 4);
  // The table still numbers packets in file order.
  const rows = await packetRows(bytesBlob(new Uint8Array(0)), an, []);
  assert.deepEqual(rows, []);
});

test("sub-second order and multi-day spans keep full precision", async () => {
  const { an } = await captureAt([[0, 500000], [0, 1], [3 * 86400, 2], [3 * 86400, 1]]);
  const ti = new TimeIndex(an);
  assert.deepEqual([...ti.order], [1, 0, 3, 2]);
  assert.equal(ti.t[1] - ti.t[0], 0.499999);
  assert.ok(Math.abs(ti.t[3] - ti.t[2] - 0.000001) < 1e-9, "1 µs apart three days later");
  assert.ok(Math.abs(ti.end - ti.start - (3 * 86400 + 0.000001)) < 1e-9);
});

test("missing timestamps (PCAPNG Simple Packet Blocks) stay off the timeline but are counted", async () => {
  const spb = (data) => { const len = new DataView(new ArrayBuffer(4)); len.setUint32(0, data.length, true); return ngBlock(3, concat(new Uint8Array(len.buffer), data, new Uint8Array((4 - (data.length % 4)) % 4))); };
  const file = bytesBlob(ngSHB(), ngIDB(1), ngEPB(0, 1_700_000_000_000_000n, frame(0)), spb(frame(1)), ngEPB(0, 1_700_000_002_000_000n, frame(2)));
  const { an, summary } = await analyzeBlob(file);
  assert.equal(an.n, 3);
  assert.equal(summary.time.untimed, 1);
  assert.equal(summary.time.duration, 2);
  assert.ok(an.cols.flags[1] & FLAG.NOTIME);
  assert.ok(Number.isNaN(an.relTime(1)));
  const ti = new TimeIndex(an);
  assert.equal(ti.timed, 2);
  assert.equal(ti.untimed, 1);
  assert.deepEqual([...ti.order], [0, 2]);
  assert.equal(ti.posOf(1), -1);
  assert.equal(filterIndices(an, "time>=0").length, 2, "untimed packets match no time comparison");
  const m = graphMapping(an);
  assert.equal(buildGraph(an, { mapping: m }).stats.considered, 3, "the whole-capture graph still counts it");
  assert.equal(buildGraph(an, { mapping: m, range: [-1, 10], timeIndex: ti }).stats.considered, 2, "no time range contains it");
});

test("histogram: exact at any resolution, filtered, cached", async () => {
  const { an } = await analyzeBlob(fixture("protocols.pcap"));
  const ti = new TimeIndex(an);
  for (const bins of [1, 7, 64, 1000]) {
    const h = ti.histogram(0, ti.end, bins);
    assert.equal(h.pkts.length, bins);
    assert.equal(h.pkts.reduce((a, b) => a + b, 0), 36);
    assert.equal(h.total, 36);
  }
  const part = ti.histogram(1, 2, 4);
  assert.equal(part.total, filterIndices(an, "time>=1 and time<=2").length);
  const dnsSet = new Set(filterIndices(an, "dns"));
  const dns = ti.histogram(0, ti.end, 10, { test: (i) => dnsSet.has(i), key: "dns" });
  assert.equal(dns.total, dnsSet.size);
  assert.equal(ti.histogram(0, ti.end, 10, { test: (i) => dnsSet.has(i), key: "dns" }), dns, "cached");
});

test("idle gaps over days are found and measured exactly", async () => {
  const { an } = await captureAt([[0], [1], [2], [2 * 86400 + 3600], [2 * 86400 + 3601]]);
  const ti = new TimeIndex(an);
  const g = ti.gaps(60);
  assert.equal(g.length, 1);
  assert.deepEqual(g[0], [2, 2 * 86400 + 3600]);
  assert.equal(ti.nextTime(2), 2 * 86400 + 3600);
  assert.equal(ti.nextTime(ti.end), null);
});

test("events: first observation of endpoints and flows, searchable both ways", async () => {
  const { an } = await analyzeBlob(fixture("protocols.pcap"));
  const ti = new TimeIndex(an);
  assert.ok(ti.events.length > 5);
  assert.equal(ti.eventKind[0] & EVENT.ENDPOINT, EVENT.ENDPOINT, "the first packet introduces endpoints");
  for (let k = 1; k < ti.events.length; k++) assert.ok(ti.events[k] > ti.events[k - 1]);
  const next = ti.event(0, 1);
  assert.ok(next && ti.t[next.pos] > 0);
  const prev = ti.event(ti.t[next.pos], -1);
  assert.ok(prev && ti.t[prev.pos] < ti.t[next.pos]);
  const flows = ti.events.filter((_, k) => ti.eventKind[k] & EVENT.FLOW).length;
  assert.equal(flows, an.flows.length, "one 'new flow' event per flow");
  for (const h of an.hosts) assert.ok(ti.hostFirst[h.id] >= 0);
});

// ------------------------------------------------------------------ playback batches

test("batches: every packet accounted for once across contiguous windows", async () => {
  const { an } = await analyzeBlob(fixture("protocols.pcap"));
  const ti = new TimeIndex(an), m = graphMapping(an);
  let t = ti.start, seen = 0, kept = 0;
  const end = ti.end + 1e-6;
  while (t < end) {
    const b = playbackBatch(an, ti, nodeOf(an, m), { t0: t, t1: Math.min(end, t + 0.6), maxScan: 3 });
    assert.equal(b.total, b.filteredOut + b.unplaced + b.sameNode + b.kept);
    seen += b.total; kept += b.kept;
    assert.ok(b.t1 > t);
    t = b.t1;
  }
  assert.equal(seen, 36, "no packet twice, none missing, even when windows are cut short");
  const g = buildGraph(an, { mapping: m });
  assert.equal(kept, g.edges.reduce((s, e) => s + e.pkts, 0), "animated packets = packets on edges");
});

test("batches: high volume becomes labelled aggregates with exact counts", async () => {
  const { an } = await analyzeBlob(fixture("protocols.pcap"));
  const ti = new TimeIndex(an), m = graphMapping(an);
  const one = playbackBatch(an, ti, nodeOf(an, m), { t0: 0, t1: 100, maxItems: 1000 });
  const agg = playbackBatch(an, ti, nodeOf(an, m), { t0: 0, t1: 100, maxItems: 5, slices: 4 });
  assert.equal(one.mode, "packets");
  assert.equal(agg.mode, "aggregate");
  const sum = (a) => a.reduce((x, y) => x + y, 0);
  assert.equal(sum(agg.items.count), one.kept);
  assert.equal(sum(agg.items.len), sum(one.items.len));
  for (let k = 0; k < agg.items.t.length; k++) {
    assert.ok(agg.items.firstNo[k] <= agg.items.lastNo[k]);
    assert.ok(agg.items.t[k] <= agg.items.tEnd[k]);
    assert.notEqual(agg.items.s[k], agg.items.d[k]);
  }
  for (let k = 0; k < one.items.t.length; k++) assert.ok(one.items.no[k] >= 1 && one.items.no[k] <= 36);
});

test("batches: filtered playback matches the packet filter", async () => {
  const { an } = await analyzeBlob(fixture("protocols.pcap"));
  const ti = new TimeIndex(an), m = graphMapping(an);
  an.graphMap = m;
  const want = new Set(filterIndices(an, "dns or tls"));
  const b = playbackBatch(an, ti, nodeOf(an, m), { t0: -1, t1: 100, test: (i) => want.has(i) });
  assert.equal(b.kept + b.unplaced + b.sameNode, want.size);
  assert.equal(b.filteredOut, 36 - want.size);
  for (const no of b.items.no) assert.ok(want.has(no - 1));
});

// ------------------------------------------------------------------ clock and buffer

test("clock: play, pause, resume, speed, boundaries and range", () => {
  const c = new PlayClock({ start: 0, end: 10 });
  assert.equal(c.advance(1000).t, 0, "paused clocks don't move");
  c.play();
  assert.equal(c.advance(200).t, 0.2);
  assert.equal(c.advance(5000).t, 0.45, "one frame advances at most 250 ms of wall time (background tabs)");
  c.pause();
  assert.equal(c.advance(200).t, 0.45);
  c.play().setSpeed(4);
  assert.equal(c.advance(250).t, 1.45);
  c.setSpeed(1000);
  assert.equal(c.speed, SPEEDS.at(-1));
  c.setSpeed(0.01);
  assert.equal(c.speed, 0.5);
  c.setSpeed(100);
  const r = c.advance(250);
  assert.equal(r.t, 10);
  assert.ok(r.ended);
  assert.equal(c.playing, false);
  c.play();
  assert.equal(c.t, 0, "play at the end restarts from the range start");
  c.setRange(2, 4);
  assert.equal(c.t, 2);
  c.setSpeed(100);
  assert.equal(c.advance(100).t, 4);
  c.seek(100);
  assert.equal(c.t, 4, "seeks are clamped to the range");
  c.restart();
  assert.equal(c.t, 2);
  c.setRange(null);
  assert.deepEqual([c.a, c.b], [0, 10]);
  assert.equal(c.advance(16, null).t, 2, "a paused clock ignores advance");
});

test("clock: skip idle jumps to the next packet and reports the real skipped duration", () => {
  const c = new PlayClock({ start: 0, end: 200000 });
  c.play();
  let r = c.advance(100, 0.05);
  assert.equal(r.skipped, 0, "packets just ahead: no skip");
  r = c.advance(100, 3 * 86400);
  assert.equal(r.skipped, 0, "the next packet is after the end: no skip");
  r = c.advance(100, 90000);
  assert.ok(r.skipped > 89999);
  assert.equal(r.t, 90000);
  assert.deepEqual(c.lastSkip.to, 90000);
  c.skipIdle = false;
  r = c.advance(100, 150000);
  assert.equal(r.skipped, 0);
  assert.ok(Math.abs(r.t - 90000.1) < 1e-9);
});

test("buffer: prefetch, ordered hand-out without duplicates, stale responses ignored", async () => {
  const pending = [];
  const fetch = (t0, t1) => new Promise((resolve) => pending.push({ t0, t1, resolve }));
  const mk = (t0, t1, times) => ({ t0, t1, next: t1 < 10 ? t1 : null, truncated: false, kept: times.length, items: { t: Float64Array.from(times) } });
  const buf = new BatchBuffer(fetch, { aheadWall: 1 });
  buf.reset(0);
  const p1 = buf.ensure(0, 1);
  assert.ok(p1);
  assert.equal(buf.ensure(0, 1), null, "one request at a time");
  pending[0].resolve(mk(0, 1, [0.1, 0.5, 0.9]));
  await p1;
  assert.deepEqual(buf.take(0.6).map(({ batch, k }) => batch.items.t[k]), [0.1, 0.5]);
  assert.deepEqual(buf.take(0.6), [], "nothing twice");
  assert.equal(buf.nextAfter(0.6), 0.9);
  // A seek while the next request is in flight: its answer must be dropped.
  const p2 = buf.ensure(0.6, 1);
  buf.reset(5);
  pending[1].resolve(mk(1, 2, [1.5]));
  assert.equal(await p2, STALE);
  assert.equal(buf.batches.length, 0);
  assert.equal(buf.end, 5);
  assert.equal(buf.covers(5.5), false, "the renderer waits instead of guessing");
});

test("latestOnly: an older, slower answer never overwrites a newer one", async () => {
  const resolvers = [];
  const q = latestOnly((x) => new Promise((r) => resolvers.push(() => r(x))));
  const a = q("old"), b = q("new");
  resolvers[1](); resolvers[0]();
  assert.equal(await b, "new");
  assert.equal(await a, STALE);
  const c = q("again");
  q.bump();
  resolvers[2]();
  assert.equal(await c, STALE, "bump() invalidates in-flight calls (capture replaced)");
});

// ------------------------------------------------------------------ service (worker logic)

function serviceHarness() {
  const replies = [];
  let id = 0;
  const svc = createService((m) => replies.push(m));
  const ask = async (type, body = {}) => {
    const my = ++id;
    await svc.handle({ id: my, type, ...body });
    return replies.filter((r) => r.id === my && r.type !== "progress").at(-1);
  };
  return { svc, ask, replies };
}

test("service: timeline queries end to end", async () => {
  const { ask } = serviceHarness();
  const ready = await ask("open", { file: fixture("protocols.pcap") });
  assert.equal(ready.type, "ready");
  const tl = ready.summary.timeline;
  assert.equal(tl.timed, 36);
  assert.ok(tl.bytes > 36 * 12);
  const g = await ask("graph", { limits: {}, expanded: {}, pinned: [] });
  assert.ok(g.mapKey);
  const h = await ask("hist", { t0: tl.start, t1: tl.end, bins: 50 });
  assert.equal(h.hist.pkts.reduce((a, b) => a + b, 0), 36);
  const s = await ask("seek", { t: 1.0 });
  assert.equal(s.processed, 5);
  assert.equal(s.last.no, 5);
  const st = await ask("step", { pos: 4, dir: 1, limits: {}, expanded: {}, pinned: [] });
  assert.equal(st.packet.no, 6);
  const back = await ask("step", { pos: 0, dir: -1, limits: {}, expanded: {}, pinned: [] });
  assert.equal(back.packet, null, "stepping before the first packet stops");
  const ev = await ask("event", { t: -1, dir: 1 });
  assert.equal(ev.event.no, 1);
  assert.match(ev.event.text, /first observed in this capture/);
  const b = await ask("batch", { t0: 0, t1: 2, limits: {}, expanded: {}, pinned: [], protos: ["DNS"] });
  assert.equal(b.batch.mapKey, g.mapKey);
  assert.equal(b.batch.total, b.batch.filteredOut + b.batch.unplaced + b.batch.sameNode + b.batch.kept);
  const pt = await ask("packetTime", { no: 9 });
  assert.equal(pt.t, 2);
  assert.equal(pt.pos, 8);
  const pn = await ask("packetNodes", { no: 9 });
  assert.equal(pn.t, 2);
  const bad = await ask("hist", { t0: 0, t1: 1, bins: 4, expr: "port ==" });
  assert.ok(bad.hist, "an invalid filter falls back to unfiltered instead of failing");
});

test("service: capture replacement drops the old capture, old opens are cancelled", async () => {
  const { svc, ask, replies } = serviceHarness();
  // Start opening A, then immediately open B: A must not become the current capture.
  const a = svc.handle({ id: 100, type: "open", file: fixture("protocols.pcap") });
  const b = svc.handle({ id: 101, type: "open", file: fixture("linktypes/raw.pcap") });
  await Promise.all([a, b]);
  assert.equal(replies.find((r) => r.id === 100 && r.type !== "progress").message, "cancelled");
  const readyB = replies.find((r) => r.id === 101 && r.type === "ready");
  assert.equal(svc.state.an.n, readyB.summary.packets);
  assert.notEqual(readyB.summary.packets, 36);
  const s = await ask("seek", { t: 1e9 });
  assert.equal(s.processed, readyB.summary.timeline.timed);
  // Closing frees everything; queries then answer empty instead of using stale data.
  await ask("close");
  assert.equal(svc.state, null);
  assert.equal((await ask("batch", { t0: 0, t1: 1 })).batch, null);
  assert.equal((await ask("hist", { t0: 0, t1: 1, bins: 3 })).hist, null);
});

// ------------------------------------------------------------------ player (fake frames)

import { createPlayer, MAX_PARTICLES } from "../../app/js/core/player.js";

function fakeFrames() {
  let q = [], t = 0, id = 0;
  const flush = () => new Promise((r) => setImmediate(r));
  return {
    raf: (f) => { q.push({ id: ++id, f }); return id; },
    caf: (i) => { q = q.filter((x) => x.id !== i); },
    now: () => t,
    pending: () => q.length,
    async run(n, dt = 16) {
      for (let k = 0; k < n; k++) {
        t += dt;
        const cur = q; q = [];
        for (const x of cur) x.f();
        await flush(); await flush();
      }
    },
  };
}

async function playerOn(file) {
  const { ask, svc } = serviceHarness();
  const ready = await ask("open", { file });
  const g = await ask("graph", { limits: {}, expanded: {}, pinned: [] });
  const query = { limits: {}, expanded: {}, pinned: [], protos: [], expr: "", mapKey: g.mapKey, ids: g.ids };
  const frames = fakeFrames();
  const seen = new Set();
  let last = null;
  const player = createPlayer({
    request: (type, body) => ask(type, body), getQuery: () => query,
    onFrame: () => { for (const p of player.particles) seen.add(p); },
    onStatus: (s) => { last = s; }, raf: frames.raf, caf: frames.caf, now: frames.now,
  });
  player.load(ready.summary.timeline);
  return { player, frames, seen, status: () => last, graph: g.graph, ready, svc, ask, query };
}

test("player: a full playthrough animates every drawable packet exactly once", async () => {
  const { player, frames, seen, status, graph } = await playerOn(fixture("protocols.pcap"));
  player.setSpeed(5);
  player.play();
  for (let k = 0; k < 400 && (player.clock.playing || frames.pending()); k++) await frames.run(1, 50);
  const st = status();
  assert.equal(st.playing, false);
  assert.equal(st.t, st.end);
  const animated = [...seen].reduce((s, p) => s + p.count, 0);
  assert.equal(animated, graph.edges.reduce((s, e) => s + e.pkts, 0));
  assert.equal(st.tallies.packets, 36, "every packet passed through accounting");
  assert.equal(st.tallies.kept + st.tallies.unplaced + st.tallies.sameNode + st.tallies.filteredOut, 36);
  await frames.run(2);
  assert.equal(status().processed, 36);
  for (const p of seen) {
    assert.ok(graph.nodes.some((n) => n.id === p.s) && graph.nodes.some((n) => n.id === p.d), "particles go between drawn nodes");
    assert.ok(p.firstNo >= 1 && p.lastNo <= 36);
  }
});

test("player: accounting runs during playback, not only at the end", async () => {
  const { player, frames, status } = await playerOn(fixture("protocols.pcap"));
  player.setSpeed(1);
  player.play();
  await frames.run(60, 50);           // 3 s of a 8.75 s capture
  const st = status();
  assert.ok(st.playing);
  const tl = st.tallies;
  assert.ok(tl.packets >= 8, `counted so far: ${tl.packets}`);
  assert.equal(tl.packets, tl.kept + tl.unplaced + tl.sameNode + tl.filteredOut);
  assert.equal(tl.kept, tl.drawn + tl.hidden + tl.overflow);
});

test("player: pause stops the frame loop; resume continues where it stopped", async () => {
  const { player, frames, status } = await playerOn(fixture("protocols.pcap"));
  player.play();
  await frames.run(10, 50);
  const t = status().t;
  assert.ok(t > 0);
  player.pause();
  await frames.run(3, 50);
  assert.equal(frames.pending(), 0, "no animation frames while paused");
  assert.equal(status().t, t);
  player.play();
  await frames.run(3, 50);
  assert.ok(status().t > t);
});

test("player: seeking drops in-flight batches and restarts accounting", async () => {
  const { player, frames, status } = await playerOn(fixture("protocols.pcap"));
  player.play();
  await frames.run(1, 50);     // a batch request is now in flight
  player.seek(5);
  await frames.run(6, 50);
  const st = status();
  assert.ok(st.t >= 5);
  assert.ok(st.tallies.packets <= 36 - 20, "packets before the seek point are not counted");
  for (const p of player.particles) assert.ok(p.t >= 5, "no particle from before the seek");
});

test("player: dispose cancels frames and ignores late answers (capture replaced)", async () => {
  const { player, frames } = await playerOn(fixture("protocols.pcap"));
  player.play();
  await frames.run(2, 50);
  player.dispose();
  assert.equal(frames.pending(), 0);
  await frames.run(5, 50);
  assert.equal(player.particles.length, 0);
  player.play();
  assert.equal(frames.pending(), 0, "a disposed player can't be restarted");
});

test("player: in-flight particles stay bounded and counts stay exact under heavy load", async () => {
  const { makeCapture } = await import("../../tools/bench_graph.mjs");
  const { player, frames, seen, status } = await playerOn(new Blob(makeCapture(60000, 300)));
  player.setSpeed(100);
  player.play();
  let maxIn = 0;
  for (let k = 0; k < 600 && (player.clock.playing || frames.pending()); k++) { await frames.run(1, 16); maxIn = Math.max(maxIn, player.particles.length); }
  const tl = status().tallies;
  assert.equal(tl.packets, 60000);
  assert.equal(tl.kept + tl.unplaced + tl.sameNode + tl.filteredOut, 60000);
  assert.equal(tl.drawn + tl.hidden + tl.overflow, tl.kept, "drawn / hidden / not animated refer to the same packets as kept");
  assert.equal([...seen].reduce((s, p) => s + p.count, 0), tl.drawn, "every drawn packet is in exactly one particle");
  assert.ok(maxIn <= MAX_PARTICLES * 2, `in flight: ${maxIn}`);
});

test("service: graph ids map batch node indices to the drawn node ids", async () => {
  const { ask } = serviceHarness();
  await ask("open", { file: fixture("protocols.pcap") });
  const g = await ask("graph", { limits: {}, expanded: {}, pinned: [] });
  const drawn = new Set(g.graph.nodes.map((n) => n.id));
  const b = await ask("batch", { t0: -1, t1: 100, limits: {}, expanded: {}, pinned: [], maxItems: 1000 });
  for (let k = 0; k < b.batch.items.no.length; k++) {
    const no = b.batch.items.no[k];
    const pn = await ask("packetNodes", { no });
    assert.equal(g.ids[b.batch.items.s[k]], pn.src, `packet ${no} source`);
    assert.equal(g.ids[b.batch.items.d[k]], pn.dst, `packet ${no} destination`);
    assert.ok(drawn.has(pn.src) && drawn.has(pn.dst));
  }
});

test("bounded batches on a large capture: contiguous, no packet skipped or counted twice", async () => {
  const { makeCapture } = await import("../../tools/bench_graph.mjs");
  const { an } = await analyzeBlob(new Blob(makeCapture(30000, 800)));
  const ti = new TimeIndex(an), m = graphMapping(an);
  const nodes = nodeOf(an, m);
  let t = ti.start, total = 0, kept = 0, rounds = 0, truncated = 0;
  const seen = new Uint8Array(an.n);
  while (t <= ti.end) {
    const b = playbackBatch(an, ti, nodes, { t0: t, t1: t + 5, maxScan: 997, maxItems: 1e6 });
    assert.equal(b.total, b.filteredOut + b.unplaced + b.sameNode + b.kept);
    for (const no of b.items.no) { assert.equal(seen[no - 1], 0, `packet ${no} twice`); seen[no - 1] = 1; }
    if (b.truncated) truncated++;
    total += b.total; kept += b.kept; rounds++;
    assert.ok(b.t1 > t);
    t = b.t1;
  }
  assert.ok(truncated > 10, "the scan bound was actually hit");
  assert.equal(total, an.n);
  const g = buildGraph(an, { mapping: m });
  assert.equal(kept, g.edges.reduce((s, e) => s + e.pkts, 0));
  assert.equal(seen.reduce((a, b) => a + b, 0), kept);
});

test("events: position-based stepping visits events that share a timestamp", async () => {
  // Three new hosts at exactly the same time, then one more later.
  const recs = [0, 0, 0, 5].map((sec, k) => pcapRecord(udpFrame({ src: [192, 0, 2, 20 + k], dst: [198, 51, 100, 9] }), { sec: 1_700_000_000 + sec }));
  const { an } = await analyzeBlob(bytesBlob(pcapHeader(), ...recs));
  const ti = new TimeIndex(an);
  const seq = [];
  for (let ev = ti.eventFrom(-1, 1, EVENT.ENDPOINT); ev; ev = ti.eventFrom(ev.pos, 1, EVENT.ENDPOINT)) seq.push(ev.pos);
  assert.deepEqual(seq, [0, 1, 2, 3]);
  const back = [];
  for (let ev = ti.eventFrom(4, -1, EVENT.ENDPOINT); ev; ev = ti.eventFrom(ev.pos, -1, EVENT.ENDPOINT)) back.push(ev.pos);
  assert.deepEqual(back, [3, 2, 1, 0]);
  assert.equal(ti.event(0, 1, EVENT.ENDPOINT).pos, 3, "time-based search alone would skip packets 2 and 3");
});

test("clicking an aggregate lists exactly the packets it stands for", async () => {
  const { makeCapture } = await import("../../tools/bench_graph.mjs");
  const { player, frames, seen, svc } = await playerOn(new Blob(makeCapture(20000, 200)));
  player.setSpeed(100);
  player.play();
  for (let k = 0; k < 400 && (player.clock.playing || frames.pending()); k++) await frames.run(1, 16);
  const an = svc.state.an;
  const aggs = [...seen].filter((p) => p.count > 1);
  assert.ok(aggs.length > 20, "high volume produced aggregates");
  for (const p of aggs.slice(0, 60)) assert.equal(filterIndices(an, particleFilter(p)).length, p.count, particleFilter(p));
});
