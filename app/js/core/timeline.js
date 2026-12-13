// Chronological index over the packet columns, for the timeline and playback.
//
// Packets are stored in file order (their packet numbers). Captures can be out of order
// (merged files, multi-queue NICs) and can contain duplicate or missing timestamps (PCAPNG
// Simple Packet Blocks), so the timeline uses its own order:
//
//   order[p]  packet index (packet number - 1) at chronological position p
//   t[p]      seconds since the first timed packet, ascending; ties keep file order
//
// Untimed packets are not on the timeline; they are counted (`untimed`) and stay in the table.
// Everything here runs in the analysis worker; queries are bounded and never copy the index.

import { FLAG } from "./analyzer.js";

export const EVENT = { ENDPOINT: 1, FLOW: 2 };

export class TimeIndex {
  /** @param {import("./analyzer.js").Analyzer} an */
  constructor(an) {
    const t0 = performance.now();
    const c = an.cols, n = an.n;
    let timed = 0;
    for (let i = 0; i < n; i++) if (!(c.flags[i] & FLAG.NOTIME)) timed++;
    let order = new Uint32Array(timed);
    let t = new Float64Array(timed);
    let k = 0, sorted = true, prev = -Infinity;
    for (let i = 0; i < n; i++) {
      if (c.flags[i] & FLAG.NOTIME) continue;
      const x = an.relTime(i);
      if (x < prev) sorted = false;
      prev = x;
      order[k] = i; t[k] = x; k++;
    }
    if (!sorted) {
      // Sort positions by time; positions are in file order, so `a - b` keeps duplicate
      // timestamps in packet-number order (a stable sort).
      const perm = new Uint32Array(timed);
      for (let p = 0; p < timed; p++) perm[p] = p;
      perm.sort((a, b) => t[a] - t[b] || a - b);
      const o2 = new Uint32Array(timed), t2 = new Float64Array(timed);
      for (let p = 0; p < timed; p++) { o2[p] = order[perm[p]]; t2[p] = t[perm[p]]; }
      order = o2; t = t2;
    }
    this.an = an;
    this.order = order;
    this.t = t;
    this.timed = timed;
    this.untimed = n - timed;
    this.sortedOnInput = sorted;
    this.start = timed ? t[0] : 0;
    this.end = timed ? t[timed - 1] : 0;
    this._events(an);
    this.cache = new Map();
    this.buildMs = performance.now() - t0;
  }

  /** Bytes held by this index (typed arrays only). */
  get bytes() {
    return this.order.byteLength + this.t.byteLength + this.events.byteLength + this.eventKind.byteLength +
      this.devFirst.byteLength + this.hostFirst.byteLength + this.gFirst.byteLength;
  }

  /** First position whose time is >= x. */
  lowerBound(x) {
    let lo = 0, hi = this.timed;
    const t = this.t;
    while (lo < hi) { const mid = (lo + hi) >>> 1; if (t[mid] < x) lo = mid + 1; else hi = mid; }
    return lo;
  }
  /** First position whose time is > x. */
  upperBound(x) {
    let lo = 0, hi = this.timed;
    const t = this.t;
    while (lo < hi) { const mid = (lo + hi) >>> 1; if (t[mid] <= x) lo = mid + 1; else hi = mid; }
    return lo;
  }
  /** Positions [p0, p1) of packets with t0 <= time <= t1 (inclusive, like the graph's range). */
  range(t0, t1) { return [this.lowerBound(t0), this.upperBound(t1)]; }

  /** Chronological position of a packet index, or -1 when it has no timestamp. */
  posOf(i) {
    if (this.an.cols.flags[i] & FLAG.NOTIME) return -1;
    const x = this.an.relTime(i);
    for (let p = this.lowerBound(x); p < this.timed && this.t[p] === x; p++) if (this.order[p] === i) return p;
    return -1;
  }

  /** Packets with time <= x ("processed" when the playhead is at x). */
  processedAt(x) { return this.upperBound(x); }

  /**
   * Traffic histogram for [t0, t1] in `bins` equal bins: exact counts at any resolution, by
   * scanning only the packets inside the range. `test(i)` filters packets (optional).
   */
  histogram(t0, t1, bins, { test = null, key = "" } = {}) {
    bins = Math.max(1, Math.min(4000, bins | 0));
    if (!(t1 > t0)) t1 = t0 + 1e-6;
    const ck = `${t0}|${t1}|${bins}|${key}`;
    const hit = this.cache.get(ck);
    if (hit) { this.cache.delete(ck); this.cache.set(ck, hit); return hit; }
    const pkts = new Float64Array(bins), bytes = new Float64Array(bins);
    const [p0, p1] = this.range(t0, t1);
    const w = (t1 - t0) / bins, len = this.an.cols.len, order = this.order, t = this.t;
    let total = 0;
    for (let p = p0; p < p1; p++) {
      const i = order[p];
      if (test && !test(i)) continue;
      const b = Math.min(bins - 1, Math.floor((t[p] - t0) / w));
      pkts[b]++; bytes[b] += len[i]; total++;
    }
    const res = { t0, t1, bins, width: w, pkts, bytes, total };
    this.cache.set(ck, res);
    if (this.cache.size > 24) this.cache.delete(this.cache.keys().next().value);
    return res;
  }

  /** Idle periods of at least `minGap` seconds between consecutive packets, in time order. */
  gaps(minGap, limit = 5000) {
    const out = [];
    const t = this.t;
    for (let p = 1; p < this.timed && out.length < limit; p++) {
      const g = t[p] - t[p - 1];
      if (g >= minGap) out.push([t[p - 1], t[p]]);
    }
    return out;
  }

  /** Time of the first packet strictly after x (or null). Optional filter, bounded scan. */
  nextTime(x, test = null, maxScan = 2_000_000) { return this.timeFrom(this.upperBound(x), test, maxScan); }

  /** Time of the first packet at position >= p that passes `test` (bounded scan; past the
   *  bound it falls back to the next packet regardless of the filter, so playback never stalls). */
  timeFrom(p, test = null, maxScan = 2_000_000) {
    if (!test) return p < this.timed ? this.t[p] : null;
    const start = p;
    for (const end = Math.min(this.timed, p + maxScan); p < end; p++) if (test(this.order[p])) return this.t[p];
    if (p >= this.timed) return null;
    return start < this.timed ? this.t[start] : null;
  }

  /**
   * Step one packet from position `pos` in direction `dir` (+1 / -1), skipping packets the
   * filter rejects (bounded). Returns the new position or -1.
   */
  step(pos, dir, test = null, maxScan = 2_000_000) {
    let p = pos + dir;
    for (let k = 0; k < maxScan && p >= 0 && p < this.timed; k++, p += dir) if (!test || test(this.order[p])) return p;
    return -1;
  }

  // ------------------------------------------------------------------ events
  // First observation of each MAC device, IP address and group MAC, and the first packet of
  // each flow, found in one chronological pass. First observation in the capture is not proof
  // that a device joined the network then.
  _events(an) {
    const c = an.cols;
    const seenDev = new Uint8Array(an.devices.length), seenHost = new Uint8Array(an.hosts.length);
    const seenG = new Uint8Array(an.groupMacs.length), seenFlow = new Uint8Array(an.flows.length);
    const devFirst = new Int32Array(an.devices.length).fill(-1), hostFirst = new Int32Array(an.hosts.length).fill(-1);
    const gFirst = new Int32Array(an.groupMacs.length).fill(-1);
    const pos = [], kind = [];
    for (let p = 0; p < this.timed; p++) {
      const i = this.order[p];
      let k = 0;
      const sd = c.srcD[i], dd = c.dstD[i], sh = c.srcH[i], dh = c.dstH[i], f = c.flow[i];
      if (sd >= 0 && !seenDev[sd]) { seenDev[sd] = 1; devFirst[sd] = p; k |= EVENT.ENDPOINT; }
      if (dd >= 0 && !seenDev[dd]) { seenDev[dd] = 1; devFirst[dd] = p; k |= EVENT.ENDPOINT; }
      if (dd <= -2 && !seenG[-2 - dd]) { seenG[-2 - dd] = 1; gFirst[-2 - dd] = p; k |= EVENT.ENDPOINT; }
      if (sh >= 0 && !seenHost[sh]) { seenHost[sh] = 1; hostFirst[sh] = p; k |= EVENT.ENDPOINT; }
      if (dh >= 0 && !seenHost[dh]) { seenHost[dh] = 1; hostFirst[dh] = p; k |= EVENT.ENDPOINT; }
      if (f >= 0 && !seenFlow[f]) { seenFlow[f] = 1; k |= EVENT.FLOW; }
      if (k) { pos.push(p); kind.push(k); }
    }
    this.devFirst = devFirst; this.hostFirst = hostFirst; this.gFirst = gFirst;
    this.events = Uint32Array.from(pos);
    this.eventKind = Uint8Array.from(kind);
  }

  /** The next (dir = +1) or previous (dir = -1) event strictly after / before time x. */
  event(x, dir = 1, mask = EVENT.ENDPOINT | EVENT.FLOW) {
    const ev = this.events, t = this.t;
    let lo = 0, hi = ev.length;
    if (dir > 0) {   // first event with t > x
      while (lo < hi) { const mid = (lo + hi) >>> 1; if (t[ev[mid]] <= x) lo = mid + 1; else hi = mid; }
      for (let k = lo; k < ev.length; k++) if (this.eventKind[k] & mask) return { pos: ev[k], kind: this.eventKind[k] };
    } else {         // last event with t < x
      while (lo < hi) { const mid = (lo + hi) >>> 1; if (t[ev[mid]] < x) lo = mid + 1; else hi = mid; }
      for (let k = lo - 1; k >= 0; k--) if (this.eventKind[k] & mask) return { pos: ev[k], kind: this.eventKind[k] };
    }
    return null;
  }

  /** Like event(), but from a position in time order, so events that share a timestamp are
   *  visited one by one (dir > 0: first event after `pos`; dir < 0: last event before it). */
  eventFrom(pos, dir = 1, mask = EVENT.ENDPOINT | EVENT.FLOW) {
    const ev = this.events;
    let lo = 0, hi = ev.length;
    while (lo < hi) { const mid = (lo + hi) >>> 1; if (ev[mid] <= pos) lo = mid + 1; else hi = mid; }   // first event > pos
    if (dir > 0) { for (let k = lo; k < ev.length; k++) if (this.eventKind[k] & mask) return { pos: ev[k], kind: this.eventKind[k] }; }
    else { for (let k = lo - 1; k >= 0; k--) if (ev[k] < pos && this.eventKind[k] & mask) return { pos: ev[k], kind: this.eventKind[k] }; }
    return null;
  }
}

/**
 * Packets for the playback window [t0, t1): the animation input. Bounded: at most `maxScan`
 * packets are read (then `t1` is cut short and `truncated` set, so the caller asks for the rest),
 * and at most `maxItems` individual packets are returned. Above that, packets are merged into
 * labelled aggregates per (time slice, source node, destination node, protocol).
 * Accounting: total = filteredOut + unplaced + sameNode + kept.
 *
 * nodeOf: { src(i), dst(i) } → graph node index or -1.
 */
export function playbackBatch(an, ti, nodeOf, { t0, t1, test = null, maxItems = 400, maxScan = 500_000, slices = 24 } = {}) {
  const c = an.cols, order = ti.order, t = ti.t;
  let p0 = ti.lowerBound(t0), p1 = ti.lowerBound(t1);
  let truncated = false;
  if (p1 - p0 > maxScan) {
    p1 = p0 + maxScan;
    // Don't split packets that share a timestamp across two batches.
    while (p1 < ti.timed && t[p1] === t[p1 - 1]) p1++;
    t1 = p1 < ti.timed ? t[p1] : t1;
    truncated = true;
  }
  let filteredOut = 0, unplaced = 0, sameNode = 0;
  const keep = [];
  for (let p = p0; p < p1; p++) {
    const i = order[p];
    if (test && !test(i)) { filteredOut++; continue; }
    const s = nodeOf.src(i), d = nodeOf.dst(i);
    if (s < 0 || d < 0) { unplaced++; continue; }
    if (s === d) { sameNode++; continue; }
    keep.push(p);
  }
  const names = {};
  const out = {
    t0, t1, p0, p1, truncated, total: p1 - p0, filteredOut, unplaced, sameNode, kept: keep.length,
    next: p1 < ti.timed ? t[p1] : null, names,
  };
  if (keep.length <= maxItems) {
    const n = keep.length;
    const no = new Uint32Array(n), tt = new Float64Array(n), s = new Int32Array(n), d = new Int32Array(n), pr = new Uint16Array(n), len = new Uint32Array(n);
    keep.forEach((p, k) => {
      const i = order[p];
      no[k] = i + 1; tt[k] = t[p]; s[k] = nodeOf.src(i); d[k] = nodeOf.dst(i); pr[k] = c.proto[i]; len[k] = c.len[i];
      names[c.proto[i]] = an.strings.list[c.proto[i]];
    });
    out.mode = "packets";
    out.items = { no, t: tt, s, d, proto: pr, len, count: new Uint32Array(n).fill(1), tEnd: tt.slice(), firstNo: no.slice(), lastNo: no.slice() };
    return out;
  }
  // Aggregate: one item per (slice, src, dst, protocol). Items keep the exact packet count and
  // byte sum, their first/last time and first/last packet number.
  const span = Math.max(1e-9, t1 - t0), slice = span / slices;
  const agg = new Map();
  for (const p of keep) {
    const i = order[p];
    const s = nodeOf.src(i), d = nodeOf.dst(i), pr = c.proto[i];
    const sl = Math.min(slices - 1, Math.floor((t[p] - t0) / slice));
    const key = `${sl}|${s}|${d}|${pr}`;
    let a = agg.get(key);
    if (!a) agg.set(key, a = { t: t[p], tEnd: t[p], s, d, pr, count: 0, len: 0, firstNo: i + 1, lastNo: i + 1 });
    a.count++; a.len += c.len[i]; a.tEnd = t[p];
    if (i + 1 < a.firstNo) a.firstNo = i + 1;
    if (i + 1 > a.lastNo) a.lastNo = i + 1;
    names[pr] = an.strings.list[pr];
  }
  const list = [...agg.values()].sort((x, y) => x.t - y.t);
  const n = list.length;
  const items = {
    no: new Uint32Array(n), t: new Float64Array(n), tEnd: new Float64Array(n), s: new Int32Array(n), d: new Int32Array(n),
    proto: new Uint16Array(n), len: new Uint32Array(n), count: new Uint32Array(n), firstNo: new Uint32Array(n), lastNo: new Uint32Array(n),
  };
  list.forEach((a, k) => {
    items.no[k] = a.count === 1 ? a.firstNo : 0;
    items.t[k] = a.t; items.tEnd[k] = a.tEnd; items.s[k] = a.s; items.d[k] = a.d; items.proto[k] = a.pr;
    items.len[k] = a.len; items.count[k] = a.count; items.firstNo[k] = a.firstNo; items.lastNo[k] = a.lastNo;
  });
  out.mode = "aggregate";
  out.items = items;
  return out;
}

/** Transferable buffers of a batch's typed arrays (for postMessage). */
export function batchTransfer(b) {
  return b.items ? Object.values(b.items).map((a) => a.buffer) : [];
}
