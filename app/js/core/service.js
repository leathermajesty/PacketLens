// The analysis service: owns one capture (File + index + time index) and answers the UI's
// questions. worker.js runs it in a Web Worker; tests run it directly under Node.
// Every query is bounded; nothing returns the whole index.

import { analyzeBlob, filterIndices, packetRows, packetDetail } from "./pipeline.js";
import { FilterError, compileFilter } from "./filter.js";
import { graphMapping, buildGraph, searchGraph, groupMembers, srcNode, dstNode, neighbourhoodOf } from "./graph.js";
import { TimeIndex, EVENT, playbackBatch, batchTransfer } from "./timeline.js";

export function createService(post) {
  let state = null;      // {file, an, comments, filtered, ti, mapKey, testKey, test}
  let openSeq = 0;
  const reply = (id, type, body, transfer) => post({ id, type, ...body }, transfer);

  // The graph mapping (which units are drawn individually) depends only on limits + expanded
  // groups + pinned units; rebuilt only when those change, so node ids stay stable.
  function mappingFor(limits = {}, expanded = {}, pinned = []) {
    const key = JSON.stringify([limits, expanded, pinned]);
    if (state.mapKey !== key || !state.an.graphMap) {
      state.an.graphMap = graphMapping(state.an, { limits, expanded, pinned });
      state.mapKey = key;
    }
    return state.an.graphMap;
  }

  /** Combined packet test for protocol names + filter expression (cached per mapping). */
  function testFor(protos = [], expr = "") {
    const key = JSON.stringify([protos, expr, state.mapKey]);
    if (state.testKey === key) return state.test;
    const an = state.an, c = an.cols, tests = [];
    if (protos.length) {
      const want = new Set(protos.map((p) => String(p).toLowerCase()));
      const set = new Uint8Array(an.strings.list.length);
      an.strings.list.forEach((s, k) => { if (want.has(s.toLowerCase())) set[k] = 1; });
      tests.push((i) => set[c.proto[i]] === 1);
    }
    if (expr && expr.trim()) tests.push(compileFilter(expr, an).test);
    state.test = tests.length === 0 ? null : tests.length === 1 ? tests[0] : (i) => tests[0](i) && tests[1](i);
    state.testKey = key;
    return state.test;
  }

  function packetInfo(p) {
    const an = state.an, ti = state.ti, i = ti.order[p];
    return { pos: p, t: ti.t[p], no: i + 1 };
  }

  async function handle(msg) {
    try {
      switch (msg.type) {
        case "open": {
          const seq = ++openSeq;
          state = null;                 // drop the previous capture before reading the next
          let last = 0;
          const result = await analyzeBlob(msg.file, msg.settings || {}, (p) => {
            const t = performance.now();
            if (t - last > 120) { last = t; reply(msg.id, "progress", p); }
          });
          if (seq !== openSeq) return reply(msg.id, "error", { message: "cancelled" });   // replaced meanwhile
          const ti = new TimeIndex(result.an);
          state = { file: msg.file, an: result.an, comments: result.comments, filtered: null, ti };
          result.summary.timeline = {
            start: ti.start, end: ti.end, timed: ti.timed, untimed: ti.untimed, sortedOnInput: ti.sortedOnInput,
            events: ti.events.length, buildMs: Math.round(ti.buildMs * 10) / 10, bytes: ti.bytes,
          };
          reply(msg.id, "ready", { summary: result.summary });
          break;
        }
        case "close": { state = null; openSeq++; reply(msg.id, "closed", {}); break; }
        case "filter": {
          if (!state) return reply(msg.id, "error", { message: "No capture loaded" });
          try {
            state.filtered = filterIndices(state.an, msg.expr);
            reply(msg.id, "filtered", { count: state.filtered ? state.filtered.length : state.an.n });
          } catch (err) {
            if (!(err instanceof FilterError)) throw err;
            reply(msg.id, "filtered", { error: err.message, pos: err.pos, count: null });
          }
          break;
        }
        case "rows": {
          if (!state) return reply(msg.id, "rows", { start: 0, rows: [] });
          const total = state.filtered ? state.filtered.length : state.an.n;
          const start = Math.max(0, Math.min(msg.start, total));
          const end = Math.min(total, start + Math.min(msg.count, 500));
          const idx = [];
          for (let k = start; k < end; k++) idx.push(state.filtered ? state.filtered[k] : k);
          reply(msg.id, "rows", { start, rows: await packetRows(state.file, state.an, idx) });
          break;
        }
        case "position": {           // where is packet `no` in the current filtered list?
          if (!state) return reply(msg.id, "position", { pos: -1 });
          const i = msg.no - 1;
          let pos = -1;
          if (!state.filtered) pos = i >= 0 && i < state.an.n ? i : -1;
          else {
            let lo = 0, hi = state.filtered.length - 1;
            while (lo <= hi) { const mid = (lo + hi) >> 1; const v = state.filtered[mid]; if (v === i) { pos = mid; break; } if (v < i) lo = mid + 1; else hi = mid - 1; }
          }
          reply(msg.id, "position", { pos });
          break;
        }
        case "graph": {           // nodes + edges, optionally restricted by expression / protocols / time
          if (!state) return reply(msg.id, "error", { message: "No capture loaded" });
          const mapping = mappingFor(msg.limits, msg.expanded, msg.pinned);
          try {
            const g = buildGraph(state.an, { mapping, expr: msg.expr, protos: msg.protos, range: msg.range, timeIndex: state.ti });
            // ids: node id for each mapping index (playback batches refer to nodes by index)
            reply(msg.id, "graph", { graph: g, mapKey: state.mapKey, ids: mapping.ids });
          } catch (err) {
            if (!(err instanceof FilterError)) throw err;
            reply(msg.id, "graph", { error: err.message, pos: err.pos });
          }
          break;
        }
        case "search": {
          if (!state?.an.graphMap) return reply(msg.id, "search", { results: [] });
          reply(msg.id, "search", { results: searchGraph(state.an, state.an.graphMap, msg.q, 30) });
          break;
        }
        case "neighbours": {      // a node's complete filtered neighbourhood, grouped partners included
          if (!state) return reply(msg.id, "error", { message: "No capture loaded" });
          const m = mappingFor(msg.limits, msg.expanded, msg.pinned);
          const nb = neighbourhoodOf(state.an, m, msg.node, { protos: msg.protos, range: msg.range, timeIndex: state.ti, limit: 300 });
          reply(msg.id, "neighbours", { ...nb, mapKey: state.mapKey });
          break;
        }
        case "groupMembers": {
          if (!state?.an.graphMap) return reply(msg.id, "groupMembers", { members: [] });
          reply(msg.id, "groupMembers", { members: groupMembers(state.an, state.an.graphMap, msg.groupId, 200) });
          break;
        }
        case "packetNodes": {     // which graph nodes a packet is drawn between, and when
          const m = state?.an.graphMap, i = msg.no - 1;
          if (!m || i < 0 || i >= state.an.n) return reply(msg.id, "packetNodes", { src: null, dst: null, t: null, pos: -1 });
          const s = srcNode(state.an, m, i), d = dstNode(state.an, m, i);
          const t = state.an.relTime(i);
          const c = state.an.cols;
          reply(msg.id, "packetNodes", { src: s >= 0 ? m.ids[s] : null, dst: d >= 0 ? m.ids[d] : null, t: Number.isNaN(t) ? null : t, pos: state.ti.posOf(i),
            proto: state.an.strings.list[c.proto[i]] || "", len: c.len[i] });
          break;
        }
        case "packet": {
          if (!state) return reply(msg.id, "packet", { detail: null });
          reply(msg.id, "packet", { detail: await packetDetail(state.file, state.an, msg.no, state.comments) });
          break;
        }

        // ------------------------------------------------------------- timeline
        case "hist": {            // traffic histogram for [t0, t1] at `bins` resolution
          if (!state) return reply(msg.id, "hist", { hist: null });
          let test = null;
          try { test = testFor(msg.protos, msg.expr); } catch (err) { if (!(err instanceof FilterError)) throw err; }
          const h = state.ti.histogram(msg.t0, msg.t1, msg.bins, { test, key: state.testKey || "" });
          // Copies: the cached arrays stay in the worker.
          const pkts = h.pkts.slice(), bytes = h.bytes.slice();
          reply(msg.id, "hist", { hist: { t0: h.t0, t1: h.t1, bins: h.bins, width: h.width, total: h.total, pkts, bytes } }, [pkts.buffer, bytes.buffer]);
          break;
        }
        case "gaps": {            // idle periods >= minGap seconds (for the timeline and skip-idle)
          if (!state) return reply(msg.id, "gaps", { gaps: [] });
          reply(msg.id, "gaps", { gaps: state.ti.gaps(Math.max(0, Number(msg.minGap) || 0), 2000) });
          break;
        }
        case "seek": {            // playhead at t: packets processed so far and the last one
          if (!state) return reply(msg.id, "seek", { processed: 0 });
          const processed = state.ti.processedAt(msg.t);
          reply(msg.id, "seek", { t: msg.t, processed, last: processed ? packetInfo(processed - 1) : null });
          break;
        }
        case "step": {            // previous / next packet from position `pos` (optionally filtered)
          if (!state) return reply(msg.id, "step", { packet: null });
          mappingFor(msg.limits, msg.expanded, msg.pinned);
          let test = null;
          try { test = testFor(msg.protos, msg.expr); } catch (err) { if (!(err instanceof FilterError)) throw err; }
          let from = Number.isInteger(msg.pos) ? msg.pos : msg.dir > 0 ? state.ti.processedAt(msg.t) - 1 : state.ti.lowerBound(msg.t);
          const p = state.ti.step(from, msg.dir > 0 ? 1 : -1, test);
          reply(msg.id, "step", { packet: p >= 0 ? packetInfo(p) : null });
          break;
        }
        case "event": {           // next / previous first observation of an endpoint or flow
          if (!state) return reply(msg.id, "event", { event: null });
          const dir = msg.dir > 0 ? 1 : -1, mask = msg.mask || EVENT.ENDPOINT;
          const ev = Number.isInteger(msg.pos) ? state.ti.eventFrom(msg.pos, dir, mask) : state.ti.event(msg.t, dir, mask);
          if (!ev) return reply(msg.id, "event", { event: null });
          const info = packetInfo(ev.pos);
          reply(msg.id, "event", { event: { ...info, kind: ev.kind, text: describeEvent(state.an, state.ti, ev.pos, ev.kind) } });
          break;
        }
        case "batch": {           // playback window [t0, t1): packets or labelled aggregates
          if (!state) return reply(msg.id, "batch", { batch: null });
          const m = mappingFor(msg.limits, msg.expanded, msg.pinned);
          let test = null;
          try { test = testFor(msg.protos, msg.expr); } catch (err) { if (!(err instanceof FilterError)) throw err; }
          const an = state.an;
          const b = playbackBatch(an, state.ti, { src: (i) => srcNode(an, m, i), dst: (i) => dstNode(an, m, i) },
            { t0: msg.t0, t1: msg.t1, test, maxItems: msg.maxItems ?? 400, maxScan: 200_000 });   // bounded work per answer
          b.nextKept = test ? state.ti.timeFrom(b.p1, test, 1_000_000) : b.next;
          b.mapKey = state.mapKey;
          reply(msg.id, "batch", { batch: b }, batchTransfer(b));
          break;
        }
        case "packetTime": {
          if (!state) return reply(msg.id, "packetTime", { t: null, pos: -1 });
          const i = msg.no - 1, t = i >= 0 && i < state.an.n ? state.an.relTime(i) : NaN;
          reply(msg.id, "packetTime", { t: Number.isNaN(t) ? null : t, pos: Number.isNaN(t) ? -1 : state.ti.posOf(i) });
          break;
        }
        default:
          reply(msg.id, "error", { message: `Unknown request ${msg.type}` });
      }
    } catch (err) {
      reply(msg.id, "error", { message: String(err?.message || err), stack: String(err?.stack || "") });
    }
  }

  return { handle, get state() { return state; } };
}

function describeEvent(an, ti, p, kind) {
  const c = an.cols, i = ti.order[p], parts = [];
  if (kind & EVENT.ENDPOINT) {
    // Name only what this packet observed for the first time.
    const fresh = [];
    for (const h of [c.srcH[i], c.dstH[i]]) if (h >= 0 && ti.hostFirst[h] === p) fresh.push(an.hosts[h].ip);
    for (const d of [c.srcD[i], c.dstD[i]]) if (d >= 0 && ti.devFirst[d] === p) fresh.push(an.devices[d].mac);
    if (c.dstD[i] <= -2 && ti.gFirst[-2 - c.dstD[i]] === p) fresh.push(an.groupMacs[-2 - c.dstD[i]]);
    parts.push(`first observed in this capture: ${[...new Set(fresh)].join(", ")}`);
  }
  if (kind & EVENT.FLOW) parts.push(`first packet of ${an.strings.list[c.proto[i]] || "a"} flow #${c.flow[i]}`);
  return parts.join("; ");
}
