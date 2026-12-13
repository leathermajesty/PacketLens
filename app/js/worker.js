// Analysis worker: owns the File and the index, answers the UI's questions.
// The File object is a handle to the user's local file; its bytes are only ever read.

import { analyzeBlob, filterIndices, packetRows, packetDetail } from "./core/pipeline.js";
import { FilterError } from "./core/filter.js";
import { graphMapping, buildGraph, searchGraph, groupMembers, srcNode, dstNode } from "./core/graph.js";

let state = null;      // {file, an, comments, filtered: Int32Array|null, mapKey}

// The graph mapping (which units are drawn individually) depends only on limits + expanded
// groups; rebuild it only when those change, so node ids stay stable across graph queries.
function mappingFor(limits = {}, expanded = {}, pinned = []) {
  const key = JSON.stringify([limits, expanded, pinned]);
  if (state.mapKey !== key || !state.an.graphMap) {
    state.an.graphMap = graphMapping(state.an, { limits, expanded, pinned });
    state.mapKey = key;
  }
  return state.an.graphMap;
}

const reply = (id, type, body) => postMessage({ id, type, ...body });

self.onmessage = async (e) => {
  const msg = e.data;
  try {
    switch (msg.type) {
      case "open": {
        let last = 0;
        const result = await analyzeBlob(msg.file, msg.settings || {}, (p) => {
          const t = performance.now();
          if (t - last > 120) { last = t; reply(msg.id, "progress", p); }
        });
        state = { file: msg.file, an: result.an, comments: result.comments, filtered: null };
        reply(msg.id, "ready", { summary: result.summary });
        break;
      }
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
        if (!state) return;
        const total = state.filtered ? state.filtered.length : state.an.n;
        const start = Math.max(0, Math.min(msg.start, total));
        const end = Math.min(total, start + Math.min(msg.count, 500));
        const idx = [];
        for (let k = start; k < end; k++) idx.push(state.filtered ? state.filtered[k] : k);
        reply(msg.id, "rows", { start, rows: await packetRows(state.file, state.an, idx) });
        break;
      }
      case "position": {           // where is packet `no` in the current filtered list?
        if (!state) return;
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
          const g = buildGraph(state.an, { mapping, expr: msg.expr, protos: msg.protos, range: msg.range });
          reply(msg.id, "graph", { graph: g });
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
      case "groupMembers": {
        if (!state?.an.graphMap) return reply(msg.id, "groupMembers", { members: [] });
        reply(msg.id, "groupMembers", { members: groupMembers(state.an, state.an.graphMap, msg.groupId, 200) });
        break;
      }
      case "packetNodes": {     // which graph nodes a packet is drawn between
        const m = state?.an.graphMap, i = msg.no - 1;
        if (!m || i < 0 || i >= state.an.n) return reply(msg.id, "packetNodes", { src: null, dst: null });
        const s = srcNode(state.an, m, i), d = dstNode(state.an, m, i);
        reply(msg.id, "packetNodes", { src: s >= 0 ? m.ids[s] : null, dst: d >= 0 ? m.ids[d] : null });
        break;
      }
      case "packet": {
        if (!state) return;
        reply(msg.id, "packet", { detail: await packetDetail(state.file, state.an, msg.no, state.comments) });
        break;
      }
      default:
        reply(msg.id, "error", { message: `Unknown request ${msg.type}` });
    }
  } catch (err) {
    reply(msg.id, "error", { message: String(err?.message || err), stack: String(err?.stack || "") });
  }
};
