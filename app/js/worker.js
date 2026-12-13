// Analysis worker: owns the File and the index, answers the UI's questions.
// The File object is a handle to the user's local file; its bytes are only ever read.

import { analyzeBlob, filterIndices, packetRows, packetDetail } from "./core/pipeline.js";
import { FilterError } from "./core/filter.js";

let state = null;      // {file, an, comments, filtered: Int32Array|null}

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
