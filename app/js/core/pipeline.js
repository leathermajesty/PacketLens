// The analysis pipeline, independent of how it's driven: the browser worker, the Node tests
// and the benchmark all call these functions.

import { parseCapture } from "./reader.js";
import { decodePacket } from "./decode.js";
import { Analyzer } from "./analyzer.js";
import { compileFilter } from "./filter.js";

const MAX_COMMENTS = 10000;

/** Read, decode and index a whole capture. */
export async function analyzeBlob(blob, settings = {}, onProgress) {
  const an = new Analyzer(settings);
  const comments = new Map();
  const t0 = now();
  let decodeErrors = 0;
  const meta = await parseCapture(blob, {
    onProgress: (bytes, total) => onProgress?.({ bytes, total, packets: an.n }),
    onPacket(rec, data) {
      if (rec.comment && comments.size < MAX_COMMENTS) comments.set(rec.no, rec.comment);
      const P = decodePacket(data, rec.linktype);
      if (P.malformed?.startsWith("decoder error")) decodeErrors++;
      return an.add(rec, P);
    },
  });
  const t1 = now();
  const summary = an.finish(meta);
  summary.timing = { parseMs: Math.round(t1 - t0), finishMs: Math.round(now() - t1) };
  summary.decoderErrors = decodeErrors;
  return { an, meta, summary, comments };
}

/** Indices of packets matching `expr` (null = all), or throws FilterError. */
export function filterIndices(an, expr) {
  const { test } = compileFilter(expr, an);
  if (!test) return null;
  let out = new Int32Array(1024), n = 0;
  for (let i = 0; i < an.n; i++) {
    if (test(i)) {
      if (n === out.length) { const g = new Int32Array(out.length * 2); g.set(out); out = g; }
      out[n++] = i;
    }
  }
  return out.subarray(0, n);
}

/** Read the bytes of the given packet indices from the file, grouping nearby reads. */
async function readMany(blob, an, indices) {
  const c = an.cols;
  const order = [...indices].sort((a, b) => c.off[a] - c.off[b]);
  const out = new Map();
  let g = 0;
  while (g < order.length) {
    let start = c.off[order[g]], end = start + c.cap[order[g]];
    let h = g + 1;
    while (h < order.length && c.off[order[h]] - end < 65536 && c.off[order[h]] + c.cap[order[h]] - start < 8 * 1024 * 1024) {
      end = Math.max(end, c.off[order[h]] + c.cap[order[h]]);
      h++;
    }
    const buf = new Uint8Array(await blob.slice(start, end).arrayBuffer());
    for (let k = g; k < h; k++) {
      const i = order[k];
      out.set(i, buf.subarray(c.off[i] - start, c.off[i] - start + c.cap[i]));
    }
    g = h;
  }
  return out;
}

function linktypeOf(an, i) {
  return an.meta.interfaces[an.cols.iface[i]]?.linktype ?? 1;
}

/** Table rows for packet indices. Info text is produced by re-decoding the original bytes. */
export async function packetRows(blob, an, indices) {
  const bytes = await readMany(blob, an, indices);
  const c = an.cols;
  return Array.from(indices, (i) => {
    const P = decodePacket(bytes.get(i), linktypeOf(an, i), { info: true });
    const t = an.relTime(i);
    return {
      i, no: i + 1, t,
      src: P.src || P.srcMac || "",
      dst: P.dst || (P.dstMac === "ff:ff:ff:ff:ff:ff" ? "Broadcast" : P.dstMac) || "",
      proto: P.proto, byPort: P.byPort, len: c.len[i], info: P.info, flags: c.flags[i], flow: c.flow[i], conv: c.conv[i],
    };
  });
}

export function hexLines(b) {
  const lines = [];
  for (let o = 0; o < b.length; o += 16) {
    const row = b.subarray(o, Math.min(o + 16, b.length));
    const hex = Array.from(row, (x) => x.toString(16).padStart(2, "0")).join(" ");
    const ascii = Array.from(row, (x) => (x >= 0x20 && x < 0x7f ? String.fromCharCode(x) : ".")).join("");
    lines.push({ offset: o, hex, ascii });
  }
  return lines;
}

export function isoTime(sec, ns) {
  if (!Number.isFinite(sec)) return "";
  const d = new Date(Math.floor(sec) * 1000);
  if (Number.isNaN(d.getTime())) return `${sec} s`;
  return d.toISOString().replace(/\.\d{3}Z$/, `.${String(ns).padStart(9, "0")}Z`);
}

/** Full details of one packet: layer tree with byte ranges and a hex dump. */
export async function packetDetail(blob, an, no, comments) {
  const i = no - 1;
  if (i < 0 || i >= an.n) return null;
  const c = an.cols;
  const data = (await readMany(blob, an, [i])).get(i);
  const iface = an.meta.interfaces[c.iface[i]] || {};
  const P = decodePacket(data, iface.linktype ?? 1, { detail: true, info: true });
  const frame = {
    key: "frame", title: `Packet ${no}: ${c.len[i]} bytes on the wire, ${c.cap[i]} bytes captured`, start: 0, len: data.length,
    fields: [
      { label: "Arrival time (UTC)", value: Number.isNaN(an.relTime(i)) ? "not recorded" : isoTime(c.tsSec[i], c.tsNs[i]), start: 0, len: 0, depth: 0 },
      { label: "Time since first packet", value: Number.isNaN(an.relTime(i)) ? "no timestamp (Simple Packet Block)" : `${an.relTime(i).toFixed(6)} s`, start: 0, len: 0, depth: 0 },
      { label: "Interface", value: `${iface.index ?? 0}${iface.name ? ` (${iface.name})` : ""}, ${iface.linkName || "?"}`, start: 0, len: 0, depth: 0 },
      { label: "File offset", value: `${c.off[i]} (bytes from the start of the file)`, start: 0, len: 0, depth: 0 },
      ...(c.cap[i] < c.len[i] ? [{ label: "Snapped", value: `${c.len[i] - c.cap[i]} bytes weren't captured (snap length)`, start: 0, len: 0, depth: 0 }] : []),
      ...(comments?.get(no) ? [{ label: "Comment", value: comments.get(no), start: 0, len: 0, depth: 0 }] : []),
      { label: "Protocols in frame", value: P.stack.join(":") || "(none decoded)", start: 0, len: 0, depth: 0 },
    ],
  };
  const notes = [];
  if (P.truncated) notes.push(`Truncated: the capture ends inside the ${P.truncated}.`);
  if (P.malformed) notes.push(`Malformed: ${P.malformed}.`);
  if (P.unsupported) notes.push(`Not supported: ${P.unsupported}. PacketLens shows the bytes but doesn't interpret them.`);
  if (P.undecoded) notes.push(`Recognised but not decoded: ${P.undecoded}.`);
  if (P.byPort) notes.push(`"${P.proto}" is a guess from the port number; the payload wasn't verified.`);
  return {
    no, proto: P.proto, info: P.info, layers: [frame, ...P.detail.layers], hex: hexLines(data), notes,
    flow: c.flow[i], conv: c.conv[i],
  };
}

function now() {
  return typeof performance !== "undefined" ? performance.now() : Date.now();
}
