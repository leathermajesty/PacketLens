// Shared helpers for the analyzer tests (node --test tests/js).
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseCapture } from "../../app/js/core/reader.js";
import { decodePacket } from "../../app/js/core/decode.js";

export const FIXTURES = fileURLToPath(new URL("../fixtures/", import.meta.url));
export const ROOT = fileURLToPath(new URL("../../", import.meta.url));
export const fixture = (name) => new Blob([readFileSync(FIXTURES + name)]);
export const fileBlob = (path) => new Blob([readFileSync(path)]);
export const bytesBlob = (...parts) => new Blob(parts.map((p) => (p instanceof Uint8Array ? p : new Uint8Array(p))));

/** Read a capture and decode every packet: [{rec, P}], meta */
export async function decodeAll(blob, opts = {}) {
  const out = [];
  const meta = await parseCapture(blob, { ...opts, onPacket(rec, data) { out.push({ rec: { ...rec }, P: decodePacket(data, rec.linktype, { info: true, detail: opts.detail }) }); } });
  return { packets: out, meta };
}

/** Little helpers to write PCAP / PCAPNG bytes in tests. */
export function pcapHeader({ le = true, nano = false, linktype = 1, snaplen = 65535 } = {}) {
  const b = new DataView(new ArrayBuffer(24));
  b.setUint32(0, nano ? 0xa1b23c4d : 0xa1b2c3d4, le);
  b.setUint16(4, 2, le); b.setUint16(6, 4, le); b.setUint32(16, snaplen, le); b.setUint32(20, linktype, le);
  return new Uint8Array(b.buffer);
}
export function pcapRecord(data, { le = true, sec = 1700000000, frac = 0, orig } = {}) {
  const b = new DataView(new ArrayBuffer(16 + data.length));
  b.setUint32(0, sec, le); b.setUint32(4, frac, le); b.setUint32(8, data.length, le); b.setUint32(12, orig ?? data.length, le);
  new Uint8Array(b.buffer).set(data, 16);
  return new Uint8Array(b.buffer);
}
const pad4 = (n) => (4 - (n % 4)) % 4;
export function ngBlock(type, body, le = true) {
  const len = 12 + body.length + pad4(body.length);
  const b = new DataView(new ArrayBuffer(len));
  b.setUint32(0, type, le); b.setUint32(4, len, le); b.setUint32(len - 4, len, le);
  new Uint8Array(b.buffer).set(body, 8);
  return new Uint8Array(b.buffer);
}
export function ngOption(code, value, le = true) {
  const v = typeof value === "string" ? new TextEncoder().encode(value) : value;
  const b = new DataView(new ArrayBuffer(4 + v.length + pad4(v.length)));
  b.setUint16(0, code, le); b.setUint16(2, v.length, le);
  new Uint8Array(b.buffer).set(v, 4);
  return new Uint8Array(b.buffer);
}
export const concat = (...a) => { const n = a.reduce((s, x) => s + x.length, 0); const o = new Uint8Array(n); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
export function ngSHB(le = true, options = new Uint8Array(0)) {
  const b = new DataView(new ArrayBuffer(16));
  b.setUint32(0, 0x1a2b3c4d, le); b.setUint16(4, 1, le); b.setUint16(6, 0, le);
  b.setInt32(8, -1, le); b.setInt32(12, -1, le);
  return ngBlock(0x0a0d0d0a, concat(new Uint8Array(b.buffer), options), le);
}
export function ngIDB(linktype, le = true, options = new Uint8Array(0)) {
  const b = new DataView(new ArrayBuffer(8));
  b.setUint16(0, linktype, le); b.setUint32(4, 0, le);
  return ngBlock(1, concat(new Uint8Array(b.buffer), options), le);
}
export function ngEPB(iface, ts64, data, le = true, options = new Uint8Array(0), orig) {
  const b = new DataView(new ArrayBuffer(20));
  b.setUint32(0, iface, le); b.setUint32(4, Number(BigInt(ts64) >> 32n), le); b.setUint32(8, Number(BigInt(ts64) & 0xffffffffn), le);
  b.setUint32(12, data.length, le); b.setUint32(16, orig ?? data.length, le);
  return ngBlock(6, concat(new Uint8Array(b.buffer), data, new Uint8Array(pad4(data.length)), options), le);
}
/** A minimal Ethernet/IPv4/UDP frame. */
export function udpFrame({ src = [192, 0, 2, 10], dst = [192, 0, 2, 1], sport = 40000, dport = 9, payload = [] } = {}) {
  const pl = new Uint8Array(payload);
  const f = new Uint8Array(14 + 20 + 8 + pl.length);
  f.set([0, 0, 0x5e, 0, 0x53, 1, 0, 0, 0x5e, 0, 0x53, 0x10, 8, 0], 0);
  const ipLen = 28 + pl.length;
  f.set([0x45, 0, ipLen >> 8, ipLen & 255, 0, 1, 0, 0, 64, 17, 0, 0, ...src, ...dst], 14);
  f.set([sport >> 8, sport & 255, dport >> 8, dport & 255, (8 + pl.length) >> 8, (8 + pl.length) & 255, 0, 0], 34);
  f.set(pl, 42);
  return f;
}
