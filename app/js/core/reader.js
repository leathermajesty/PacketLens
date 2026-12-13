// PCAP and PCAPNG reader for untrusted files.
//
// Streams the file in chunks (Blob.slice), so memory stays flat whatever the file size, and
// hashes every byte on the way (the analysis never modifies the original). Every length read
// from the file is validated before use. On a corrupt structure the reader stops with the
// exact byte offset and reason, and everything parsed up to that point is kept.
//
// Formats: PCAP (microsecond and nanosecond magic, either byte order), PCAPNG (SHB, IDB,
// EPB, SPB, OPB, NRB, ISB, DSB recognised; multiple sections and interfaces; if_tsresol and
// if_tsoffset; either byte order per section).

import { Sha256 } from "./sha256.js";
import { linkTypeName } from "./linktypes.js";

export const LIMITS = {
  maxRecord: 16 * 1024 * 1024,   // no block or packet record may be larger than this
  maxPacket: 262144 * 4,         // 1 MiB: larger captured packets are treated as corruption
  chunkSize: 4 * 1024 * 1024,
};

export class CaptureError extends Error {
  constructor(message, offset) {
    super(message);
    this.offset = offset;
  }
}

const PCAPNG_SHB = 0x0a0d0d0a;
const BOM = 0x1a2b3c4d;

/** Identify a capture format from its first bytes. */
export function detectFormat(b) {
  if (b.length < 4) return { format: "unknown", reason: "File is shorter than any capture header (4 bytes)." };
  const be = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  const le = ((b[3] << 24) | (b[2] << 16) | (b[1] << 8) | b[0]) >>> 0;
  if (be === PCAPNG_SHB) return { format: "pcapng" };
  for (const [magic, nanos] of [[0xa1b2c3d4, false], [0xa1b23c4d, true]]) {
    if (be === magic) return { format: "pcap", littleEndian: false, nanos };
    if (le === magic) return { format: "pcap", littleEndian: true, nanos };
  }
  if (be === 0xa1b2cd34 || le === 0xa1b2cd34) {
    return { format: "unknown", reason: "Modified (Kuznetzov) PCAP isn't supported. Convert it with `editcap -F pcap in out.pcap`." };
  }
  if (b[0] === 0x1f && b[1] === 0x8b) return { format: "unknown", reason: "This is a gzip-compressed file. Decompress it first (e.g. `gunzip capture.pcap.gz`)." };
  if (b[0] === 0x50 && b[1] === 0x4b) return { format: "unknown", reason: "This is a ZIP archive. Extract the capture file from it first." };
  const text = String.fromCharCode(...b.subarray(0, 8));
  if (text.startsWith("snoop")) return { format: "unknown", reason: "Solaris snoop format isn't supported. Convert it with `editcap -F pcapng`." };
  if (text.startsWith("GMBU")) return { format: "unknown", reason: "Microsoft Network Monitor format isn't supported. Convert it with `editcap -F pcapng`." };
  return { format: "unknown", reason: "Not a PCAP or PCAPNG file (unrecognised magic number)." };
}

// Byte-order aware integer reads. Callers have already checked the bounds.
const u16 = (b, o, le) => le ? (b[o] | (b[o + 1] << 8)) : ((b[o] << 8) | b[o + 1]);
const u32 = (b, o, le) => (le
  ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24))
  : ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3])) >>> 0;

/** Sequential chunked reader over a Blob, with a hasher that sees every byte once. */
class Source {
  constructor(blob, chunkSize, onProgress) {
    this.blob = blob;
    this.size = blob.size;
    this.chunkSize = chunkSize;
    this.onProgress = onProgress;
    this.hasher = new Sha256();
    this.buf = new Uint8Array(0);
    this.base = 0;       // file offset of buf[0]
    this.pos = 0;        // read position inside buf
    this.readTo = 0;     // file offset up to which we've read
  }

  get offset() { return this.base + this.pos; }
  get available() { return this.buf.length - this.pos; }

  /** Make sure `n` bytes are buffered from the current position. False at end of file. */
  async ensure(n) {
    while (this.buf.length - this.pos < n) {
      if (this.readTo >= this.size) return false;
      const end = Math.min(this.size, this.readTo + Math.max(this.chunkSize, n));
      const chunk = new Uint8Array(await this.blob.slice(this.readTo, end).arrayBuffer());
      this.hasher.update(chunk);
      this.readTo = end;
      const rest = this.buf.subarray(this.pos);
      const merged = new Uint8Array(rest.length + chunk.length);
      merged.set(rest, 0);
      merged.set(chunk, rest.length);
      this.base += this.pos;
      this.buf = merged;
      this.pos = 0;
      this.onProgress?.(this.readTo, this.size);
    }
    return true;
  }

  /** Hash the rest of the file without parsing it (after an error or a packet limit). */
  async drain() {
    while (this.readTo < this.size) {
      const end = Math.min(this.size, this.readTo + this.chunkSize);
      this.hasher.update(new Uint8Array(await this.blob.slice(this.readTo, end).arrayBuffer()));
      this.readTo = end;
      this.onProgress?.(this.readTo, this.size);
    }
  }
}

function emptyMeta(blob) {
  return {
    format: null, version: null, byteOrder: null, timestampPrecision: null,
    fileSize: blob.size, sha256: null,
    sections: [], interfaces: [],
    packets: 0,
    packetComments: 0,
    nameResolutionRecords: 0,
    decryptionSecrets: 0,
    unknownBlocks: {},          // "0x00000bad" -> count
    warnings: [],               // [{message, offset}]
    error: null,                // {message, offset}: parsing stopped here
    stoppedAtLimit: false,      // true if onPacket asked to stop (packet limit)
    bytesParsed: 0,
  };
}

function warn(meta, message, offset) {
  if (meta.warnings.length < 200) meta.warnings.push({ message, offset });
  else meta.warningsDropped = (meta.warningsDropped || 0) + 1;
}

/**
 * Parse a capture. Calls onPacket(rec, data) for every packet, where `data` is a view on
 * the captured bytes that is only valid during the call, and `rec` is one object reused for
 * every packet (copy what you keep). Return false from onPacket to stop.
 * Resolves to the capture metadata (never rejects for corrupt files; see meta.error).
 */
export async function parseCapture(blob, { onPacket, onProgress, chunkSize = LIMITS.chunkSize } = {}) {
  const meta = emptyMeta(blob);
  const src = new Source(blob, chunkSize, onProgress);
  try {
    if (!(await src.ensure(4))) {
      meta.error = { message: blob.size ? "File is too short to be a capture." : "File is empty.", offset: 0 };
    } else {
      const fmt = detectFormat(src.buf.subarray(0, Math.min(8, src.buf.length)));
      meta.format = fmt.format;
      if (fmt.format === "pcap") await parsePcap(src, fmt, meta, onPacket);
      else if (fmt.format === "pcapng") await parsePcapng(src, meta, onPacket);
      else meta.error = { message: fmt.reason, offset: 0 };
    }
  } catch (err) {
    if (!(err instanceof CaptureError)) throw err;
    meta.error = { message: err.message, offset: err.offset };
  }
  meta.bytesParsed = src.offset;
  await src.drain();
  meta.sha256 = src.hasher.hex();
  return meta;
}

// ------------------------------------------------------------------------------- PCAP

async function parsePcap(src, fmt, meta, onPacket) {
  if (!(await src.ensure(24))) throw new CaptureError("Truncated PCAP global header (needs 24 bytes).", 0);
  const b = src.buf, le = fmt.littleEndian;
  const major = u16(b, 4, le), minor = u16(b, 6, le);
  const snaplen = u32(b, 16, le);
  const network = u32(b, 20, le);
  const linktype = network & 0x0fffffff;        // upper bits may carry an FCS length
  meta.version = `${major}.${minor}`;
  meta.byteOrder = le ? "little-endian" : "big-endian";
  meta.timestampPrecision = fmt.nanos ? "nanoseconds" : "microseconds";
  if (major !== 2) warn(meta, `Unusual PCAP version ${major}.${minor} (expected 2.4).`, 4);
  const iface = {
    index: 0, linktype, linkName: linkTypeName(linktype), snaplen,
    name: null, description: null, os: null, filter: null,
    tsResolution: fmt.nanos ? "1 ns" : "1 µs", packets: 0, drops: null,
    fcsBytes: (network & 0x10000000) ? ((network >>> 29) & 0x7) * 2 : 0,
  };
  meta.interfaces.push(iface);
  src.pos += 24;

  const rec = { no: 0, ifIndex: 0, linktype, tsSec: 0, tsNs: 0, noTs: false, capLen: 0, origLen: 0, offset: 0, comment: null };
  const fracLimit = fmt.nanos ? 1e9 : 1e6;
  const maxCap = Math.min(LIMITS.maxPacket, Math.max(snaplen || 0, 262144));
  let badFrac = 0, overSnap = 0;
  for (;;) {
    if (!(await src.ensure(16))) {
      if (src.available > 0) throw new CaptureError(`Truncated record header: ${src.available} trailing bytes.`, src.offset);
      break;
    }
    const o = src.pos, buf = src.buf, at = src.offset;
    const tsSec = u32(buf, o, le), frac = u32(buf, o + 4, le);
    const capLen = u32(buf, o + 8, le), origLen = u32(buf, o + 12, le);
    if (capLen > maxCap) {
      throw new CaptureError(`Packet record claims ${capLen} captured bytes (limit ${maxCap}); the file is probably corrupt here.`, at);
    }
    if (snaplen && capLen > snaplen) overSnap++;
    if (!(await src.ensure(16 + capLen))) {
      throw new CaptureError(`Packet ${meta.packets + 1} is cut off: needs ${capLen} bytes, only ${src.available - 16} left.`, at);
    }
    if (frac >= fracLimit) badFrac++;
    rec.no = ++meta.packets;
    rec.tsSec = tsSec;
    rec.tsNs = fmt.nanos ? Math.min(frac, 999999999) : Math.min(frac, 999999) * 1000;
    rec.capLen = capLen;
    rec.origLen = Math.max(origLen, capLen);
    rec.offset = at + 16;
    iface.packets++;
    const data = src.buf.subarray(src.pos + 16, src.pos + 16 + capLen);
    src.pos += 16 + capLen;
    if (onPacket(rec, data) === false) { meta.stoppedAtLimit = true; break; }
  }
  if (badFrac) warn(meta, `${badFrac} packet(s) have an invalid sub-second timestamp field (clamped).`, null);
  if (overSnap) warn(meta, `${overSnap} packet(s) are longer than the declared snaplen (${snaplen}).`, null);
}

// ----------------------------------------------------------------------------- PCAPNG

/** Iterate PCAPNG options: calls fn(code, offset, length) for each one. */
function eachOption(b, start, end, le, fn) {
  let o = start;
  while (o + 4 <= end) {
    const code = u16(b, o, le), len = u16(b, o + 2, le);
    if (code === 0) break;                          // opt_endofopt
    if (o + 4 + len > end) return false;            // option overruns the block
    fn(code, o + 4, len);
    o += 4 + ((len + 3) & ~3);
  }
  return true;
}

const utf8 = new TextDecoder("utf-8", { fatal: false });
const str = (b, o, n) => utf8.decode(b.subarray(o, o + n)).replace(/\0+$/, "");

/** if_tsresol byte -> {perSec, label} */
function tsResolution(v) {
  if (v & 0x80) {
    const exp = v & 0x7f;
    return { perSec: 2 ** exp, label: `2^-${exp} s` };
  }
  const labels = { 0: "1 s", 3: "1 ms", 6: "1 µs", 9: "1 ns", 12: "1 ps" };
  return { perSec: 10 ** v, label: labels[v] || `10^-${v} s` };
}

/** 64-bit timestamp in interface units -> [seconds, nanoseconds] */
function unitsToTime(hi, lo, iface) {
  const per = iface.perSec;
  const units = hi * 4294967296 + lo;
  if (units <= Number.MAX_SAFE_INTEGER) {
    const sec = Math.floor(units / per);
    const rem = units - sec * per;
    return [sec + iface.tsOffset, Math.min(999999999, Math.round(rem * 1e9 / per))];
  }
  const big = (BigInt(hi) << 32n) | BigInt(lo);
  const bper = BigInt(per);
  const sec = big / bper;
  const rem = big - sec * bper;
  return [Number(sec) + iface.tsOffset, Math.min(999999999, Number(rem * 1000000000n / bper))];
}

async function parsePcapng(src, meta, onPacket) {
  let le = true;
  let section = null;
  let ifaces = [];                  // interfaces of the current section
  const rec = { no: 0, ifIndex: 0, linktype: 0, tsSec: 0, tsNs: 0, noTs: false, capLen: 0, origLen: 0, offset: 0, comment: null };

  for (;;) {
    if (!(await src.ensure(12))) {
      if (src.available > 0) throw new CaptureError(`Truncated block header: ${src.available} trailing bytes.`, src.offset);
      break;
    }
    const at = src.offset;
    let b = src.buf, o = src.pos;
    const rawType = u32(b, o, false);
    if (rawType === PCAPNG_SHB) {
      // Section Header: the byte-order magic decides how to read everything in the section.
      const bomLE = u32(b, o + 8, true);
      if (bomLE === BOM) le = true;
      else if (u32(b, o + 8, false) === BOM) le = false;
      else throw new CaptureError("Section Header Block has an invalid byte-order magic.", at);
    } else if (!section) {
      throw new CaptureError("PCAPNG file doesn't start with a Section Header Block.", at);
    }
    const type = u32(b, o, le);
    const total = u32(b, o + 4, le);
    if (total < 12 || total % 4 !== 0 || total > LIMITS.maxRecord) {
      throw new CaptureError(`Block of type 0x${type.toString(16).padStart(8, "0")} has an invalid length (${total}).`, at);
    }
    if (!(await src.ensure(total))) {
      throw new CaptureError(`Block of type 0x${type.toString(16).padStart(8, "0")} is cut off: needs ${total} bytes, only ${src.available} left.`, at);
    }
    b = src.buf; o = src.pos;
    if (u32(b, o + total - 4, le) !== total) {
      throw new CaptureError("Block's trailing length doesn't match its leading length.", at);
    }
    const body = o + 8, end = o + total - 4;
    let stop = false;

    switch (type) {
      case PCAPNG_SHB: {
        if (end - body < 16) throw new CaptureError("Section Header Block is too short.", at);
        const major = u16(b, body + 4, le), minor = u16(b, body + 6, le);
        section = { index: meta.sections.length, version: `${major}.${minor}`, byteOrder: le ? "little-endian" : "big-endian",
                    hardware: null, os: null, application: null, comment: null };
        eachOption(b, body + 16, end, le, (code, p, n) => {
          if (code === 1) section.comment = str(b, p, n);
          else if (code === 2) section.hardware = str(b, p, n);
          else if (code === 3) section.os = str(b, p, n);
          else if (code === 4) section.application = str(b, p, n);
        });
        meta.sections.push(section);
        meta.version ??= section.version;
        meta.byteOrder ??= section.byteOrder;
        if (major !== 1) warn(meta, `Unusual PCAPNG version ${major}.${minor}.`, at);
        ifaces = [];
        break;
      }
      case 1: {  // Interface Description
        if (end - body < 8) throw new CaptureError("Interface Description Block is too short.", at);
        const linktype = u16(b, body, le);
        const iface = {
          index: meta.interfaces.length, section: section.index, linktype, linkName: linkTypeName(linktype),
          snaplen: u32(b, body + 4, le), name: null, description: null, os: null, filter: null,
          tsResolution: "1 µs", perSec: 1e6, tsOffset: 0, packets: 0, drops: null, fcsBytes: 0,
        };
        eachOption(b, body + 8, end, le, (code, p, n) => {
          if (code === 2) iface.name = str(b, p, n);
          else if (code === 3) iface.description = str(b, p, n);
          else if (code === 9 && n >= 1) {
            const r = tsResolution(b[p]);
            if (r.perSec >= 1 && Number.isFinite(r.perSec)) { iface.perSec = r.perSec; iface.tsResolution = r.label; }
            else warn(meta, `Interface ${iface.index} has an unusable timestamp resolution; assuming 1 µs.`, at);
          } else if (code === 11 && n >= 1) iface.filter = str(b, p + 1, n - 1);
          else if (code === 12) iface.os = str(b, p, n);
          else if (code === 13 && n >= 1) iface.fcsBytes = b[p];
          else if (code === 14 && n >= 8) {
            const hi = u32(b, p + (le ? 4 : 0), le) | 0, lo = u32(b, p + (le ? 0 : 4), le);
            iface.tsOffset = hi * 4294967296 + lo;
          }
        });
        ifaces.push(iface);
        meta.interfaces.push(iface);
        break;
      }
      case 6:     // Enhanced Packet
      case 2: {   // Packet (obsolete)
        const enhanced = type === 6;
        if (end - body < 20) throw new CaptureError("Packet block is too short.", at);
        const ifId = enhanced ? u32(b, body, le) : u16(b, body, le);
        const iface = ifaces[ifId];
        if (!iface) throw new CaptureError(`Packet refers to interface ${ifId}, which wasn't described.`, at);
        const capLen = u32(b, body + 12, le), origLen = u32(b, body + 16, le);
        const dataStart = body + 20;
        if (capLen > end - dataStart || capLen > LIMITS.maxPacket) {
          throw new CaptureError(`Packet claims ${capLen} captured bytes but its block only holds ${end - dataStart}.`, at);
        }
        const [sec, ns] = unitsToTime(u32(b, body + 4, le), u32(b, body + 8, le), iface);
        rec.comment = null;
        eachOption(b, dataStart + ((capLen + 3) & ~3), end, le, (code, p, n) => {
          if (code === 1) { rec.comment = str(b, p, Math.min(n, 2000)); meta.packetComments++; }
        });
        rec.no = ++meta.packets;
        rec.ifIndex = iface.index;
        rec.linktype = iface.linktype;
        rec.tsSec = sec; rec.tsNs = ns; rec.noTs = false;
        rec.capLen = capLen;
        rec.origLen = Math.max(origLen, capLen);
        rec.offset = src.base + dataStart;
        iface.packets++;
        stop = onPacket(rec, b.subarray(dataStart, dataStart + capLen)) === false;
        break;
      }
      case 3: {   // Simple Packet: no timestamp, interface 0
        const iface = ifaces[0];
        if (!iface) throw new CaptureError("Simple Packet Block without an interface.", at);
        if (end - body < 4) throw new CaptureError("Simple Packet Block is too short.", at);
        const origLen = u32(b, body, le);
        const capLen = Math.min(origLen, end - body - 4, iface.snaplen || Infinity);
        if (!meta.simplePackets) warn(meta, "Simple Packet Blocks carry no timestamps; those packets are listed without a time and left off the timeline.", at);
        meta.simplePackets = (meta.simplePackets || 0) + 1;
        rec.no = ++meta.packets;
        rec.ifIndex = iface.index; rec.linktype = iface.linktype;
        rec.tsSec = 0; rec.tsNs = 0; rec.noTs = true; rec.comment = null;
        rec.capLen = capLen; rec.origLen = Math.max(origLen, capLen);
        rec.offset = src.base + body + 4;
        iface.packets++;
        stop = onPacket(rec, b.subarray(body + 4, body + 4 + capLen)) === false;
        break;
      }
      case 4: {   // Name Resolution: count only (names in the file are claims, not observations)
        let p = body;
        while (p + 4 <= end) {
          const rt = u16(b, p, le), rl = u16(b, p + 2, le);
          if (rt === 0) break;
          meta.nameResolutionRecords++;
          p += 4 + ((rl + 3) & ~3);
        }
        break;
      }
      case 5: {   // Interface Statistics
        if (end - body < 12) break;
        const iface = ifaces[u32(b, body, le)];
        if (!iface) break;
        eachOption(b, body + 12, end, le, (code, p, n) => {
          if (code === 5 && n >= 8) {           // isb_ifdrop
            const hi = u32(b, p + (le ? 4 : 0), le), lo = u32(b, p + (le ? 0 : 4), le);
            iface.drops = hi * 4294967296 + lo;
          }
        });
        break;
      }
      case 10:    // Decryption Secrets: noted, never used
        meta.decryptionSecrets++;
        break;
      default: {
        const key = `0x${type.toString(16).padStart(8, "0")}`;
        meta.unknownBlocks[key] = (meta.unknownBlocks[key] || 0) + 1;
      }
    }
    src.pos += total;
    if (stop) { meta.stoppedAtLimit = true; break; }
  }
  meta.timestampPrecision = [...new Set(meta.interfaces.map((i) => i.tsResolution))].join(", ") || null;
  for (const i of meta.interfaces) { delete i.perSec; }
}
