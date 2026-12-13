// Application-layer decoders: DNS (+mDNS/LLMNR), DHCP, TLS, QUIC, HTTP/1.x, SSH banner.
// Each one bounds-checks every read and throws DecodeError on structural problems; the caller
// records that as "malformed <protocol>" and keeps the lower layers.

import { ipv4At, ipv6At, macAt } from "./addr.js";

export class DecodeError extends Error {}

const be16 = (b, o) => (b[o] << 8) | b[o + 1];
const be32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const need = (cond, what) => { if (!cond) throw new DecodeError(what); };
const hex = (b, o, n) => Array.from(b.subarray(o, o + n), (x) => x.toString(16).padStart(2, "0")).join("");

/** Printable text from untrusted bytes: control characters become "·", length capped. */
export function text(b, o, n, cap = 200) {
  let s = "";
  const end = Math.min(o + n, o + cap, b.length);
  for (let i = o; i < end; i++) {
    const c = b[i];
    s += c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : "·";
  }
  return n > cap ? s + "…" : s;
}

const utf8 = new TextDecoder("utf-8", { fatal: false });
function safeUtf8(b, o, n, cap = 255) {
  return utf8.decode(b.subarray(o, o + Math.min(n, cap))).replace(/[\u0000-\u001f\u007f]/g, "·");
}

// ---------------------------------------------------------------------------------- DNS

export const DNS_TYPES = { 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT",
  28: "AAAA", 33: "SRV", 35: "NAPTR", 41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY",
  64: "SVCB", 65: "HTTPS", 255: "ANY" };
export const DNS_RCODES = { 0: "No error", 1: "Format error", 2: "Server failure", 3: "No such name",
  4: "Not implemented", 5: "Refused" };
const MAX_RECORDS = 100;

/** Read a (possibly compressed) DNS name. Returns [name, offsetAfter]. */
function dnsName(b, o, msg, end) {
  const labels = [];
  let after = -1, jumps = 0, total = 0;
  for (;;) {
    need(o < end, "name runs past the end");
    const len = b[o];
    if (len === 0) { o++; break; }
    if ((len & 0xc0) === 0xc0) {
      need(o + 1 < end, "truncated compression pointer");
      if (after < 0) after = o + 2;
      const target = msg + (((len & 0x3f) << 8) | b[o + 1]);
      need(target < o && ++jumps <= 32, "bad compression pointer");
      o = target;
      continue;
    }
    need((len & 0xc0) === 0, "unsupported label type");
    need(o + 1 + len <= end, "label runs past the end");
    total += len + 1;
    need(total <= 255, "name longer than 255 bytes");
    labels.push(safeUtf8(b, o + 1, len, 63));
    o += 1 + len;
  }
  return [labels.join(".") || "<root>", after >= 0 ? after : o];
}

export function decodeDNS(b, o, end, D) {
  need(end - o >= 12, "shorter than the 12-byte header");
  const msg = o;
  const id = be16(b, o), flags = be16(b, o + 2);
  const counts = [be16(b, o + 4), be16(b, o + 6), be16(b, o + 8), be16(b, o + 10)];
  const dns = {
    id, qr: (flags >> 15) & 1, opcode: (flags >> 11) & 0xf, aa: (flags >> 10) & 1, tc: (flags >> 9) & 1,
    rd: (flags >> 8) & 1, ra: (flags >> 7) & 1, rcode: flags & 0xf, counts, questions: [], answers: [],
  };
  if (D) {
    D.f("Transaction ID", `0x${id.toString(16).padStart(4, "0")}`, o, 2);
    D.f("Flags", `0x${flags.toString(16).padStart(4, "0")} (${dns.qr ? "response" : "query"}${dns.aa ? ", authoritative" : ""}${dns.tc ? ", TRUNCATED" : ""}${dns.qr ? `, ${DNS_RCODES[dns.rcode] || `rcode ${dns.rcode}`}` : ""})`, o + 2, 2);
    D.f("Counts", `${counts[0]} questions, ${counts[1]} answers, ${counts[2]} authority, ${counts[3]} additional`, o + 4, 8);
  }
  o += 12;
  for (let i = 0; i < counts[0] && i < MAX_RECORDS; i++) {
    const start = o;
    const [name, next] = dnsName(b, o, msg, end);
    need(next + 4 <= end, "question runs past the end");
    const type = be16(b, next), cls = be16(b, next + 2);
    dns.questions.push({ name, type, typeName: DNS_TYPES[type] || `TYPE${type}` });
    D?.f(`Question`, `${name} ${DNS_TYPES[type] || type}${cls & 0x8000 ? " (QU)" : ""}`, start, next + 4 - start, 1);
    o = next + 4;
  }
  const sections = ["answer", "authority", "additional"];
  let parsed = 0;
  for (let s = 0; s < 3; s++) {
    for (let i = 0; i < counts[s + 1]; i++) {
      if (parsed++ >= MAX_RECORDS) break;
      const start = o;
      const [name, next] = dnsName(b, o, msg, end);
      need(next + 10 <= end, "record runs past the end");
      const type = be16(b, next), ttl = be32(b, next + 4), rdlen = be16(b, next + 8);
      const r = next + 10;
      need(r + rdlen <= end, "record data runs past the end");
      let data;
      if (type === 1 && rdlen === 4) data = ipv4At(b, r);
      else if (type === 28 && rdlen === 16) data = ipv6At(b, r);
      else if (type === 5 || type === 12 || type === 2) data = dnsName(b, r, msg, end)[0];
      else if (type === 33 && rdlen >= 7) data = `${dnsName(b, r + 6, msg, end)[0]}:${be16(b, r + 4)}`;
      else if (type === 15 && rdlen >= 3) data = dnsName(b, r + 2, msg, end)[0];
      else if (type === 16) {
        const parts = [];
        for (let p = r; p < r + rdlen && parts.length < 8;) { const l = b[p]; parts.push(safeUtf8(b, p + 1, Math.min(l, r + rdlen - p - 1), 100)); p += 1 + l; }
        data = parts.join(" | ");
      } else if (type === 41) data = `EDNS, UDP payload size ${be16(b, next + 2)}`;
      else data = `${rdlen} bytes`;
      if (type !== 41) dns.answers.push({ name, type, typeName: DNS_TYPES[type] || `TYPE${type}`, data, ttl, section: sections[s] });
      D?.f(`${sections[s][0].toUpperCase()}${sections[s].slice(1)}`, `${name} ${DNS_TYPES[type] || type} ${data}${type !== 41 ? ` (TTL ${ttl}s)` : ""}`, start, r + rdlen - start, 1);
      o = r + rdlen;
    }
  }
  return dns;
}

export function dnsInfo(dns) {
  const q = dns.questions[0];
  let s = `${dns.opcode === 0 ? "Standard query" : `Opcode ${dns.opcode}`}${dns.qr ? " response" : ""} 0x${dns.id.toString(16).padStart(4, "0")}`;
  if (q) s += ` ${q.typeName} ${q.name}`;
  if (dns.qr) {
    if (dns.rcode) s += `  ${DNS_RCODES[dns.rcode] || `error ${dns.rcode}`}`;
    const ans = dns.answers.filter((a) => a.section === "answer").slice(0, 3);
    if (ans.length) s += "  → " + ans.map((a) => (q ? a.data : `${a.name} ${a.typeName} ${a.data}`)).join(", ");
  }
  return s;
}

// --------------------------------------------------------------------------------- DHCP

export const DHCP_TYPES = { 1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK", 6: "NAK",
  7: "Release", 8: "Inform" };

export function decodeDHCP(b, o, end, D) {
  need(end - o >= 240, "shorter than a BOOTP header");
  const hlen = b[o + 2];
  const d = {
    op: b[o], xid: be32(b, o + 4), ciaddr: ipv4At(b, o + 12), yiaddr: ipv4At(b, o + 16),
    siaddr: ipv4At(b, o + 20), giaddr: ipv4At(b, o + 24), chaddr: hlen === 6 ? macAt(b, o + 28) : null,
    type: null, typeName: null, hostname: null, vendorClass: null, requestedIp: null, serverId: null,
    mask: null, routers: [], dnsServers: [], lease: null, paramList: null, isDhcp: false,
  };
  if (D) {
    D.f("Message", d.op === 1 ? "Boot request (client → server)" : "Boot reply (server → client)", o, 1);
    D.f("Transaction ID", `0x${d.xid.toString(16).padStart(8, "0")}`, o + 4, 4);
    D.f("Client IP (ciaddr)", d.ciaddr, o + 12, 4);
    D.f("Your IP (yiaddr)", d.yiaddr, o + 16, 4);
    D.f("Server IP (siaddr)", d.siaddr, o + 20, 4);
    D.f("Relay IP (giaddr)", d.giaddr, o + 24, 4);
    if (d.chaddr) D.f("Client MAC (chaddr)", d.chaddr, o + 28, 6);
  }
  if (be32(b, o + 236) !== 0x63825363) return d;     // plain BOOTP
  d.isDhcp = true;
  let p = o + 240;
  while (p < end) {
    const code = b[p];
    if (code === 0) { p++; continue; }
    if (code === 255) break;
    need(p + 2 <= end, "option header past the end");
    const len = b[p + 1], v = p + 2;
    need(v + len <= end, `option ${code} runs past the end`);
    let shown = null;
    switch (code) {
      case 53: if (len >= 1) { d.type = b[v]; d.typeName = DHCP_TYPES[b[v]] || `type ${b[v]}`; shown = `Message type: ${d.typeName}`; } break;
      case 12: d.hostname = safeUtf8(b, v, len, 64); shown = `Host name: ${d.hostname}`; break;
      case 60: d.vendorClass = safeUtf8(b, v, len, 100); shown = `Vendor class: ${d.vendorClass}`; break;
      case 50: if (len === 4) { d.requestedIp = ipv4At(b, v); shown = `Requested IP: ${d.requestedIp}`; } break;
      case 54: if (len === 4) { d.serverId = ipv4At(b, v); shown = `Server identifier: ${d.serverId}`; } break;
      case 1: if (len === 4) { d.mask = ipv4At(b, v); shown = `Subnet mask: ${d.mask}`; } break;
      case 3: for (let i = 0; i + 4 <= len; i += 4) d.routers.push(ipv4At(b, v + i)); shown = `Router: ${d.routers.join(", ")}`; break;
      case 6: for (let i = 0; i + 4 <= len; i += 4) d.dnsServers.push(ipv4At(b, v + i)); shown = `DNS servers: ${d.dnsServers.join(", ")}`; break;
      case 51: if (len === 4) { d.lease = be32(b, v); shown = `Lease time: ${d.lease} s`; } break;
      case 55: d.paramList = Array.from(b.subarray(v, v + len)).join(","); shown = `Parameter request list: ${d.paramList}`; break;
      case 61: shown = `Client identifier: ${hex(b, v, Math.min(len, 32))}`; break;
      case 81: if (len > 3) shown = `Client FQDN: ${safeUtf8(b, v + 3, len - 3, 100)}`; break;
      default: shown = `Option ${code} (${len} bytes)`;
    }
    D?.f(`Option ${code}`, shown || `${len} bytes`, p, 2 + len, 1);
    p = v + len;
  }
  return d;
}

export function dhcpInfo(d) {
  if (!d.isDhcp) return `BOOTP ${d.op === 1 ? "request" : "reply"} - Transaction ID 0x${d.xid.toString(16).padStart(8, "0")}`;
  let s = `DHCP ${d.typeName || "(no type)"} - Transaction ID 0x${d.xid.toString(16).padStart(8, "0")}`;
  if (d.type === 2 || d.type === 5) s += `  ${d.yiaddr}`;
  if (d.hostname) s += `  "${d.hostname}"`;
  return s;
}

// ---------------------------------------------------------------------------------- TLS

export const TLS_VERSIONS = { 0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3" };
const TLS_CONTENT = { 20: "Change Cipher Spec", 21: "Alert", 22: "Handshake", 23: "Application Data", 24: "Heartbeat" };
const TLS_HS = { 0: "Hello Request", 1: "Client Hello", 2: "Server Hello", 4: "New Session Ticket", 8: "Encrypted Extensions",
  11: "Certificate", 12: "Server Key Exchange", 13: "Certificate Request", 14: "Server Hello Done", 15: "Certificate Verify",
  16: "Client Key Exchange", 20: "Finished" };
const CIPHERS = { 0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
  0xc02b: "ECDHE_ECDSA_AES_128_GCM_SHA256", 0xc02c: "ECDHE_ECDSA_AES_256_GCM_SHA384", 0xc02f: "ECDHE_RSA_AES_128_GCM_SHA256",
  0xc030: "ECDHE_RSA_AES_256_GCM_SHA384", 0xcca8: "ECDHE_RSA_CHACHA20_POLY1305", 0xcca9: "ECDHE_ECDSA_CHACHA20_POLY1305",
  0x002f: "RSA_AES_128_CBC_SHA", 0x0035: "RSA_AES_256_CBC_SHA", 0x000a: "RSA_3DES_EDE_CBC_SHA", 0x0005: "RSA_RC4_128_SHA" };
const isGrease = (v) => (v & 0x0f0f) === 0x0a0a && (v >> 8) === (v & 0xff);
export const tlsVersionName = (v) => TLS_VERSIONS[v] || `0x${v.toString(16).padStart(4, "0")}`;
export const cipherName = (v) => `0x${v.toString(16).padStart(4, "0")}${CIPHERS[v] ? ` ${CIPHERS[v]}` : ""}`;

export function looksLikeTLS(b, o, n) {
  return n >= 5 && b[o] >= 20 && b[o] <= 24 && b[o + 1] === 3 && b[o + 2] <= 4;
}

function tlsExtensions(b, p, end, t, hello, D) {
  need(p + 2 <= end, "missing extensions length");
  const extEnd = Math.min(end, p + 2 + be16(b, p));
  p += 2;
  while (p + 4 <= extEnd) {
    const type = be16(b, p), len = be16(b, p + 2), v = p + 4;
    need(v + len <= extEnd, "extension runs past the end");
    if (type === 0 && hello === 1 && len >= 5) {          // server_name
      const nameLen = be16(b, v + 3);
      need(v + 5 + nameLen <= v + len, "bad server_name");
      t.sni = safeUtf8(b, v + 5, nameLen, 255);
      D?.f("Server Name (SNI)", t.sni, p, 4 + len, 1);
    } else if (type === 16 && len >= 2) {                 // ALPN
      const list = [];
      for (let q = v + 2; q < v + len && list.length < 10;) { const l = b[q]; need(q + 1 + l <= v + len, "bad ALPN"); list.push(safeUtf8(b, q + 1, l, 40)); q += 1 + l; }
      t.alpn = list;
      D?.f("ALPN", list.join(", "), p, 4 + len, 1);
    } else if (type === 43) {                             // supported_versions
      if (hello === 1 && len >= 1) {
        const vs = [];
        for (let q = v + 1; q + 2 <= v + 1 + b[v] && q + 2 <= v + len; q += 2) { const x = be16(b, q); if (!isGrease(x)) vs.push(tlsVersionName(x)); }
        t.supportedVersions = vs;
        D?.f("Supported versions", vs.join(", "), p, 4 + len, 1);
      } else if (hello === 2 && len === 2) {
        t.version = tlsVersionName(be16(b, v));
        D?.f("Selected version", t.version, p, 4 + len, 1);
      }
    } else if (type === 0xfe0d) {
      t.ech = true;
      D?.f("Encrypted Client Hello", "present (the real server name is encrypted)", p, 4 + len, 1);
    } else if (!isGrease(type)) {
      D?.f("Extension", `type ${type} (${len} bytes)`, p, 4 + len, 1);
    }
    p = v + len;
  }
}

function tlsHello(b, p, end, hsType, t, D) {
  need(p + 38 <= end, "hello too short");
  const legacy = be16(b, p);
  D?.f("Legacy version", tlsVersionName(legacy), p, 2, 1);
  t.version ??= tlsVersionName(legacy);
  p += 34;                                                 // version + random
  const sid = b[p];
  need(p + 1 + sid <= end, "bad session id");
  p += 1 + sid;
  if (hsType === 1) {
    need(p + 2 <= end, "missing cipher suites");
    const cs = be16(b, p);
    need(p + 2 + cs <= end, "cipher suites run past the end");
    t.cipherCount = cs >> 1;
    D?.f("Cipher suites", `${cs >> 1} offered`, p, 2 + cs, 1);
    p += 2 + cs;
    need(p + 1 <= end, "missing compression methods");
    p += 1 + b[p];
  } else {
    need(p + 3 <= end, "missing cipher suite");
    t.cipher = cipherName(be16(b, p));
    D?.f("Cipher suite", t.cipher, p, 2, 1);
    p += 3;
  }
  if (p < end) tlsExtensions(b, p, end, t, hsType, D);
}

export function decodeTLS(b, o, end, D) {
  const t = { malformed: null, records: [], version: null, sni: null, alpn: null, supportedVersions: null, cipher: null,
              cipherCount: null, ech: false, partial: false, clientHello: false, serverHello: false };
  let p = o, n = 0;
  while (p + 5 <= end && n++ < 16) {
    const type = b[p], ver = be16(b, p + 1), len = be16(b, p + 3);
    if (!(type >= 20 && type <= 24 && b[p + 1] === 3)) { t.records.push("Continuation data"); break; }
    const body = p + 5, recEnd = body + len;
    const complete = recEnd <= end;
    let name = TLS_CONTENT[type];
    if (type === 22 && body + 4 <= end && complete) {
      const hs = b[body];
      const hsLen = (b[body + 1] << 16) | (b[body + 2] << 8) | b[body + 3];
      name = TLS_HS[hs] || (t.serverHello && t.version === "TLS 1.3" ? "Encrypted Handshake Message" : `Handshake type ${hs}`);
      if ((hs === 1 || hs === 2) && body + 4 + hsLen <= recEnd) {
        D?.f(name, `${4 + hsLen} bytes`, body, 4 + hsLen);
        try {
          tlsHello(b, body + 4, body + 4 + hsLen, hs, t, D);
        } catch (err) {
          if (!(err instanceof DecodeError)) throw err;
          t.malformed = `${name}: ${err.message}`;
        }
        if (hs === 1) t.clientHello = true; else t.serverHello = true;
      }
    } else if (type === 22 && complete && !(body + 4 <= end)) name = "Handshake";
    if (type === 22 && name === TLS_HS[11] && t.version !== "TLS 1.3") name += " (certificate chain visible)";
    t.records.push(name);
    D?.f(`Record`, `${name}, ${tlsVersionName(ver)}, ${len} bytes${complete ? "" : " (continues in a later segment)"}`, p, Math.min(5 + len, end - p));
    if (!complete) { t.partial = true; break; }
    p = recEnd;
  }
  return t;
}

export function tlsInfo(t) {
  const names = [...new Set(t.records)];
  let s = names.join(", ") || "TLS";
  if (t.sni) s += `  SNI=${t.sni}`;
  if (t.alpn?.length && t.clientHello) s += `  ALPN=${t.alpn.join(",")}`;
  return s;
}

// --------------------------------------------------------------------------------- QUIC

const QUIC_VERSIONS = { 0x00000001: "QUIC v1", 0x6b3343cf: "QUIC v2", 0x00000000: "Version Negotiation" };
export function quicVersionName(v) {
  if (QUIC_VERSIONS[v] !== undefined) return QUIC_VERSIONS[v];
  if ((v >>> 8) === 0xff0000) return `QUIC draft-${v & 0xff}`;
  if ((v >>> 24) === 0x51) return `Google QUIC ${String.fromCharCode(v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255)}`;
  if ((v & 0x0f0f0f0f) === 0x0a0a0a0a) return "Reserved (greasing) version";
  return null;
}

/** Returns a QUIC object, or null if this doesn't look like QUIC. `onQuicPort`: UDP 443. */
export function decodeQUIC(b, o, end, onQuicPort, D) {
  if (end - o < 1) return null;
  const b0 = b[o];
  if (b0 & 0x80) {
    if (end - o < 7) return null;
    const version = be32(b, o + 1);
    const name = quicVersionName(version);
    if (!name || (!onQuicPort && !(version === 1 || version === 0x6b3343cf))) return null;
    let p = o + 5;
    const dl = b[p];
    if (dl > 20 || p + 1 + dl >= end) return null;
    const dcid = hex(b, p + 1, dl);
    p += 1 + dl;
    const sl = b[p];
    if (sl > 20 || p + 1 + sl > end) return null;
    const scid = hex(b, p + 1, sl);
    const bits = (b0 >> 4) & 3;
    const v2 = version === 0x6b3343cf;
    const types = v2 ? ["Retry", "Initial", "0-RTT", "Handshake"] : ["Initial", "0-RTT", "Handshake", "Retry"];
    const type = version === 0 ? "Version Negotiation" : types[bits];
    if (D) {
      D.f("Header form", "Long header", o, 1);
      D.f("Packet type", type, o, 1);
      D.f("Version", `${name} (0x${version.toString(16).padStart(8, "0")})`, o + 1, 4);
      D.f("Destination connection ID", dcid || "(empty)", o + 5, 1 + dl);
      D.f("Source connection ID", scid || "(empty)", o + 6 + dl, 1 + sl);
      D.f("Payload", "Encrypted (Initial packets use keys anyone can derive; not decrypted in this version)", p + 1 + sl, end - p - 1 - sl);
    }
    return { long: true, version: name, type, dcid, scid };
  }
  if (onQuicPort && (b0 & 0x40)) {
    D?.f("Header form", "Short header (1-RTT): everything after the connection ID is encrypted", o, 1);
    return { long: false, version: null, type: "1-RTT (short header)", dcid: null, scid: null };
  }
  return null;
}

// --------------------------------------------------------------------------- HTTP / SSH

const METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE", "M-SEARCH", "NOTIFY", "SUBSCRIBE"];
const SENSITIVE = new Set(["authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"]);

export function looksLikeHTTP(b, o, n) {
  if (n < 10) return false;
  if (b[o] === 0x48 && b[o + 1] === 0x54 && b[o + 2] === 0x54 && b[o + 3] === 0x50 && b[o + 4] === 0x2f) return true; // "HTTP/"
  for (const m of METHODS) {
    if (n <= m.length) continue;
    let ok = b[o + m.length] === 0x20;
    for (let i = 0; ok && i < m.length; i++) ok = b[o + i] === m.charCodeAt(i);
    if (ok) return true;
  }
  return false;
}

export function decodeHTTP(b, o, end, D) {
  const limit = Math.min(end, o + 8192);
  const lines = [];
  let start = o, headerEnd = -1;
  for (let i = o; i + 1 < limit; i++) {
    if (b[i] === 13 && b[i + 1] === 10) {
      if (i === start) { headerEnd = i + 2; break; }
      lines.push([start, i]);
      start = i + 2;
      i++;
      if (lines.length > 100) break;
    }
  }
  if (!lines.length) lines.push([o, Math.min(limit, o + 200)]);
  const first = text(b, lines[0][0], lines[0][1] - lines[0][0], 300);
  const h = { kind: null, method: null, uri: null, version: null, status: null, reason: null, host: null,
              userAgent: null, server: null, contentType: null, sensitiveHeaders: [], complete: headerEnd > 0 };
  let m;
  if ((m = /^HTTP\/(\d\.\d) (\d{3}) ?(.*)$/.exec(first))) {
    Object.assign(h, { kind: "response", version: m[1], status: Number(m[2]), reason: m[3] });
  } else if ((m = /^([A-Z-]+) (\S+) HTTP\/(\d\.\d)$/.exec(first))) {
    Object.assign(h, { kind: "request", method: m[1], uri: m[2].slice(0, 200), version: m[3] });
  } else return null;
  D?.f(h.kind === "request" ? "Request line" : "Status line", first, lines[0][0], lines[0][1] - lines[0][0]);
  for (const [s, e] of lines.slice(1)) {
    const line = text(b, s, e - s, 400);
    const c = line.indexOf(":");
    if (c <= 0) continue;
    const name = line.slice(0, c).trim(), lname = name.toLowerCase(), value = line.slice(c + 1).trim();
    if (SENSITIVE.has(lname)) {
      h.sensitiveHeaders.push(name);
      D?.f(name, "(present; value not shown here, it's a credential or session token)", s, e - s, 1);
      continue;
    }
    if (lname === "host") h.host = value.slice(0, 255);
    else if (lname === "user-agent") h.userAgent = value.slice(0, 300);
    else if (lname === "server") h.server = value.slice(0, 200);
    else if (lname === "content-type") h.contentType = value.slice(0, 100);
    D?.f(name, value, s, e - s, 1);
  }
  if (D && headerEnd > 0 && headerEnd < end) D.f("Body", `${end - headerEnd} bytes`, headerEnd, end - headerEnd);
  return h;
}

export function httpInfo(h) {
  if (h.kind === "response") return `HTTP/${h.version} ${h.status} ${h.reason}`.trim();
  return `${h.method} ${h.uri} HTTP/${h.version}${h.host ? `  Host: ${h.host}` : ""}`;
}

export function looksLikeSSH(b, o, n) {
  return n >= 8 && b[o] === 0x53 && b[o + 1] === 0x53 && b[o + 2] === 0x48 && b[o + 3] === 0x2d; // "SSH-"
}

export function decodeSSH(b, o, end, D) {
  let e = o;
  while (e < end && e < o + 255 && b[e] !== 13 && b[e] !== 10) e++;
  const banner = text(b, o, e - o, 255);
  D?.f("Protocol banner", banner, o, e - o);
  return { banner };
}
