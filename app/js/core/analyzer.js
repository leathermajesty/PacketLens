// Analysis engine: turns decoded packets into a compact index plus devices, hosts,
// conversations, flows and statistics.
//
// Memory: packets are not kept. Each packet costs one row in a set of typed arrays (~60 bytes);
// its bytes are re-read from the original file only when someone looks at it. Packet numbers
// are file order starting at 1, exactly like Wireshark's frame numbers, so evidence references
// can be checked in any other tool.
//
// Provenance: every name, address and role attached to a device or host says how it was
// learned ("observed" from a packet, or "inferred" by a stated rule) and from which packet.

import { LOCAL_CLASSES, addressClass, cidrMatcher, isGroupMac, isLocalMac, parseIPv4 } from "./addr.js";
import { LAYER } from "./decode.js";
import { guessKind } from "./hints.js";

export const ENGINE_VERSION = "2.0.0-phase1";

export const DEFAULT_SETTINGS = {
  maxPackets: 3_000_000,   // stop indexing after this many packets (memory bound), with a notice
  localSubnets: [],        // CIDRs the analyst says are "internal"; empty = infer / assume
  topExternal: 25,         // external hosts drawn individually on the topology; the rest are grouped
  maxTopologyDevices: 150,
};

export const FLAG = { TRUNCATED: 1, MALFORMED: 2, UNSUPPORTED: 4, BYPORT: 8, UNDECODED: 16, COMMENT: 32, SNAPPED: 64, NOTIME: 128 };

const MAX_NAMES = 12;
const MAX_NOTES = 6;

class Strings {
  constructor() { this.list = []; this.map = new Map(); }
  id(s) {
    let i = this.map.get(s);
    if (i === undefined) { i = this.list.length; this.list.push(s); this.map.set(s, i); }
    return i;
  }
}

/** Growable set of typed-array columns. */
// Growable typed-array columns. (The capacity lives in `capacity`, never in a field a column
// could share a name with: the "cap" column, captured length, once overwrote it and made
// every add() copy all columns.)
class Columns {
  constructor(spec, capacity = 65536) {
    this.spec = spec;
    for (const [name, T] of Object.entries(spec)) {
      if (name === "spec" || name === "capacity" || name === "ensure") throw new Error(`reserved column name ${name}`);
      this[name] = new T(capacity);
    }
    this.capacity = capacity;
  }
  ensure(n) {
    if (n <= this.capacity) return;
    let capacity = this.capacity;
    while (capacity < n) capacity *= 2;
    for (const [name, T] of Object.entries(this.spec)) {
      const next = new T(capacity);
      next.set(this[name]);
      this[name] = next;
    }
    this.capacity = capacity;
  }
}

function addName(map, value, source, no, kind = "observed") {
  if (!value || map.has(value) || map.size >= MAX_NAMES) return;
  map.set(value, { value, kind, source, packet: no });
}

export class Analyzer {
  constructor(settings = {}) {
    this.settings = { ...DEFAULT_SETTINGS, ...settings };
    this.n = 0;
    this.cols = new Columns({
      tsSec: Float64Array, tsNs: Uint32Array, len: Uint32Array, cap: Uint32Array, off: Float64Array,
      iface: Uint16Array, proto: Uint16Array, flags: Uint8Array, layers: Uint32Array,
      srcH: Int32Array, dstH: Int32Array, srcD: Int32Array, dstD: Int32Array,
      sport: Uint16Array, dport: Uint16Array, tcpFl: Uint8Array, flow: Int32Array, conv: Int32Array, note: Int32Array,
    });
    this.strings = new Strings();
    this.hosts = []; this.hostIds = new Map();
    this.devices = []; this.deviceIds = new Map();
    this.convs = []; this.convIds = new Map();
    this.flows = []; this.flowIds = new Map();
    this.protoStats = new Map();      // proto string id -> {pkts, bytes, byPort}
    this.stacks = new Map();          // "eth:ipv4:tcp:tls" -> pkts
    this.perSecond = new Map();       // whole second (relative) -> [pkts, bytes]
    this.problems = { malformed: new Map(), unsupported: new Map(), undecoded: new Map(), truncated: new Map() };
    this.groupMacs = []; this.groupMacIds = new Map();
    this.counts = { bytes: 0, captured: 0, ipv4: 0, ipv6: 0, nonIp: 0, broadcast: 0, multicast: 0, snapped: 0, outOfOrder: 0, comments: 0, noTime: 0 };
    this.firstTs = null; this.baseSec = 0; this.baseNs = 0; this.minTs = Infinity; this.maxTs = -Infinity; this.prevTs = null;
    this.gaps = [];                   // largest gaps between consecutive packets: [seconds, afterNo]
    this.dhcpSubnets = new Map();     // cidr -> {packet}
    this.dhcpServers = new Map();     // "ip|mac" -> {ip, mac, packets:[...], offers, acks}
    this.dhcpRouters = new Map();     // router ip -> packet
    this.stopped = false;
  }

  // ----------------------------------------------------------------- interning

  host(ip, no, ts) {
    let id = this.hostIds.get(ip);
    if (id === undefined) {
      id = this.hosts.length;
      this.hosts.push({ id, ip, ver: ip.includes(":") ? 6 : 4, cls: addressClass(ip), scope: null,
        first: ts, last: ts, firstNo: no, lastNo: no, pktsOut: 0, pktsIn: 0, bytesOut: 0, bytesIn: 0,
        names: new Map(), macs: new Map(), peers: new Set() });
      this.hostIds.set(ip, id);
    }
    return id;
  }

  device(mac, no, ts) {
    let id = this.deviceIds.get(mac);
    if (id === undefined) {
      id = this.devices.length;
      this.devices.push({ id, mac, randomized: isLocalMac(mac), first: ts, last: ts, firstNo: no, lastNo: no,
        pktsOut: 0, pktsIn: 0, bytesOut: 0, bytesIn: 0, ips: new Map(), names: new Map(), vendorClass: null,
        externalIps: new Set(), claimed: new Set(), roles: [], dhcpServerPackets: [], protocols: new Map() });
      this.deviceIds.set(mac, id);
    }
    return id;
  }

  // ----------------------------------------------------------------------- add

  /** Index one packet. `rec` comes from the reader, `P` from decodePacket. Returns false to stop. */
  add(rec, P) {
    if (this.n >= this.settings.maxPackets) { this.stopped = true; return false; }
    const i = this.n++;
    const c = this.cols;
    c.ensure(this.n);
    const no = rec.no;
    // Packets without a timestamp (PCAPNG Simple Packet Blocks) don't affect the time span, gaps
    // or the per-second series; for first/last-seen bookkeeping they borrow the previous timed
    // packet's time (they can't extend a span). They are flagged NOTIME and kept off the timeline.
    const noTs = !!rec.noTs;
    const ts = noTs ? (this.prevTs ?? this.firstTs ?? 0) : rec.tsSec + rec.tsNs / 1e9;
    if (noTs) this.counts.noTime++;
    else {
      if (this.firstTs === null) { this.firstTs = ts; this.baseSec = rec.tsSec; this.baseNs = rec.tsNs; }
      if (ts < this.minTs) this.minTs = ts;
      if (ts > this.maxTs) this.maxTs = ts;
    }
    if (!noTs && this.prevTs !== null) {
      const gap = ts - this.prevTs;
      if (gap < 0) this.counts.outOfOrder++;
      else if (gap >= 1 && (this.gaps.length < 5 || gap > this.gaps[this.gaps.length - 1][0])) {
        this.gaps.push([gap, no - 1]);
        this.gaps.sort((a, b) => b[0] - a[0]);
        if (this.gaps.length > 5) this.gaps.length = 5;
      }
    }
    if (!noTs) this.prevTs = ts;

    c.tsSec[i] = rec.tsSec; c.tsNs[i] = rec.tsNs;
    c.len[i] = rec.origLen; c.cap[i] = rec.capLen; c.off[i] = rec.offset; c.iface[i] = rec.ifIndex;
    const pid = this.strings.id(P.proto);
    c.proto[i] = pid;
    c.layers[i] = P.layers;
    let flags = 0;
    if (P.truncated) { flags |= FLAG.TRUNCATED; this._problem("truncated", P.truncated, no); }
    if (rec.capLen < rec.origLen) { flags |= FLAG.SNAPPED; this.counts.snapped++; }
    if (P.malformed) { flags |= FLAG.MALFORMED; this._problem("malformed", P.malformed.split(":")[0], no, P.malformed); }
    if (P.unsupported) { flags |= FLAG.UNSUPPORTED; this._problem("unsupported", P.unsupported, no); }
    if (P.undecoded) { flags |= FLAG.UNDECODED; this._problem("undecoded", P.undecoded, no); }
    if (P.byPort) flags |= FLAG.BYPORT;
    if (rec.comment) { flags |= FLAG.COMMENT; this.counts.comments++; }
    if (noTs) flags |= FLAG.NOTIME;
    c.flags[i] = flags;

    const bytes = rec.origLen;
    this.counts.bytes += bytes;
    this.counts.captured += rec.capLen;
    let ps = this.protoStats.get(pid);
    if (!ps) this.protoStats.set(pid, ps = { pkts: 0, bytes: 0, byPort: 0 });
    ps.pkts++; ps.bytes += bytes; if (P.byPort) ps.byPort++;
    const stack = P.stack.join(":") || "(none)";
    this.stacks.set(stack, (this.stacks.get(stack) || 0) + 1);
    if (!noTs) {
      const sec = Math.floor(ts - this.firstTs);
      const bucket = this.perSecond.get(sec);
      if (bucket) { bucket[0]++; bucket[1] += bytes; } else this.perSecond.set(sec, [1, bytes]);
    }

    // ---- layer 2: devices
    let sd = -1, dd = -1;
    if (P.srcMac && !isGroupMac(P.srcMac)) {
      sd = this.device(P.srcMac, no, ts);
      const d = this.devices[sd];
      d.pktsOut++; d.bytesOut += bytes; d.last = ts; d.lastNo = no;
      d.protocols.set(pid, (d.protocols.get(pid) || 0) + 1);
    }
    if (P.dstMac) {
      if (isGroupMac(P.dstMac)) {
        // Group addresses aren't devices; the column stores them as -2 - (index in groupMacs).
        if (P.dstMac === "ff:ff:ff:ff:ff:ff") this.counts.broadcast++; else this.counts.multicast++;
        let g = this.groupMacIds.get(P.dstMac);
        if (g === undefined && this.groupMacs.length < 100000) { g = this.groupMacs.length; this.groupMacs.push(P.dstMac); this.groupMacIds.set(P.dstMac, g); }
        if (g !== undefined) dd = -2 - g;
      } else {
        dd = this.device(P.dstMac, no, ts);
        const d = this.devices[dd];
        d.pktsIn++; d.bytesIn += bytes; d.last = ts; d.lastNo = no;
      }
    }
    c.srcD[i] = sd; c.dstD[i] = dd;

    // ---- layer 3: hosts, conversations, flows
    let sh = -1, dh = -1, flowId = -1, convId = -1, note = -1;
    if (P.src && P.dst) {
      if (P.ipVer === 4) this.counts.ipv4++; else this.counts.ipv6++;
      sh = this.host(P.src, no, ts);
      dh = this.host(P.dst, no, ts);
      const hs = this.hosts[sh], hd = this.hosts[dh];
      hs.pktsOut++; hs.bytesOut += bytes; hs.last = ts; hs.lastNo = no;
      hd.pktsIn++; hd.bytesIn += bytes; hd.last = ts; hd.lastNo = no;
      if (hs.peers.size < 5000) hs.peers.add(dh);
      if (hd.peers.size < 5000) hd.peers.add(sh);
      if (sd >= 0) {
        hs.macs.set(sd, (hs.macs.get(sd) || 0) + 1);
        const d = this.devices[sd];
        // Whether a non-private source is this device's own address or one it forwards for
        // is only decided in finish(), once the network context (local subnets) is known.
        if (hs.cls !== "unspecified") this._deviceIp(d, P.src, `${P.ipVer === 4 ? "IPv4" : "IPv6"} source address`, no);
        if (!LOCAL_CLASSES.has(hs.cls) && d.externalIps.size < 5000) d.externalIps.add(sh);
      }
      if (dd >= 0 && !LOCAL_CLASSES.has(hd.cls)) {
        const d = this.devices[dd];
        if (d.externalIps.size < 5000) d.externalIps.add(dh);
      }
      convId = this._conv(sh, dh, pid, bytes, ts, no);
      flowId = this._flow(P, sh, dh, convId, pid, bytes, ts, no);
    } else if (!P.ipVer) this.counts.nonIp++;
    c.srcH[i] = sh; c.dstH[i] = dh;
    c.sport[i] = P.sport > 0 ? P.sport : 0; c.dport[i] = P.dport > 0 ? P.dport : 0;
    c.tcpFl[i] = P.tcpFlags > 0 ? P.tcpFlags : 0;
    c.flow[i] = flowId; c.conv[i] = convId;

    // ---- application-layer observations
    note = this._observe(P, no, ts, sd, dd, sh, dh, flowId);
    c.note[i] = note;
    return true;
  }

  _problem(kind, key, no, example) {
    const m = this.problems[kind];
    const e = m.get(key);
    if (e) e.count++;
    else m.set(key, { key, count: 1, firstPacket: no, example: example || key });
  }

  _deviceIp(d, ip, how, no, claimed = false) {
    if (claimed && d.claimed.size < 256) d.claimed.add(ip);
    const e = d.ips.get(ip);
    if (e) e.count++;
    else if (d.ips.size < 256) d.ips.set(ip, { ip, how, packet: no, count: 1 });
  }

  _conv(sh, dh, pid, bytes, ts, no) {
    const a = Math.min(sh, dh), b = Math.max(sh, dh);
    const key = a * 4294967296 + b;
    let id = this.convIds.get(key);
    let cv;
    if (id === undefined) {
      id = this.convs.length;
      cv = { id, a, b, pktsAB: 0, pktsBA: 0, bytesAB: 0, bytesBA: 0, first: ts, last: ts, firstNo: no, lastNo: no,
             protos: new Map(), flows: 0 };
      this.convs.push(cv);
      this.convIds.set(key, id);
    } else cv = this.convs[id];
    if (sh === a) { cv.pktsAB++; cv.bytesAB += bytes; } else { cv.pktsBA++; cv.bytesBA += bytes; }
    if (ts < cv.first) cv.first = ts;
    if (ts > cv.last) cv.last = ts;
    cv.lastNo = no;
    cv.protos.set(pid, (cv.protos.get(pid) || 0) + 1);
    return id;
  }

  _flow(P, sh, dh, convId, pid, bytes, ts, no) {
    const l4 = P.ipProto;
    const ported = (l4 === 6 || l4 === 17) && P.sport >= 0;
    let a = sh, pa = ported ? P.sport : 0, b = dh, pb = ported ? P.dport : 0;
    let extra = "";
    if ((l4 === 1 || l4 === 58) && P.icmp && P.icmp.id !== null) extra = `|${P.icmp.id}`;
    if (a > b || (a === b && pa > pb)) { [a, b] = [b, a]; [pa, pb] = [pb, pa]; }
    const key = `${l4}|${a}:${pa}|${b}:${pb}${extra}`;
    let id = this.flowIds.get(key);
    let f;
    if (id === undefined) {
      id = this.flows.length;
      f = { id, conv: convId, l4, a, pa, b, pb, client: null, clientBy: null,
            pktsAB: 0, pktsBA: 0, bytesAB: 0, bytesBA: 0, payloadAB: 0, payloadBA: 0,
            first: ts, last: ts, firstNo: no, lastNo: no, app: new Map(), notes: new Set(),
            syn: 0, synack: 0, ack: 0, fin: 0, rst: 0, rstBy: null, firstSender: null };
      this.flows.push(f);
      this.flowIds.set(key, id);
      this.convs[convId].flows++;
    } else f = this.flows[id];
    const fromA = sh === f.a && (!ported || P.sport === f.pa);
    const side = fromA ? "a" : "b";
    f.firstSender ??= side;
    if (fromA) { f.pktsAB++; f.bytesAB += bytes; f.payloadAB += P.payloadLen; }
    else { f.pktsBA++; f.bytesBA += bytes; f.payloadBA += P.payloadLen; }
    if (ts < f.first) f.first = ts;
    if (ts > f.last) f.last = ts;
    f.lastNo = no;
    if (!P.byPort || !f.app.size) f.app.set(pid, (f.app.get(pid) || 0) + 1);
    if (l4 === 6 && P.tcpFlags >= 0) {
      const fl = P.tcpFlags;
      if ((fl & 0x12) === 0x02) { f.syn++; if (!f.client) { f.client = side; f.clientBy = "SYN"; } }
      else if ((fl & 0x12) === 0x12) f.synack++;
      else if ((fl & 0x10) && f.syn && f.synack && !f.ack) f.ack++;
      if (fl & 0x01) f.fin++;
      if (fl & 0x04) { f.rst++; f.rstBy ??= side; }
    }
    return id;
  }

  _note(text, flowId) {
    if (flowId >= 0) { const f = this.flows[flowId]; if (f.notes.size < MAX_NOTES) f.notes.add(text); }
    return this.strings.id(text);
  }

  _observe(P, no, ts, sd, dd, sh, dh, flowId) {
    let note = -1;
    if (P.arp) {
      const a = P.arp;
      if (a.spa !== "0.0.0.0" && !isGroupMac(a.sha)) {
        const id = this.device(a.sha, no, ts);
        this._deviceIp(this.devices[id], a.spa, a.op === 2 ? "ARP reply" : "ARP request (sender)", no, true);
      }
      note = this.strings.id(`arp:${a.tpa}`);
    }
    if (P.ndp && P.ndp.target && P.ndp.lladdr && P.ndp.type === 136) {
      const id = this.device(P.ndp.lladdr, no, ts);
      this._deviceIp(this.devices[id], P.ndp.target, "IPv6 Neighbor Advertisement", no, true);
    }
    if (P.dhcp) {
      const d = P.dhcp;
      const client = d.chaddr && !isGroupMac(d.chaddr) ? this.devices[this.device(d.chaddr, no, ts)] : null;
      if (client) {
        if (d.op === 1) {
          addName(client.names, d.hostname, "DHCP option 12 (host name)", no);
          if (d.vendorClass && !client.vendorClass) client.vendorClass = { value: d.vendorClass, packet: no };
        }
        if (d.type === 5 && d.yiaddr !== "0.0.0.0") this._deviceIp(client, d.yiaddr, "DHCP ACK (address assigned)", no, true);
      }
      if (d.type === 2 || d.type === 5) {
        const ip = d.serverId || P.src;
        const key = `${ip}|${P.srcMac || ""}`;
        let s = this.dhcpServers.get(key);
        if (!s) this.dhcpServers.set(key, s = { ip, mac: P.srcMac, offers: 0, acks: 0, packets: [] });
        if (d.type === 2) s.offers++; else s.acks++;
        if (s.packets.length < 20) s.packets.push(no);
        if (sd >= 0 && !this.devices[sd].dhcpServerPackets.length) this.devices[sd].dhcpServerPackets.push(no);
        if (d.mask && d.yiaddr !== "0.0.0.0") {
          const cidr = subnetOf(d.yiaddr, d.mask);
          if (cidr && !this.dhcpSubnets.has(cidr)) this.dhcpSubnets.set(cidr, { packet: no });
        }
        for (const r of d.routers) if (!this.dhcpRouters.has(r)) this.dhcpRouters.set(r, no);
      }
      note = this._note(`dhcp:${d.hostname || d.typeName || "bootp"}`, flowId);
    }
    if (P.dns) {
      const dns = P.dns;
      const q = dns.questions[0];
      const mdns = (P.layers & LAYER.mdns) !== 0;
      for (const ans of dns.answers) {
        if ((ans.type === 1 || ans.type === 28) && this.hostIds.size < 2_000_000) {
          const hid = this.host(ans.data, no, ts);
          const h = this.hosts[hid];
          if (mdns) addName(h.names, ans.name, "mDNS answer", no);
          else {
            addName(h.names, ans.name, "DNS answer", no);
            if (q && q.name !== ans.name) addName(h.names, q.name, `DNS answer (queried as ${q.name})`, no);
          }
          if (mdns && sd >= 0 && P.src === ans.data) addName(this.devices[sd].names, ans.name.replace(/\.local$/, ""), "mDNS (announced its own name)", no);
        }
      }
      if (q) note = this._note(`${mdns ? "mdns" : "dns"}:${q.name}`, flowId);
      else if (dns.answers[0]) note = this._note(`${mdns ? "mdns" : "dns"}:${dns.answers[0].name}`, flowId);
    }
    if (P.tls?.sni) {
      if (dh >= 0) addName(this.hosts[dh].names, P.tls.sni, "TLS SNI (name the client asked for)", no);
      note = this._note(`sni:${P.tls.sni}`, flowId);
    }
    if (P.http?.host) {
      if (dh >= 0 && P.http.kind === "request" && !isIpLiteral(P.http.host)) addName(this.hosts[dh].names, P.http.host.replace(/:\d+$/, ""), "HTTP Host header", no);
      note = this._note(`http:${P.http.host}`, flowId);
    }
    if (P.quic?.long && P.quic.version && flowId >= 0) this._note(`quic:${P.quic.version}`, flowId);
    if (P.ssh) note = this._note(`ssh:${P.ssh.banner}`, flowId);
    return note;
  }

  // --------------------------------------------------------------------- finish

  /** Derive network context, roles and the summary. Call once, after the last packet. */
  finish(meta) {
    const context = this._networkContext();
    const isInternal = context.isInternal;
    for (const h of this.hosts) {
      h.scope = h.cls === "multicast" || h.cls === "broadcast" || (h.ver === 4 && /\.255$/.test(h.ip) && context.isBroadcast(h.ip)) ? "group"
        : h.cls === "loopback" || h.cls === "unspecified" ? "local-only"
        : isInternal(h.ip) ? "internal" : "external";
    }
    this._roles(context);
    for (const cv of this.convs) {
      const sa = this.hosts[cv.a].scope, sb = this.hosts[cv.b].scope;
      cv.scope = sa === "group" || sb === "group" ? "multicast/broadcast"
        : sa === "internal" && sb === "internal" ? "internal"
        : (sa === "internal" && sb === "external") || (sa === "external" && sb === "internal") ? "internal ↔ external"
        : sa === "external" && sb === "external" ? "external ↔ external" : "local";
    }
    this.context = context;
    this.meta = meta;
    return this.summary();
  }

  _networkContext() {
    const subnets = [];
    for (const cidr of this.settings.localSubnets || []) {
      const m = cidrMatcher(cidr);
      if (m) subnets.push({ cidr, match: m, kind: "configured", source: "Settings", packet: null });
    }
    if (!subnets.length) {
      for (const [cidr, { packet }] of this.dhcpSubnets) {
        subnets.push({ cidr, match: cidrMatcher(cidr), kind: "observed", source: "DHCP subnet mask option", packet });
      }
    }
    const assumption = subnets.length ? null
      : "No local subnet was configured or announced by DHCP, so private (RFC 1918 / RFC 4193) and link-local addresses are assumed to be internal.";
    const isInternal = (ip) => {
      if (subnets.length) return subnets.some((s) => s.match(ip)) || addressClass(ip) === "link-local";
      const cls = addressClass(ip);
      return cls === "private" || cls === "link-local";
    };
    const v4Subnets = subnets.filter((s) => !s.cidr.includes(":"));
    const isBroadcast = (ip) => v4Subnets.some((s) => directedBroadcast(s.cidr) === ip);
    return { subnets, assumption, isInternal, isBroadcast };
  }

  _roles(context) {
    // Gateway: the MAC that carries traffic for external addresses (inferred). An address
    // counts as external only if it's outside the local subnets and the device never claimed
    // it as its own (ARP, NDP, DHCP).
    for (const d of this.devices) {
      for (const h of d.externalIps) {
        const ip = this.hosts[h].ip;
        if (context.isInternal(ip) || d.claimed.has(ip)) d.externalIps.delete(h);
      }
    }
    const withExt = this.devices.filter((d) => d.externalIps.size > 0).sort((a, b) => b.externalIps.size - a.externalIps.size);
    const top = withExt[0];
    for (const d of withExt) {
      if (d.externalIps.size >= Math.max(2, top.externalIps.size * 0.25) || (d === top && withExt.length === 1)) {
        d.roles.push({ value: "Gateway / router", kind: "inferred",
          source: `Carried traffic for ${d.externalIps.size} external address${d.externalIps.size === 1 ? "" : "es"}, so it forwards traffic beyond the local network`,
          packet: d.firstNo });
        d.isGateway = true;
      }
    }
    for (const d of this.devices) {
      if (d.dhcpServerPackets.length) d.roles.push({ value: "DHCP server", kind: "observed", source: "Sent a DHCP Offer or ACK", packet: d.dhcpServerPackets[0] });
      // A gateway's own address is local; the external addresses behind it are not its addresses.
      if (d.isGateway) for (const [ip] of d.ips) if (!context.isInternal(ip) && !d.claimed.has(ip) && addressClass(ip) !== "link-local") d.ips.delete(ip);
      const name = [...d.names.values()][0]?.value;
      const kind = guessKind(d.vendorClass?.value, name);
      d.kindHint = kind ? { value: kind.value, kind: "inferred", source: kind.reason, packet: d.vendorClass?.packet || d.names.get(name)?.packet } : null;
    }
    for (const [ip, packet] of this.dhcpRouters) {
      for (const d of this.devices) {
        if (d.ips.has(ip) && !d.roles.some((r) => r.value === "Default gateway (announced by DHCP)")) {
          d.roles.push({ value: "Default gateway (announced by DHCP)", kind: "observed", source: `DHCP router option lists ${ip}`, packet });
        }
      }
    }
  }

  // --------------------------------------------------------------------- output

  rel(ts) { return ts - (this.firstTs ?? ts); }

  /** Seconds since the first timed packet, at full precision (NaN for packets without a time). */
  relTime(i) {
    const c = this.cols;
    if (c.flags[i] & FLAG.NOTIME) return NaN;
    return (c.tsSec[i] - this.baseSec) + (c.tsNs[i] - this.baseNs) / 1e9;
  }

  hostOut(h) {
    return { id: h.id, ip: h.ip, ver: h.ver, cls: h.cls, scope: h.scope, first: this.rel(h.first), last: this.rel(h.last),
      firstNo: h.firstNo, lastNo: h.lastNo, pktsOut: h.pktsOut, pktsIn: h.pktsIn, bytesOut: h.bytesOut, bytesIn: h.bytesIn,
      peers: h.peers.size, names: [...h.names.values()],
      devices: [...h.macs.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([d]) => d) };
  }

  deviceOut(d) {
    return { id: d.id, mac: d.mac, randomized: d.randomized, first: this.rel(d.first), last: this.rel(d.last),
      firstNo: d.firstNo, lastNo: d.lastNo, pktsOut: d.pktsOut, pktsIn: d.pktsIn, bytesOut: d.bytesOut, bytesIn: d.bytesIn,
      ips: [...d.ips.values()].sort((a, b) => b.count - a.count), names: [...d.names.values()],
      vendorClass: d.vendorClass, kindHint: d.kindHint, roles: d.roles, isGateway: !!d.isGateway,
      externalPeers: d.externalIps.size,
      protocols: [...d.protocols.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([p, n]) => [this.strings.list[p], n]) };
  }

  convOut(cv) {
    return { id: cv.id, a: cv.a, b: cv.b, aIp: this.hosts[cv.a].ip, bIp: this.hosts[cv.b].ip, scope: cv.scope,
      pktsAB: cv.pktsAB, pktsBA: cv.pktsBA, bytesAB: cv.bytesAB, bytesBA: cv.bytesBA,
      first: this.rel(cv.first), last: this.rel(cv.last), firstNo: cv.firstNo, lastNo: cv.lastNo, flows: cv.flows,
      protos: [...cv.protos.entries()].sort((x, y) => y[1] - x[1]).slice(0, 4).map(([p, n]) => [this.strings.list[p], n]) };
  }

  flowOut(f) {
    const tcp = f.l4 === 6 ? tcpState(f) : null;
    const app = [...f.app.entries()].sort((x, y) => y[1] - x[1]).map(([p]) => this.strings.list[p]);
    return { id: f.id, conv: f.conv, l4: f.l4 === 6 ? "TCP" : f.l4 === 17 ? "UDP" : f.l4 === 1 ? "ICMP" : f.l4 === 58 ? "ICMPv6" : `IP ${f.l4}`,
      a: this.hosts[f.a].ip, pa: f.pa, b: this.hosts[f.b].ip, pb: f.pb, client: f.client || f.firstSender, clientBy: f.client ? "TCP SYN" : "first packet",
      pktsAB: f.pktsAB, pktsBA: f.pktsBA, bytesAB: f.bytesAB, bytesBA: f.bytesBA, first: this.rel(f.first), last: this.rel(f.last),
      firstNo: f.firstNo, lastNo: f.lastNo, app: app.filter((x) => !/^(TCP|UDP|IPv4|IPv6)$/.test(x))[0] || app[0] || "",
      notes: [...f.notes], tcp };
  }

  summary() {
    const s = this.settings;
    const proto = [...this.protoStats.entries()].map(([id, v]) => ({ name: this.strings.list[id], ...v }))
      .sort((a, b) => b.pkts - a.pkts);
    const timed = this.n - this.counts.noTime;
    const duration = timed ? this.maxTs - this.minTs : 0;
    // Timeline: at most ~240 buckets
    const span = timed ? Math.max(1, Math.ceil(this.maxTs - this.firstTs) + 1) : 1;
    const bucketSec = Math.max(1, Math.ceil(span / 240));
    const minSec = timed ? Math.floor(this.minTs - this.firstTs) : 0;
    const series = new Map();
    for (const [sec, [p, b]] of this.perSecond) {
      const k = Math.floor((sec - minSec) / bucketSec);
      const e = series.get(k);
      if (e) { e[0] += p; e[1] += b; } else series.set(k, [p, b]);
    }
    const timeline = [...series.entries()].sort((a, b) => a[0] - b[0]).map(([k, [p, b]]) => [minSec + k * bucketSec, p, b]);
    const byBytes = (x) => x.bytesOut + x.bytesIn;
    const hosts = [...this.hosts].sort((a, b) => byBytes(b) - byBytes(a));
    const scopeTotals = {};
    for (const cv of this.convs) {
      const t = scopeTotals[cv.scope] ||= { conversations: 0, pkts: 0, bytes: 0 };
      t.conversations++; t.pkts += cv.pktsAB + cv.pktsBA; t.bytes += cv.bytesAB + cv.bytesBA;
    }
    const flowsOut = this.flows.map((f) => this.flowOut(f));
    const tcpStates = {};
    for (const f of flowsOut) if (f.tcp) tcpStates[f.tcp.handshake] = (tcpStates[f.tcp.handshake] || 0) + 1;
    const problems = Object.fromEntries(Object.entries(this.problems).map(([k, m]) => [k, [...m.values()].sort((a, b) => b.count - a.count)]));
    return {
      engineVersion: ENGINE_VERSION,
      settings: { ...s },
      capture: this.meta,
      packets: this.n,
      stoppedAtLimit: this.stopped,
      time: { first: this.firstTs, min: timed ? this.minTs : null, max: timed ? this.maxTs : null, duration, outOfOrder: this.counts.outOfOrder, untimed: this.counts.noTime,
              gaps: this.gaps.map(([g, after]) => ({ seconds: g, afterPacket: after })) },
      counts: { ...this.counts, hosts: this.hosts.length, devices: this.devices.length, conversations: this.convs.length, flows: this.flows.length },
      protocols: proto,
      hierarchy: [...this.stacks.entries()].sort((a, b) => b[1] - a[1]).slice(0, 40).map(([stack, pkts]) => ({ stack, pkts })),
      timeline: { bucketSec, series: timeline },
      scopes: scopeTotals,
      context: { subnets: this.context.subnets.map(({ cidr, kind, source, packet }) => ({ cidr, kind, source, packet })),
                 assumption: this.context.assumption,
                 dhcpServers: [...this.dhcpServers.values()],
                 gateways: this.devices.filter((d) => d.isGateway).map((d) => d.id) },
      hosts: hosts.slice(0, 5000).map((h) => this.hostOut(h)),
      devices: [...this.devices].sort((a, b) => byBytes(b) - byBytes(a)).map((d) => this.deviceOut(d)),
      conversations: [...this.convs].sort((a, b) => (b.bytesAB + b.bytesBA) - (a.bytesAB + a.bytesBA)).slice(0, 5000).map((c) => this.convOut(c)),
      flows: flowsOut.sort((a, b) => (b.bytesAB + b.bytesBA) - (a.bytesAB + a.bytesBA)).slice(0, 5000),
      tcpStates,
      problems,
      topology: this.topology(),
    };
  }

  /** Logical communication graph: who talked to whom. Not a physical map. */
  topology() {
    const s = this.settings;
    const nodeOfHost = new Map();
    const nodes = new Map();
    const owner = new Map();               // internal ip -> device id (non-gateway devices first)
    for (const d of this.devices) for (const ip of d.ips.keys()) if (!owner.has(ip) || !d.isGateway) owner.set(ip, d.id);
    const deviceBytes = (d) => d.bytesOut + d.bytesIn;
    const keptDevices = new Set([...this.devices].sort((a, b) => deviceBytes(b) - deviceBytes(a)).slice(0, s.maxTopologyDevices).map((d) => d.id));
    const ext = this.hosts.filter((h) => h.scope === "external").sort((a, b) => (b.bytesIn + b.bytesOut) - (a.bytesIn + a.bytesOut));
    const keptExt = new Set(ext.slice(0, s.topExternal).map((h) => h.id));
    const addNode = (id, props) => { if (!nodes.has(id)) nodes.set(id, { id, pkts: 0, bytes: 0, members: 0, ...props }); return nodes.get(id); };
    for (const d of this.devices) {
      if (!keptDevices.has(d.id)) continue;
      const name = [...d.names.values()][0]?.value;
      addNode(`d${d.id}`, { kind: "device", deviceId: d.id, label: name || [...d.ips.keys()][0] || d.mac, sub: d.mac,
        scope: "internal", gateway: !!d.isGateway || d.roles.some((r) => r.value.startsWith("Default gateway")), dhcp: d.dhcpServerPackets.length > 0 });
    }
    for (const h of this.hosts) {
      let id;
      if (h.scope === "group") id = "group";
      else if (h.scope === "external") id = keptExt.has(h.id) ? `h${h.id}` : "ext-other";
      else if (owner.has(h.ip) && keptDevices.has(owner.get(h.ip))) id = `d${owner.get(h.ip)}`;
      else if (owner.has(h.ip)) id = "lan-other";
      else id = `h${h.id}`;
      nodeOfHost.set(h.id, id);
      if (id === "group") addNode(id, { kind: "group", label: "Multicast & broadcast", sub: "one-to-many destinations", scope: "group" });
      else if (id === "ext-other") addNode(id, { kind: "group", label: "Other external hosts", sub: "", scope: "external" });
      else if (id === "lan-other") addNode(id, { kind: "group", label: "Other local devices", sub: "", scope: "internal" });
      else if (id.startsWith("h")) addNode(id, { kind: "host", hostId: h.id, label: h.cls === "unspecified" ? `${h.ip} (no address yet)` : [...h.names.values()][0]?.value || h.ip, sub: h.ip, scope: h.scope });
      const node = nodes.get(id);
      if (id === "group" || id === "ext-other" || id === "lan-other") node.members++;
    }
    const edges = new Map();
    for (const cv of this.convs) {
      const x = nodeOfHost.get(cv.a), y = nodeOfHost.get(cv.b);
      if (x === y) continue;
      const [p, q] = x < y ? [x, y] : [y, x];
      const key = `${p}~${q}`;
      let e = edges.get(key);
      if (!e) edges.set(key, e = { a: p, b: q, pkts: 0, bytes: 0, conversations: 0, protos: new Map(), convIds: [] });
      const pk = cv.pktsAB + cv.pktsBA, by = cv.bytesAB + cv.bytesBA;
      e.pkts += pk; e.bytes += by; e.conversations++;
      if (e.convIds.length < 50) e.convIds.push(cv.id);
      for (const [pid, n] of cv.protos) e.protos.set(pid, (e.protos.get(pid) || 0) + n);
      for (const id of [x, y]) { const nd = nodes.get(id); nd.pkts += pk; nd.bytes += by; }
    }
    for (const n of nodes.values()) if (n.kind === "group" && n.members) n.sub = `${n.members} address${n.members === 1 ? "" : "es"}${n.sub ? ` · ${n.sub}` : ""}`;
    return {
      nodes: [...nodes.values()].filter((n) => n.pkts > 0 || n.kind === "device"),
      edges: [...edges.values()].map((e) => ({ ...e, protos: [...e.protos.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([p]) => this.strings.list[p]) })),
      aggregated: { externalShown: Math.min(ext.length, s.topExternal), externalTotal: ext.length,
                    devicesShown: keptDevices.size, devicesTotal: this.devices.length },
    };
  }
}

function isIpLiteral(host) {
  const h = host.replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
  return parseIPv4(h) !== null || h.includes(":");
}

function tcpState(f) {
  let handshake;
  if (f.syn && f.synack && f.ack) handshake = "complete";
  else if (f.syn && f.synack) handshake = "SYN, SYN-ACK only";
  else if (f.syn && f.rst) handshake = "rejected (SYN → RST)";
  else if (f.syn) handshake = "SYN without reply";
  else handshake = "started before capture";
  const close = f.rst ? "reset" : f.fin ? "FIN" : "open at end of capture";
  return { handshake, close, syn: f.syn, synack: f.synack, fin: f.fin, rst: f.rst };
}

function subnetOf(ip, mask) {
  const a = parseIPv4(ip), m = parseIPv4(mask);
  if (a === null || m === null) return null;
  let len = 0;
  for (let x = m; x & 0x80000000; x = (x << 1) >>> 0) len++;
  if (len === 0 || ((m << len) >>> 0) !== 0) return null;      // not a contiguous mask
  const net = (a & m) >>> 0;
  return `${net >>> 24}.${(net >>> 16) & 255}.${(net >>> 8) & 255}.${net & 255}/${len}`;
}

function directedBroadcast(cidr) {
  const [ip, len] = cidr.split("/");
  const a = parseIPv4(ip);
  if (a === null) return null;
  const host = len >= 32 ? 0 : (0xffffffff >>> Number(len));
  const bc = (a | host) >>> 0;
  return `${bc >>> 24}.${(bc >>> 16) & 255}.${(bc >>> 8) & 255}.${bc & 255}`;
}

export { subnetOf };
