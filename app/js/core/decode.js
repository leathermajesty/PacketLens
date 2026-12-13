// Packet decoder: link layer → network → transport → application.
//
// decodePacket(data, linktype, opts) returns a plain object describing what was found. With
// opts.detail it also builds the layer tree (field, value, byte range) for the details panel;
// with opts.info it builds the one-line summary. The analysis pass runs with both off.
//
// Rules:
//  * Nothing is read without a bounds check; a layer that's cut short sets `truncated`.
//  * Structural problems set `malformed` ("DNS: label runs past the end") and keep the layers
//    decoded so far.
//  * Things we recognise but don't decode set `undecoded` (e.g. "IGMP"); things we don't
//    recognise set `unsupported` (e.g. "EtherType 0x88b5"). Nothing is guessed.
//  * A protocol named only from a port number is flagged with `byPort` (e.g. SSH on 22 that
//    didn't show an SSH banner in this packet).

import { macAt, ipv4At, ipv6At } from "./addr.js";
import { linkDecoder, linkTypeName } from "./linktypes.js";
import {
  DecodeError, decodeDNS, dnsInfo, decodeDHCP, dhcpInfo, looksLikeTLS, decodeTLS, tlsInfo,
  decodeQUIC, looksLikeHTTP, decodeHTTP, httpInfo, looksLikeSSH, decodeSSH, text,
} from "./l7.js";

const be16 = (b, o) => (b[o] << 8) | b[o + 1];
const be32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;

/** Layer bits, for fast filtering ("tcp" matches every packet with a TCP layer). */
export const LAYER = {
  eth: 1 << 0, vlan: 1 << 1, sll: 1 << 2, loopback: 1 << 3, arp: 1 << 4, ipv4: 1 << 5, ipv6: 1 << 6,
  tcp: 1 << 7, udp: 1 << 8, icmp: 1 << 9, icmpv6: 1 << 10, dns: 1 << 11, mdns: 1 << 12, llmnr: 1 << 13,
  dhcp: 1 << 14, http: 1 << 15, tls: 1 << 16, quic: 1 << 17, ssh: 1 << 18, frag: 1 << 19, ndp: 1 << 20,
  ssdp: 1 << 21, raw: 1 << 22,
};

export const ETHERTYPES = { 0x0800: "IPv4", 0x0806: "ARP", 0x86dd: "IPv6", 0x8100: "802.1Q VLAN", 0x88a8: "802.1ad QinQ",
  0x88cc: "LLDP", 0x888e: "EAPOL", 0x8863: "PPPoE Discovery", 0x8864: "PPPoE Session", 0x8847: "MPLS",
  0x8848: "MPLS multicast", 0x88e5: "MACsec", 0x88f7: "PTP", 0x0842: "Wake-on-LAN", 0x893a: "IEEE 1905.1",
  0x8035: "RARP", 0x9000: "Loopback test", 0x22f0: "AVTP", 0x88b5: "Local experimental", 0x8899: "Realtek protocol",
  0x88e1: "HomePlug AV", 0x8912: "HomePlug power-line", 0x80f3: "AppleTalk ARP", 0x809b: "AppleTalk" };

export const IP_PROTOCOLS = { 0: "IPv6 Hop-by-Hop", 1: "ICMP", 2: "IGMP", 4: "IP-in-IP", 6: "TCP", 17: "UDP", 41: "IPv6-in-IPv4",
  47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP", 115: "L2TP" };

const TCP_PORTS = { 20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
  139: "NetBIOS-SSN", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP", 636: "LDAPS",
  853: "DoT", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1883: "MQTT", 3306: "MySQL", 3389: "RDP", 5222: "XMPP",
  5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt", 8883: "MQTTS", 9100: "Printer (JetDirect)",
  27017: "MongoDB" };
const UDP_PORTS = { 53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 123: "NTP", 137: "NBNS", 138: "NetBIOS-DGM", 161: "SNMP",
  162: "SNMP-trap", 443: "QUIC", 500: "IKE", 514: "Syslog", 546: "DHCPv6", 547: "DHCPv6", 1194: "OpenVPN", 1900: "SSDP",
  3478: "STUN", 3702: "WS-Discovery", 4500: "IPsec NAT-T", 5353: "mDNS", 5355: "LLMNR", 5683: "CoAP", 51820: "WireGuard" };

export const TCP_FLAG_NAMES = [[0x02, "SYN"], [0x10, "ACK"], [0x01, "FIN"], [0x04, "RST"], [0x08, "PSH"], [0x20, "URG"], [0x40, "ECE"], [0x80, "CWR"]];
export function tcpFlagText(f) {
  return TCP_FLAG_NAMES.filter(([bit]) => f & bit).map(([, n]) => n).join(", ") || "none";
}

const ICMP_TYPES = { 0: "Echo (ping) reply", 3: "Destination unreachable", 4: "Source quench", 5: "Redirect", 8: "Echo (ping) request",
  9: "Router advertisement", 10: "Router solicitation", 11: "Time exceeded", 12: "Parameter problem", 13: "Timestamp request",
  14: "Timestamp reply" };
const ICMP_UNREACH = { 0: "network unreachable", 1: "host unreachable", 2: "protocol unreachable", 3: "port unreachable",
  4: "fragmentation needed", 9: "network prohibited", 10: "host prohibited", 13: "communication administratively prohibited" };
const ICMPV6_TYPES = { 1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 4: "Parameter problem",
  128: "Echo (ping) request", 129: "Echo (ping) reply", 130: "Multicast listener query", 131: "Multicast listener report",
  132: "Multicast listener done", 133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation",
  136: "Neighbor advertisement", 137: "Redirect", 143: "Multicast listener report v2" };

/** Builds the layer tree for the details panel. */
export class Detail {
  constructor() { this.layers = []; this.cur = null; }
  layer(key, title, start, len) {
    this.cur = { key, title, start, len, fields: [] };
    this.layers.push(this.cur);
  }
  f(label, value, start, len, depth = 0) {
    if (!this.cur) this.layer("frame", "Frame", 0, 0);
    this.cur.fields.push({ label, value: String(value).slice(0, 600), start, len: Math.max(0, len), depth });
  }
}

function portName(table, sport, dport) {
  const a = table[sport], b = table[dport];
  if (a && b) return sport < dport ? a : b;
  return a || b || null;
}

/** Decode one packet. Never throws. */
export function decodePacket(data, linktype, opts = {}) {
  const D = opts.detail ? new Detail() : null;
  const P = {
    layers: 0, stack: [], proto: null, byPort: false, info: "",
    srcMac: null, dstMac: null, ethertype: -1, vlan: -1,
    ipVer: 0, src: null, dst: null, ipProto: -1, ttl: -1, fragment: false,
    sport: -1, dport: -1, tcpFlags: -1, seq: 0, ack: 0, win: 0, tcpOptions: null, payloadLen: 0,
    arp: null, icmp: null, ndp: null, dns: null, dhcp: null, tls: null, quic: null, http: null, ssh: null,
    truncated: null, malformed: null, unsupported: null, undecoded: null, detail: D,
  };
  const b = data, n = data.length;
  try {
    const kind = linkDecoder(linktype);
    if (!kind) {
      P.unsupported = linkTypeName(linktype);
      P.proto = linkTypeName(linktype);
    } else {
      link(b, n, kind, P, D);
    }
  } catch (err) {
    // Decoders bounds-check everything; reaching this means a decoder bug, not bad input.
    // Record it instead of losing the packet.
    P.malformed = `decoder error: ${err?.message || err}`;
  }
  P.proto ||= P.stack.length ? P.stack[P.stack.length - 1].toUpperCase() : "Unknown";
  if (opts.info) P.info = info(P, n);
  return P;
}

function truncated(P, layer) { P.truncated ||= layer; }

// ------------------------------------------------------------------------------- link

function link(b, n, kind, P, D) {
  let o = 0, type = -1;
  switch (kind) {
    case "ether": {
      if (n < 14) return truncated(P, "Ethernet");
      P.layers |= LAYER.eth; P.stack.push("eth");
      P.dstMac = macAt(b, 0); P.srcMac = macAt(b, 6);
      type = be16(b, 12); o = 14;
      if (D) {
        D.layer("eth", `Ethernet II, ${P.srcMac} → ${P.dstMac}`, 0, 14);
        D.f("Destination", P.dstMac, 0, 6);
        D.f("Source", P.srcMac, 6, 6);
      }
      for (let depth = 0; (type === 0x8100 || type === 0x88a8 || type === 0x9100) && depth < 3; depth++) {
        if (n < o + 4) return truncated(P, "802.1Q VLAN tag");
        P.layers |= LAYER.vlan; P.stack.push("vlan");
        if (P.vlan < 0) P.vlan = be16(b, o) & 0x0fff;
        D?.f("VLAN tag", `ID ${be16(b, o) & 0x0fff}, priority ${b[o] >> 5}`, o - 2, 6);
        type = be16(b, o + 2); o += 4;
      }
      if (type <= 1500) {
        P.unsupported = "IEEE 802.3 / LLC frame (e.g. STP, CDP)";
        P.proto = "LLC";
        D?.f("Length", `${type} (802.3 frame with an LLC header; not decoded)`, o - 2, 2);
        return;
      }
      D?.f("Type", `0x${type.toString(16).padStart(4, "0")} (${ETHERTYPES[type] || "unknown"})`, o - 2, 2);
      break;
    }
    case "sll":
    case "sll2": {
      const v2 = kind === "sll2", hl = v2 ? 20 : 16;
      if (n < hl) return truncated(P, "Linux cooked header");
      P.layers |= LAYER.sll; P.stack.push(v2 ? "sll2" : "sll");
      const hatype = v2 ? be16(b, 8) : be16(b, 2);
      const alen = v2 ? b[11] : be16(b, 4);
      const pkttype = v2 ? b[10] : be16(b, 0);
      if ((hatype === 1 || hatype === 772) && alen === 6) P.srcMac = macAt(b, v2 ? 12 : 6);
      type = v2 ? be16(b, 0) : be16(b, 14);
      o = hl;
      if (D) {
        D.layer("sll", `Linux cooked capture${v2 ? " v2" : ""}`, 0, hl);
        D.f("Packet type", ["Unicast to us", "Broadcast", "Multicast", "Unicast to another host", "Sent by us"][pkttype] || pkttype, v2 ? 10 : 0, v2 ? 1 : 2);
        if (P.srcMac) D.f("Source", P.srcMac, v2 ? 12 : 6, 6);
        D.f("Protocol", `0x${type.toString(16).padStart(4, "0")} (${ETHERTYPES[type] || "unknown"})`, v2 ? 0 : 14, 2);
      }
      if (type === 0x0001 || type === 0x0004) { P.unsupported = "802.2 LLC inside Linux cooked capture"; P.proto = "LLC"; return; }
      break;
    }
    case "null":
    case "loop": {
      if (n < 4) return truncated(P, "loopback header");
      P.layers |= LAYER.loopback; P.stack.push("null");
      // NULL uses the capturing machine's byte order, LOOP network order: try both for NULL.
      const beFam = be32(b, 0);
      const leFam = (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0;
      const fam = kind === "loop" ? beFam : (leFam < 256 ? leFam : beFam);
      type = fam === 2 ? 0x0800 : (fam === 24 || fam === 28 || fam === 30) ? 0x86dd : -1;
      o = 4;
      D?.layer("null", "Loopback", 0, 4);
      D?.f("Family", `${fam} (${type === 0x0800 ? "IPv4" : type === 0x86dd ? "IPv6" : "unknown"})`, 0, 4);
      if (type < 0) { P.unsupported = `Loopback address family ${fam}`; P.proto = "Loopback"; return; }
      break;
    }
    case "raw":
    case "raw4":
    case "raw6": {
      if (n < 1) return truncated(P, "IP header");
      P.layers |= LAYER.raw;
      const v = b[0] >> 4;
      type = v === 4 ? 0x0800 : v === 6 ? 0x86dd : -1;
      if (type < 0) { P.unsupported = `Raw packet with IP version ${v}`; P.proto = "Raw"; return; }
      break;
    }
  }
  P.ethertype = type;
  if (type === 0x0800) ipv4(b, o, n, P, D);
  else if (type === 0x86dd) ipv6(b, o, n, P, D);
  else if (type === 0x0806) arp(b, o, n, P, D);
  else {
    const name = ETHERTYPES[type];
    P.proto = name || `0x${type.toString(16).padStart(4, "0")}`;
    if (name) P.undecoded = name;
    else P.unsupported = `EtherType 0x${type.toString(16).padStart(4, "0")}`;
  }
}

// ---------------------------------------------------------------------------- network

function arp(b, o, n, P, D) {
  P.layers |= LAYER.arp; P.stack.push("arp"); P.proto = "ARP";
  if (n < o + 8) return truncated(P, "ARP");
  const htype = be16(b, o), ptype = be16(b, o + 2), hlen = b[o + 4], plen = b[o + 5], op = be16(b, o + 6);
  if (hlen !== 6 || plen !== 4 || ptype !== 0x0800) {
    P.undecoded = `ARP for hardware type ${htype} / protocol 0x${ptype.toString(16)}`;
    return;
  }
  if (n < o + 28) return truncated(P, "ARP");
  P.arp = { op, sha: macAt(b, o + 8), spa: ipv4At(b, o + 14), tha: macAt(b, o + 18), tpa: ipv4At(b, o + 24) };
  if (D) {
    D.layer("arp", `Address Resolution Protocol (${op === 1 ? "request" : op === 2 ? "reply" : `opcode ${op}`})`, o, 28);
    D.f("Opcode", op === 1 ? "1 (request)" : op === 2 ? "2 (reply)" : op, o + 6, 2);
    D.f("Sender MAC", P.arp.sha, o + 8, 6);
    D.f("Sender IP", P.arp.spa, o + 14, 4);
    D.f("Target MAC", P.arp.tha, o + 18, 6);
    D.f("Target IP", P.arp.tpa, o + 24, 4);
  }
}

function ipv4(b, o, n, P, D) {
  P.layers |= LAYER.ipv4; P.stack.push("ipv4"); P.ipVer = 4; P.proto = "IPv4";
  if (n < o + 20) return truncated(P, "IPv4 header");
  if (b[o] >> 4 !== 4) { P.malformed = `IPv4: version field is ${b[o] >> 4}`; return; }
  const ihl = (b[o] & 0x0f) * 4;
  if (ihl < 20) { P.malformed = `IPv4: header length ${ihl} is below the minimum of 20`; return; }
  if (n < o + ihl) return truncated(P, "IPv4 options");
  const total = be16(b, o + 2);
  const fragWord = be16(b, o + 6), more = (fragWord & 0x2000) !== 0, fragOff = (fragWord & 0x1fff) * 8;
  P.ttl = b[o + 8]; P.ipProto = b[o + 9];
  P.src = ipv4At(b, o + 12); P.dst = ipv4At(b, o + 16);
  if (total < ihl) { P.malformed = `IPv4: total length ${total} is shorter than the header`; return; }
  const end = Math.min(n, o + total);                // drops Ethernet padding
  if (o + total > n) truncated(P, "IPv4 payload");
  if (D) {
    D.layer("ipv4", `Internet Protocol v4, ${P.src} → ${P.dst}`, o, ihl);
    D.f("Header length", `${ihl} bytes${ihl > 20 ? " (with options)" : ""}`, o, 1);
    D.f("DSCP / ECN", `${b[o + 1] >> 2} / ${b[o + 1] & 3}`, o + 1, 1);
    D.f("Total length", total, o + 2, 2);
    D.f("Identification", `0x${be16(b, o + 4).toString(16).padStart(4, "0")}`, o + 4, 2);
    D.f("Flags", `${fragWord & 0x4000 ? "Don't fragment" : ""}${more ? " More fragments" : ""}`.trim() || "none", o + 6, 1);
    D.f("Fragment offset", fragOff, o + 6, 2);
    D.f("Time to live", P.ttl, o + 8, 1);
    D.f("Protocol", `${P.ipProto} (${IP_PROTOCOLS[P.ipProto] || "unknown"})`, o + 9, 1);
    D.f("Header checksum", `0x${be16(b, o + 10).toString(16).padStart(4, "0")} (not verified)`, o + 10, 2);
    D.f("Source", P.src, o + 12, 4);
    D.f("Destination", P.dst, o + 16, 4);
  }
  if (fragOff > 0 || more) {
    P.fragment = true; P.layers |= LAYER.frag;
    if (fragOff > 0) {                               // later fragment: no transport header here
      P.proto = "IPv4 fragment";
      P.undecoded = "IP fragment (reassembly not supported yet)";
      return;
    }
  }
  transport(b, o + ihl, end, P, D);
}

function ipv6(b, o, n, P, D) {
  P.layers |= LAYER.ipv6; P.stack.push("ipv6"); P.ipVer = 6; P.proto = "IPv6";
  if (n < o + 40) return truncated(P, "IPv6 header");
  if (b[o] >> 4 !== 6) { P.malformed = `IPv6: version field is ${b[o] >> 4}`; return; }
  const plen = be16(b, o + 4);
  let next = b[o + 6];
  P.ttl = b[o + 7];
  P.src = ipv6At(b, o + 8); P.dst = ipv6At(b, o + 24);
  const end = plen === 0 ? n : Math.min(n, o + 40 + plen);   // 0 = jumbogram: use what we have
  if (plen && o + 40 + plen > n) truncated(P, "IPv6 payload");
  if (D) {
    D.layer("ipv6", `Internet Protocol v6, ${P.src} → ${P.dst}`, o, 40);
    D.f("Traffic class", ((be16(b, o) >> 4) & 0xff), o, 2);
    D.f("Flow label", `0x${(be32(b, o) & 0xfffff).toString(16).padStart(5, "0")}`, o + 1, 3);
    D.f("Payload length", plen, o + 4, 2);
    D.f("Next header", `${next} (${IP_PROTOCOLS[next] || "unknown"})`, o + 6, 1);
    D.f("Hop limit", P.ttl, o + 7, 1);
    D.f("Source", P.src, o + 8, 16);
    D.f("Destination", P.dst, o + 24, 16);
  }
  let p = o + 40;
  for (let i = 0; i < 12; i++) {
    if (next === 0 || next === 43 || next === 60 || next === 51) {
      if (end < p + 2) return truncated(P, "IPv6 extension header");
      const len = next === 51 ? (b[p + 1] + 2) * 4 : (b[p + 1] + 1) * 8;
      if (end < p + len) return truncated(P, "IPv6 extension header");
      D?.f("Extension header", `${IP_PROTOCOLS[next] || { 43: "Routing", 60: "Destination options" }[next]} (${len} bytes)`, p, len, 1);
      next = b[p]; p += len;
    } else if (next === 44) {
      if (end < p + 8) return truncated(P, "IPv6 fragment header");
      const off = be16(b, p + 2) & 0xfff8, more = b[p + 3] & 1;
      P.fragment = true; P.layers |= LAYER.frag;
      D?.f("Fragment header", `offset ${off}${more ? ", more fragments" : ""}`, p, 8, 1);
      next = b[p];
      p += 8;
      if (off > 0) { P.ipProto = next; P.proto = "IPv6 fragment"; P.undecoded = "IP fragment (reassembly not supported yet)"; return; }
    } else break;
  }
  P.ipProto = next;
  if (next === 59) { P.proto = "IPv6"; return; }            // no next header
  transport(b, p, end, P, D);
}

// -------------------------------------------------------------------------- transport

function transport(b, o, end, P, D) {
  switch (P.ipProto) {
    case 6: return tcp(b, o, end, P, D);
    case 17: return udp(b, o, end, P, D);
    case 1: return icmp(b, o, end, P, D);
    case 58: return icmpv6(b, o, end, P, D);
    default: {
      const name = IP_PROTOCOLS[P.ipProto];
      P.proto = name || `IP protocol ${P.ipProto}`;
      if (name) P.undecoded = name; else P.unsupported = `IP protocol ${P.ipProto}`;
      if (P.ipProto === 50) P.undecoded = "ESP (IPsec, encrypted)";
      D?.layer("payload", `${P.proto} (not decoded)`, o, end - o);
    }
  }
}

function tcp(b, o, end, P, D) {
  P.layers |= LAYER.tcp; P.stack.push("tcp"); P.proto = "TCP";
  if (end < o + 20) return truncated(P, "TCP header");
  P.sport = be16(b, o); P.dport = be16(b, o + 2);
  P.seq = be32(b, o + 4); P.ack = be32(b, o + 8);
  const doff = (b[o + 12] >> 4) * 4;
  P.tcpFlags = b[o + 13];
  P.win = be16(b, o + 14);
  if (doff < 20) { P.malformed = `TCP: header length ${doff} is below the minimum of 20`; return; }
  if (end < o + doff) return truncated(P, "TCP options");
  const opts = [];
  for (let p = o + 20; p < o + doff;) {
    const kind = b[p];
    if (kind === 0) break;
    if (kind === 1) { p++; continue; }
    if (p + 1 >= o + doff) break;
    const len = b[p + 1];
    if (len < 2 || p + len > o + doff) break;
    if (kind === 2 && len === 4) opts.push(`MSS=${be16(b, p + 2)}`);
    else if (kind === 3 && len === 3) opts.push(`WS=${b[p + 2]}`);
    else if (kind === 4) opts.push("SACK_PERM");
    else if (kind === 8 && len === 10) opts.push("TS");
    else opts.push(`opt${kind}`);
    p += len;
  }
  P.tcpOptions = opts;
  const pay = o + doff;
  P.payloadLen = Math.max(0, end - pay);
  if (D) {
    D.layer("tcp", `Transmission Control Protocol, ${P.sport} → ${P.dport}, Seq ${P.seq}, Len ${P.payloadLen}`, o, doff);
    D.f("Source port", P.sport, o, 2);
    D.f("Destination port", P.dport, o + 2, 2);
    D.f("Sequence number", P.seq, o + 4, 4);
    D.f("Acknowledgment number", P.ack, o + 8, 4);
    D.f("Header length", `${doff} bytes`, o + 12, 1);
    D.f("Flags", `0x${P.tcpFlags.toString(16).padStart(2, "0")} (${tcpFlagText(P.tcpFlags)})`, o + 13, 1);
    D.f("Window", P.win, o + 14, 2);
    D.f("Checksum", `0x${be16(b, o + 16).toString(16).padStart(4, "0")} (not verified)`, o + 16, 2);
    if (opts.length) D.f("Options", opts.join(", "), o + 20, doff - 20);
  }
  if (P.payloadLen === 0 || P.fragment) return;
  application(b, pay, end, P, D, "tcp");
}

function udp(b, o, end, P, D) {
  P.layers |= LAYER.udp; P.stack.push("udp"); P.proto = "UDP";
  if (end < o + 8) return truncated(P, "UDP header");
  P.sport = be16(b, o); P.dport = be16(b, o + 2);
  const len = be16(b, o + 4);
  const stop = len >= 8 ? Math.min(end, o + len) : end;
  P.payloadLen = Math.max(0, stop - o - 8);
  if (D) {
    D.layer("udp", `User Datagram Protocol, ${P.sport} → ${P.dport}, Len ${P.payloadLen}`, o, 8);
    D.f("Source port", P.sport, o, 2);
    D.f("Destination port", P.dport, o + 2, 2);
    D.f("Length", len, o + 4, 2);
    D.f("Checksum", `0x${be16(b, o + 6).toString(16).padStart(4, "0")} (not verified)`, o + 6, 2);
  }
  if (len && len < 8) { P.malformed = `UDP: length field ${len} is below 8`; return; }
  if (P.payloadLen === 0 || P.fragment) return;
  application(b, o + 8, stop, P, D, "udp");
}

function icmp(b, o, end, P, D) {
  P.layers |= LAYER.icmp; P.stack.push("icmp"); P.proto = "ICMP";
  if (end < o + 4) return truncated(P, "ICMP header");
  const type = b[o], code = b[o + 1];
  P.icmp = { type, code, id: null, seq: null, quoted: null };
  if ((type === 0 || type === 8 || type === 13 || type === 14) && end >= o + 8) { P.icmp.id = be16(b, o + 4); P.icmp.seq = be16(b, o + 6); }
  // Errors quote the IP header + 8 bytes of the packet that caused them.
  if ((type === 3 || type === 11 || type === 5 || type === 12) && end >= o + 8 + 20 && (b[o + 8] >> 4) === 4) {
    const q = o + 8, ihl = (b[q] & 15) * 4, proto = b[q + 9];
    P.icmp.quoted = { src: ipv4At(b, q + 12), dst: ipv4At(b, q + 16), proto, sport: -1, dport: -1 };
    if ((proto === 6 || proto === 17) && end >= q + ihl + 4) { P.icmp.quoted.sport = be16(b, q + ihl); P.icmp.quoted.dport = be16(b, q + ihl + 2); }
  }
  if (D) {
    D.layer("icmp", `Internet Control Message Protocol: ${ICMP_TYPES[type] || `type ${type}`}`, o, end - o);
    D.f("Type", `${type} (${ICMP_TYPES[type] || "unknown"})`, o, 1);
    D.f("Code", `${code}${type === 3 ? ` (${ICMP_UNREACH[code] || "?"})` : ""}`, o + 1, 1);
    if (P.icmp.id !== null) { D.f("Identifier", P.icmp.id, o + 4, 2); D.f("Sequence", P.icmp.seq, o + 6, 2); }
    const qd = P.icmp.quoted;
    if (qd) D.f("Quoted packet", `${qd.src}${qd.sport >= 0 ? `:${qd.sport}` : ""} → ${qd.dst}${qd.dport >= 0 ? `:${qd.dport}` : ""} (${IP_PROTOCOLS[qd.proto] || qd.proto})`, o + 8, end - o - 8);
  }
}

function icmpv6(b, o, end, P, D) {
  P.layers |= LAYER.icmpv6; P.stack.push("icmpv6"); P.proto = "ICMPv6";
  if (end < o + 4) return truncated(P, "ICMPv6 header");
  const type = b[o], code = b[o + 1];
  P.icmp = { type, code, id: null, seq: null, quoted: null };
  if ((type === 128 || type === 129) && end >= o + 8) { P.icmp.id = be16(b, o + 4); P.icmp.seq = be16(b, o + 6); }
  D?.layer("icmpv6", `Internet Control Message Protocol v6: ${ICMPV6_TYPES[type] || `type ${type}`}`, o, end - o);
  D?.f("Type", `${type} (${ICMPV6_TYPES[type] || "unknown"})`, o, 1);
  D?.f("Code", code, o + 1, 1);
  if (type >= 133 && type <= 137) {
    P.layers |= LAYER.ndp; P.stack.push("ndp");
    const ndp = { type, target: null, lladdr: null, router: false };
    let opt = o + (type === 133 ? 8 : type === 134 ? 16 : type === 137 ? 40 : 24);
    if ((type === 135 || type === 136 || type === 137) && end >= o + 24) {
      ndp.target = ipv6At(b, o + 8);
      D?.f("Target address", ndp.target, o + 8, 16);
      if (type === 136) { ndp.router = (b[o + 4] & 0x80) !== 0; D?.f("Flags", `${ndp.router ? "Router " : ""}${b[o + 4] & 0x40 ? "Solicited " : ""}${b[o + 4] & 0x20 ? "Override" : ""}`.trim() || "none", o + 4, 1); }
    }
    for (let i = 0; i < 16 && opt + 2 <= end; i++) {
      const ot = b[opt], ol = b[opt + 1] * 8;
      if (ol === 0 || opt + ol > end) break;
      if ((ot === 1 || ot === 2) && ol >= 8) {
        ndp.lladdr = macAt(b, opt + 2);
        D?.f(ot === 1 ? "Source link-layer address" : "Target link-layer address", ndp.lladdr, opt, ol, 1);
      } else D?.f("Option", `type ${ot} (${ol} bytes)`, opt, ol, 1);
      opt += ol;
    }
    P.ndp = ndp;
  }
}

// ------------------------------------------------------------------------ application

function application(b, o, end, P, D, l4) {
  const n = end - o, sp = P.sport, dp = P.dport;
  const has = (port) => sp === port || dp === port;
  try {
    if (l4 === "udp") {
      if (has(5353) || has(53) || has(5355)) {
        const label = has(5353) ? "mDNS" : has(5355) ? "LLMNR" : "DNS";
        P.layers |= label === "mDNS" ? LAYER.mdns | LAYER.dns : label === "LLMNR" ? LAYER.llmnr | LAYER.dns : LAYER.dns;
        P.stack.push(label.toLowerCase()); P.proto = label;
        D?.layer("dns", label === "DNS" ? "Domain Name System" : label === "mDNS" ? "Multicast DNS" : "Link-Local Multicast Name Resolution", o, n);
        P.dns = decodeDNS(b, o, end, D);
        return;
      }
      if (has(67) || has(68)) {
        P.layers |= LAYER.dhcp; P.stack.push("dhcp"); P.proto = "DHCP";
        D?.layer("dhcp", "Dynamic Host Configuration Protocol", o, n);
        P.dhcp = decodeDHCP(b, o, end, D);
        if (!P.dhcp.isDhcp) P.proto = "BOOTP";
        return;
      }
      const q = decodeQUIC(b, o, end, has(443) || has(80), null);
      if (q) {
        P.layers |= LAYER.quic; P.stack.push("quic"); P.proto = "QUIC"; P.quic = q;
        if (!q.long) P.byPort = true;            // short headers carry no version: inferred from port 443
        if (D) { D.layer("quic", "QUIC", o, n); decodeQUIC(b, o, end, true, D); }
        return;
      }
      if (has(1900) && looksLikeHTTP(b, o, n)) {
        P.layers |= LAYER.ssdp; P.stack.push("ssdp"); P.proto = "SSDP";
        D?.layer("ssdp", "Simple Service Discovery Protocol", o, n);
        P.http = decodeHTTP(b, o, end, D);
        return;
      }
      const name = portName(UDP_PORTS, sp, dp);
      if (name) { P.proto = name; P.byPort = true; }
      D?.layer("data", `Data (${n} bytes)${name ? `: ${name} by port number, not decoded` : ""}`, o, n);
      return;
    }
    // TCP
    if (looksLikeTLS(b, o, n)) {
      P.layers |= LAYER.tls; P.stack.push("tls"); P.proto = "TLS";
      D?.layer("tls", "Transport Layer Security", o, n);
      P.tls = decodeTLS(b, o, end, D);
      if (P.tls.malformed) P.malformed = `TLS ${P.tls.malformed}`;
      return;
    }
    if (looksLikeHTTP(b, o, n)) {
      const h = decodeHTTP(b, o, end, D ? (D.layer("http", "Hypertext Transfer Protocol", o, n), D) : null);
      if (h) { P.layers |= LAYER.http; P.stack.push("http"); P.proto = "HTTP"; P.http = h; return; }
    }
    if (looksLikeSSH(b, o, n)) {
      P.layers |= LAYER.ssh; P.stack.push("ssh"); P.proto = "SSH";
      D?.layer("ssh", "SSH protocol banner", o, n);
      P.ssh = decodeSSH(b, o, end, D);
      return;
    }
    if (has(53) && n >= 14 && be16(b, o) <= n - 2) {         // DNS over TCP: 2-byte length prefix
      P.layers |= LAYER.dns; P.stack.push("dns"); P.proto = "DNS";
      D?.layer("dns", "Domain Name System (over TCP)", o, n);
      P.dns = decodeDNS(b, o + 2, Math.min(end, o + 2 + be16(b, o)), D);
      return;
    }
    const name = portName(TCP_PORTS, sp, dp);
    if (name) { P.proto = name; P.byPort = true; }
    D?.layer("data", `Data (${n} bytes)${name ? `: ${name} by port number, not decoded` : ""}`, o, n);
  } catch (err) {
    if (!(err instanceof DecodeError)) throw err;
    P.malformed = `${P.proto}: ${err.message}`;
    D?.f("Malformed", err.message, o, n);
  }
}

// ------------------------------------------------------------------------------- info

function info(P, n) {
  if (P.unsupported && !P.ipVer && !P.arp) return `${P.unsupported} (not supported)`;
  if (P.malformed && P.ipVer === 0 && !P.arp) return `Malformed: ${P.malformed}`;
  let s = "";
  if (P.arp) {
    const a = P.arp;
    if (a.op === 1) s = a.spa === "0.0.0.0" ? `Who has ${a.tpa}? (ARP probe)` : a.spa === a.tpa ? `ARP announcement for ${a.spa}` : `Who has ${a.tpa}? Tell ${a.spa}`;
    else if (a.op === 2) s = `${a.spa} is at ${a.sha}`;
    else s = `ARP opcode ${a.op}`;
  } else if (P.dhcp) s = dhcpInfo(P.dhcp);
  else if (P.dns) s = dnsInfo(P.dns);
  else if (P.tls) s = tlsInfo(P.tls);
  else if (P.http) s = httpInfo(P.http);
  else if (P.ssh) s = P.ssh.banner;
  else if (P.quic) s = `${P.quic.type}${P.quic.version ? `, ${P.quic.version}` : ""}${P.quic.dcid ? `, DCID=${P.quic.dcid.slice(0, 16)}` : ""}`;
  else if (P.icmp) {
    const t = P.icmp;
    const names = P.ipVer === 6 ? ICMPV6_TYPES : ICMP_TYPES;
    s = names[t.type] || `Type ${t.type}`;
    if (P.ipVer === 4 && t.type === 3) s += ` (${ICMP_UNREACH[t.code] || `code ${t.code}`})`;
    if (t.id !== null) s += `  id=0x${t.id.toString(16).padStart(4, "0")}, seq=${t.seq}`;
    if (P.ndp?.target) s += ` for ${P.ndp.target}`;
    if (t.quoted) s += `  [${t.quoted.src}${t.quoted.sport >= 0 ? `:${t.quoted.sport}` : ""} → ${t.quoted.dst}${t.quoted.dport >= 0 ? `:${t.quoted.dport}` : ""}]`;
  } else if (P.tcpFlags >= 0) {
    s = `${P.sport} → ${P.dport} [${tcpFlagText(P.tcpFlags)}] Seq=${P.seq} Ack=${P.ack} Win=${P.win} Len=${P.payloadLen}`;
  } else if (P.sport >= 0) s = `${P.sport} → ${P.dport} Len=${P.payloadLen}`;
  else if (P.undecoded) s = P.undecoded;
  else if (P.unsupported) s = `${P.unsupported} (not supported)`;
  else s = `${n} bytes`;
  if (P.malformed) s += `  [Malformed: ${P.malformed}]`;
  if (P.truncated) s += `  [Truncated: ${P.truncated}]`;
  return s;
}

export { text as printable };
