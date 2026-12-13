// Packet filter language, compiled to a predicate over the analyzer's columns.
//
//   dns                         protocol / layer name (tcp also matches TLS, HTTP, ...)
//   ip==192.168.1.10            ip, ip.addr, host; ip.src, ip.dst; CIDR allowed: ip==10.0.0.0/8
//   mac==aa:bb:cc:dd:ee:ff      mac, eth.addr, eth.src, eth.dst
//   port==443                   port, tcp.port, udp.port; sport/dport, tcp.srcport, ...
//   len>1000  no>=100  no<200   frame length and packet number (frame.len, frame.number)
//   flow==12  conv==3           a flow or conversation from the Conversations view
//   node==d3  node==g:ext       a node of the communication graph (source or destination)
//   time>=12.5 and time<20      seconds since the first timed packet
//   name~example.com            DNS name, TLS SNI, HTTP host, DHCP host name (contains)
//   syn  rst  fin  ack          TCP flags present
//   malformed truncated unsupported broadcast multicast byport
//   and / && / (juxtaposition), or / ||, not / !, parentheses
//
// A bare word is understood as an IP/CIDR, a MAC, a port number, a protocol name or else a
// name search. Errors report the position, so the UI can point at them.

import { isGroupMac, cidrMatcher } from "./addr.js";
import { LAYER } from "./decode.js";
import { FLAG } from "./analyzer.js";
import { srcNode, dstNode } from "./graph.js";

export class FilterError extends Error {
  constructor(message, pos) { super(message); this.pos = pos; }
}

const FLAG_WORDS = { syn: 0x02, ack: 0x10, fin: 0x01, rst: 0x04, psh: 0x08, urg: 0x20 };
const STATE_WORDS = { malformed: FLAG.MALFORMED, truncated: FLAG.TRUNCATED | FLAG.SNAPPED, unsupported: FLAG.UNSUPPORTED,
  byport: FLAG.BYPORT, undecoded: FLAG.UNDECODED, commented: FLAG.COMMENT };
const LAYER_ALIASES = { ip: LAYER.ipv4 | LAYER.ipv6, ether: LAYER.eth, ethernet: LAYER.eth, bootp: LAYER.dhcp, https: LAYER.tls,
  icmp6: LAYER.icmpv6 };
const FIELD_ALIASES = {
  "ip": "ip", "ip.addr": "ip", "host": "ip", "ipv6.addr": "ip", "ip.src": "ip.src", "ipv6.src": "ip.src", "ip.dst": "ip.dst", "ipv6.dst": "ip.dst",
  "mac": "mac", "eth.addr": "mac", "eth.src": "mac.src", "eth.dst": "mac.dst", "mac.src": "mac.src", "mac.dst": "mac.dst",
  "port": "port", "tcp.port": "port", "udp.port": "port", "sport": "sport", "tcp.srcport": "sport", "udp.srcport": "sport",
  "dport": "dport", "tcp.dstport": "dport", "udp.dstport": "dport",
  "len": "len", "frame.len": "len", "no": "no", "frame.number": "no", "frame": "no",
  "flow": "flow", "conv": "conv", "name": "name", "proto": "proto", "protocol": "proto", "node": "node", "node.src": "node.src", "node.dst": "node.dst", "proto.top": "proto.top",
  "time": "time", "frame.time_relative": "time",
};
const MAC_RE = /^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$/i;

function tokenize(s) {
  const out = [];
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "(" || c === ")") { out.push({ t: c, pos: i }); i++; continue; }
    const two = s.slice(i, i + 2);
    if (["&&", "||", "==", "!=", ">=", "<="].includes(two)) { out.push({ t: "op", v: two, pos: i }); i += 2; continue; }
    if ("<>=~!".includes(c)) { out.push({ t: "op", v: c === "=" ? "==" : c, pos: i }); i++; continue; }
    if (c === '"' || c === "'") {
      const end = s.indexOf(c, i + 1);
      if (end < 0) throw new FilterError("Unclosed quote", i);
      out.push({ t: "word", v: s.slice(i + 1, end), pos: i, quoted: true });
      i = end + 1;
      continue;
    }
    let j = i;
    while (j < s.length && !/[\s()<>=~!&|]/.test(s[j])) j++;
    // keep IPv6 / MAC colons and CIDR slashes inside words; "!" only as an operator
    out.push({ t: "word", v: s.slice(i, j), pos: i });
    i = j;
  }
  return out;
}

/**
 * Compile `expr` against an analyzer. Returns {test(i) -> bool, text} or throws FilterError.
 * An empty expression matches everything (test = null).
 */
export function compileFilter(expr, an) {
  const src = String(expr || "").trim();
  if (!src) return { test: null, text: "" };
  const toks = tokenize(src);
  let k = 0;
  const peek = () => toks[k];
  const isWord = (tok, ...ws) => tok && tok.t === "word" && !tok.quoted && ws.includes(tok.v.toLowerCase());

  const c = an.cols;
  const hostSet = (pred) => { const m = new Uint8Array(an.hosts.length); an.hosts.forEach((h, i) => { m[i] = pred(h.ip) ? 1 : 0; }); return m; };
  const devSet = (mac) => { const m = new Uint8Array(an.devices.length); const want = mac.toLowerCase().replace(/-/g, ":"); an.devices.forEach((d, i) => { m[i] = d.mac === want ? 1 : 0; }); return m; };
  const strSet = (pred) => { const m = new Uint8Array(an.strings.list.length); an.strings.list.forEach((s, i) => { m[i] = pred(s) ? 1 : 0; }); return m; };

  function num(tok, what) {
    if (!tok || tok.t !== "word" || !/^\d+$/.test(tok.v)) throw new FilterError(`Expected a number for ${what}`, tok ? tok.pos : src.length);
    return Number(tok.v);
  }
  function cmp(op, a, b) {
    switch (op) {
      case "==": return a === b; case "!=": return a !== b; case ">": return a > b;
      case "<": return a < b; case ">=": return a >= b; case "<=": return a <= b;
    }
    return false;
  }

  function field(name, op, tok) {
    const f = FIELD_ALIASES[name.toLowerCase()];
    if (!f) throw new FilterError(`Unknown field "${name}"`, tok.pos);
    const v = tok.v;
    const neg = op === "!=";
    const wrap = (fn) => (neg ? (i) => !fn(i) : fn);
    if (f === "node" || f === "node.src" || f === "node.dst") {
      // A node of the communication graph (device, address or group), using the worker's current
      // graph mapping: matches packets whose source or destination is drawn as that node.
      if (op !== "==" && op !== "!=") throw new FilterError("node supports == and != only", tok.pos);
      const m = an.graphMap;
      const k = m?.index.get(v);
      if (k === undefined) throw new FilterError(`"${v}" isn't a node of the current graph`, tok.pos);
      if (f === "node.src") return wrap((i) => srcNode(an, m, i) === k);
      if (f === "node.dst") return wrap((i) => dstNode(an, m, i) === k);
      return wrap((i) => srcNode(an, m, i) === k || dstNode(an, m, i) === k);
    }
    if (f.startsWith("ip")) {
      if (op !== "==" && op !== "!=") throw new FilterError("Addresses support == and != only", tok.pos);
      const m = cidrMatcher(v);
      if (!m) throw new FilterError(`"${v}" isn't an IP address or CIDR range`, tok.pos);
      const set = hostSet(m);
      if (f === "ip.src") return wrap((i) => c.srcH[i] >= 0 && set[c.srcH[i]] === 1);
      if (f === "ip.dst") return wrap((i) => c.dstH[i] >= 0 && set[c.dstH[i]] === 1);
      return wrap((i) => (c.srcH[i] >= 0 && set[c.srcH[i]] === 1) || (c.dstH[i] >= 0 && set[c.dstH[i]] === 1));
    }
    if (f.startsWith("mac")) {
      if (op !== "==" && op !== "!=") throw new FilterError("Addresses support == and != only", tok.pos);
      if (!MAC_RE.test(v)) throw new FilterError(`"${v}" isn't a MAC address`, tok.pos);
      const want = v.toLowerCase().replace(/-/g, ":");
      if (isGroupMac(want)) {
        // Broadcast / multicast addresses only ever appear as destinations.
        const g = an.groupMacIds.get(want);
        const code = g === undefined ? -999 : -2 - g;
        if (f === "mac.src") return wrap(() => false);
        return wrap((i) => c.dstD[i] === code);
      }
      const set = devSet(v);
      if (f === "mac.src") return wrap((i) => c.srcD[i] >= 0 && set[c.srcD[i]] === 1);
      if (f === "mac.dst") return wrap((i) => c.dstD[i] >= 0 && set[c.dstD[i]] === 1);
      return wrap((i) => (c.srcD[i] >= 0 && set[c.srcD[i]] === 1) || (c.dstD[i] >= 0 && set[c.dstD[i]] === 1));
    }
    if (f === "proto.top") {      // exactly the decoded (top) protocol shown in the table, no layers
      if (op !== "==" && op !== "!=") throw new FilterError("Use proto.top==NAME", tok.pos);
      const want = v.toLowerCase();
      const set = strSet((s) => s.toLowerCase() === want);
      return wrap((i) => set[c.proto[i]] === 1);
    }
    if (f === "name" || f === "proto") {
      const want = v.toLowerCase();
      if (f === "proto") {
        const set = strSet((s) => s.toLowerCase() === want);
        const layer = LAYER[want] ?? LAYER_ALIASES[want] ?? 0;
        return wrap((i) => set[c.proto[i]] === 1 || (layer !== 0 && (c.layers[i] & layer) !== 0));
      }
      if (op !== "~" && op !== "==" && op !== "!=") throw new FilterError("Use name~text (contains) or name==text", tok.pos);
      const set = strSet((s) => { const colon = s.indexOf(":"); const val = s.slice(colon + 1).toLowerCase(); return op === "~" ? val.includes(want) : val === want; });
      return wrap((i) => c.note[i] >= 0 && set[c.note[i]] === 1);
    }
    if (op === "~") throw new FilterError(`"~" (contains) only works with name`, tok.pos);
    if (f === "time") {
      // Seconds since the first timed packet (decimals allowed). Packets without a timestamp
      // match no time comparison except !=.
      if (!/^-?\d+(\.\d+)?$/.test(v)) throw new FilterError(`Expected seconds for time, like time>=12.5`, tok.pos);
      const x = Number(v);
      return (i) => { const t = an.relTime(i); return Number.isNaN(t) ? op === "!=" : cmp(op, t, x); };
    }
    const n = num(tok, f);
    if (f === "port") return op === "!=" ? (i) => c.sport[i] !== n && c.dport[i] !== n : (i) => cmp(op, c.sport[i], n) || cmp(op, c.dport[i], n);
    if (f === "sport") return (i) => (c.layers[i] & (LAYER.tcp | LAYER.udp)) !== 0 && cmp(op, c.sport[i], n);
    if (f === "dport") return (i) => (c.layers[i] & (LAYER.tcp | LAYER.udp)) !== 0 && cmp(op, c.dport[i], n);
    if (f === "len") return (i) => cmp(op, c.len[i], n);
    if (f === "no") return (i) => cmp(op, i + 1, n);
    if (f === "flow") return (i) => cmp(op, c.flow[i], n);
    if (f === "conv") return (i) => cmp(op, c.conv[i], n);
    throw new FilterError(`Unknown field "${name}"`, tok.pos);
  }

  function bare(tok) {
    const v = tok.v, low = v.toLowerCase();
    if (!tok.quoted) {
      if (LAYER[low] !== undefined || LAYER_ALIASES[low] !== undefined) {
        const bit = LAYER[low] ?? LAYER_ALIASES[low];
        return (i) => (c.layers[i] & bit) !== 0;
      }
      if (FLAG_WORDS[low] !== undefined) { const bit = FLAG_WORDS[low]; return (i) => (c.layers[i] & LAYER.tcp) !== 0 && (c.tcpFl[i] & bit) !== 0; }
      if (STATE_WORDS[low] !== undefined) { const bit = STATE_WORDS[low]; return (i) => (c.flags[i] & bit) !== 0; }
      if (low === "broadcast" || low === "multicast") {
        // By destination MAC when there is one, else by destination IP (raw-IP captures).
        const bc = an.groupMacIds.get("ff:ff:ff:ff:ff:ff");
        const bcCode = bc === undefined ? -999 : -2 - bc;
        // A "group" host that isn't multicast is a limited or directed (subnet) broadcast.
        const groups = an.hosts.map((h) => (low === "multicast" ? h.cls === "multicast" : h.scope === "group" && h.cls !== "multicast"));
        return (i) => {
          const d = c.dstD[i];
          if (d <= -2) return low === "broadcast" ? d === bcCode : d !== bcCode;
          return d === -1 && c.dstH[i] >= 0 && groups[c.dstH[i]] === true;
        };
      }
      if (cidrMatcher(v)) return field("ip", "==", tok);
      if (MAC_RE.test(v)) return field("mac", "==", tok);
      if (/^\d{1,5}$/.test(v)) return field("port", "==", tok);
      const protoSet = strSet((s) => s.toLowerCase() === low);
      if (protoSet.some((x) => x)) return (i) => protoSet[c.proto[i]] === 1;
    }
    return field("name", "~", tok);
  }

  function primary() {
    const tok = peek();
    if (!tok) throw new FilterError("Expression ends too early", src.length);
    if (tok.t === "(") {
      k++;
      const e = orExpr();
      if (!peek() || peek().t !== ")") throw new FilterError("Missing )", peek() ? peek().pos : src.length);
      k++;
      return e;
    }
    if (tok.t !== "word") throw new FilterError(`Unexpected "${tok.v || tok.t}"`, tok.pos);
    k++;
    const nxt = peek();
    if (nxt && nxt.t === "op" && nxt.v !== "&&" && nxt.v !== "||" && nxt.v !== "!") {
      k++;
      const val = peek();
      if (!val || val.t !== "word") throw new FilterError(`Expected a value after ${nxt.v}`, val ? val.pos : src.length);
      k++;
      return field(tok.v, nxt.v, val);
    }
    // BPF-style "port 80", "host 10.0.0.1", "mac aa:bb:..": a field name followed by its value.
    const fname = tok.quoted ? null : FIELD_ALIASES[tok.v.toLowerCase()];
    if (fname && nxt && nxt.t === "word" && !isWord(nxt, "and", "or", "not")) {
      const ok = fname.startsWith("ip") ? cidrMatcher(nxt.v) !== null
        : fname.startsWith("mac") ? MAC_RE.test(nxt.v)
        : ["name", "proto", "proto.top", "node", "node.src", "node.dst"].includes(fname) ? true : /^\d+$/.test(nxt.v);
      if (ok) { k++; return field(tok.v, fname === "name" ? "~" : "==", nxt); }
    }
    return bare(tok);
  }

  function notExpr() {
    const tok = peek();
    if (tok && ((tok.t === "op" && tok.v === "!") || isWord(tok, "not"))) {
      k++;
      const e = notExpr();
      return (i) => !e(i);
    }
    return primary();
  }

  function andExpr() {
    let left = notExpr();
    for (;;) {
      const tok = peek();
      if (!tok || tok.t === ")" || (tok.t === "op" && tok.v === "||") || isWord(tok, "or")) return left;
      if ((tok.t === "op" && tok.v === "&&") || isWord(tok, "and")) k++;
      const right = notExpr();
      const l = left;
      left = (i) => l(i) && right(i);
    }
  }

  function orExpr() {
    let left = andExpr();
    while (peek() && ((peek().t === "op" && peek().v === "||") || isWord(peek(), "or"))) {
      k++;
      const right = andExpr();
      const l = left;
      left = (i) => l(i) || right(i);
    }
    return left;
  }

  const test = orExpr();
  if (k < toks.length) throw new FilterError(`Unexpected "${toks[k].v ?? toks[k].t}"`, toks[k].pos);
  return { test, text: src };
}
