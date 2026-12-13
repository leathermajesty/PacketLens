// Communication graph, built from the packet columns in one pass.
//
// Nodes are MAC devices ("d<id>"), IP endpoints without a device of their own ("h<id>"),
// destination group MACs for non-IP traffic ("m<id>") and aggregates ("g:local", "g:ext",
// "g:mcast"). Which units are drawn individually is decided once per capture from whole-capture
// totals and explicit limits, so node identities and positions stay stable while the graph is
// filtered by protocol, expression or time. Every packet is either attributed to an edge, to a
// node (both ends in the same node), or counted as unplaced. Nothing is dropped silently.

import { compileFilter } from "./filter.js";

export const GRAPH_LIMITS = {
  maxLocal: 150,      // local devices + internal IP endpoints drawn individually
  maxExternal: 50,    // external IP endpoints drawn individually
  expandStep: 100,    // members revealed per "expand" of a group
  maxTotal: 1000,     // hard cap on individually drawn nodes, expansions included
  maxPinned: 100,     // units drawn individually because the user picked them in search
};

const GROUPS = {
  "g:local": { label: "Other local devices", scope: "internal" },
  "g:ext": { label: "Other external hosts", scope: "external" },
  "g:mcast": { label: "Multicast & broadcast", scope: "group" },
};

/**
 * Decide which units are individual nodes. Depends only on whole-capture totals, the limits and
 * which groups were expanded, so the same inputs always give the same node ids.
 */
export function graphMapping(an, { limits = {}, expanded = {}, pinned = [] } = {}) {
  const L = { ...GRAPH_LIMITS, ...limits };
  const exp = (g) => Math.max(0, Math.min(1000, Number(expanded[g]) || 0));

  // Which device owns an internal address (non-gateway devices win, as in device profiles).
  const owner = new Map();
  for (const d of an.devices) for (const ip of d.ips.keys()) if (!owner.has(ip) || !d.isGateway) owner.set(ip, d.id);

  const isGw = (d) => !!d.isGateway || d.roles.some((r) => r.value.startsWith("Default gateway"));
  const local = [], external = [], mcast = [];
  for (const d of an.devices) {
    const infra = isGw(d) || d.dhcpServerPackets.length > 0;
    local.push({ key: `d${d.id}`, bytes: d.bytesOut + d.bytesIn, prio: infra ? 1 : 0 });
  }
  const hostUnit = new Array(an.hosts.length).fill(null);
  for (const h of an.hosts) {
    if (h.cls === "unspecified") { hostUnit[h.id] = "src-device"; continue; }   // 0.0.0.0, ::: attribute to the sender's MAC
    if (h.scope === "group") { hostUnit[h.id] = `h${h.id}`; mcast.push({ key: `h${h.id}`, bytes: h.bytesIn + h.bytesOut, prio: 0 }); continue; }
    if (h.scope === "external") { hostUnit[h.id] = `h${h.id}`; external.push({ key: `h${h.id}`, bytes: h.bytesIn + h.bytesOut, prio: 0 }); continue; }
    if (owner.has(h.ip)) { hostUnit[h.id] = `d${owner.get(h.ip)}`; continue; }
    hostUnit[h.id] = `h${h.id}`;
    local.push({ key: `h${h.id}`, bytes: h.bytesIn + h.bytesOut, prio: 0 });
  }
  for (let g = 0; g < an.groupMacs.length; g++) mcast.push({ key: `m${g}`, bytes: 0, prio: -1 });

  const order = (a, b) => b.prio - a.prio || b.bytes - a.bytes || (a.key < b.key ? -1 : 1);
  local.sort(order); external.sort(order); mcast.sort(order);
  // Expansions share what's left of the hard cap after the configured limits.
  const cap = Math.max(L.maxTotal, L.maxLocal + L.maxExternal);
  let room = Math.max(0, cap - Math.min(local.length, L.maxLocal) - Math.min(external.length, L.maxExternal));
  const grant = (want, avail) => { const g = Math.min(want, avail, room); room -= g; return g; };
  const keepLocal = L.maxLocal + grant(exp("g:local") * L.expandStep, Math.max(0, local.length - L.maxLocal));
  const keepExt = L.maxExternal + grant(exp("g:ext") * L.expandStep, Math.max(0, external.length - L.maxExternal));
  const keepMcast = grant(exp("g:mcast") * L.expandStep, mcast.length);
  const unitNode = new Map();       // unit key -> node id
  // Units the user asked for (e.g. picked in search) are drawn individually on top of the limits.
  const pin = new Set([...pinned].slice(-L.maxPinned));
  const assign = (list, keep, group) => list.forEach((u, k) => unitNode.set(u.key, k < keep || pin.has(u.key) ? u.key : group));
  assign(local, keepLocal, "g:local");
  assign(external, keepExt, "g:ext");
  assign(mcast, keepMcast, "g:mcast");

  // Node table: individual nodes in a stable order, then groups that have members.
  const ids = [];
  const index = new Map();
  const add = (id) => { if (!index.has(id)) { index.set(id, ids.length); ids.push(id); } return index.get(id); };
  for (const list of [local, external, mcast]) for (const u of list) if (unitNode.get(u.key) === u.key) add(u.key);
  const members = { "g:local": 0, "g:ext": 0, "g:mcast": 0 };
  for (const [key, node] of unitNode) if (node !== key) { members[node]++; add(node); }

  const hostNode = new Int32Array(an.hosts.length).fill(-1);
  for (const h of an.hosts) {
    const u = hostUnit[h.id];
    hostNode[h.id] = u === "src-device" ? -2 : index.get(unitNode.get(u)) ?? -1;
  }
  const devNode = new Int32Array(an.devices.length);
  for (const d of an.devices) devNode[d.id] = index.get(unitNode.get(`d${d.id}`));
  const gmacNode = new Int32Array(an.groupMacs.length);
  for (let g = 0; g < an.groupMacs.length; g++) gmacNode[g] = index.get(unitNode.get(`m${g}`));

  return {
    ids, index, hostNode, devNode, gmacNode, hostUnit, members, limits: L, expanded: { ...expanded }, pinned: [...pin],
    atCap: room === 0 && Object.values(members).some((n) => n > 0),
    totals: { local: local.length, external: external.length, mcast: mcast.length },
    shown: {
      local: local.filter((u) => unitNode.get(u.key) === u.key).length,
      external: external.filter((u) => unitNode.get(u.key) === u.key).length,
      mcast: mcast.filter((u) => unitNode.get(u.key) === u.key).length,
    },
  };
}

/** Node index of a packet's source / destination, or -1 when it can't be placed. */
export function srcNode(an, m, i) {
  const c = an.cols, h = c.srcH[i];
  if (h >= 0) { const n = m.hostNode[h]; if (n !== -2) return n; }
  return c.srcD[i] >= 0 ? m.devNode[c.srcD[i]] : -1;
}
export function dstNode(an, m, i) {
  const c = an.cols, h = c.dstH[i];
  if (h >= 0) { const n = m.hostNode[h]; if (n !== -2) return n; }
  const d = c.dstD[i];
  if (d >= 0) return m.devNode[d];
  if (d <= -2) return m.gmacNode[-2 - d];
  return -1;
}

/**
 * Aggregate packets into nodes and edges.
 * opts: { mapping, expr (filter expression), protos (array of protocol names), range: [t0, t1]
 *         seconds relative to the first timed packet (inclusive), timeIndex (TimeIndex: with a
 *         range, only the packets inside it are read) }
 */
export function buildGraph(an, opts = {}) {
  const m = opts.mapping || graphMapping(an, opts);
  const c = an.cols, N = m.ids.length, strings = an.strings.list;
  let test = null;
  if (opts.expr && opts.expr.trim()) test = compileFilter(opts.expr, an).test;
  let protoSet = null;
  if (Array.isArray(opts.protos) && opts.protos.length) {
    const want = new Set(opts.protos.map((p) => String(p).toLowerCase()));
    protoSet = new Uint8Array(strings.length);
    strings.forEach((s, k) => { if (want.has(s.toLowerCase())) protoSet[k] = 1; });
  }
  const [t0, t1] = Array.isArray(opts.range) ? opts.range.map(Number) : [-Infinity, Infinity];
  const ranged = Number.isFinite(t0) || Number.isFinite(t1);
  const ti = opts.timeIndex || null;

  const pkts = new Float64Array(N), bytes = new Float64Array(N), out = new Float64Array(N), inn = new Float64Array(N);
  const first = new Float64Array(N).fill(Infinity), last = new Float64Array(N).fill(-Infinity);
  const protos = Array.from({ length: N }, () => new Map());
  const edges = new Map();
  let considered = 0, unplacedPkts = 0, unplacedBytes = 0, selfPkts = 0;

  // With a time range and an index, visit only the packets inside the range.
  let pA = 0, pB = an.n;
  if (ranged && ti) [pA, pB] = ti.range(t0, t1);
  for (let q = pA; q < pB; q++) {
    const i = ranged && ti ? ti.order[q] : q;
    const t = an.relTime(i);                       // NaN for packets without a timestamp
    if (ranged && !(t >= t0 && t <= t1)) continue;  // untimed packets are in no time range
    if (protoSet && !protoSet[c.proto[i]]) continue;
    if (test && !test(i)) continue;
    considered++;
    const len = c.len[i];
    const s = srcNode(an, m, i), d = dstNode(an, m, i);
    if (s < 0 || d < 0) { unplacedPkts++; unplacedBytes += len; if (s < 0 && d < 0) continue; }
    for (const [k, dir] of [[s, 0], [d, 1]]) {
      if (k < 0 || (dir === 1 && k === s)) continue;
      pkts[k]++; bytes[k] += len;
      if (dir === 0) out[k] += len; else inn[k] += len;
      if (t < first[k]) first[k] = t;                // NaN never compares: untimed packets don't move these
      if (t > last[k]) last[k] = t;
      const pm = protos[k];
      pm.set(c.proto[i], (pm.get(c.proto[i]) || 0) + 1);
    }
    if (s < 0 || d < 0) continue;
    if (s === d) { selfPkts++; continue; }
    const a = Math.min(s, d), b = Math.max(s, d);
    const key = a * 1048576 + b;
    let e = edges.get(key);
    if (!e) edges.set(key, e = { a, b, pkts: 0, bytes: 0, pktsAB: 0, pktsBA: 0, protos: new Map(), convs: new Set(), first: Infinity, last: -Infinity });
    e.pkts++; e.bytes += len;
    if (s === a) e.pktsAB++; else e.pktsBA++;
    e.protos.set(c.proto[i], (e.protos.get(c.proto[i]) || 0) + 1);
    if (c.conv[i] >= 0 && e.convs.size < 50) e.convs.add(c.conv[i]);
    if (t < e.first) e.first = t;
    if (t > e.last) e.last = t;
  }

  const topProtos = (map, k) => {
    const list = [...map.entries()].sort((x, y) => y[1] - x[1]);
    const top = list.slice(0, k).map(([p, n]) => [strings[p], n]);
    const rest = list.slice(k).reduce((s, [, n]) => s + n, 0);
    if (rest) top.push(["Other", rest]);
    return top;
  };
  const nodes = m.ids.map((id, k) => ({
    id, ...describe(an, m, id),
    pkts: pkts[k], bytes: bytes[k], bytesOut: out[k], bytesIn: inn[k],
    first: Number.isFinite(first[k]) ? first[k] : null, last: Number.isFinite(last[k]) ? last[k] : null,
    protos: topProtos(protos[k], 5),
  }));
  const edgeList = [...edges.values()].map((e) => ({
    id: `${m.ids[e.a]}~${m.ids[e.b]}`, a: m.ids[e.a], b: m.ids[e.b], pkts: e.pkts, bytes: e.bytes,
    pktsAB: e.pktsAB, pktsBA: e.pktsBA, protos: topProtos(e.protos, 3), convIds: [...e.convs],
    first: Number.isFinite(e.first) ? e.first : null, last: Number.isFinite(e.last) ? e.last : null,
  }));
  return {
    nodes, edges: edgeList,
    stats: {
      packets: an.n, considered, unplacedPkts, unplacedBytes, selfPkts,
      totals: m.totals, shown: m.shown, members: m.members, limits: m.limits, expanded: m.expanded, atCap: m.atCap,
      filtered: !!(test || protoSet || ranged), range: ranged ? [t0, t1] : null,
    },
  };
}

function describe(an, m, id) {
  if (GROUPS[id]) return { kind: "group", label: GROUPS[id].label, scope: GROUPS[id].scope, members: m.members[id], sub: `${m.members[id]} grouped` };
  const num = Number(id.slice(1));
  if (id[0] === "d") {
    const d = an.devices[num];
    const name = [...d.names.values()][0]?.value;
    const gwObserved = d.roles.some((r) => r.value.startsWith("Default gateway"));
    return {
      kind: "device", deviceId: num, label: name || [...d.ips.keys()][0] || d.mac, sub: d.mac, mac: d.mac,
      ips: [...d.ips.keys()].slice(0, 8), scope: "internal",
      gateway: gwObserved ? "observed" : d.isGateway ? "inferred" : null, dhcp: d.dhcpServerPackets.length > 0,
    };
  }
  if (id[0] === "h") {
    const h = an.hosts[num];
    return { kind: "host", hostId: num, label: [...h.names.values()][0]?.value || h.ip, sub: h.ip, ip: h.ip, scope: h.scope, cls: h.cls };
  }
  const mac = an.groupMacs[num];
  return { kind: "host", gmacId: num, label: mac === "ff:ff:ff:ff:ff:ff" ? "Ethernet broadcast" : mac, sub: mac, mac, scope: "group", cls: "group MAC" };
}

/** Search addresses, MACs and names across the whole capture, not just drawn nodes. */
export function searchGraph(an, m, query, limit = 30) {
  const q = String(query || "").trim().toLowerCase();
  if (!q) return [];
  const out = [];
  const push = (r) => { if (out.length < limit) out.push(r); };
  for (const d of an.devices) {
    if (out.length >= limit) break;
    const names = [...d.names.keys()], ips = [...d.ips.keys()];
    const hit = [d.mac, ...names, ...ips].find((s) => s.toLowerCase().includes(q));
    if (hit) push({ match: hit, what: "device", node: m.ids[m.devNode[d.id]], unit: `d${d.id}`, label: names[0] || ips[0] || d.mac });
  }
  for (const h of an.hosts) {
    if (out.length >= limit) break;
    const names = [...h.names.keys()];
    const hit = [h.ip, ...names].find((s) => s.toLowerCase().includes(q));
    if (!hit) continue;
    const k = m.hostNode[h.id];
    if (k === -2) continue;
    const node = m.ids[k];
    if (out.some((r) => r.node === node && r.what === "device")) continue;
    push({ match: hit, what: "address", node, unit: m.hostUnit[h.id], label: names[0] || h.ip, ip: h.ip });
  }
  return out;
}

/** Members hidden in a group node, largest first. */
export function groupMembers(an, m, groupId, limit = 200) {
  const k = m.index.get(groupId);
  if (k === undefined) return [];
  const list = [];
  for (const h of an.hosts) if (m.hostNode[h.id] === k) list.push({ kind: "address", label: [...h.names.values()][0]?.value || h.ip, ip: h.ip, bytes: h.bytesIn + h.bytesOut });
  for (const d of an.devices) if (m.devNode[d.id] === k) list.push({ kind: "device", label: [...d.names.values()][0]?.value || d.mac, mac: d.mac, bytes: d.bytesIn + d.bytesOut });
  for (let g = 0; g < m.gmacNode.length; g++) if (m.gmacNode[g] === k) list.push({ kind: "group MAC", label: an.groupMacs[g], mac: an.groupMacs[g], bytes: 0 });
  list.sort((a, b) => b.bytes - a.bytes);
  return list.slice(0, limit);
}

/**
 * The complete communication neighbourhood of one node, from the packets themselves rather than
 * from the drawn edges: every unit (device, IP endpoint, group MAC) on the other side of the
 * node's packets, after the same protocol / time filters as the graph. Units the limits put in
 * a group are listed individually and marked with their group, so nothing is lost to grouping.
 * opts: { protos, expr, range, timeIndex, limit (units listed, default 300) }
 * @returns {{node, packets, bytes, within, unplacedPkts, partners, drawn, grouped, groups,
 *            units: {unit, label, sub, node, grouped, pkts, bytes}[]}}
 *   partners = drawn + grouped (units); within = packets between two units of this same node
 *   (e.g. two members of a group); unplacedPkts = the other end couldn't be attributed.
 */
export function neighbourhoodOf(an, m, nodeId, opts = {}) {
  const k = m.index.get(nodeId);
  const empty = { node: nodeId, packets: 0, bytes: 0, within: 0, unplacedPkts: 0, partners: 0, drawn: 0, grouped: 0, groups: {}, units: [] };
  if (k === undefined) return empty;
  const c = an.cols, strings = an.strings.list;
  // Unit codes: devices 0..D-1, hosts D..D+H-1, group MACs after that.
  const D = an.devices.length, H = an.hosts.length;
  const hostCode = new Int32Array(H);
  for (let h = 0; h < H; h++) {
    const u = m.hostUnit[h];
    hostCode[h] = u === "src-device" ? -2 : u[0] === "d" ? Number(u.slice(1)) : D + Number(u.slice(1));
  }
  const srcCode = (i) => { const h = c.srcH[i]; if (h >= 0 && hostCode[h] !== -2) return hostCode[h]; return c.srcD[i] >= 0 ? c.srcD[i] : -1; };
  const dstCode = (i) => {
    const h = c.dstH[i]; if (h >= 0 && hostCode[h] !== -2) return hostCode[h];
    const d = c.dstD[i]; if (d >= 0) return d; if (d <= -2) return D + H + (-2 - d); return -1;
  };
  let test = null;
  if (opts.expr && opts.expr.trim()) test = compileFilter(opts.expr, an).test;
  let protoSet = null;
  if (Array.isArray(opts.protos) && opts.protos.length) {
    const want = new Set(opts.protos.map((p) => String(p).toLowerCase()));
    protoSet = new Uint8Array(strings.length);
    strings.forEach((s, j) => { if (want.has(s.toLowerCase())) protoSet[j] = 1; });
  }
  const [t0, t1] = Array.isArray(opts.range) ? opts.range.map(Number) : [-Infinity, Infinity];
  const ranged = Number.isFinite(t0) || Number.isFinite(t1);
  const ti = opts.timeIndex || null;
  let pA = 0, pB = an.n;
  if (ranged && ti) [pA, pB] = ti.range(t0, t1);

  const per = new Map();     // unit code -> [pkts, bytes]
  let packets = 0, bytes = 0, within = 0, unplacedPkts = 0;
  for (let q = pA; q < pB; q++) {
    const i = ranged && ti ? ti.order[q] : q;
    const s = srcNode(an, m, i), d = dstNode(an, m, i);
    if (s !== k && d !== k) continue;
    if (ranged) { const t = an.relTime(i); if (!(t >= t0 && t <= t1)) continue; }
    if (protoSet && !protoSet[c.proto[i]]) continue;
    if (test && !test(i)) continue;
    const len = c.len[i];
    packets++; bytes += len;
    if (s === k && d === k) { within++; continue; }
    const other = s === k ? dstCode(i) : srcCode(i);
    if (other < 0) { unplacedPkts++; continue; }
    const e = per.get(other);
    if (e) { e[0]++; e[1] += len; } else per.set(other, [1, len]);
  }
  const keyOf = (u) => (u < D ? `d${u}` : u < D + H ? m.hostUnit[u - D] : `m${u - D - H}`);
  const nodeOfUnit = (u) => m.ids[u < D ? m.devNode[u] : u < D + H ? m.hostNode[u - D] : m.gmacNode[u - D - H]];
  let drawn = 0, grouped = 0;
  const groups = {};
  const all = [];
  for (const [u, [p, b]] of per) {
    const node = nodeOfUnit(u);
    const isGroup = !!GROUPS[node];
    if (isGroup) { grouped++; groups[node] = (groups[node] || 0) + 1; } else drawn++;
    all.push({ u, node, grouped: isGroup, pkts: p, bytes: b });
  }
  all.sort((x, y) => y.bytes - x.bytes || x.u - y.u);
  const units = all.slice(0, opts.limit ?? 300).map((x) => {
    const key = keyOf(x.u), info = describe(an, m, key);
    return { unit: key, label: info.label, sub: info.ips?.[0] && info.ips[0] !== info.label ? info.ips[0] : info.sub !== info.label ? info.sub : "", node: x.node, grouped: x.grouped, pkts: x.pkts, bytes: x.bytes };
  });
  return { node: nodeId, packets, bytes, within, unplacedPkts, partners: per.size, drawn, grouped, groups, units };
}
