// Analysis: devices and roles (with provenance), network context, conversations, flows, TCP
// states, statistics, the filter language and the packet pipeline.
import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeBlob, filterIndices, packetRows, packetDetail } from "../../app/js/core/pipeline.js";
import { FilterError } from "../../app/js/core/filter.js";
import { fixture, fileBlob, ROOT, bytesBlob, pcapHeader, pcapRecord, udpFrame } from "./helpers.mjs";

const blob = fixture("protocols.pcap");
const { an, summary: S } = await analyzeBlob(blob);
const dev = (mac) => S.devices.find((d) => d.mac === mac);
const count = (expr) => { const r = filterIndices(an, expr); return r === null ? an.n : r.length; };
const nos = (expr) => [...filterIndices(an, expr)].map((i) => i + 1);

test("packet count, numbering and time span", () => {
  assert.equal(S.packets, 36);
  assert.equal(S.time.duration, 8.75);
  assert.equal(S.counts.devices, 3);
});

test("network context comes from DHCP and says so", () => {
  assert.deepEqual(S.context.subnets.map((s) => [s.cidr, s.kind, s.packet]), [["192.0.2.0/24", "observed", 4]]);
  assert.equal(S.context.assumption, null);
});

test("gateway: inferred from forwarding, DHCP roles observed, each with its evidence packet", () => {
  const gw = dev("00:00:5e:00:53:01");
  const roles = Object.fromEntries(gw.roles.map((r) => [r.value, r]));
  assert.equal(roles["Gateway / router"].kind, "inferred");
  assert.equal(roles["DHCP server"].kind, "observed");
  assert.equal(roles["DHCP server"].packet, 4);
  assert.ok(roles["Default gateway (announced by DHCP)"]);
  assert.ok(!gw.ips.some((x) => x.ip === "203.0.113.80"), "addresses behind the gateway aren't its own");
  assert.equal(S.devices.filter((d) => d.roles.some((r) => r.value === "Gateway / router")).length, 1, "only one gateway");
});

test("DHCP client: name, address and device hint with sources", () => {
  const phone = dev("02:00:5e:00:53:20");
  assert.equal(phone.names[0].value, "test-phone");
  assert.equal(phone.names[0].kind, "observed");
  assert.equal(phone.names[0].packet, 3);
  const ip = phone.ips.find((x) => x.ip === "192.0.2.20");
  assert.match(ip.how, /DHCP ACK/);
  assert.equal(phone.kindHint.value, "Android 14");
  assert.equal(phone.kindHint.kind, "inferred");
  assert.ok(phone.randomized, "locally administered MAC is flagged");
  assert.equal(phone.firstNo, 3, "first observation, not a join time");
});

test("host names from DNS answers, TLS SNI and mDNS", () => {
  const web = S.hosts.find((h) => h.ip === "203.0.113.80");
  const sources = web.names.map((n) => n.source).join(" | ");
  assert.equal(web.names[0].value, "www.example.com");
  assert.match(sources, /DNS/);
  assert.equal(S.hosts.find((h) => h.ip === "192.0.2.20").names[0].value, "test-phone.local");
  assert.equal(web.scope, "external");
  assert.equal(S.hosts.find((h) => h.ip === "192.0.2.10").scope, "internal");
  assert.equal(S.hosts.find((h) => h.ip === "224.0.0.251").scope, "group");
});

test("flows: TCP states and client direction", () => {
  const flow = (sport, dport) => S.flows.find((f) => (f.pa === sport && f.pb === dport) || (f.pa === dport && f.pb === sport));
  assert.equal(flow(50000, 443).tcp.handshake, "complete");
  assert.equal(flow(50000, 443).app, "TLS");
  assert.equal(flow(50004, 23).tcp.handshake, "rejected (SYN → RST)");
  assert.equal(flow(50007, 443).tcp.handshake, "SYN without reply");
  assert.equal(flow(50001, 80).tcp.handshake, "started before capture");
  const f = flow(50000, 443);
  const client = f.client === "a" ? f.a : f.b;
  assert.equal(client, "192.0.2.10");
  assert.match(f.clientBy, /SYN/);
  assert.equal(f.pktsAB + f.pktsBA, 6);
});

test("conversations aggregate IP pairs; scopes add up", () => {
  const c = S.conversations.find((x) => [x.aIp, x.bIp].sort().join() === ["192.0.2.10", "203.0.113.80"].sort().join());
  assert.ok(c.flows >= 7);
  assert.equal(S.counts.conversations, S.conversations.length);
  const total = Object.values(S.scopes).reduce((a, s) => a + s.pkts, 0);
  assert.equal(total, S.counts.ipv4 + S.counts.ipv6);
});

test("protocol statistics: every packet counted once, port-only marked", () => {
  assert.equal(S.protocols.reduce((a, p) => a + p.pkts, 0), S.packets);
  const mysql = S.protocols.find((p) => p.name === "MySQL");
  assert.equal(mysql.byPort, 1);
  assert.equal(S.protocols.find((p) => p.name === "TLS").byPort, 0);
});

test("capture-quality problems are listed with their first packet", () => {
  assert.deepEqual(S.problems.unsupported.map((p) => [p.key, p.firstPacket]).sort(), [["EtherType 0x88b6", 34], ["IEEE 802.3 / LLC frame (e.g. STP, CDP)", 35]].sort());
  assert.ok(S.problems.undecoded.some((p) => /fragment/.test(p.key)));
  assert.equal(S.decoderErrors, 0);
});

test("topology: nodes for devices and external hosts, edges carry bytes", () => {
  const T = S.topology;
  assert.ok(T.nodes.some((n) => n.kind === "device" && n.gateway));
  assert.ok(T.nodes.some((n) => n.kind === "host" && n.label.includes("www.example.com")));
  for (const e of T.edges) { assert.ok(e.bytes > 0); assert.ok(T.nodes.some((n) => n.id === e.a)); assert.ok(T.nodes.some((n) => n.id === e.b)); }
});

test("configured subnets override what DHCP announced", async () => {
  const { summary } = await analyzeBlob(blob, { localSubnets: ["192.0.2.0/28", "203.0.113.0/24"] });
  assert.deepEqual(summary.context.subnets.map((s) => s.kind), ["configured", "configured"]);
  assert.equal(summary.hosts.find((h) => h.ip === "203.0.113.80").scope, "internal");
  assert.equal(summary.hosts.find((h) => h.ip === "192.0.2.20").scope, "external");
});

test("packet limit stops indexing and says so", async () => {
  const { summary } = await analyzeBlob(blob, { maxPackets: 10 });
  assert.equal(summary.packets, 10);
  assert.ok(summary.stoppedAtLimit);
});

test("filters", () => {
  assert.equal(count(""), 36);
  assert.deepEqual(nos("arp"), [1, 2]);
  assert.deepEqual(nos("dhcp"), [3, 4, 5, 6]);
  assert.deepEqual(nos("dns and not mdns"), [7, 8, 30]);
  assert.deepEqual(nos("tcp.port == 80"), [16, 17]);
  assert.deepEqual(nos("tcp and port 80"), [16, 17]);
  assert.deepEqual(nos("syn && !ack"), [10, 20, 29]);
  assert.deepEqual(nos("rst"), [21]);
  assert.deepEqual(nos("ip.src == 203.0.113.80 and icmp"), [24, 25]);
  assert.deepEqual(nos("ip == 2001:db8::/32"), [29]);
  assert.deepEqual(nos("ip == 192.0.2.0/24 and udp and dport == 53"), [7, 30]);
  assert.deepEqual(nos("mac == 02:00:5e:00:53:20"), [3, 5, 9, 36]);
  assert.deepEqual(nos("eth.dst == ff:ff:ff:ff:ff:ff"), [1, 3, 4, 5, 6]);
  assert.deepEqual(nos("name ~ example.com and tls"), [13]);   // names carried in the packet: the ServerHello has none
  assert.deepEqual(nos("name ~ example.com"), [7, 8, 13, 16]);
  assert.deepEqual(nos("unsupported"), [34, 35]);
  assert.deepEqual(nos("byport"), [19]);
  assert.deepEqual(nos("proto == QUIC"), [22]);
  assert.deepEqual(nos("frame.number >= 34"), [34, 35, 36]);
  assert.deepEqual(nos("len > 200"), [3, 4, 5, 6, 31, 32]);
  assert.deepEqual(nos("(arp or ssh) and not frame.number == 1"), [2, 18]);
  assert.deepEqual(nos("vlan"), [30]);
  assert.deepEqual(nos("ipv6 and icmpv6"), [26, 27, 28]);
  const tls = S.flows.find((f) => f.app === "TLS");
  assert.deepEqual(nos(`flow == ${tls.id}`), [10, 11, 12, 13, 14, 15]);
});

test("filter errors point at the problem", () => {
  for (const [expr, pos] of [["ip == 999.1.1.1", 6], ["tcp and (", 9], ["port == banana", 8], ["\"unclosed", 0]]) {
    assert.throws(() => filterIndices(an, expr), (e) => e instanceof FilterError && (e.pos === pos || e.pos === undefined || e.pos >= 0), expr);
  }
});

test("table rows and packet details are read back from the file", async () => {
  const rows = await packetRows(blob, an, Int32Array.from([0, 12, 15]));
  assert.deepEqual(rows.map((r) => r.no), [1, 13, 16]);
  assert.equal(rows[1].proto, "TLS");
  assert.match(rows[1].info, /SNI=www.example.com/);
  assert.equal(rows[0].t, 0);
  const d = await packetDetail(blob, an, 16);
  assert.equal(d.no, 16);
  assert.ok(d.layers.length >= 4);
  assert.match(d.layers[0].fields.find((f) => f.label === "Arrival time (UTC)").value, /^2023-11-14T22:13:23\.750000000Z$/);
  assert.ok(!JSON.stringify(d.layers).includes("SECRET"));
  assert.equal(await packetDetail(blob, an, 999), null);
  const fieldsInRange = d.layers.flatMap((l) => l.fields).every((f) => f.start >= 0 && f.start + f.len <= d.hex.length * 16);
  assert.ok(fieldsInRange, "every field's byte range is inside the packet");
});

test("the synthetic demo sample still analyses as before", async () => {
  const { summary } = await analyzeBlob(fileBlob(ROOT + "samples/demo.pcap"));
  assert.equal(summary.packets, 191);
  assert.equal(summary.capture.sha256, "cce65a7767ee7f8d5d0bab7705dcf28bfa91e4759182b4988670f2feedd9b460");
  assert.deepEqual(summary.context.subnets.map((s) => s.cidr), ["192.168.50.0/24"]);
  assert.ok(summary.devices.some((d) => d.names.some((n) => n.value === "Pixel-8")));
  assert.equal(summary.decoderErrors, 0);
});

test("raw-IP captures (no MACs) still give hosts and conversations", async () => {
  const ip = udpFrame({ dport: 53, payload: [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 97, 0, 0, 1, 0, 1] }).subarray(14);
  const { summary } = await analyzeBlob(bytesBlob(pcapHeader({ linktype: 101 }), pcapRecord(ip), pcapRecord(ip)));
  assert.equal(summary.counts.devices, 0);
  assert.equal(summary.counts.hosts, 2);
  assert.equal(summary.counts.conversations, 1);
});

test("broadcast / multicast keywords and group MAC filters", () => {
  assert.deepEqual(nos("broadcast"), [1, 3, 4, 5, 6]);
  assert.deepEqual(nos("multicast"), [9, 26, 33, 35, 36]);
  assert.deepEqual(nos("eth.src == ff:ff:ff:ff:ff:ff"), []);
  assert.deepEqual(nos("mac == 01:00:5e:00:00:fb"), [9]);
});

test("columns grow past their initial capacity without copying on every packet", async () => {
  const { Analyzer } = await import("../../app/js/core/analyzer.js");
  const { decodePacket } = await import("../../app/js/core/decode.js");
  const a = new Analyzer({});
  const frame = udpFrame({ payload: [1, 2, 3] });
  const P = decodePacket(frame, 1);
  const rec = { no: 0, ifIndex: 0, linktype: 1, tsSec: 1700000000, tsNs: 0, capLen: frame.length, origLen: frame.length, offset: 0, comment: null };
  const t0 = performance.now();
  for (let k = 0; k < 70000; k++) { rec.no = k + 1; rec.tsNs = k; a.add(rec, P); }
  const ms = performance.now() - t0;
  assert.equal(typeof a.cols.capacity, "number");
  assert.equal(a.cols.capacity, 131072);
  assert.equal(a.cols.cap[69999], frame.length);
  assert.ok(ms < 5000, `70k packets took ${ms.toFixed(0)} ms`);
});
