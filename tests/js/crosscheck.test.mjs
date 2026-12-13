// The JS decoder against an independent reference: scapy's reading of the same packets
// (tests/fixtures/expected.json, written by tools/make_fixtures.py).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { decodeAll, fixture, FIXTURES } from "./helpers.mjs";
import { TCP_FLAG_NAMES } from "../../app/js/core/decode.js";

const expected = JSON.parse(readFileSync(FIXTURES + "expected.json", "utf8"));
const norm6 = (s) => s; // scapy already prints RFC 5952 form

for (const file of ["protocols.pcap", "protocols.pcapng"]) {
  test(`${file}: every packet matches scapy's decoding`, async () => {
    const { packets, meta } = await decodeAll(fixture(file));
    assert.equal(packets.length, expected.length);
    assert.equal(meta.error, null);
    packets.forEach(({ rec, P }, i) => {
      const e = expected[i], at = `packet ${i + 1}`;
      assert.equal(rec.no, i + 1, at);
      assert.equal(rec.origLen, e.len, `${at} length`);
      assert.ok(Math.abs(rec.tsSec + rec.tsNs / 1e9 - e.time) < 1e-6, `${at} time`);
      if (e.srcMac) { assert.equal(P.srcMac, e.srcMac, `${at} src mac`); assert.equal(P.dstMac, e.dstMac, `${at} dst mac`); }
      if (e.src) { assert.equal(P.src, norm6(e.src), `${at} src`); assert.equal(P.dst, norm6(e.dst), `${at} dst`); }
      if (e.sport !== undefined && !P.fragment?.nonFirst) { assert.equal(P.sport, e.sport, `${at} sport`); assert.equal(P.dport, e.dport, `${at} dport`); }
      if (e.tcpFlags !== undefined) {
        const mask = TCP_FLAG_NAMES.reduce((m, [bit]) => m | bit, 0);
        assert.equal(P.tcpFlags & mask, e.tcpFlags & mask, `${at} tcp flags`);
      }
      if (e.arp) { assert.equal(P.arp.op, e.arp.op, at); assert.equal(P.arp.spa, e.arp.spa, at); assert.equal(P.arp.tpa, e.arp.tpa, at); }
      if (e.dns) {
        assert.ok(P.dns, `${at} should decode DNS`);
        assert.equal(P.dns.id, e.dns.id, at); assert.equal(P.dns.qr ? 1 : 0, e.dns.qr, at);
        if (e.dns.qname) assert.equal(P.dns.questions[0].name, e.dns.qname, at);
        assert.deepEqual(P.dns.answers.filter((a) => a.type === 1 || a.type === 28).map((a) => a.data), e.dns.answers, at);
      }
      if (e.dhcp) {
        assert.ok(P.dhcp, `${at} should decode DHCP`);
        assert.equal(P.dhcp.typeName.toLowerCase(), e.dhcp.type, at);
        assert.equal(P.dhcp.hostname ?? null, e.dhcp.hostname, at);
        assert.equal(P.dhcp.yiaddr, e.dhcp.yiaddr, at);
      }
      if (e.sni) assert.equal(P.tls?.sni, e.sni, `${at} SNI`);
      if (e.icmp) { assert.equal(P.icmp.type, e.icmp.type, at); assert.equal(P.icmp.code, e.icmp.code, at); }
      assert.ok(!String(P.malformed || "").startsWith("decoder error"), `${at} decoder error: ${P.malformed}`);
    });
  });
}

test("pcap and pcapng versions decode identically", async () => {
  const a = await decodeAll(fixture("protocols.pcap")), b = await decodeAll(fixture("protocols.pcapng"));
  assert.deepEqual(a.packets.map((x) => x.P.info), b.packets.map((x) => x.P.info));
});
