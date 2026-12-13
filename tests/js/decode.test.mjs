// Protocol decoders: specifics beyond the scapy cross-check, honesty about what isn't
// decoded, secret handling, and hostile payloads.
import { test } from "node:test";
import assert from "node:assert/strict";
import { decodePacket, LAYER } from "../../app/js/core/decode.js";
import { decodeAll, fixture, udpFrame } from "./helpers.mjs";

const { packets } = await decodeAll(fixture("protocols.pcap"), { detail: true });
const P = (no) => packets[no - 1].P;

test("TLS ClientHello metadata (no decryption)", () => {
  const t = P(13).tls;
  assert.equal(t.sni, "www.example.com");
  assert.deepEqual(t.alpn, ["h2", "http/1.1"]);
  assert.ok(t.supportedVersions.some((v) => /1\.3/.test(v)), "supported_versions lists TLS 1.3");
  assert.equal(P(13).proto, "TLS");
  assert.match(P(14).info, /Server Hello/);
});

test("HTTP: request line and Host, sensitive header values never kept", () => {
  const h = P(16).http;
  assert.equal(h.method, "GET"); assert.equal(h.uri, "/index.html"); assert.equal(h.host, "www.example.com");
  assert.deepEqual(h.sensitiveHeaders, ["Cookie"]);
  assert.ok(!JSON.stringify(h).includes("SECRET"), "cookie value must not be in the decoded record");
  const tree = JSON.stringify(P(16).detail.layers);
  assert.ok(!tree.includes("SECRET"), "cookie value must not be in the details tree");
  assert.match(tree, /Cookie/);
  assert.equal(P(17).http.status, 404);
});

test("QUIC long header, SSH banner, port-only names are flagged", () => {
  assert.equal(P(22).proto, "QUIC");
  assert.equal(P(22).quic.dcid, "0011223344556677");
  assert.match(P(22).quic.version, /v1/);
  assert.equal(P(18).ssh.banner, "SSH-2.0-OpenSSH_9.6");
  assert.equal(P(19).proto, "MySQL"); assert.ok(P(19).byPort);
  assert.ok(!P(16).byPort, "HTTP was verified from the payload");
});

test("ICMP errors quote the original packet", () => {
  const q = P(25).icmp.quoted;
  assert.equal(q.src, "192.0.2.10"); assert.equal(q.dst, "203.0.113.80"); assert.equal(q.dport, 9999);
});

test("IPv6: NDP, extension headers, link-local addresses", () => {
  assert.ok(P(26).layers & LAYER.ndp);
  assert.equal(P(27).ndp.target, "fe80::1");
  assert.equal(P(28).proto, "ICMPv6");
  assert.equal(P(29).src, "2001:db8:1::10");
});

test("VLAN tags are decoded and the payload still analysed", () => {
  assert.equal(P(30).vlan, 42);
  assert.equal(P(30).dns.questions[0].name, "vlan.example.org");
});

test("what isn't decoded is said, not guessed", () => {
  assert.match(P(32).undecoded, /fragment/i);
  assert.match(P(33).undecoded, /LLDP/);
  assert.match(P(34).unsupported, /0x88b6/);
  assert.match(P(35).unsupported, /802\.3|LLC/);
  assert.match(P(36).undecoded, /IGMP/);
});

test("other link types decode the same IP packet", async () => {
  for (const f of ["raw", "sll", "sll2", "null"]) {
    const { packets: [{ P: p }] } = await decodeAll(fixture(`linktypes/${f}.pcap`));
    assert.equal(p.proto, "DNS", f);
    assert.equal(p.src, "192.0.2.10", f);
    assert.equal(p.dns.questions[0].name, "link.example.net", f);
  }
});

test("every byte truncation of every fixture packet decodes without throwing", () => {
  return (async () => {
    const { parseCapture } = await import("../../app/js/core/reader.js");
    const frames = [];
    await parseCapture(fixture("protocols.pcap"), { onPacket: (r, d) => { frames.push(d.slice()); } });
    let truncatedSeen = 0;
    for (const f of frames) {
      for (let n = 0; n < f.length; n++) {
        const p = decodePacket(f.subarray(0, n), 1, { info: true, detail: true });
        assert.ok(!String(p.malformed || "").startsWith("decoder error"), `${p.malformed} at ${n}/${f.length}`);
        if (p.truncated) truncatedSeen++;
      }
    }
    assert.ok(truncatedSeen > 100, "truncation is reported");
  })();
});

test("DNS name-compression loops and absurd counts are contained", () => {
  // Header says 65535 questions; the name points at itself.
  const dns = [0, 1, 1, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1];
  const p = decodePacket(udpFrame({ dport: 53, payload: dns }), 1, { info: true, detail: true });
  assert.ok(p.malformed, "loop is reported as malformed");
  assert.equal(p.proto, "DNS");
});

test("TLS record longer than the segment is marked as continuing (records span TCP segments)", () => {
  const frame = udpFrame({ dport: 9, payload: [] });
  const tcp = Uint8Array.from([
    ...frame.subarray(0, 14),
    0x45, 0, 0, 40 + 9, 0, 1, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 10, 203, 0, 113, 80,
    0xc3, 0x50, 1, 0xbb, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0x20, 0, 0, 0, 0, 0,
    22, 3, 1, 0xff, 0xff, 1, 0, 0xff, 0xff]);
  const p = decodePacket(tcp, 1, { info: true, detail: true });
  assert.equal(p.proto, "TLS");
  assert.ok(p.tls.partial);
  assert.equal(p.tls.sni, null, "nothing is read beyond the captured bytes");
});

test("a hostile string can't become markup: decoders keep text as text", () => {
  const payload = new TextEncoder().encode("GET /<script>alert(1)</script> HTTP/1.1\r\nHost: <img src=x onerror=alert(1)>\r\n\r\n");
  const frame = udpFrame({});
  const tcp = Uint8Array.from([
    ...frame.subarray(0, 14),
    0x45, 0, 0, 40 + payload.length, 0, 1, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 10, 203, 0, 113, 80,
    0xc3, 0x51, 0, 80, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0x20, 0, 0, 0, 0, 0, ...payload]);
  const p = decodePacket(tcp, 1, { info: true });
  assert.equal(p.proto, "HTTP");
  assert.equal(typeof p.info, "string"); // rendered with textContent by the UI; never innerHTML
});
