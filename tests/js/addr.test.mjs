import { test } from "node:test";
import assert from "node:assert/strict";
import { ipv6At, parseIPv6, parseIPv4, cidrMatcher, addressClass, isGroupMac, isLocalMac } from "../../app/js/core/addr.js";

const v6 = (s) => ipv6At(Uint8Array.from(parseIPv6(s).flatMap((g) => [g >> 8, g & 255])), 0);

test("IPv6 text form follows RFC 5952", () => {
  assert.equal(v6("2001:0db8:0000:0000:0000:0000:0000:0001"), "2001:db8::1");
  assert.equal(v6("2001:db8:0:0:1:0:0:1"), "2001:db8::1:0:0:1");          // first of equal runs
  assert.equal(v6("2001:db8:0:1:1:1:1:1"), "2001:db8:0:1:1:1:1:1");        // a single zero is not shortened
  assert.equal(v6("::"), "::");
  assert.equal(v6("::1"), "::1");
  assert.equal(v6("fe80::"), "fe80::");
  assert.equal(v6("2001:DB8::ABCD"), "2001:db8::abcd");
});

test("parsers reject bad input", () => {
  for (const s of ["1.2.3", "1.2.3.256", "a.b.c.d", "1.2.3.4.5", ""]) assert.equal(parseIPv4(s), null, s);
  for (const s of ["1::2::3", "12345::", "g::1", ":"]) assert.equal(parseIPv6(s), null, s);
});

test("CIDR matching", () => {
  const m = cidrMatcher("192.0.2.0/25");
  assert.ok(m("192.0.2.1")); assert.ok(m("192.0.2.127")); assert.ok(!m("192.0.2.128"));
  const m6 = cidrMatcher("2001:db8::/32");
  assert.ok(m6("2001:db8:ffff::1")); assert.ok(!m6("2001:db9::1"));
  assert.ok(cidrMatcher("0.0.0.0/0")("203.0.113.9"));
  assert.equal(cidrMatcher("192.0.2.0/33"), null);
  assert.equal(cidrMatcher("not-an-ip/8"), null);
});

test("address classes", () => {
  const cases = { "10.1.2.3": "private", "172.31.0.1": "private", "192.168.0.1": "private", "8.8.8.8": "public", "100.64.0.1": "cgnat",
    "127.0.0.1": "loopback", "169.254.1.1": "link-local", "224.0.0.251": "multicast", "255.255.255.255": "broadcast", "0.0.0.0": "unspecified",
    "192.0.2.5": "documentation", "203.0.113.1": "documentation", "fe80::1": "link-local", "ff02::1": "multicast", "fd00::1": "private",
    "2001:db8::1": "documentation", "::1": "loopback", "2606:4700::1": "public" };
  for (const [ip, cls] of Object.entries(cases)) assert.equal(addressClass(ip), cls, ip);
});

test("MAC address bits", () => {
  assert.ok(isGroupMac("01:00:5e:00:00:fb")); assert.ok(isGroupMac("ff:ff:ff:ff:ff:ff")); assert.ok(!isGroupMac("00:00:5e:00:53:01"));
  assert.ok(isLocalMac("02:00:5e:00:53:20")); assert.ok(!isLocalMac("00:00:5e:00:53:01"));
});
