// Capture container parsing: formats, byte orders, timestamp precision, PCAPNG blocks and
// options, and hostile / damaged input.
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseCapture, detectFormat, LIMITS } from "../../app/js/core/reader.js";
import { Sha256 } from "../../app/js/core/sha256.js";
import { bytesBlob, concat, pcapHeader, pcapRecord, ngSHB, ngIDB, ngEPB, ngBlock, ngOption, udpFrame, decodeAll } from "./helpers.mjs";

async function collect(blob, opts) {
  const recs = [];
  const meta = await parseCapture(blob, { ...opts, onPacket: (r, d) => { recs.push({ ...r, data: d.slice() }); } });
  return { recs, meta };
}
const frame = udpFrame({ payload: [1, 2, 3, 4] });

for (const le of [true, false]) {
  for (const nano of [false, true]) {
    test(`PCAP ${le ? "little" : "big"}-endian, ${nano ? "nanosecond" : "microsecond"} timestamps`, async () => {
      const frac = nano ? 123456789 : 123456;
      const blob = bytesBlob(pcapHeader({ le, nano }), pcapRecord(frame, { le, frac }), pcapRecord(frame, { le, sec: 1700000001, frac: 0 }));
      const { recs, meta } = await collect(blob);
      assert.equal(meta.format, "pcap");
      assert.equal(meta.byteOrder, le ? "little-endian" : "big-endian");
      assert.equal(meta.timestampPrecision, nano ? "nanoseconds" : "microseconds");
      assert.equal(meta.packets, 2);
      assert.equal(meta.error, null);
      assert.equal(recs[0].tsSec, 1700000000);
      assert.equal(recs[0].tsNs, nano ? 123456789 : 123456000);
      assert.equal(recs[0].capLen, frame.length);
      assert.deepEqual([...recs[0].data], [...frame]);
      assert.deepEqual(recs.map((r) => r.no), [1, 2]);
      assert.equal(recs[0].offset, 24 + 16);
    });
  }
}

test("PCAP: snapped packets keep both lengths", async () => {
  const { recs } = await collect(bytesBlob(pcapHeader({ snaplen: 30 }), pcapRecord(frame.subarray(0, 30), { orig: frame.length })));
  assert.equal(recs[0].capLen, 30);
  assert.equal(recs[0].origLen, frame.length);
});

test("PCAP: a record that runs past the end of the file is reported, earlier packets kept", async () => {
  const good = pcapRecord(frame), cut = pcapRecord(frame).subarray(0, 30);
  const { recs, meta } = await collect(bytesBlob(pcapHeader(), good, cut));
  assert.equal(recs.length, 1);
  assert.ok(meta.error || meta.warnings.length, "the damage must be reported");
});

test("PCAP: an absurd record length is rejected instead of allocated", async () => {
  const bad = new Uint8Array(16);
  new DataView(bad.buffer).setUint32(8, 0x7fffffff, true);
  new DataView(bad.buffer).setUint32(12, 0x7fffffff, true);
  const { recs, meta } = await collect(bytesBlob(pcapHeader(), pcapRecord(frame), bad, new Uint8Array(64)));
  assert.equal(recs.length, 1);
  assert.ok(meta.error, "an error is reported");
  assert.equal(meta.error.offset, 24 + 16 + frame.length);
});

test("PCAP: header only (no packets) is valid", async () => {
  const { recs, meta } = await collect(bytesBlob(pcapHeader()));
  assert.equal(recs.length, 0);
  assert.equal(meta.error, null);
});

test("format detection: rejects non-captures with a useful message", () => {
  assert.equal(detectFormat(new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1])).format, "pcap");
  assert.equal(detectFormat(new Uint8Array([0x0a, 0x0d, 0x0d, 0x0a])).format, "pcapng");
  for (const [bytes, word] of [[[0x1f, 0x8b, 8, 0], /gzip|compress/i], [[0x50, 0x4b, 3, 4], /zip/i], [[0x25, 0x50, 0x44, 0x46], /./]]) {
    const r = detectFormat(new Uint8Array(bytes));
    assert.equal(r.format, "unknown");
    assert.match(r.reason, word);
  }
});

test("empty and tiny files fail cleanly", async () => {
  for (const blob of [bytesBlob(), bytesBlob([1, 2])]) {
    const { meta } = await collect(blob);
    assert.ok(meta.error);
    assert.equal(meta.packets, 0);
  }
});

test("random bytes never throw", async () => {
  let seed = 7;
  const rnd = () => (seed = (seed * 1103515245 + 12345) >>> 0) & 255;
  for (let k = 0; k < 50; k++) {
    const junk = Uint8Array.from({ length: 200 + k * 13 }, rnd);
    // Make half of them look like captures so the parsers are exercised, not just detection.
    if (k % 2) junk.set(k % 4 === 1 ? pcapHeader() : ngSHB(), 0);
    const { meta, packets } = await decodeAll(bytesBlob(junk));
    assert.ok(meta.packets === packets.length);
    for (const { P } of packets) assert.ok(!String(P.malformed || "").startsWith("decoder error"), P.malformed);
  }
});

test("PCAPNG: two interfaces with different link types and timestamp resolutions", async () => {
  for (const le of [true, false]) {
    const ip = frame.subarray(14);
    const blob = bytesBlob(
      ngSHB(le, concat(ngOption(4, "fixture-app", le), ngOption(0, new Uint8Array(0), le))),
      ngIDB(1, le, concat(ngOption(2, "eth0", le), ngOption(0, new Uint8Array(0), le))),                             // µs (default)
      ngIDB(101, le, concat(ngOption(2, "tun0", le), ngOption(9, new Uint8Array([9]), le), ngOption(0, new Uint8Array(0), le))), // ns
      ngEPB(0, 1700000000n * 1000000n + 250000n, frame, le),
      ngEPB(1, 1700000001n * 1000000000n + 5n, ip, le, concat(ngOption(1, "a comment", le), ngOption(0, new Uint8Array(0), le))),
    );
    const { recs, meta } = await collect(blob);
    assert.equal(meta.format, "pcapng");
    assert.equal(meta.byteOrder, le ? "little-endian" : "big-endian");
    assert.equal(meta.interfaces.length, 2);
    assert.equal(meta.interfaces[0].name, "eth0");
    assert.equal(meta.interfaces[1].linktype, 101);
    assert.equal(meta.sections[0].application, "fixture-app");
    assert.deepEqual(recs.map((r) => [r.ifIndex, r.linktype, r.tsSec, r.tsNs]), [[0, 1, 1700000000, 250000000], [1, 101, 1700000001, 5]]);
    assert.equal(recs[1].comment, "a comment");
    assert.equal(meta.packetComments, 1);
    assert.equal(meta.interfaces[0].packets, 1);
  }
});

test("PCAPNG: simple packet blocks, statistics (drops) and unknown blocks", async () => {
  const spb = (data) => ngBlock(3, concat(new Uint8Array(new Uint32Array([data.length]).buffer), data, new Uint8Array((4 - data.length % 4) % 4)));
  const isbDrops = concat(new Uint8Array(new Uint32Array([0, 0, 0]).buffer), ngOption(5, new Uint8Array(new BigUint64Array([42n]).buffer)), ngOption(0, new Uint8Array(0)));
  const { recs, meta } = await collect(bytesBlob(ngSHB(), ngIDB(1), spb(frame), ngBlock(0x0bad, new Uint8Array(8)), ngBlock(5, isbDrops)));
  assert.equal(recs.length, 1);
  assert.equal(recs[0].capLen, frame.length);
  assert.deepEqual(meta.unknownBlocks, { "0x00000bad": 1 });
  assert.equal(meta.interfaces[0].drops, 42);
});

test("PCAPNG: a packet for an interface that was never described is an error, not a crash", async () => {
  const { recs, meta } = await collect(bytesBlob(ngSHB(), ngIDB(1), ngEPB(3, 0n, frame)));
  assert.equal(recs.length, 0);
  assert.ok(meta.error || meta.warnings.length);
});

test("PCAPNG: a block length that disagrees with its trailer is detected", async () => {
  const b = ngEPB(0, 0n, frame);
  new DataView(b.buffer).setUint32(b.length - 4, 999, true);
  const { meta } = await collect(bytesBlob(ngSHB(), ngIDB(1), b));
  assert.ok(meta.error);
});

test("chunk boundaries don't matter", async () => {
  const records = Array.from({ length: 40 }, (_, i) => pcapRecord(udpFrame({ payload: new Array(i * 7).fill(i) })));
  const blob = bytesBlob(pcapHeader(), ...records);
  const ref = await collect(blob);
  for (const chunkSize of [64, 97, 1000]) {
    const r = await collect(blob, { chunkSize });
    assert.deepEqual(r.recs.map((x) => [x.no, x.capLen, x.offset, [...x.data].join()]), ref.recs.map((x) => [x.no, x.capLen, x.offset, [...x.data].join()]));
    assert.equal(r.meta.sha256, ref.meta.sha256);
  }
});

test("the file hash covers the whole file, also after a parse error", async () => {
  const junk = concat(pcapHeader(), pcapRecord(frame), new Uint8Array([1, 2, 3, 4, 5, 6, 7]));
  const { meta } = await collect(bytesBlob(junk));
  const h = new Sha256(); h.update(junk);
  assert.equal(meta.sha256, h.hex());
});

test("stopping early: onPacket returning false", async () => {
  const blob = bytesBlob(pcapHeader(), ...Array.from({ length: 10 }, () => pcapRecord(frame)));
  let n = 0;
  const meta = await parseCapture(blob, { onPacket: () => ++n < 3 });
  assert.equal(n, 3);
  assert.ok(meta.stoppedAtLimit !== undefined);
});

test("limits are sane", () => {
  assert.ok(LIMITS.maxRecord >= 262144);
  assert.ok(LIMITS.chunkSize >= 1 << 20);
});
