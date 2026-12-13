import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { Sha256 } from "../../app/js/core/sha256.js";

const hex = (s) => { const h = new Sha256(); h.update(new TextEncoder().encode(s)); return h.hex(); };

test("SHA-256 FIPS 180-2 vectors", () => {
  assert.equal(hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.equal(hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.equal(hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
});

test("SHA-256 matches node:crypto for many sizes and split points", () => {
  for (let n = 0; n < 300; n += 7) {
    const data = Uint8Array.from({ length: n * 3 }, (_, i) => (i * 31 + n) & 255);
    const h = new Sha256();
    const cut = Math.floor(data.length / 3);
    h.update(data.subarray(0, cut)); h.update(data.subarray(cut, cut * 2)); h.update(data.subarray(cut * 2));
    assert.equal(h.hex(), createHash("sha256").update(data).digest("hex"), `n=${n * 3}`);
  }
});
