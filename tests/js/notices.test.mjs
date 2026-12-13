// Licence files: the deployed site (app/) carries the same LICENSE and third-party notices as
// the repository, and the notices describe the vendored file that is actually there.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");
const read = (p) => readFileSync(join(ROOT, p));

test("app/ ships the same LICENSE and THIRD_PARTY_NOTICES.txt as the repository", () => {
  assert.ok(read("LICENSE").equals(read("app/LICENSE.txt")));
  assert.ok(read("THIRD_PARTY_NOTICES.txt").equals(read("app/THIRD_PARTY_NOTICES.txt")));
  assert.match(read("LICENSE").toString(), /^MIT License\n\nCopyright \(c\) 2026 Atharv Swapnil Patange\n/);
});

test("the notices describe the vendored bundle byte for byte, with a licence text per package", () => {
  const notices = read("THIRD_PARTY_NOTICES.txt").toString();
  const sha = createHash("sha256").update(read("app/vendor/3d-force-graph.min.js")).digest("hex");
  assert.ok(notices.includes(`SHA-256 ${sha}.`), "bundle hash in the notices");
  const table = notices.split("Licence file\n")[1].split("\n\n")[0].trim().split("\n");
  assert.ok(table.length >= 30);
  for (const row of table) {
    const [name, version, licence] = row.trim().split(/\s+/);
    assert.ok(notices.includes(`\n${name} ${version}\nLicence: ${licence}\n`), `section for ${name}`);
  }
  // The upstream licence file stays next to the bundle.
  assert.match(read("app/vendor/3d-force-graph.LICENSE").toString(), /Copyright \(c\) 2017 Vasco Asturiano/);
});
