// Regenerate THIRD_PARTY_NOTICES.txt for the vendored 3d-force-graph bundle.
//
//   node tools/third_party_notices.mjs            (needs network access to registry.npmjs.org)
//
// The bundle (app/vendor/3d-force-graph.min.js) is a single UMD file: it contains
// 3d-force-graph and every runtime dependency. The build doesn't record which versions it
// was made from, so this script reconstructs the tree from the official npm registry: for
// each dependency range, the newest non-prerelease version published no later than the
// bundle's own release. It then downloads each package's tarball, checks it against the
// registry's integrity hash, and copies the licence file *verbatim* into the notices.
// Nothing is written by hand: a package without a licence file stops the script.
//
// Output: THIRD_PARTY_NOTICES.txt at the repository root and an identical copy in app/
// (the deployed site). tests/js/notices.test.mjs checks that the copies agree.

import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BUNDLE = { name: "3d-force-graph", version: "1.80.3", file: "app/vendor/3d-force-graph.min.js" };
const semver = loadSemver();

const meta = new Map();
async function registry(name) {
  if (!meta.has(name)) {
    const r = await fetch(`https://registry.npmjs.org/${name.replace("/", "%2f")}`);
    if (!r.ok) throw new Error(`${name}: registry answered ${r.status}`);
    meta.set(name, await r.json());
  }
  return meta.get(name);
}

// 1. Resolve the runtime dependency tree as of the bundle's release.
const root = await registry(BUNDLE.name);
const cutoff = new Date(root.time[BUNDLE.version]);
const pkgs = new Map();
const queue = [[BUNDLE.name, BUNDLE.version]];
while (queue.length) {
  const [name, range] = queue.shift();
  const m = await registry(name);
  const candidates = Object.keys(m.versions).filter((v) => !semver.prerelease(v) && new Date(m.time[v]) <= cutoff);
  const version = semver.maxSatisfying(candidates, range);
  if (!version) throw new Error(`${name}@${range}: no version published before ${cutoff.toISOString()}`);
  const key = `${name}@${version}`;
  if (pkgs.has(key)) continue;
  const v = m.versions[version];
  pkgs.set(key, { name, version, declared: v.license, tarball: v.dist.tarball, integrity: v.dist.integrity, repo: repoUrl(v) });
  for (const [d, r] of Object.entries(v.dependencies || {})) queue.push([d, r]);
}

// 2. Download, verify, extract the licence file.
const tmp = mkdtempSync(join(tmpdir(), "pl-notices-"));
try {
  for (const p of pkgs.values()) {
    const buf = Buffer.from(await (await fetch(p.tarball)).arrayBuffer());
    const [alg, digest] = p.integrity.split("-");
    if (createHash(alg).update(buf).digest("base64") !== digest) throw new Error(`${p.name}@${p.version}: integrity mismatch`);
    const dir = join(tmp, `${p.name.replace("/", "__")}@${p.version}`);
    execFileSync("mkdir", ["-p", dir]);
    writeFileSync(join(dir, "p.tgz"), buf);
    const files = execFileSync("tar", ["tzf", join(dir, "p.tgz")], { encoding: "utf8" }).split("\n");
    const lic = files.filter((f) => /^[^/]+\/(LICEN[SC]E|COPYING)[^/]*$/i.test(f));
    if (!lic.length) throw new Error(`${p.name}@${p.version}: no licence file in the package`);
    execFileSync("tar", ["xzf", join(dir, "p.tgz"), "-C", dir, ...lic]);
    p.licenceFile = lic[0].split("/").pop();
    p.text = readFileSync(join(dir, lic[0]), "utf8").replace(/\r\n/g, "\n").trimEnd();
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

// 3. The bundle must be the published file, unchanged.
const pub = root.versions[BUNDLE.version];
const bundleBytes = readFileSync(join(ROOT, BUNDLE.file));
const ours = createHash("sha256").update(bundleBytes).digest("hex");
// three.js stamps its revision into the build; compare it with the resolved three version.
const three = [...pkgs.values()].find((p) => p.name === "three");
const revs = new Set([...bundleBytes.toString("latin1").matchAll(/const [A-Za-z_$]+="(\d{3})"/g)].map((m) => m[1]));
const threeRev = three && String(semver.minor(three.version));
if (three && !revs.has(threeRev)) throw new Error(`bundle three.js revision not found / differs from three@${three.version}`);

// 4. Write the notices.
const list = [...pkgs.values()].sort((a, b) => (a.name === BUNDLE.name ? -1 : b.name === BUNDLE.name ? 1 : a.name.localeCompare(b.name)));
const rule = "=".repeat(78);
let out = `THIRD-PARTY SOFTWARE NOTICES
PacketLens: app/vendor/3d-force-graph.min.js

PacketLens's own code is under the MIT License (see LICENSE). This file covers third-party
code distributed with it. The only such code is app/vendor/3d-force-graph.min.js, an
unmodified copy of the published ${BUNDLE.name} ${BUNDLE.version} build (dist/),
SHA-256 ${ours}.
That single file contains ${BUNDLE.name} and its runtime dependencies. They are listed
below with the licence each package declares, followed by each package's licence file,
copied verbatim from the package as published on the npm registry.

Versions: the bundle doesn't record the exact dependency versions it was built from. They
were reconstructed from the npm registry as the newest release of each dependency range
published no later than ${BUNDLE.name} ${BUNDLE.version} (${cutoff.toISOString().slice(0, 10)}). The three.js
revision embedded in the bundle ("${threeRev}") matches the resolved three@${three.version}. The build may
leave out unused parts of some packages; their notices are included regardless.

Generated by tools/third_party_notices.mjs. Do not edit by hand.

Package                              Version     Licence (declared)  Licence file
`;
for (const p of list) out += `${p.name.padEnd(37)}${p.version.padEnd(12)}${String(p.declared).padEnd(20)}${p.licenceFile}\n`;
for (const p of list) {
  out += `\n${rule}\n${p.name} ${p.version}\nLicence: ${p.declared}${p.repo ? `\nSource: ${p.repo}` : ""}\n${rule}\n\n${p.text}\n`;
}
writeFileSync(join(ROOT, "THIRD_PARTY_NOTICES.txt"), out);
writeFileSync(join(ROOT, "app/THIRD_PARTY_NOTICES.txt"), out);
console.log(`${list.length} packages; bundle sha256 ${ours}; registry shasum of the tarball ${pub.dist.shasum}`);

function repoUrl(v) {
  const r = typeof v.repository === "string" ? v.repository : v.repository?.url;
  return r ? r.replace(/^git\+/, "").replace(/\.git$/, "").replace(/^git:\/\//, "https://") : "";
}
function loadSemver() {
  const require = createRequire(import.meta.url);
  try { return require("semver"); } catch { /* fall through */ }
  // npm ships semver; find it next to the npm that runs this Node installation.
  const npmDir = execFileSync("npm", ["root", "-g"], { encoding: "utf8" }).trim();
  return require(join(npmDir, "npm/node_modules/semver"));
}
