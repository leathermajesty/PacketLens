// Compare PacketLens against tcpdump on capture files: packet count, per-packet timestamps
// and (for IP packets) the addresses and ports. Used as an independent reference.
//
//   node tools/crosscheck_tcpdump.mjs file.pcap [more files...]
//
// Exit code 0 = everything matched, 1 = a difference was found, 2 = tcpdump isn't available.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { parseCapture } from "../app/js/core/reader.js";
import { decodePacket, LAYER } from "../app/js/core/decode.js";

function tcpdump(file) {
  try {
    return execFileSync("tcpdump", ["-tt", "-nn", "-r", file], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], maxBuffer: 1 << 30 })
      .split("\n").filter((l) => /^\d+\.\d+ /.test(l));
  } catch (e) {
    if (e.code === "ENOENT") { console.error("tcpdump not found"); process.exit(2); }
    return (e.stdout || "").split("\n").filter((l) => /^\d+\.\d+ /.test(l));   // tcpdump exits 1 on a damaged tail
  }
}

let failures = 0;
for (const file of process.argv.slice(2)) {
  const ref = tcpdump(file);
  const ours = [];
  const meta = await parseCapture(new Blob([readFileSync(file)]), {
    onPacket(rec, data) {
      const P = decodePacket(data, rec.linktype);
      ours.push({ ts: `${rec.tsSec}.${String(Math.floor(rec.tsNs / 1000)).padStart(6, "0")}`, P });
    },
  });
  const diffs = [];
  if (ref.length !== ours.length) diffs.push(`packet count: tcpdump ${ref.length}, PacketLens ${ours.length}`);
  const n = Math.min(ref.length, ours.length);
  let addrChecked = 0;
  for (let i = 0; i < n && diffs.length < 10; i++) {
    const line = ref[i], { ts, P } = ours[i];
    if (!line.startsWith(`${ts} `)) diffs.push(`#${i + 1} timestamp: tcpdump "${line.slice(0, 17)}", PacketLens ${ts}`);
    // "IP 192.0.2.10.50000 > 203.0.113.80.443:"  or  "IP6 fe80::1 > fe80::10:" (anywhere in the line)
    const m = / (IP6?) (\S+) > (\S+?):? /.exec(line);
    if (m && P.src && !P.fragment?.nonFirst && !line.includes("ICMP") && !/ip-proto/.test(line)) {
      const ports = (P.layers & (LAYER.tcp | LAYER.udp)) !== 0;
      const s = ports ? `${P.src}.${P.sport}` : P.src;
      const d = ports ? `${P.dst}.${P.dport}` : P.dst;
      if (m[2] !== s || m[3] !== d) diffs.push(`#${i + 1} addresses: tcpdump "${m[2]} > ${m[3]}", PacketLens "${s} > ${d}"`);
      addrChecked++;
    }
  }
  failures += diffs.length ? 1 : 0;
  console.log(`${diffs.length ? "DIFF" : "OK  "} ${file}: ${ours.length} packets, ${addrChecked} address pairs compared${meta.error ? ` (file error: ${meta.error.message})` : ""}`);
  for (const d of diffs) console.log(`     ${d}`);
}
process.exit(failures ? 1 : 0);
