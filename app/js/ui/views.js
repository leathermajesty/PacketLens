// Overview, Conversations and Devices views. Every number shown is computed from the capture;
// every inference is labelled as such and links to the packet it came from.

import { fill, el, svg, fmtBytes, fmtNum, fmtDuration, fmtUtc, plural, protoColor, packetLink, kindTag, dataTable, tip } from "./dom.js";

// --------------------------------------------------------------------------- overview

export function renderOverview(root, S, { onFilter, onPacket, fileName, isSample }) {
  const c = S.capture;
  const dur = S.time.duration;
  const parts = [el("h2", null, "Overview")];
  if (isSample) parts.push(el("div", { class: "notice" }, el("strong", null, "Synthetic sample capture. "), "Every packet in it was generated for PacketLens with documentation addresses (RFC 5737 / RFC 7042); it isn't real traffic."));
  if (c.error) parts.push(el("div", { class: "notice" }, el("strong", null, "The file is damaged. "), `Parsing stopped at byte ${fmtNum(c.error.offset)}: ${c.error.message} Everything before that point was analysed.`));
  if (S.stoppedAtLimit) parts.push(el("div", { class: "notice" }, el("strong", null, "Partial analysis. "), `Indexing stopped at the configured limit of ${fmtNum(S.settings.maxPackets)} packets; later packets are not included. Raise the limit in Settings if your browser has the memory.`));
  if (S.context.assumption) parts.push(el("div", { class: "notice info" }, el("strong", null, "Network context assumed. "), S.context.assumption, " You can set the local subnets in Settings."));

  parts.push(el("div", { class: "tiles" },
    tile(fmtNum(S.packets), "packets"), tile(fmtBytes(S.counts.bytes), "on the wire"), tile(fmtDuration(dur), "time span"),
    tile(fmtNum(S.counts.devices), "devices (MACs)", "Unicast MAC addresses seen in Ethernet / Linux cooked headers"),
    tile(fmtNum(S.counts.hosts), "IP addresses"), tile(fmtNum(S.counts.conversations), "IP conversations"),
    tile(fmtNum(S.counts.flows), "flows", "Bidirectional transport sessions (protocol + both endpoints + ports)")));

  const grid = el("div", { class: "grid" });
  grid.append(
    card("Traffic over time", timelineChart(S), el("div", { class: "footnote" }, `Packets per ${S.timeline.bucketSec === 1 ? "second" : `${S.timeline.bucketSec} seconds`}, from the first packet. Hover a bar for details.`)),
    card("Protocols", protocolBars(S, onFilter)),
    card("Top talkers", topTalkers(S, onFilter)),
    card("Internal and external traffic", scopes(S, onPacket)),
    card("Capture file", captureFacts(S, fileName)),
    card("Capture quality", quality(S, onPacket, onFilter)),
    card("Protocol hierarchy", hierarchy(S)),
  );
  parts.push(grid);
  fill(root, ...parts);
}

function tile(value, label, title) {
  return el("div", { class: "tile", title }, el("b", null, value), el("span", null, label));
}
function card(title, ...body) {
  return el("section", { class: "card" }, el("h3", null, title), ...body);
}

function timelineChart(S) {
  const series = S.timeline.series;
  if (!series.length) return el("p", { class: "empty" }, "No packets.");
  const W = 600, H = 150, L = 34, B = 18;
  const maxP = Math.max(...series.map((s) => s[1]));
  const first = series[0][0], last = series[series.length - 1][0] + S.timeline.bucketSec;
  const span = Math.max(1, last - first);
  const bw = Math.max(1, ((W - L) * S.timeline.bucketSec) / span - 2);
  const x = (t) => L + ((t - first) / span) * (W - L);
  const y = (p) => H - B - (p / maxP) * (H - B - 8);
  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img", "aria-label": "Packets over time" });
  for (const f of [0.5, 1]) root.append(svg("line", { class: "gridline", x1: L, x2: W, y1: y(maxP * f), y2: y(maxP * f), "vector-effect": "non-scaling-stroke" }));
  root.append(svg("line", { class: "gridline", x1: L, x2: W, y1: H - B, y2: H - B, "vector-effect": "non-scaling-stroke" }));
  // Axis labels are HTML so the stretched SVG doesn't distort the text.
  const pct = (v, total) => `${(v / total) * 100}%`;
  const labels = [
    el("span", { class: "ax", style: { left: "0", top: pct(y(maxP) - 6, H) } }, fmtNum(maxP)),
    el("span", { class: "ax", style: { left: "0", top: pct(y(maxP / 2) - 6, H) } }, fmtNum(Math.round(maxP / 2))),
    el("span", { class: "ax", style: { left: pct(L, W), bottom: "0" } }, "0 s"),
    el("span", { class: "ax", style: { right: "0", bottom: "0" } }, fmtDuration(span)),
  ];
  for (const [t, p, b] of series) {
    const bx = x(t), by = y(p);
    const bar = svg("rect", { class: "b", x: bx + 1, y: by, width: bw, height: Math.max(1, H - B - by), rx: 1.5 });
    const hit = svg("rect", { class: "hit", x: bx, y: 0, width: bw + 2, height: H - B, fill: "transparent" });
    const text = `${fmtDuration(t)}–${fmtDuration(t + S.timeline.bucketSec)}: ${plural(p, "packet")}, ${fmtBytes(b)}`;
    hit.addEventListener("mousemove", (e) => tip(e, text));
    hit.addEventListener("mouseleave", (e) => tip(e, null));
    root.append(hit, bar);
  }
  return el("div", { class: "chart" }, root, ...labels);
}

function protocolBars(S, onFilter) {
  const total = S.packets || 1;
  const top = S.protocols.slice(0, 12);
  const rest = S.protocols.slice(12);
  const rows = rest.length ? [...top, { name: `Other (${rest.length})`, pkts: rest.reduce((a, p) => a + p.pkts, 0), bytes: rest.reduce((a, p) => a + p.bytes, 0), byPort: 0, other: true }] : top;
  const max = Math.max(...rows.map((r) => r.pkts));
  const g = el("div", { class: "hbars" });
  for (const p of rows) {
    const portOnly = p.byPort === p.pkts && p.pkts > 0;
    const label = el("span", { class: "lbl" }, el("span", { class: "sw", style: { background: p.other ? "var(--p-other)" : protoColor(p.name) } }),
      p.other ? p.name : el("button", { class: "btn link", title: `Show ${p.name} packets`, onclick: () => onFilter(/^[\w.-]+$/.test(p.name) ? `proto==${p.name}` : `proto=="${p.name}"`) }, `${p.name}${portOnly ? "*" : ""}`));
    const track = el("div", { class: "track" }, el("div", { class: "fill", style: { width: `${(p.pkts / max) * 100}%`, background: p.other ? "var(--p-other)" : protoColor(p.name) } }));
    g.append(label, track, el("span", { class: "num" }, `${((p.pkts / total) * 100).toFixed(1)}%`), el("span", { class: "num muted" }, fmtBytes(p.bytes)));
  }
  const notes = [el("div", { class: "footnote" }, "Share of packets, by the highest protocol decoded in each packet. Bytes on the right.")];
  if (rows.some((p) => p.byPort === p.pkts && p.pkts)) notes.push(el("div", { class: "footnote" }, "* Named from the port number only; the payload wasn't verified to be that protocol."));
  return el("div", null, g, ...notes);
}

function topTalkers(S, onFilter) {
  const hosts = S.hosts.filter((h) => h.scope !== "group").slice(0, 10);
  if (!hosts.length) return el("p", { class: "empty" }, "No IP traffic.");
  const max = Math.max(...hosts.map((h) => h.bytesOut + h.bytesIn));
  const g = el("div", { class: "hbars" });
  for (const h of hosts) {
    const total = h.bytesOut + h.bytesIn;
    const name = h.names[0]?.value;
    g.append(
      el("span", { class: "lbl" }, el("button", { class: "btn link mono", title: `Show packets of ${h.ip}`, onclick: () => onFilter(`ip==${h.ip}`) }, h.ip),
        name ? el("span", { class: "faint", title: `${name} (${h.names[0].source})` }, short(name, 22)) : null),
      el("div", { class: "track" }, el("div", { class: "fill", style: { width: `${(total / max) * 100}%`, background: h.scope === "external" ? "var(--p-udp)" : "var(--p-tcp)" } })),
      el("span", { class: "num" }, fmtBytes(total)), el("span", { class: "muted" }, h.scope));
  }
  return el("div", null, g, el("div", { class: "footnote" }, "Bytes sent + received per IP address. Blue = internal, violet = external."));
}

function scopes(S, onPacket) {
  const order = ["internal", "internal ↔ external", "external ↔ external", "multicast/broadcast", "local"];
  const total = Object.values(S.scopes).reduce((a, s) => a + s.bytes, 0) || 1;
  const rows = order.filter((k) => S.scopes[k]).map((k) => [k, S.scopes[k]]);
  const ctx = S.context;
  return el("div", null,
    rows.length ? el("table", { class: "data" }, el("thead", null, el("tr", null, el("th", null, "Traffic"), el("th", { class: "num" }, "Conversations"), el("th", { class: "num" }, "Bytes"), el("th", { class: "num" }, "Share"))),
      el("tbody", null, rows.map(([k, s]) => el("tr", null, el("td", null, k), el("td", { class: "num" }, fmtNum(s.conversations)), el("td", { class: "num" }, fmtBytes(s.bytes)), el("td", { class: "num" }, `${((s.bytes / total) * 100).toFixed(1)}%`)))))
      : el("p", { class: "empty" }, "No IP conversations."),
    el("h3", { style: { marginTop: "14px" } }, "How \"internal\" was decided"),
    ctx.subnets.length
      ? el("div", null, ctx.subnets.map((s) => el("div", null, el("span", { class: "mono" }, s.cidr), kindTag(s.kind === "configured" ? "observed" : s.kind),
          el("span", { class: "prov" }, ` ${s.source}`, s.packet ? [" · ", packetLink(s.packet, onPacket)] : ""))))
      : el("p", { class: "muted" }, ctx.assumption),
    ctx.dhcpServers.length ? el("div", { class: "footnote" }, `DHCP server${ctx.dhcpServers.length > 1 ? "s" : ""} seen: `, ctx.dhcpServers.map((d) => el("span", { class: "pill mono" }, `${d.ip} (${d.mac || "?"})`))) : null);
}

function captureFacts(S, fileName) {
  const c = S.capture;
  const sec = c.sections?.[0];
  const ifaces = c.interfaces.map((i) => `${i.linkName}${i.name ? ` (${i.name})` : ""}${i.snaplen ? `, snaplen ${fmtNum(i.snaplen)}` : ""}`);
  const copy = el("button", { class: "btn small", onclick: () => navigator.clipboard?.writeText(c.sha256) }, "Copy");
  return el("dl", { class: "kv" },
    el("dt", null, "File"), el("dd", null, fileName, el("span", { class: "faint" }, ` · ${fmtBytes(c.fileSize)}`)),
    el("dt", null, "SHA-256"), el("dd", { class: "mono" }, c.sha256, " ", copy),
    el("dt", null, "Format"), el("dd", null, `${c.format === "pcapng" ? "PCAPNG" : "PCAP"} ${c.version || ""}, ${c.byteOrder || "?"}`),
    el("dt", null, "Timestamps"), el("dd", null, c.timestampPrecision || "?"),
    el("dt", null, c.interfaces.length > 1 ? "Interfaces" : "Link type"), el("dd", null, ifaces.map((x) => el("div", null, x))),
    el("dt", null, "First packet"), el("dd", null, fmtUtc(S.time.min)),
    el("dt", null, "Last packet"), el("dd", null, fmtUtc(S.time.max)),
    sec?.application ? [el("dt", null, "Captured with"), el("dd", null, sec.application)] : null,
    sec?.os ? [el("dt", null, "Capture OS"), el("dd", null, sec.os)] : null,
    sec?.hardware ? [el("dt", null, "Hardware"), el("dd", null, sec.hardware)] : null,
    sec?.comment ? [el("dt", null, "Comment"), el("dd", null, sec.comment)] : null,
    el("dt", null, "Analysed by"), el("dd", null, `PacketLens engine ${S.engineVersion}, in ${fmtNum(S.timing.parseMs + S.timing.finishMs)} ms`));
}

function quality(S, onPacket, onFilter) {
  const items = [];
  const add = (level, text, ...extra) => items.push(el("li", null, el("span", { class: `pill ${level}` }, level === "ok" ? "OK" : level === "warn" ? "Note" : "Issue"), " ", text, ...extra));
  const c = S.capture, p = S.problems;
  if (S.counts.snapped) add("warn", `${plural(S.counts.snapped, "packet")} cut short by the snap length: payloads are incomplete. `, el("button", { class: "btn link", onclick: () => onFilter("truncated") }, "show"));
  else add("ok", "Every packet was captured in full (no snap-length truncation).");
  for (const m of p.malformed.slice(0, 5)) add("bad", `Malformed ${m.key}: ${plural(m.count, "packet")}, e.g. "${m.example}". First: `, packetLink(m.firstPacket, onPacket));
  for (const m of p.truncated.slice(0, 5)) add("warn", `Packets ending inside the ${m.key}: ${fmtNum(m.count)}. First: `, packetLink(m.firstPacket, onPacket));
  for (const m of p.unsupported.slice(0, 6)) add("warn", `Not supported: ${m.key} (${plural(m.count, "packet")}). Shown as raw bytes. First: `, packetLink(m.firstPacket, onPacket));
  for (const m of p.undecoded.slice(0, 6)) add("warn", `Recognised but not decoded: ${m.key} (${plural(m.count, "packet")}). First: `, packetLink(m.firstPacket, onPacket));
  const mid = S.tcpStates["started before capture"];
  if (mid) add("warn", `${plural(mid, "TCP flow")} began before the capture started: their opening handshake isn't in this file.`);
  if (S.time.outOfOrder) add("warn", `${plural(S.time.outOfOrder, "packet")} have an earlier timestamp than the packet before them (capture from several interfaces or clock adjustments).`);
  const gap = S.time.gaps[0];
  if (gap && gap.seconds >= 10) add("warn", `Longest silence: ${fmtDuration(gap.seconds)} after packet `, packetLink(gap.afterPacket, onPacket), ". Possibly a quiet period, possibly a capture gap; the file can't tell which.");
  const drops = c.interfaces.filter((i) => i.drops);
  for (const i of drops) add("bad", `The capture tool reported ${plural(i.drops, "dropped packet")} on interface ${i.index}: they're missing from this file.`);
  if (c.decryptionSecrets) add("warn", "The file contains embedded TLS decryption secrets. PacketLens doesn't use them.");
  if (c.warnings.length) for (const w of c.warnings.slice(0, 5)) add("warn", w.message);
  if (S.decoderErrors) add("bad", `${plural(S.decoderErrors, "packet")} hit a decoder error (a PacketLens bug). Please report it.`);
  return el("ul", { style: { margin: 0, paddingLeft: "18px", display: "grid", gap: "4px" } }, items);
}

function hierarchy(S) {
  const rows = S.hierarchy.slice(0, 14);
  return el("table", { class: "data" },
    el("thead", null, el("tr", null, el("th", null, "Layers"), el("th", { class: "num" }, "Packets"), el("th", { class: "num" }, "%"))),
    el("tbody", null, rows.map((r) => el("tr", null, el("td", { class: "mono" }, r.stack), el("td", { class: "num" }, fmtNum(r.pkts)), el("td", { class: "num" }, `${((r.pkts / (S.packets || 1)) * 100).toFixed(1)}`)))));
}

// ---------------------------------------------------------------------- conversations

export function renderConversations(root, S, { onFilter }) {
  let tab = "conversations";
  const body = el("div");
  const tabs = el("div", { class: "tabs", role: "tablist" });
  function draw() {
    fill(tabs, ...[["conversations", `IP conversations (${fmtNum(S.counts.conversations)})`], ["flows", `Flows (${fmtNum(S.counts.flows)})`]].map(([k, label]) =>
      el("button", { role: "tab", "aria-selected": String(tab === k), onclick: () => { tab = k; draw(); } }, label)));
    if (tab === "conversations") {
      fill(body, 
        el("p", { class: "lede" }, "Every pair of IP addresses that exchanged packets. Click a row to see its packets."),
        dataTable([
          { key: "id", label: "#", num: true },
          { key: "aIp", label: "Address A", render: (c) => el("span", { class: "mono" }, c.aIp) },
          { key: "bIp", label: "Address B", render: (c) => el("span", { class: "mono" }, c.bIp) },
          { key: "scope", label: "Scope" },
          { key: "protos", label: "Protocols", sort: (c) => c.protos[0]?.[0] || "", render: (c) => c.protos.map((p) => el("span", { class: "pill" }, p[0])) },
          { key: "pkts", label: "Packets", num: true, sort: (c) => c.pktsAB + c.pktsBA, render: (c) => fmtNum(c.pktsAB + c.pktsBA) },
          { key: "bytes", label: "Bytes A→B / B→A", num: true, sort: (c) => c.bytesAB + c.bytesBA, render: (c) => `${fmtBytes(c.bytesAB)} / ${fmtBytes(c.bytesBA)}` },
          { key: "flows", label: "Flows", num: true },
          { key: "first", label: "Start (s)", num: true, render: (c) => c.first.toFixed(3) },
          { key: "dur", label: "Duration", num: true, sort: (c) => c.last - c.first, render: (c) => fmtDuration(c.last - c.first) },
        ], S.conversations, { onRow: (c) => onFilter(`conv==${c.id}`), initialSort: { key: "bytes", dir: -1 } }),
        S.counts.conversations > S.conversations.length ? el("p", { class: "muted" }, `The ${fmtNum(S.conversations.length)} largest of ${fmtNum(S.counts.conversations)} are listed.`) : null);
    } else {
      fill(body, 
        el("p", { class: "lede" }, "Transport sessions: protocol + both endpoints + ports. \"Client\" is the side that sent the TCP SYN, or for other protocols the side whose packet came first (an inference: the capture may have started mid-conversation)."),
        dataTable([
          { key: "id", label: "#", num: true },
          { key: "l4", label: "Proto" },
          { key: "client", label: "Client → server", sort: (f) => (f.client === "b" ? f.b : f.a), render: (f) => {
            const [c, cp, s, sp] = f.client === "b" ? [f.b, f.pb, f.a, f.pa] : [f.a, f.pa, f.b, f.pb];
            return el("span", { class: "mono", title: `Client decided by: ${f.clientBy}` }, `${c}${cp ? `:${cp}` : ""} → ${s}${sp ? `:${sp}` : ""}`);
          } },
          { key: "app", label: "Application", render: (f) => [f.app, ...f.notes.slice(0, 2).map((n) => el("div", { class: "prov", title: n }, short(n, 50)))] },
          { key: "state", label: "TCP state", sort: (f) => f.tcp?.handshake || "", render: (f) => (f.tcp ? el("span", { class: `pill ${f.tcp.handshake === "complete" ? "ok" : f.tcp.handshake.includes("before") ? "" : "warn"}` }, f.tcp.handshake) : "") },
          { key: "pkts", label: "Packets", num: true, sort: (f) => f.pktsAB + f.pktsBA, render: (f) => fmtNum(f.pktsAB + f.pktsBA) },
          { key: "bytes", label: "Bytes", num: true, sort: (f) => f.bytesAB + f.bytesBA, render: (f) => fmtBytes(f.bytesAB + f.bytesBA) },
          { key: "first", label: "Start (s)", num: true, render: (f) => f.first.toFixed(3) },
          { key: "dur", label: "Duration", num: true, sort: (f) => f.last - f.first, render: (f) => fmtDuration(f.last - f.first) },
        ], S.flows, { onRow: (f) => onFilter(`flow==${f.id}`), initialSort: { key: "bytes", dir: -1 } }),
        S.counts.flows > S.flows.length ? el("p", { class: "muted" }, `The ${fmtNum(S.flows.length)} largest of ${fmtNum(S.counts.flows)} are listed.`) : null);
    }
  }
  fill(root, el("h2", null, "Conversations"), tabs, body);
  draw();
}

// ---------------------------------------------------------------------------- devices

export function renderDevices(root, S, { onFilter, onPacket, onTopology, focus }) {
  const list = el("div");
  const detail = el("div");
  function show(d) {
    fill(detail, el("section", { class: "card", style: { marginTop: "12px" } },
      el("h3", null, "Device profile (basic)"),
      el("div", { class: "title", style: { fontWeight: 700, fontSize: "15px" } }, d.names[0]?.value || d.ips[0]?.ip || d.mac),
      el("dl", { class: "kv", style: { marginTop: "8px" } },
        el("dt", null, "MAC address"), el("dd", { class: "mono" }, d.mac, el("div", { class: "prov" }, d.randomized ? "Locally administered bit set: often a randomised / private address (phones, laptops), or a virtual interface." : "Globally unique (manufacturer-assigned) format.")),
        el("dt", null, "IP addresses"), el("dd", null, d.ips.length ? d.ips.map((x) => el("div", null, el("span", { class: "mono" }, x.ip), kindTag("observed"), el("span", { class: "prov" }, ` ${x.how} · first in `, packetLink(x.packet, onPacket), ` · ${plural(x.count, "time")}`))) : "None observed"),
        el("dt", null, "Names"), el("dd", null, d.names.length ? d.names.map((x) => el("div", null, x.value, kindTag(x.kind), el("span", { class: "prov" }, ` ${x.source} · `, packetLink(x.packet, onPacket)))) : "None observed"),
        el("dt", null, "Looks like"), el("dd", null, d.kindHint ? [d.kindHint.value, kindTag("inferred"), el("span", { class: "prov" }, ` from ${d.kindHint.source}`)] : el("span", { class: "muted" }, "No hint")),
        el("dt", null, "Roles"), el("dd", null, d.roles.length ? d.roles.map((r) => el("div", null, r.value, kindTag(r.kind), el("div", { class: "prov" }, r.source, " · ", packetLink(r.packet, onPacket)))) : el("span", { class: "muted" }, "None identified")),
        el("dt", null, "First observed"), el("dd", null, `${d.first.toFixed(3)} s `, packetLink(d.firstNo, onPacket), el("div", { class: "prov" }, "First appearance in this capture, not necessarily when it joined the network.")),
        el("dt", null, "Last observed"), el("dd", null, `${d.last.toFixed(3)} s `, packetLink(d.lastNo, onPacket)),
        el("dt", null, "Traffic"), el("dd", null, `${fmtBytes(d.bytesOut)} sent (${plural(d.pktsOut, "packet")}) · ${fmtBytes(d.bytesIn)} received (${plural(d.pktsIn, "packet")})`),
        el("dt", null, "Protocols sent"), el("dd", null, d.protocols.map(([p, n]) => el("span", { class: "pill" }, `${p} ${fmtNum(n)}`))),
        d.externalPeers ? [el("dt", null, "External peers"), el("dd", null, `${fmtNum(d.externalPeers)} external IP addresses used this MAC as their Ethernet hop`)] : null),
      el("p", null, el("button", { class: "btn small", onclick: () => onFilter(`mac==${d.mac}`) }, "Show its packets"), " ",
        el("button", { class: "btn small", onclick: () => onTopology(d.id) }, "Show on topology")),
      el("p", { class: "footnote" }, "Full behavioural profiles (periodicity, baselines, history across captures) are planned for Phase 9.")));
    detail.scrollIntoView({ block: "nearest" });
  }
  list.append(dataTable([
    { key: "name", label: "Name", sort: (d) => d.names[0]?.value || "~", render: (d) => d.names[0]?.value || el("span", { class: "faint" }, "—") },
    { key: "mac", label: "MAC", render: (d) => el("span", { class: "mono" }, d.mac, d.randomized ? el("span", { class: "prov", title: "Locally administered (possibly randomised)" }, " ⓡ") : "") },
    { key: "ips", label: "IP addresses", sort: (d) => d.ips[0]?.ip || "~", render: (d) => el("span", { class: "mono" }, d.ips.slice(0, 3).map((x) => x.ip).join(", ") + (d.ips.length > 3 ? ` +${d.ips.length - 3}` : "")) },
    { key: "kind", label: "Looks like", sort: (d) => d.kindHint?.value || "~", render: (d) => d.kindHint?.value || "" },
    { key: "roles", label: "Roles", sort: (d) => d.roles.length, render: (d) => d.roles.map((r) => el("span", { class: "pill", title: `${r.kind}: ${r.source}` }, r.value)) },
    { key: "first", label: "First seen (s)", num: true, render: (d) => d.first.toFixed(3) },
    { key: "bytes", label: "Traffic", num: true, sort: (d) => d.bytesOut + d.bytesIn, render: (d) => fmtBytes(d.bytesOut + d.bytesIn) },
  ], S.devices, { onRow: show, initialSort: { key: "bytes", dir: -1 } }));
  fill(root, 
    el("h2", null, "Devices"),
    el("p", { class: "lede" }, "Devices are identified by the MAC addresses that sent packets. Each address, name and role shows whether it was observed in a packet or inferred, and links to the evidence. Devices behind a router appear only as its MAC; captures without Ethernet headers have no devices."),
    S.devices.length ? list : el("p", { class: "empty" }, "This capture has no MAC addresses (raw IP, loopback or Linux cooked without source addresses). See the IP addresses in Conversations."),
    detail);
  if (focus !== undefined) { const d = S.devices.find((x) => x.id === focus); if (d) show(d); }
}

function short(s, n) { s = String(s); return s.length > n ? `${s.slice(0, n - 1)}…` : s; }
