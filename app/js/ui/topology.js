// Logical communication graph. Nodes are local devices (by MAC), external hosts (by IP) and
// aggregate groups; lines are observed IP conversations. It shows who talked to whom, not
// how the network is cabled: switches, access points and hidden hops never appear.

import { fill, el, svg, fmtBytes, fmtNum, plural, kindTag, packetLink } from "./dom.js";

export function createTopologyView(root, { onFilter, onDevice, onPacket }) {
  let S = null, nodes = [], edges = [], byId = new Map(), selected = null, showGroups = true;
  let view = { x: 0, y: 0, w: 1000, h: 700 };

  const svgEl = svg("svg", { role: "img", "aria-label": "Communication graph" });
  const gEdges = svg("g"), gNodes = svg("g");
  svgEl.append(gEdges, gNodes);
  const groupsToggle = el("input", { type: "checkbox", checked: true, onchange: (e) => { showGroups = e.target.checked; draw(); } });
  const tools = el("div", { class: "topo-tools" },
    el("label", { title: "Multicast and broadcast destinations (mDNS, SSDP, DHCP discover, …)" }, groupsToggle, "Multicast & broadcast"),
    el("button", { class: "btn small", onclick: () => { layout(true); draw(); } }, "Reset layout"),
    el("button", { class: "btn small", onclick: () => { fit(); applyView(); } }, "Fit"));
  const legend = el("div", { class: "topo-legend" },
    el("span", null, el("i", { style: { borderColor: "#60a5fa" } }), "Local device (MAC)"),
    el("span", null, el("i", { style: { borderColor: "#f59e0b" } }), "Gateway / router (click for evidence)"),
    el("span", null, el("i", { style: { borderColor: "#a78bfa" } }), "Host by IP"),
    el("span", null, el("i", { style: { borderColor: "var(--faint)", borderStyle: "dashed" } }), "Group"),
    el("span", null, "Line thickness = bytes exchanged"));
  const canvas = el("div", { class: "topo-canvas" }, svgEl, tools, legend);
  const side = el("aside", { class: "side" });
  fill(root, 
    el("h2", null, "Network topology"),
    el("p", { class: "lede" }, "A logical map of observed communication: each line is traffic seen between two addresses in this capture. It is not a physical diagram. Switches, access points and anything that didn't appear in the capture are invisible to it."),
    el("div", { class: "topo-wrap" }, canvas, side));

  // ------------------------------------------------------------------ layout
  function radius(n) {
    const r = 9 + 3.2 * Math.log10(1 + n.bytes / 500);
    return Math.min(n.gateway ? 30 : 24, n.gateway ? Math.max(r, 18) : r);
  }

  function layout(reset) {
    const N = nodes.length;
    if (!N) return;
    const deg = new Map(nodes.map((n) => [n.id, 0]));
    for (const e of edges) { deg.set(e.a, deg.get(e.a) + 1); deg.set(e.b, deg.get(e.b) + 1); }
    nodes.forEach((n, k) => {
      if (!reset && n.x !== undefined) return;
      const ring = n.gateway ? 0 : n.scope === "internal" ? 220 : n.kind === "group" ? 330 : 420;
      const a = (k / N) * Math.PI * 2 + (n.scope === "external" ? 0.3 : 0);
      n.x = 500 + ring * Math.cos(a) + (Math.random() - 0.5) * 20;
      n.y = 350 + ring * Math.sin(a) * 0.75 + (Math.random() - 0.5) * 20;
      n.vx = 0; n.vy = 0; n.pinned = false;
    });
    const iters = N > 150 ? 220 : 360;
    for (let it = 0; it < iters; it++) {
      const alpha = 1 - it / iters;
      for (let i = 0; i < N; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < N; j++) {
          const b = nodes[j];
          let dx = a.x - b.x, dy = a.y - b.y;
          let d2 = dx * dx + dy * dy;
          if (d2 < 1) { dx = Math.random(); dy = Math.random(); d2 = 1; }
          const minD = a.r + b.r + 26;
          const f = (2600 / d2 + (d2 < minD * minD ? 1.2 : 0)) * alpha;
          const d = Math.sqrt(d2);
          const fx = (dx / d) * f, fy = (dy / d) * f;
          a.vx += fx; a.vy += fy; b.vx -= fx; b.vy -= fy;
        }
      }
      for (const e of edges) {
        const a = byId.get(e.a), b = byId.get(e.b);
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
        const want = 70 + a.r + b.r + (a.kind === "group" || b.kind === "group" ? 40 : 0);
        const f = ((d - want) / d) * 0.06 * alpha;
        a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
      }
      for (const n of nodes) {
        n.vx += (500 - n.x) * 0.004 * alpha * (1 + (deg.get(n.id) === 0 ? 2 : 0));
        n.vy += (350 - n.y) * 0.004 * alpha;
        if (n.pinned) { n.vx = n.vy = 0; continue; }
        n.x += Math.max(-30, Math.min(30, n.vx)); n.y += Math.max(-30, Math.min(30, n.vy));
        n.vx *= 0.55; n.vy *= 0.55;
      }
    }
    fit();
  }

  function fit() {
    const vis = nodes.filter(visible);
    if (!vis.length) return;
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (const n of vis) { x0 = Math.min(x0, n.x - n.r - 60); x1 = Math.max(x1, n.x + n.r + 60); y0 = Math.min(y0, n.y - n.r - 30); y1 = Math.max(y1, n.y + n.r + 40); }
    const rect = svgEl.getBoundingClientRect();
    const aspect = rect.width && rect.height ? rect.width / rect.height : 1.4;
    let w = x1 - x0, h = y1 - y0;
    if (w / h < aspect) { const nw = h * aspect; x0 -= (nw - w) / 2; w = nw; } else { const nh = w / aspect; y0 -= (nh - h) / 2; h = nh; }
    view = { x: x0, y: y0 - 30, w, h: h + 50 };
  }
  const applyView = () => svgEl.setAttribute("viewBox", `${view.x} ${view.y} ${view.w} ${view.h}`);
  const visible = (n) => showGroups || n.id !== "group";

  // -------------------------------------------------------------------- draw
  function draw() {
    applyView();
    const maxB = Math.max(1, ...edges.map((e) => e.bytes));
    const neigh = selected ? neighbours(selected) : null;
    fill(gEdges, ...edges.filter((e) => visible(byId.get(e.a)) && visible(byId.get(e.b))).map((e) => {
      const a = byId.get(e.a), b = byId.get(e.b);
      const w = 1 + 5 * Math.sqrt(e.bytes / maxB);
      const on = selected && (selected === e || e.a === selected.id || e.b === selected.id);
      const line = svg("line", { class: `edge${on ? " on" : ""}${neigh && !on ? " dim" : ""}`, x1: a.x, y1: a.y, x2: b.x, y2: b.y, "stroke-width": w.toFixed(1) });
      const hit = svg("line", { class: "edge-hit", x1: a.x, y1: a.y, x2: b.x, y2: b.y },
        svg("title", null, `${a.label} ↔ ${b.label}\n${fmtBytes(e.bytes)} · ${plural(e.pkts, "packet")} · ${e.protos.join(", ")}`));
      hit.addEventListener("click", (ev) => { ev.stopPropagation(); select(e); });
      return svg("g", null, line, hit);
    }));
    const ranked = [...nodes].sort((x, y) => y.bytes - x.bytes);
    const labelled = new Set(ranked.slice(0, 30).map((n) => n.id));
    fill(gNodes, ...nodes.filter(visible).map((n) => {
      const cls = `gnode ${n.kind}${n.gateway ? " gateway" : ""}${selected === n ? " on" : ""}${neigh && !neigh.has(n.id) ? " dim" : ""}`;
      const g = svg("g", { class: cls, transform: `translate(${n.x},${n.y})`, tabindex: "0", role: "button", "aria-label": n.label });
      g.append(svg("circle", { r: n.r }), svg("title", null, `${n.label}${n.sub ? `\n${n.sub}` : ""}\n${fmtBytes(n.bytes)} · ${plural(n.pkts, "packet")}`));
      if (n.gateway) g.append(svg("text", { class: "inner", dy: "0.35em" }, "GW"));
      else if (n.kind === "group") g.append(svg("text", { class: "inner", dy: "0.35em" }, n.members > 99 ? "99+" : n.members || ""));
      if (labelled.has(n.id) || n.kind === "device" || selected === n) {
        g.append(svg("text", { y: n.r + 13 }, short(n.label, 26)));
        if (n.sub && n.kind === "device") g.append(svg("text", { class: "sub", y: n.r + 25 }, short(n.sub, 26)));
      }
      g.addEventListener("click", (ev) => { ev.stopPropagation(); if (!g.dragged) select(n); });
      g.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); select(n); } });
      drag(g, n);
      return g;
    }));
  }

  function neighbours(sel) {
    const s = new Set();
    if (sel.a) { s.add(sel.a); s.add(sel.b); return s; }
    s.add(sel.id);
    for (const e of edges) { if (e.a === sel.id) s.add(e.b); if (e.b === sel.id) s.add(e.a); }
    return s;
  }

  // ---------------------------------------------------------------- interaction
  function toSvg(ev) {
    const pt = svgEl.createSVGPoint();
    pt.x = ev.clientX; pt.y = ev.clientY;
    return pt.matrixTransform(svgEl.getScreenCTM().inverse());
  }
  function drag(g, n) {
    g.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0) return;
      ev.stopPropagation();
      const p0 = toSvg(ev), x0 = n.x, y0 = n.y;
      let moved = false;
      g.dragged = false;
      const move = (e2) => {
        const p = toSvg(e2);
        if (!moved && Math.hypot(p.x - p0.x, p.y - p0.y) < 4) return;
        moved = true; g.dragged = true;
        n.x = x0 + p.x - p0.x; n.y = y0 + p.y - p0.y; n.pinned = true;
        draw();
      };
      const up = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); setTimeout(() => { g.dragged = false; }, 0); };
      window.addEventListener("pointermove", move);
      window.addEventListener("pointerup", up);
    });
  }
  svgEl.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    const sx = ev.clientX, sy = ev.clientY, v0 = { ...view };
    const scale = view.w / svgEl.getBoundingClientRect().width;
    let moved = false;
    svgEl.classList.add("panning");
    const move = (e2) => {
      if (Math.hypot(e2.clientX - sx, e2.clientY - sy) > 3) moved = true;
      view.x = v0.x - (e2.clientX - sx) * scale; view.y = v0.y - (e2.clientY - sy) * scale; applyView();
    };
    const up = () => {
      svgEl.classList.remove("panning");
      window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up);
      if (!moved && selected) select(null);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  });
  svgEl.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    const p = toSvg(ev);
    const k = Math.exp(Math.sign(ev.deltaY) * 0.12);
    const w = Math.min(20000, Math.max(120, view.w * k)), h = view.h * (w / view.w);
    view = { x: p.x - (p.x - view.x) * (w / view.w), y: p.y - (p.y - view.y) * (h / view.h), w, h };
    applyView();
  }, { passive: false });

  // --------------------------------------------------------------- side panel
  function select(item) {
    selected = item;
    draw();
    if (!item) return renderOverviewPanel();
    if (item.a !== undefined && item.b !== undefined) return renderEdgePanel(item);
    renderNodePanel(item);
  }

  function renderOverviewPanel() {
    const agg = S.topology.aggregated;
    fill(side, 
      el("h3", null, "About this graph"),
      el("p", null, `${plural(nodes.length, "node")}, ${plural(edges.length, "connection")}.`),
      agg.externalTotal > agg.externalShown ? el("p", { class: "muted" }, `The ${agg.externalShown} busiest external hosts are drawn individually; the other ${fmtNum(agg.externalTotal - agg.externalShown)} are grouped as "Other external hosts" (change this in Settings).`) : null,
      agg.devicesTotal > agg.devicesShown ? el("p", { class: "muted" }, `${fmtNum(agg.devicesTotal - agg.devicesShown)} quieter local devices are grouped.`) : null,
      el("p", { class: "muted" }, "Click a node or a line for details. Drag nodes to rearrange, drag the background to pan, scroll to zoom."),
      el("p", { class: "muted" }, "Gateway marking is an inference: the device that carried traffic for many external addresses. Arrows aren't drawn because most conversations go both ways; see the Conversations view for who started each flow."));
  }

  function renderNodePanel(n) {
    const peers = edges.filter((e) => e.a === n.id || e.b === n.id).sort((x, y) => y.bytes - x.bytes);
    const items = [el("div", { class: "title" }, n.label), el("div", { class: "muted mono" }, n.sub || "")];
    if (n.kind === "device") {
      const d = S.devices.find((x) => x.id === n.deviceId);
      if (d) {
        items.push(el("dl", { class: "kv" },
          el("dt", null, "MAC"), el("dd", { class: "mono" }, d.mac, d.randomized ? el("span", { class: "prov" }, " (locally administered, possibly randomised)") : null),
          el("dt", null, "IP addresses"), el("dd", { class: "mono" }, d.ips.length ? d.ips.map((x) => x.ip).join(", ") : "none observed"),
          ...d.roles.flatMap((r) => [el("dt", null, "Role"), el("dd", null, r.value, kindTag(r.kind), el("div", { class: "prov" }, r.source, " · ", packetLink(r.packet, onPacket)))]),
          el("dt", null, "Traffic"), el("dd", null, `${fmtBytes(d.bytesOut)} sent · ${fmtBytes(d.bytesIn)} received`)));
        items.push(el("p", null,
          el("button", { class: "btn small", onclick: () => onFilter(`mac==${d.mac}`) }, "Show its packets"), " ",
          el("button", { class: "btn small", onclick: () => onDevice(d.id) }, "Device profile")));
      }
    } else if (n.kind === "host") {
      const h = S.hosts.find((x) => x.id === n.hostId);
      if (h) {
        items.push(el("dl", { class: "kv" },
          el("dt", null, "Address class"), el("dd", null, `${h.cls} (${h.scope})`),
          el("dt", null, "Names"), el("dd", null, h.names.length ? h.names.map((x) => el("div", null, x.value, el("div", { class: "prov" }, x.source, " · ", packetLink(x.packet, onPacket)))) : "none observed"),
          el("dt", null, "Traffic"), el("dd", null, `${fmtBytes(h.bytesOut)} sent · ${fmtBytes(h.bytesIn)} received`)));
        items.push(el("p", null, el("button", { class: "btn small", onclick: () => onFilter(`ip==${h.ip}`) }, "Show its packets")));
      }
    } else items.push(el("p", { class: "muted" }, `Aggregated node: ${plural(n.members, "address", "addresses")}.`));
    items.push(el("h3", null, `Talks with (${peers.length})`));
    items.push(el("div", null, peers.slice(0, 40).map((e) => {
      const other = byId.get(e.a === n.id ? e.b : e.a);
      return el("div", { class: "pill", style: { cursor: "pointer" }, title: `${fmtBytes(e.bytes)} · ${e.protos.join(", ")}`, onclick: () => select(e) }, `${short(other.label, 30)} · ${fmtBytes(e.bytes)}`);
    })));
    fill(side, ...items);
  }

  function renderEdgePanel(e) {
    const a = byId.get(e.a), b = byId.get(e.b);
    const convs = e.convIds.map((id) => S.conversations.find((c) => c.id === id)).filter(Boolean);
    fill(side, 
      el("div", { class: "title" }, `${a.label} ↔ ${b.label}`),
      el("p", { class: "muted" }, `${fmtBytes(e.bytes)} · ${plural(e.pkts, "packet")} · ${plural(e.conversations, "IP conversation")} · ${e.protos.join(", ")}`),
      el("h3", null, "Conversations"),
      ...convs.slice(0, 30).map((c) => el("div", { class: "card", style: { padding: "8px 10px", marginBottom: "6px" } },
        el("div", { class: "mono" }, `${c.aIp} ↔ ${c.bIp}`),
        el("div", { class: "muted" }, `${fmtBytes(c.bytesAB + c.bytesBA)} · ${c.protos.map((p) => p[0]).join(", ")} · packets #${c.firstNo}–#${c.lastNo}`),
        el("button", { class: "btn small", onclick: () => onFilter(`conv==${c.id}`) }, "Show packets"))),
      convs.length < e.conversations ? el("p", { class: "muted" }, `Only the first ${convs.length} are listed.`) : null);
  }

  return {
    load(summary) {
      S = summary;
      const keep = new Map((nodes || []).map((n) => [n.id, n]));
      nodes = summary.topology.nodes.map((n) => ({ ...n }));
      byId = new Map(nodes.map((n) => [n.id, n]));
      for (const n of nodes) { n.r = radius(n); const old = keep.get(n.id); if (old) { /* fresh capture: start over */ } }
      edges = summary.topology.edges.filter((e) => byId.has(e.a) && byId.has(e.b));
      selected = null;
      layout(true);
    },
    show() { fit(); draw(); if (!selected) renderOverviewPanel(); },
    focusDevice(deviceId) { const n = byId.get(`d${deviceId}`); if (n) select(n); },
  };
}

function short(s, n) { s = String(s); return s.length > n ? `${s.slice(0, n - 1)}…` : s; }
