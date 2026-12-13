// DOM and formatting helpers. Untrusted text is only ever set with textContent / attributes;
// nothing in the app assigns innerHTML from data.

export const $ = (id) => document.getElementById(id);

/** el("div", {class: "x", title: "y", onclick: fn}, child, "text", ...) */
export function el(tag, attrs, ...children) {
  const e = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k.startsWith("on") && typeof v === "function") e.addEventListener(k.slice(2), v);
      else if (k === "class") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k === "style" && typeof v === "object") Object.assign(e.style, v);
      else e.setAttribute(k, v === true ? "" : String(v));
    }
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}

/** replaceChildren that skips null/false and flattens arrays. */
export function fill(node, ...children) {
  node.replaceChildren(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

const SVGNS = "http://www.w3.org/2000/svg";
export function svg(tag, attrs = {}, ...children) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) e.setAttribute(k, String(v));
  for (const c of children.flat()) if (c !== null && c !== undefined) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}

export function fmtBytes(n) {
  if (!Number.isFinite(n)) return "–";
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024, u = 0;
  while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[u]}`;
}

export const fmtNum = (n) => (Number.isFinite(n) ? n.toLocaleString("en-US") : "–");

export function fmtDuration(s) {
  if (!Number.isFinite(s)) return "–";
  if (s < 1) return `${(s * 1000).toFixed(s < 0.01 ? 2 : 0)} ms`;
  if (s < 60) return `${s.toFixed(s < 10 ? 2 : 1)} s`;
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = Math.floor(s % 60);
  return h ? `${h} h ${m} min` : `${m} min ${sec} s`;
}

export function fmtRel(s) {
  return Number.isFinite(s) ? s.toFixed(6) : "";
}

export function fmtUtc(epochSeconds) {
  if (!Number.isFinite(epochSeconds)) return "–";
  const d = new Date(epochSeconds * 1000);
  return Number.isNaN(d.getTime()) ? `${epochSeconds}` : d.toISOString().replace("T", " ").replace(/\.(\d{3})Z$/, ".$1 UTC");
}

export const plural = (n, word, many = `${word}s`) => `${fmtNum(n)} ${n === 1 ? word : many}`;

/** Protocol -> CSS colour variable (fixed mapping, never by rank). */
const PROTO_HUE = {
  TCP: "--p-tcp", HTTP: "--p-http", SSDP: "--p-http", TLS: "--p-tls", HTTPS: "--p-tls", DoT: "--p-tls", QUIC: "--p-quic",
  DNS: "--p-dns", mDNS: "--p-disc", LLMNR: "--p-disc", NBNS: "--p-disc", DHCP: "--p-disc", BOOTP: "--p-disc", UDP: "--p-udp",
  ARP: "--p-arp",
};
export const protoColor = (p) => `var(${PROTO_HUE[p] || "--p-other"})`;
export const protoVar = (p) => PROTO_HUE[p] || "--p-other";
/** Resolved value of a CSS custom property on the root (for canvas / WebGL drawing). */
export const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

/** A link-like button that jumps to a packet number. */
export function packetLink(no, onGo, label) {
  return el("button", { class: "pk", title: `Show packet ${no}`, onclick: (e) => { e.stopPropagation(); onGo(no); } }, label || `#${no}`);
}

export function kindTag(kind) {
  return el("span", { class: `kind ${kind}`, title: kind === "observed" ? "Read directly from a packet" : "Derived by a documented rule; may be wrong" }, kind);
}

let tipEl = null;
export function tip(e, text) {
  tipEl ||= $("tip");
  if (!text) { tipEl.hidden = true; return; }
  tipEl.textContent = text;
  tipEl.hidden = false;
  const x = Math.min(e.clientX + 12, window.innerWidth - tipEl.offsetWidth - 8);
  const y = Math.min(e.clientY + 14, window.innerHeight - tipEl.offsetHeight - 8);
  tipEl.style.left = `${x}px`;
  tipEl.style.top = `${y}px`;
}

/** Sortable table: columns [{key, label, num?, render?(row)->Node|string, sort?(row)}] */
export function dataTable(columns, rows, { onRow, initialSort, limit = 2000 } = {}) {
  let sortKey = initialSort?.key ?? null, dir = initialSort?.dir ?? -1;
  const thead = el("thead");
  const tbody = el("tbody");
  const table = el("table", { class: "data" }, thead, tbody);
  const valueOf = (c, r) => (c.sort ? c.sort(r) : r[c.key]);
  function draw() {
    const sorted = sortKey === null ? rows : [...rows].sort((a, b) => {
      const c = columns.find((x) => x.key === sortKey);
      const va = valueOf(c, a), vb = valueOf(c, b);
      return (va > vb ? 1 : va < vb ? -1 : 0) * dir;
    });
    thead.replaceChildren(el("tr", null, columns.map((c) => el("th", {
      class: c.num ? "num" : null, title: c.title || null,
      "aria-sort": c.key === sortKey ? (dir > 0 ? "ascending" : "descending") : null,
      onclick: () => { if (sortKey === c.key) dir = -dir; else { sortKey = c.key; dir = c.num ? -1 : 1; } draw(); },
    }, c.label))));
    tbody.replaceChildren(...sorted.slice(0, limit).map((r) => el("tr", { onclick: onRow ? () => onRow(r) : null },
      columns.map((c) => el("td", { class: c.num ? "num" : null }, c.render ? c.render(r) : r[c.key])))));
  }
  draw();
  const wrap = el("div", { class: "table-wrap" }, table);
  if (rows.length > limit) wrap.append(el("div", { class: "empty" }, `Showing the first ${fmtNum(limit)} of ${fmtNum(rows.length)} rows (sorted).`));
  return wrap;
}
