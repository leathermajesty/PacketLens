// Packets view: filter bar, virtualised packet table, layer tree + hex dump.
//
// Only the visible rows exist in the DOM, and their text is produced by the worker from the
// original bytes on demand, so a million-packet capture scrolls as smoothly as a hundred.

import { fill, el, fmtRel, fmtNum, protoColor } from "./dom.js";

const ROW = 24;
const PAGE = 200;
const MAX_SPACER = 8_000_000;   // browsers cap element heights; past this, scrolling is scaled
const COLS = ["No.", "Time (s)", "Source", "Destination", "Protocol", "Length", "Info"];
const FLAGGED = 2 | 1 | 4;       // malformed, truncated, unsupported

export function createPacketsView(root, { request, onFilterApplied, onSelect, onChipRemoved }) {
  const state = { total: 0, gen: 0, pages: new Map(), selPos: -1, selNo: null, filter: "", applied: null, detailNo: null };
  // Context chips (graph selection, time range) are ANDed with the typed filter; the typed
  // filter itself is never rewritten by them.
  const chips = new Map();      // key -> { expr, label }
  const chipBar = el("div", { class: "chips", "aria-label": "Also filtered by" });

  const input = el("input", { type: "text", spellcheck: "false", autocomplete: "off", "aria-label": "Packet filter",
    placeholder: "Filter: dns · tcp and port 443 · ip==192.168.1.10 · name~example · syn and not ack · malformed" });
  const msg = el("span", { class: "filter-msg" });
  const help = el("div", { class: "help", hidden: true },
    el("div", null, "Protocols: ", ...["tcp", "udp", "dns", "tls", "quic", "http", "dhcp", "arp", "icmp", "ipv6"].map((x) => el("code", null, x)), "  Addresses: ",
      el("code", null, "ip==10.0.0.5"), " ", el("code", null, "ip.src==10.0.0.0/8"), " ", el("code", null, "mac==aa:bb:cc:dd:ee:ff")),
    el("div", null, "Ports & sizes: ", el("code", null, "port 443"), " ", el("code", null, "dport==53"), " ", el("code", null, "len>1000"), " ", el("code", null, "no>=100"),
      "  Names: ", el("code", null, "name~google"), " (DNS, TLS SNI, HTTP Host, DHCP)  Flags: ", el("code", null, "syn"), " ", el("code", null, "rst"), " ", el("code", null, "malformed"), " ", el("code", null, "truncated")),
    el("div", null, "Combine with ", el("code", null, "and"), " ", el("code", null, "or"), " ", el("code", null, "not"), " and parentheses. ", el("code", null, "flow==N"), " / ", el("code", null, "conv==N"), " come from Tools → Conversations, ", el("code", null, "node==ID"), " from the topology. Keys: ", el("kbd", null, "/"), " focus filter, ", el("kbd", null, "↑"), el("kbd", null, "↓"), " move, ", el("kbd", null, "Esc"), " clear."));
  const helpBtn = el("button", { class: "btn small", title: "Filter syntax", onclick: () => { help.hidden = !help.hidden; } }, "?");
  const clearBtn = el("button", { class: "btn small", onclick: () => setFilter("") }, "Clear");

  const head = el("div", { class: "vt-head", role: "row" }, COLS.map((c) => el("div", { role: "columnheader" }, c)));
  const body = el("div", { class: "vt-body", role: "rowgroup" });
  const vt = el("div", { class: "vt", tabindex: "0", role: "grid", "aria-label": "Packets" }, head, body);
  const splitter = el("div", { class: "splitter", role: "separator", "aria-orientation": "horizontal", title: "Drag to resize" });
  const tree = el("div", { class: "tree" }, el("div", { class: "empty" }, "Select a packet to see its layers."));
  const hex = el("div", { class: "hex", "aria-label": "Hex dump" });
  const detail = el("div", { class: "detail" }, tree, hex);
  fill(root,
    el("div", { class: "filterbar" }, input, helpBtn, clearBtn, msg),
    chipBar,
    help,
    el("div", { class: "split" }, vt, splitter, detail),
  );

  // ------------------------------------------------------------- filtering
  let debounce = null;
  input.addEventListener("input", () => { clearTimeout(debounce); debounce = setTimeout(() => apply(input.value), 300); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { clearTimeout(debounce); apply(input.value); }
    if (e.key === "Escape") setFilter("");
  });

  function combined(manual) {
    const parts = [manual.trim(), ...[...chips.values()].map((c) => c.expr)].filter(Boolean);
    return parts.length <= 1 ? (parts[0] || "") : parts.map((x) => `(${x})`).join(" and ");
  }
  let applySeq = 0;
  async function apply(expr) {
    const full = combined(expr);
    if (expr === state.filter && full === state.applied && state.total) return;
    const my = ++applySeq;
    const res = await request("filter", { expr: full });
    if (my !== applySeq) return;          // a newer filter was applied meanwhile
    if (res.error) {
      input.classList.add("invalid"); input.classList.remove("valid");
      msg.className = "filter-msg err";
      msg.textContent = `${res.error} (at character ${res.pos + 1 - (chips.size && expr.trim() ? 1 : 0)})`;
      return;
    }
    state.filter = expr;
    state.applied = full;
    input.classList.toggle("valid", !!expr.trim());
    input.classList.remove("invalid");
    msg.className = "filter-msg";
    msg.textContent = full.trim() ? `${fmtNum(res.count)} matching packets` : `${fmtNum(res.count)} packets`;
    reset(res.count);
    onFilterApplied?.(expr);
  }
  function renderChips() {
    fill(chipBar, [...chips].map(([key, c]) => el("span", { class: "chip", title: c.expr },
      c.label, el("button", { "aria-label": `Remove filter: ${c.label}`, onclick: () => { setChip(key, null); onChipRemoved?.(key); } }, "✕"))));
    chipBar.hidden = !chips.size;
  }
  /** Add / replace / remove (expr = null) a context filter chip, then re-apply. */
  function setChip(key, expr, label) {
    const cur = chips.get(key);
    if (!expr) { if (!cur) return; chips.delete(key); }
    else { if (cur && cur.expr === expr) return; chips.set(key, { expr, label: label || expr }); }
    renderChips();
    return apply(state.filter ?? input.value);
  }
  renderChips();

  function setFilter(expr) {
    input.value = expr;
    return apply(expr);
  }

  function reset(total) {
    state.total = total;
    state.gen++;
    state.pages.clear();
    state.selPos = -1;
    body.style.height = `${Math.min(total * ROW, MAX_SPACER)}px`;
    vt.scrollTop = 0;
    render();
    if (state.selNo !== null) locate(state.selNo, false);
  }

  // ------------------------------------------------------------- virtual table
  const scaled = () => state.total * ROW > MAX_SPACER;
  function firstVisible() {
    if (!scaled()) return Math.floor(vt.scrollTop / ROW);
    const max = vt.scrollHeight - vt.clientHeight;
    const visible = Math.ceil(vt.clientHeight / ROW);
    return Math.floor((max > 0 ? vt.scrollTop / max : 0) * Math.max(0, state.total - visible));
  }
  function topOf(pos, first) {
    return scaled() ? vt.scrollTop + (pos - first) * ROW : pos * ROW;
  }
  function scrollToPos(pos) {
    const view = Math.floor((vt.clientHeight - ROW) / ROW);
    if (!scaled()) {
      const top = pos * ROW;
      if (top < vt.scrollTop) vt.scrollTop = top;
      else if (top + ROW * 2 > vt.scrollTop + vt.clientHeight) vt.scrollTop = top - view * ROW + ROW;
    } else {
      const max = vt.scrollHeight - vt.clientHeight;
      vt.scrollTop = Math.max(0, Math.min(max, (pos / Math.max(1, state.total - view)) * max));
    }
    render();
  }

  async function page(p) {
    if (state.pages.has(p)) return state.pages.get(p);
    const gen = state.gen;
    const promise = request("rows", { start: p * PAGE, count: PAGE }).then((r) => {
      if (gen !== state.gen) return null;
      state.pages.set(p, r.rows);
      if (state.pages.size > 60) state.pages.delete(state.pages.keys().next().value);
      return r.rows;
    });
    state.pages.set(p, promise);
    return promise;
  }

  function rowAt(pos) {
    const rows = state.pages.get(Math.floor(pos / PAGE));
    return Array.isArray(rows) ? rows[pos % PAGE] : null;
  }

  let rafId = 0;
  function render() {
    cancelAnimationFrame(rafId);
    rafId = requestAnimationFrame(draw);
  }
  function draw() {
    const first = Math.max(0, firstVisible() - 2);
    const count = Math.ceil(vt.clientHeight / ROW) + 5;
    const last = Math.min(state.total, first + count);
    const frag = document.createDocumentFragment();
    const missing = new Set();
    for (let pos = first; pos < last; pos++) {
      const r = rowAt(pos);
      if (!r) missing.add(Math.floor(pos / PAGE));
      frag.append(rowEl(pos, r, first));
    }
    fill(body, frag);
    if (!state.total) body.append(el("div", { class: "empty" }, state.filter ? "No packets match this filter." : "No packets."));
    for (const p of missing) page(p).then((rows) => rows && render());
  }

  function rowEl(pos, r, first) {
    const cls = `vt-row${r && r.no === state.selNo ? " sel" : ""}${r && r.flags & FLAGGED ? " flagged" : ""}`;
    const row = el("div", { class: cls, role: "row", style: { top: `${topOf(pos, first)}px` }, "data-pos": pos });
    if (!r) { row.append(el("div", { class: "faint" }, "…")); return row; }
    row.style.borderLeftColor = protoColor(r.proto);
    row.append(
      el("div", null, r.no), el("div", null, fmtRel(r.t)), el("div", { title: r.src }, r.src), el("div", { title: r.dst }, r.dst),
      el("div", { class: "proto-cell", title: r.byPort ? `${r.proto}: guessed from the port number` : r.proto }, `${r.proto}${r.byPort ? "*" : ""}`),
      el("div", null, r.len), el("div", { title: r.info }, r.info),
    );
    return row;
  }

  vt.addEventListener("scroll", render, { passive: true });
  new ResizeObserver(render).observe(vt);
  body.addEventListener("click", (e) => {
    const row = e.target.closest(".vt-row");
    if (!row) return;
    const pos = Number(row.dataset.pos);
    const r = rowAt(pos);
    if (r) select(pos, r.no);
  });
  vt.addEventListener("keydown", async (e) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp" && e.key !== "PageDown" && e.key !== "PageUp" && e.key !== "Home" && e.key !== "End") return;
    e.preventDefault();
    const step = { ArrowDown: 1, ArrowUp: -1, PageDown: 20, PageUp: -20 }[e.key];
    let pos = e.key === "Home" ? 0 : e.key === "End" ? state.total - 1 : Math.max(0, state.selPos) + (state.selPos < 0 ? 0 : step);
    pos = Math.max(0, Math.min(state.total - 1, pos));
    const rows = await page(Math.floor(pos / PAGE));
    if (rows) select(pos, rows[pos % PAGE].no);
  });

  function select(pos, no) {
    state.selPos = pos;
    state.selNo = no;
    scrollToPos(pos);
    showDetail(no);
    onSelect?.(no);
  }

  /** Scroll to and select packet `no`. If filters hide it: drop the context chips first, and
   *  only then the typed filter. */
  async function locate(no, allowClear = true) {
    let { pos } = await request("position", { no });
    if (pos < 0 && allowClear && chips.size) {
      const keys = [...chips.keys()];
      chips.clear(); renderChips();
      await apply(state.filter ?? "");
      for (const k of keys) onChipRemoved?.(k);
      ({ pos } = await request("position", { no }));
    }
    if (pos < 0 && allowClear && state.filter) {
      await setFilter("");
      ({ pos } = await request("position", { no }));
    }
    if (pos < 0) return;
    const rows = await page(Math.floor(pos / PAGE));
    if (rows) select(pos, no);
  }

  // --------------------------------------------------------------------- detail
  async function showDetail(no) {
    if (state.detailNo === no) return;
    state.detailNo = no;
    const { detail: d } = await request("packet", { no });
    if (state.detailNo !== no || !d) return;
    const hexEl = renderHex(d.hex);
    const nodes = [];
    if (d.notes.length) nodes.push(el("div", { class: "notes" }, d.notes.map((n) => el("div", null, n))));
    nodes.push(el("div", { class: "links" },
      d.flow >= 0 ? el("button", { class: "btn small", onclick: () => setFilter(`flow==${d.flow}`) }, `Packets of this flow (#${d.flow})`) : null,
      d.conv >= 0 ? el("button", { class: "btn small", onclick: () => setFilter(`conv==${d.conv}`) }, "Whole conversation") : null));
    for (const layer of d.layers) {
      const det = el("details", { open: true });
      const sum = el("summary", null, layer.title);
      sum.addEventListener("mouseenter", () => hexEl.highlight(layer.start, layer.len));
      det.append(sum);
      for (const f of layer.fields) {
        const fe = el("div", { class: `field${f.depth ? " d1" : ""}` }, el("b", null, `${f.label}: `), f.value);
        if (f.len > 0) {
          fe.addEventListener("mouseenter", () => { hexEl.highlight(f.start, f.len); fe.classList.add("on"); });
          fe.addEventListener("mouseleave", () => fe.classList.remove("on"));
        }
        det.append(fe);
      }
      nodes.push(det);
    }
    fill(tree, ...nodes);
    fill(hex, hexEl.node);
  }

  // Splitter between table and detail
  splitter.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    const startY = e.clientY, startH = vt.getBoundingClientRect().height;
    splitter.classList.add("drag");
    const move = (ev) => { vt.style.flex = `0 0 ${Math.max(120, startH + ev.clientY - startY)}px`; };
    const up = () => { splitter.classList.remove("drag"); window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); render(); };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  });

  return {
    setFilter, locate, setChip,
    async load() { input.value = ""; chips.clear(); renderChips(); state.filter = null; state.applied = null; state.selNo = null; state.detailNo = null; await apply(""); },
    get selected() { return state.selNo; },
    focusFilter() { input.focus(); input.select(); },
    get filter() { return state.filter || ""; },
    refresh() { render(); },
  };
}

const HEX_SPAN_LIMIT = 4096;   // bytes rendered as individually highlightable spans

function renderHex(lines) {
  const node = document.createElement("div");
  const spans = [];
  let byte = 0;
  for (const line of lines) {
    const row = document.createElement("div");
    const off = document.createElement("span");
    off.className = "off";
    off.textContent = `${line.offset.toString(16).padStart(4, "0")}  `;
    row.append(off);
    const parts = line.hex.split(" ");
    if (byte + parts.length <= HEX_SPAN_LIMIT) {
      parts.forEach((h, k) => {
        const s = document.createElement("span");
        s.textContent = h;
        spans[byte + k] = s;
        row.append(s, k === 7 ? "  " : " ");
      });
      row.append(" ".repeat((16 - parts.length) * 3 + (parts.length <= 8 ? 1 : 0)), ` ${line.ascii}`);
    } else row.append(`${line.hex.padEnd(47)}  ${line.ascii}`);
    byte += parts.length;
    node.append(row);
  }
  let on = [];
  return {
    node,
    highlight(start, len) {
      for (const s of on) s.classList.remove("hl");
      on = [];
      for (let k = start; k < start + len && k < spans.length; k++) if (spans[k]) { spans[k].classList.add("hl"); on.push(spans[k]); }
      on[0]?.scrollIntoView({ block: "nearest" });
    },
  };
}
