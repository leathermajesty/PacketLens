# PacketLens architecture

> Wireshark shows you the packets. PacketLens helps you understand the story behind them.

PacketLens has two parts:

| Part | Where | What it is | Status |
|---|---|---|---|
| **PacketLens Analyzer** | `app/` | Browser-only, offline PCAP/PCAPNG forensics, topology first. Static files, no server, nothing uploaded. | **Primary**: engine + redesign Phases 1–2 built |
| **PacketLens Live** (legacy) | `legacy/` | Python + scapy live capture of the local Wi-Fi with a local web dashboard. | Archived, unchanged, still tested |

This document covers the assessment of the original code, the decisions for the browser
platform, and how the pieces fit.

---

## 1. Assessment of the original code (Steps 1–7, commit `1c17583`)

### What it is

A live monitor for the network the Mac is connected to.

```
scapy AsyncSniffer ──► Engine._feed ──► DeviceTracker (presence, DHCP joins, names)
   (BPF, en0)              │      ├──► TrafficStats (rates, conversations)
                           │      └──► ScanDetector (sweeps, port scans)
                           ▼
                    ThreadingHTTPServer ──SSE──► web/app.js (vanilla JS, SVG topology)
```

* About 2,300 lines of Python (`packetlens/`), 2,060 lines of HTML/CSS/JS (`packetlens/web/`) and 70 unit tests.
* No frameworks. The frontend is one 1,440-line `app.js` with module-level state.

### What can be reused

| Component | Reuse in the browser analyzer |
|---|---|
| Dark theme, CSS variables, protocol colours (`web/style.css`) | Ported directly into `app/css/app.css` |
| Port→service tables and the ARP/DNS/TLS/HTTP one-line summaries (`packets.py`) | Same wording, ported to `app/js/core/decode.js` |
| Device-kind hints: DHCP vendor class and hostname regexes (`vendors.py`) | Ported to `app/js/core/hints.js` |
| Scan-detection rules and thresholds (`scans.py`) | The design carries over to the Phase 3 detection engine (sliding windows, distinct-target counts, an nmap fingerprint, a list of false-alarm exclusions) |
| Topology interaction: drag, click to open, quiet-node grouping | Same ideas in the new logical graph |
| Demo network generator (`demo.py`) and RFC 7042/5737 doc addresses | Used to generate test fixtures and the labelled sample capture |

### What ties it to live capture

These parts need a real interface, root/BPF, or macOS. None of them is needed for offline analysis:

* `netinfo.py`: `ipconfig`, `route` and `arp` (macOS only) for the SSID, gateway and own MAC.
* `scanner.py` and the presence loop: sending ARP (active).
* `engine.py`: a 2,000-packet ring buffer; PCAPs are *replayed in real time* (`MAX_REPLAY_GAP`) rather than analysed.
* `tracker.py`: presence states (online/idle/offline) assume a live clock and check-ins.
* `server.py`: a Python HTTP server is required, so it can't be hosted statically.

### Limitations and issues found

| # | Finding | Impact |
|---|---|---|
| L1 | Needs Python, scapy and capture permissions; macOS-specific network discovery | Can't run in a browser; can't be hosted |
| L2 | Only the last 2,000 packets are kept | Unusable for forensic analysis of a whole capture |
| L3 | A PCAP is paced in real time, not analysed | A one-hour capture takes an hour to "open" |
| L4 | The topology is a star around one router, laid out in rings | Wrong model for captures with many subnets, external hosts, or no router |
| L5 | The device model is MAC-centric with live presence states | "Offline" is meaningless offline; a device's first appearance ≠ it joined |
| L6 | The packet table is non-virtualised DOM rows | Fine for 2,000 rows, not for 1,000,000 |
| L7 | All state lives in one 1,440-line script | Hard to extend to 15 sections |
| L8 | No PCAPNG-specific handling (scapy reads it, but interface metadata is ignored) | No per-interface link types or timestamp resolution in the UI |
| L9 | Detections log a sentence, not structured evidence (no packet numbers, confidence or limitations) | Not evidence-based; can't drive an investigation |
| L10 | No capture hash or engine version | Reports wouldn't be forensically reproducible |
| L11 | No LICENSE file | Needs the owner's decision before public deployment |

Security notes: the old UI never uses `innerHTML` (good; packet text is set via
`textContent`). The server binds to 127.0.0.1 and validates MACs in its URLs.

---

## 2. Target architecture (browser-first, privacy-first)

```
                              Browser tab (everything runs here)
┌──────────────────────────────────────────────────────────────────────────────────┐
│  Main thread (UI only)                                                           │
│  main.js ── toolbar / workspaces / dialogs ── packets.js (virtual table)         │
│      │      graphview.js: 3D (vendored 3d-force-graph, WebGL) or 2D canvas        │
│      │  postMessage(File)                ▲ summaries, row pages, packet details, │
│      │                                   │ graph (bounded), search, endpoints    │
│      ▼                                   │                                       │
│  ┌────────────────────────────── Web Worker (worker.js) ───────────────────────┐ │
│  │ reader.js   File.slice() in 4 MiB chunks → PCAP / PCAPNG records             │ │
│  │ sha256.js   incremental SHA-256 of the original bytes (never modified)       │ │
│  │ decode.js   link layer → ARP/IPv4/IPv6 → TCP/UDP/ICMP/ICMPv6 → DNS/mDNS/     │ │
│  │             DHCP/HTTP/TLS/QUIC (summary mode; detail mode for one packet)    │ │
│  │ analyzer.js columnar packet index (typed arrays) + devices + conversations + │ │
│  │             flows + protocol / volume / timeline stats + network context     │ │
│  │ filter.js   filter expressions compiled to a predicate over the index        │ │
│  │ graph.js    nodes/edges aggregated from the columns under explicit limits    │ │
│  └─────────────────────────────────────────────────────────────────────────────┘ │
│  ┌──────────── Layout worker (layout-worker.js + core/layout.js) ──────────────┐ │
│  │ deterministic Barnes–Hut force layout, 2D or 3D, once per graph change       │ │
│  └─────────────────────────────────────────────────────────────────────────────┘ │
│  localStorage: settings only.  IndexedDB (later): saved investigations.          │
└──────────────────────────────────────────────────────────────────────────────────┘
       No network requests after the page loads. No CDN, no analytics, no fonts.
```

### Key decisions

| Decision | Choice | Why |
|---|---|---|
| Language | Plain JavaScript ES modules, JSDoc where useful | Matches the existing frontend. No build step, so static hosting is trivial. The same modules run in browser, worker and Node tests. TypeScript can be added later with `// @ts-check` + JSDoc without changing the deployment. |
| Framework | None | The views are data-heavy but simple. A framework would add a build pipeline and dependencies for little gain at this size. Revisit if the investigation workspace (Phase 4) gets complex. |
| Parsing | Own PCAP/PCAPNG reader and decoders in JS | The formats are simple and well specified. Owning the code means full control over bounds checks on untrusted input. WebAssembly (e.g. a libpcap/wiretap build) isn't justified for Phase 1: the full JS analysis (read, decode, index) measured about 150,000 packets/s, 1M packets in 6.7 s (see `docs/BENCHMARKS.md`). |
| Threading | One module Web Worker per capture | Parsing never blocks the UI. Cancel = `worker.terminate()`, which is instant and frees all memory. |
| Memory | Packets are not kept. A **columnar index** (typed arrays: time, length, protocol, endpoints, ports, flags, flow id, file offset) about 64 B/packet; details are re-read from the `File` on demand | A 1M-packet capture costs about 70 MB instead of gigabytes. The original file is only ever read. |
| Large files | Streamed with `Blob.slice()`. Hard limit `maxPackets` (default 3M, configurable) with an explicit "analysis stopped at N packets" notice | Bounded memory, nothing silent |
| Graph | Graph model and layout are ours (`core/graph.js`, `core/layout.js`, in workers); rendering is 3d-force-graph (WebGL, vendored) for 3D and our own canvas renderer for 2D and as the fallback | See §5. The library only draws, picks and moves the camera; it never runs its own simulation, so positions are deterministic and stable. |
| Animation (redesign Phase 3) | Observed packets / labelled aggregates drawn over the graph, driven by worker playback batches | No decorative particles; volume aggregated |
| Persistence | `localStorage` for settings; IndexedDB for investigations (Phase 4) | Nothing about a capture is stored unless the user saves it; "Clear local data" wipes both |
| Rendering safety | Untrusted strings only via `textContent` / `setAttribute`; never `innerHTML` with data; strict CSP in `index.html` (`default-src 'self'`, no inline script, `connect-src 'self'`) | Packet contents are attacker-controlled |
| Tests | `node --test` (built into Node ≥ 20), zero npm dependencies; fixtures generated with scapy and cross-checked against scapy's dissection and tcpdump | Reproducible and independent of the parser being tested |
| Hosting | `app/` is a self-contained static site (GitHub Pages / Cloudflare Pages / Amplify) | No server-side code exists that could receive a capture |

### Facts, inferences and hypotheses

Every derived value carries its provenance:

```js
{ value: "Pixel-8", kind: "observed", source: "DHCP option 12 (Host Name)", packets: [5, 7] }
{ value: "Android 14", kind: "inferred", source: 'DHCP vendor class "android-dhcp-14"', packets: [5] }
```

* **observed**: read directly from a packet.
* **inferred**: derived by a documented rule (e.g. "gateway = the MAC that carries traffic for external IPs").
* **hypothesis**: a detection (Phase 3), always with confidence, legitimate explanations and limitations.

### Device model (Phase 1)

* With Ethernet-like link layers, a **device** is a MAC address seen as a *source*. It collects its IPv4/IPv6 addresses, names (DHCP, mDNS, NBNS later) and a kind hint. The gateway MAC is not given the external IPs behind it.
* Without MACs (raw IP, loopback, `any` captures), devices are keyed by IP and that limitation is shown.
* **Hosts** are IP addresses. Each is classified as `private`, `loopback`, `link-local`, `multicast`, `broadcast`, `cgnat`, `documentation`, `public` or `unspecified`. **Internal** means inside a local subnet. Local subnets are inferred from DHCP (address + subnet mask option) or default to private ranges, and can be overridden in Settings.
* First/last observed times are just that. The UI never says "joined" or "left" because of them.

### Conversations and flows

* **Conversation** = an unordered IP pair (or a MAC pair for non-IP traffic such as ARP), with packets, bytes per direction, protocols, first/last time and flow count.
* **Flow** = a bidirectional 5-tuple (protocol, address A:port A, address B:port B). The *initiator* is the side that sent the first packet (or the TCP SYN). TCP flows track their handshake state (`SYN`, `SYN-ACK`, established, FIN, RST) so incomplete connections are visible. Each flow keeps its application hint: DNS name, HTTP host, TLS SNI/ALPN, QUIC version.

### Unsupported input

Unknown link types, EtherTypes, IP protocols or application protocols are **counted and listed** in Capture Visibility, never guessed. Packets whose captured length is shorter than a header are marked *truncated at layer X*. Malformed blocks stop parsing with the exact byte offset and reason, and keep everything parsed so far.

---

## 3. Directory structure

```
app/                       static site: deploy this folder as-is
  index.html               shell + strict CSP
  css/app.css              theme (from the legacy dashboard)
  js/main.js               UI bootstrap, toolbar workspaces, dialogs, worker client
  js/worker.js             analysis worker (message protocol below)
  js/layout-worker.js      layout worker (positions only)
  js/core/                 pure modules: no DOM, also run under Node for tests
    bytes.js               bounds-checked reads
    sha256.js              incremental SHA-256
    reader.js              PCAP / PCAPNG format detection + record iterator
    linktypes.js           link-layer table (supported / unsupported)
    decode.js              protocol decoders (summary + detail mode)
    tls.js, dns.js, dhcp.js  application-layer decoders
    addr.js                IP/MAC formatting and classification
    hints.js               device-kind hints
    analyzer.js            columnar index, devices, conversations, flows, stats
    filter.js              filter language → predicate (incl. node== for graph nodes)
    graph.js               graph mapping (limits, groups, stable ids), aggregation, search
    layout.js              Barnes–Hut force layout (2D/3D), overlap removal, pinning
  js/ui/                   DOM code only
    packets.js             virtualised packet table + details + hex
    graphview.js           topology: 3D/2D renderers, search, filters, details panel
    views.js               overview, conversations, device list/profile, capture details
    dom.js                 safe DOM helpers and formatting
  vendor/                  3d-force-graph.min.js (+ LICENSE, README with version and SHA-256)
  samples/demo.pcap        synthetic sample capture (labelled as such in the UI)
legacy/                    archived live-capture app (Python) and its tests
tests/js/                  node --test suites for app/js/core
tests/fixtures/            synthetic captures + scapy-derived expectations
tools/                     fixture generator, cross-check and benchmark scripts
docs/                      BENCHMARKS.md, DEPLOYMENT.md
```

### Worker message protocol

| Main → worker | Worker → main |
|---|---|
| `{type: "open", file, settings}` | `progress {bytes, total, packets}` … then `ready {summary}` or `error {message, offset}` |
| `{type: "rows", filterId, start, count}` | `rows {start, rows[]}` |
| `{type: "filter", expr}` | `filtered {filterId, count, error?}` |
| `{type: "packet", no}` | `packet {no, layers[], hex, warnings[]}` |
| `{type: "graph", limits, expanded, pinned, protos?, expr?, range?}` | `graph {graph: {nodes, edges, stats}}`: bounded by the limits; same node ids whatever the filter |
| `{type: "search", q}` | `search {results[]}`: devices and addresses (≤ 30), with the node that draws them |
| `{type: "groupMembers", groupId}` | `groupMembers {members[]}` (≤ 200, largest first) |
| `{type: "packetNodes", no}` | `packetNodes {src, dst}`: graph node ids of a packet's two ends |

A request id on every message pairs replies with requests. Cancelling = terminate the worker.

---

## 4. Threat model (summary; see SECURITY.md)

* **Untrusted input:** capture files, and every string inside them. Every read is bounds-checked (`bytes.js`). Lengths from headers are validated against the remaining data and sane maxima (snaplen ≤ 256 KiB, block ≤ 16 MiB). Loops always advance. Decoder exceptions are caught per packet and recorded as "malformed at layer X".
* **Confidentiality:** capture bytes never leave the tab. The CSP's `connect-src 'self'` blocks exfiltration even by a bug. There are no third-party scripts.
* **Secrets:** the packet details view shows payload bytes (that's its purpose). Reports (Phase 7+) redact credentials, cookies and tokens.

---

## 5. Topology-first redesign (assessment and design, December 2026)

### Where it started
The Phase 1 analyzer had a 210 px sidebar with 17 entries, nine of them "planned" placeholder
pages, and a Phase 1 SVG topology: O(n²) synchronous force layout on the main thread, every
internal IP endpoint without a MAC added outside the node budget, and redraws on every drag
frame. The engine underneath (reader, decoders, columnar index, worker, filter, virtual table,
devices, conversations, flows, packet details, SHA-256, capture quality, tests) was sound and is
reused unchanged.

### What changed
| Area | Change |
|---|---|
| Navigation | Toolbar workspaces (Topology · Split · Packets · Overview) + Tools menu with dialogs; placeholders and phase badges removed; Topology is the default |
| Kept as is | `reader`, `decode`, `analyzer` columns, `pipeline`, filter language, packet table/details/hex, overview, conversations/flows (now a dialog), device profiles (now in the node panel) |
| Modified | `filter.js` (`node==`), `worker.js` (graph/search/groupMembers/packetNodes), `packets.js` (selection callback, compact header), `views.js` (profile split from the list) |
| New | `core/graph.js`, `core/layout.js`, `layout-worker.js`, `ui/graphview.js`, `vendor/` |
| Removed | `ui/topology.js` (SVG graph, replaced); legacy Python moved to `legacy/` |

### Graph library choice
**3d-force-graph 1.80.3** (MIT; three.js and d3-force-3d inside, all MIT/ISC/BSD-3), vendored as
one 1.5 MB UMD file and loaded only when 3D is used. Chosen because it gives a WebGL scene,
orbit controls, picking and camera transitions in one maintained package that runs from a
`<script>` tag without a build step. Checked against our CSP: it needs no `eval` unless its
ngraph engine is selected (we never do), its `innerHTML` tooltips are disabled, and its injected
styles are blocked and supplied from `app.css` instead. The 2D mode is our own canvas renderer
(a few hundred lines) so it works without WebGL and without the library at all.

### Graph data model
* **Units** are MAC devices, IP endpoints that no device owns, and destination group MACs.
  Internal addresses claimed by a device are drawn on that device.
* **Mapping** (`graphMapping`): from whole-capture totals, the busiest units (gateways and DHCP
  servers first) up to the limits are drawn individually. Everything else goes to `g:local`,
  `g:ext` or `g:mcast`, which carry member counts. Users can expand groups or pin units found
  by search. The mapping depends only on limits, expansions and pins, so ids are stable while
  filtering.
* **Aggregation** (`buildGraph`): one pass over the typed columns per query. Each packet adds to
  its source and destination node and to their edge, or is counted as same-node or unplaced.
  Nodes carry kind, scope, gateway provenance, packets, bytes in/out, first/last time and top
  protocols. Edges carry per-direction packets, bytes, top protocols, up to 50 conversation ids
  and first/last time.
* **Positions** live in the page, keyed by node id, per 2D/3D. New nodes are laid out with
  existing ones pinned.

### Playback architecture (Phase 3, designed, not built)
The worker owns time: a sorted index of packet order by timestamp (handles out-of-order and
missing timestamps), a histogram query at a chosen resolution, and playback batches for a
`[t0, t1)` window. The batches return per-edge packet counts plus up to N individual packets
with numbers, so particles are always observed packets or labelled aggregates. The page runs
the clock and requests the next window ahead of time. Rendering only consumes batches. Seek
cancels outstanding batches by generation number.

### Performance risks and mitigations
| Risk | Mitigation (measured in docs/BENCHMARKS.md) |
|---|---|
| Many endpoints → unreadable / slow graph | Explicit limits; 8,046 endpoints → 202 drawn nodes |
| Layout cost and jank | Barnes–Hut in a worker, once per graph change; 202 nodes in ≤ 0.35 s |
| Re-aggregation per filter | One typed-array pass: 194 ms at 1M packets |
| Continuous WebGL rendering | Render loop paused after 1.5 s idle; disposed on capture change |
| Large edge counts | Edge drawing is O(edges) per frame; 6,338 edges at 1M packets (not yet frame-rate measured) |

### Privacy implications
Nothing new leaves the browser: the library is served from `app/vendor/`, makes no requests,
and CSP `connect-src 'self'` would block any. Decoded strings (names, SNI, hostnames) reach the
graph only as canvas text or `textContent`. The only new stored item is the 2D/3D preference
in `localStorage`, which "Clear all local data" removes.
