# PacketLens architecture

> Wireshark shows you the packets. PacketLens helps you understand the story behind them.

PacketLens has two parts:

| Part | Where | What it is | Status |
|---|---|---|---|
| **PacketLens Analyzer** | `app/` | Browser-only, offline PCAP/PCAPNG forensics. Static files, no server, nothing uploaded. | **Primary**, Phase 1 built |
| **PacketLens Live** (legacy) | `packetlens/` | Python + scapy live capture of the local Wi-Fi with a local web dashboard. | Kept as an optional mode, unchanged |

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
│  main.js ── nav / views ── table.js (virtual) ── topology.js (SVG) ── charts     │
│      │  postMessage(File)                ▲ summaries, row pages, packet details  │
│      ▼                                   │                                       │
│  ┌────────────────────────────── Web Worker (worker.js) ───────────────────────┐ │
│  │ reader.js   File.slice() in 4 MiB chunks → PCAP / PCAPNG records             │ │
│  │ sha256.js   incremental SHA-256 of the original bytes (never modified)       │ │
│  │ decode.js   link layer → ARP/IPv4/IPv6 → TCP/UDP/ICMP/ICMPv6 → DNS/mDNS/     │ │
│  │             DHCP/HTTP/TLS/QUIC (summary mode; detail mode for one packet)    │ │
│  │ analyzer.js columnar packet index (typed arrays) + devices + conversations + │ │
│  │             flows + protocol / volume / timeline stats + network context     │ │
│  │ filter.js   filter expressions compiled to a predicate over the index        │ │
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
| Graph | Own SVG graph with a small force layout; external hosts aggregated (top N individually, the rest grouped) | Phase 1 graphs are ≤ 150 nodes after aggregation, and a library would be 100–400 KB that must be vendored (no CDN). Cytoscape.js stays the planned upgrade if graph features outgrow this. |
| Animation (Phase 2) | Canvas 2D layer over the SVG graph | Thousands of moving dots are cheap on canvas and expensive as DOM nodes |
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
  js/main.js               UI bootstrap, navigation, worker client
  js/worker.js             analysis worker (message protocol below)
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
    filter.js              filter language → predicate
  js/ui/                   DOM code only
    table.js               virtualised packet table
    topology.js            logical communication graph
    views.js               overview, conversations, devices, visibility
    format.js              shared formatting
  samples/demo.pcap        synthetic sample capture (labelled as such in the UI)
packetlens/                legacy live-capture app (Python), unchanged
tests/                     Python tests for the legacy app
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

A request id on every message pairs replies with requests. Cancelling = terminate the worker.

---

## 4. Threat model (summary; see SECURITY.md)

* **Untrusted input:** capture files, and every string inside them. Every read is bounds-checked (`bytes.js`). Lengths from headers are validated against the remaining data and sane maxima (snaplen ≤ 256 KiB, block ≤ 16 MiB). Loops always advance. Decoder exceptions are caught per packet and recorded as "malformed at layer X".
* **Confidentiality:** capture bytes never leave the tab. The CSP's `connect-src 'self'` blocks exfiltration even by a bug. There are no third-party scripts.
* **Secrets:** the packet details view shows payload bytes (that's its purpose). Reports (Phase 7+) redact credentials, cookies and tokens.
