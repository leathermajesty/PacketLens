# PacketLens 2.0 roadmap

Goal: a privacy-first, evidence-driven, topology-first network forensics tool that runs
entirely in the browser. See [ARCHITECTURE.md](ARCHITECTURE.md) for the design.

Status legend: ✅ done and tested · 🟡 partly done (what's missing is listed) · ⬜ not started

A feature is only marked done when it works end to end and has been checked (tests and/or the
browser checks listed). UI that exists without working data behind it is not "done".

---

## Foundation: PCAP analysis engine ✅ (commit 1042faa)

| Item | Status |
|---|---|
| Drag-and-drop / file-picker loading, streamed in 4 MiB chunks, inside a Web Worker, cancellable | ✅ |
| Format detection: PCAP (µs/ns, both byte orders), PCAPNG (SHB/IDB/EPB/SPB/OPB/NRB/ISB/DSB, per-interface link type, `if_tsresol`/`if_tsoffset`, both byte orders); helpful rejection of gzip/zip/snoop/netmon/Kuznetzov | ✅ |
| Validation of malformed and truncated files, with exact offset and reason; earlier packets kept | ✅ |
| Capture metadata: format, version, byte order, link types, interfaces, snaplen, time span, packet counts, drops, SHA-256 of the whole file, comments, OS/application (PCAPNG) | ✅ |
| Link layers: Ethernet (+802.1Q/QinQ), Linux SLL/SLL2, BSD loopback/NULL, raw IPv4/IPv6 | ✅ |
| Protocols: ARP, IPv4, IPv6 (+extension headers), TCP (flags, options), UDP, ICMP (+quoted packets), ICMPv6 (+NDP), DNS, mDNS, LLMNR, DHCP, HTTP/1.x, TLS metadata (version, SNI, ALPN, cipher), QUIC long-header metadata, SSH banner | ✅ |
| Unsupported link types / protocols counted and listed, never guessed; port-only names marked | ✅ |
| Devices (by MAC) with IPs, names, roles and kind hints, each with provenance and evidence packet | ✅ |
| Hosts with address classes; internal/external from configured subnets, else DHCP-observed, else a stated private-range assumption | ✅ |
| Conversations (address pairs) and bidirectional flows (5-tuple, client side, TCP handshake state) | ✅ |
| Packet filter language (fields, CIDR, flags, states, names, boolean logic, error positions) | ✅ |
| Virtualised packet table + packet details (layer tree linked to the hex dump, read on demand) | ✅ |
| Overview: protocol distribution, traffic over time, top talkers, internal/external split, capture quality | ✅ |
| Tests: 72 `node --test` tests (60 engine + 12 graph/layout): parser, byte order, PCAPNG options, malformed/random input, decoders, aggregation, filter, pipeline. Packet-by-packet cross-check against scapy (36 packets) and tcpdump (7 files) | ✅ |
| Benchmarks with real measurements ([docs/BENCHMARKS.md](docs/BENCHMARKS.md)): 1M packets in 6.7 s, 126 MB | ✅ |
| README, SECURITY, CONTRIBUTING, docs/DEPLOYMENT | ✅ |

**Known limitations (engine):**
- No IP fragment reassembly and no TCP stream reassembly. Application metadata split across
  segments (e.g. a ClientHello larger than one segment) is reported as partial, so SNI can be
  missing. Planned with protocol journeys.
- TLS is metadata only, never decrypted. QUIC short-header packets are only labelled on port 443/80.
- No 802.11, PPP, USB or other non-IP link types (listed as unsupported). 802.3/LLC frames (STP,
  CDP) and LLDP are recognised but not decoded.
- Device identity is the MAC address. Devices behind a router appear only as the router's MAC,
  and randomised MACs can make one device look like several. There's no OUI vendor table yet
  (needs a licence review of the data source).
- Gateway detection is a heuristic (forwarding for several external addresses) unless DHCP
  announces the router.
- The filter language is PacketLens's own, close to but not compatible with Wireshark's.

## Redesign Phase 1: Simplified navigation ✅

| Item | Status |
|---|---|
| Left sidebar, placeholder pages and phase badges removed; only working features are reachable | ✅ |
| Horizontal toolbar: Topology · Split · Packets · Overview · Tools | ✅ |
| Topology is the default view after a capture loads; Overview kept as a secondary view | ✅ |
| Tools menu: Conversations & flows, Device list, Capture file details, Settings (dialogs) | ✅ |
| Device profiles moved into the node details panel ("Device profile & evidence") | ✅ |
| Python live mode archived, unchanged and still tested, in [`legacy/`](legacy/README.md) | ✅ |

## Redesign Phase 2: Topology (3D / 2D) and Split view 🟡

| Item | Status |
|---|---|
| Graph model built in the worker from the packet columns in one pass, with stable node ids (`d<n>` device, `h<n>` IP endpoint, `m<n>` group MAC, `g:local` / `g:ext` / `g:mcast` groups) | ✅ |
| Distinct node kinds: MAC devices, IP endpoints, gateways (observed via DHCP vs inferred), aggregated groups | ✅ |
| Explicit limits (default 150 local, 50 external, configurable in Settings); gateways and DHCP servers first; everything else grouped **and counted**. Internal IP endpoints without a device can no longer bypass the limit (regression test) | ✅ |
| Every packet attributed to an edge, a node or "without a drawable endpoint" (shown in the status bar); test asserts the sum | ✅ |
| No forced star: external addresses connect to the internal endpoint that talked to them | ✅ |
| Deterministic Barnes–Hut layout in a separate worker, 2D and 3D; positions fixed after layout; expanding a group pins existing nodes so nothing moves | ✅ |
| 3D (vendored 3d-force-graph / three.js, WebGL) with orbit controls; render loop paused when idle; resources disposed on capture change | ✅ |
| 2D canvas renderer: the 2D mode and the automatic fallback without WebGL; pan, zoom, drag, keyboard pan/zoom; redraws only on change | ✅ |
| Node size by traffic, thin edges coloured by main protocol, protocol rings around nodes | ✅ |
| Click to inspect, double-click to focus, neighbours highlighted and the rest dimmed; edge click shows the pair's traffic | ✅ |
| Search by IP, MAC or name across the whole capture, including grouped addresses (drawn individually on pick) | ✅ |
| Fit / reset camera, full screen, expand groups ("show N more"), group member list | ✅ |
| Filters: protocol (same node ids, counts recomputed in the worker), internal / external / multicast | ✅ |
| Labels by importance (selection, gateways, traffic) and zoom, with collision avoidance; drawn as canvas text, never HTML | ✅ |
| Keyboard-accessible node table ("List"); search results navigable with arrow keys | ✅ |
| Split view: topology + packet table + details/hex, resizable divider | ✅ |
| Synchronised selection: node / edge → `node==` filter on the table; packet → its two endpoints highlighted | ✅ |
| Directional packet animations | ⬜ needs real packet timing: Phase 3 (no decorative particles) |
| Time-range filter on the graph | ⬜ Phase 3 (the worker's graph query already accepts a time range; no UI yet) |
| Collapsible timeline panel in Split | ⬜ Phase 3 |

**Known limitations (Phase 2):**
- The 3D library injects `<style>` elements; the CSP blocks them (by design) and the browser
  logs a CSP message for each. The needed rules are in `app.css`.
- In 3D, picking a node needs the pointer to have moved over it first (the library's hover
  picking runs in its render loop, which is paused while idle). Keyboard users can use search
  and the List table.
- Rendering frame rates were not measured: the embedded test browser throttles animation
  frames, so any number from it would be wrong. Layout and query timings are measured
  ([docs/BENCHMARKS.md](docs/BENCHMARKS.md)).
- Device grouping beyond the limits is by traffic only; subnet-based grouping is not done yet.

## Redesign Phase 3: Time Machine ⬜
A timeline under the topology (not a separate page): play/pause, rewind/fast-forward, step,
seek, speed, zoomable histogram with selectable resolution, range selection, skip idle periods
(showing the skipped duration) and jump to the next event. Real timestamps; packet numbers kept;
out-of-order and missing timestamps handled and reported. Particles are observed packets or
labelled aggregates, never decorative; high rates are aggregated.
Worker: bounded time-range, histogram, playback-batch, node/edge-activity and seek queries over
the existing typed arrays (no full index sent to the page). Playback, rendering and parsing
stay separate.

## Redesign Phase 4: Findings and investigation ⬜
Passive, offline detection (scans, ARP anomalies, unexpected DHCP servers, IP conflicts, failed
connections, unusual DNS, beaconing, plaintext protocols), each finding with evidence packets,
confidence, legitimate explanations and limitations; suspicious nodes and edges highlighted on
the topology; investigation timelines; capture comparison; privacy-exposure and
capture-visibility reports. Secrets are never shown in reports.

## Later
- Protocol journeys (sequence diagrams per conversation, with missing steps marked missing),
  which needs TCP stream reassembly.
- Device behaviour profiles across captures; optional OUI vendor table (licence review first).
- Local import of Zeek / Suricata / firewall logs, correlated by time and flow.
- Reports (JSON, CSV, HTML, print) with file hash, engine version, settings and evidence references.
- Guided labs on bundled synthetic captures.
- Very large captures (IndexedDB-backed indexes) and a static-hosting deployment. **Needs the
  owner's decision on a LICENSE first.**

Out of scope: active scanning, exploitation, sending captured traffic anywhere, and AI features.

---

## Legacy live mode ([`legacy/`](legacy/README.md))

The original macOS live dashboard (Python + scapy), archived unchanged: Steps 1–5 plus Step 7
part 1 (live scan detection). Its 70 tests still pass. Its detection ideas (scans, ARP spoofing,
rogue DHCP) move to the offline findings engine in Redesign Phase 4.
