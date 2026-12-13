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
| Tests: 72 `node --test` tests at the end of the foundation and Phase 2 (60 engine + 12 graph/layout; now 99 with Phase 3A): parser, byte order, PCAPNG options, malformed/random input, decoders, aggregation, filter, pipeline. Packet-by-packet cross-check against scapy (36 packets) and tcpdump (7 files) | ✅ |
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

## Redesign Phase 2: Topology (3D / 2D) and Split view ✅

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
| Directional packet animations | ✅ Phase 3A |
| Time-range filter on the graph | ✅ Phase 3A (range selection on the timeline; *Active in window* mode) |
| Collapsible timeline panel in Split | ✅ Phase 3A |

**Phase 2 limitations, now fixed in Phase 3A:** the 3D library's injected `<style>` elements
no longer produce CSP errors (they're kept out of the document while the library loads; the
CSP is unchanged); 3D picking works while the render loop is paused (own picking from
projected positions); group expansion is capped at 1,000 drawn nodes; frame rates were
measured (below). Still open: device grouping beyond the limits is by traffic only, not by
subnet.

## Redesign Phase 3A: Network Time Machine ✅

Checked end to end in the browser (synthetic sample, 170k- and 1M-packet captures, 2D and 3D)
as well as by tests. Numbers: [docs/BENCHMARKS.md](docs/BENCHMARKS.md#time-machine).

| Item | Status |
|---|---|
| Time index in the analysis worker: sorted order with ties in file order, packet numbers kept; out-of-order input sorted and reported; missing timestamps (PCAPNG Simple Packet Blocks) counted, listed, left off the timeline; binary-search seek; bounded range queries | ✅ |
| Exact histograms at any resolution (≤ 4,000 bins), filtered by protocol / packet filter, cached | ✅ |
| Timeline under the topology (Topology and Split, collapsible): play/pause (Space), restart, previous/next packet (steps through equal timestamps one by one), previous/next event (first observation of an endpoint; optionally new flows), speeds 0.5×–100×, go to a time (seconds, h:m:s or UTC date-time), zoom/pan histogram, drag to select a range | ✅ |
| Skip idle stretches, with the real skipped duration and times shown | ✅ |
| Read-outs: UTC timestamp, offset, elapsed / remaining, packets processed, and per-seek accounting (drawn, aggregated, hidden, not animated, no endpoint, filtered) | ✅ |
| Captures of seconds, hours and days (microsecond precision kept across days) | ✅ |
| Particles in 2D and 3D: recorded packets from source to destination node, coloured by decoded protocol, started at their timestamp; high volume as labelled `×N` aggregates with exact counts; bounded in flight with every packet counted | ✅ |
| No relayout, no camera move and no node movement during playback | ✅ |
| Modes: whole capture; active in a selected / trailing window; as first observed (labelled as first observation, not joining) | ✅ |
| Click a particle: one packet opens in the table with details; an aggregate lists exactly its packets (`node.src`, `node.dst`, `proto.top`, `time`, `no` filter fields) | ✅ |
| Sync: table selection moves the paused playhead; stepping selects the packet in the table and highlights it; graph selection and time range add chips to the table, the typed filter is never rewritten; protocol selection and typed filter also filter playback and the histogram | ✅ |
| Stale async answers dropped (latest-only queries, buffer generations, mapping keys) | ✅ |
| Capture replacement stops playback and drops everything in flight; leaving the topology pauses; WebGL context loss falls back to 2D while playing | ✅ |
| Offline, visual replay only: nothing is transmitted or replayed onto a network | ✅ |

**Known limitations (Phase 3A):**
- At 10× and above on dense captures the screen is busy: thousands of aggregates. Counts are
  exact, but individual particles are hard to pick out; use the protocol filter, a range or
  a lower speed.
- Particles travel for a fixed 900 ms of wall time, so their speed doesn't represent network
  latency.
- Event navigation ignores the packet filter; it's about first observations in the whole
  capture.
- When two particles of the same key are folded together under heavy load and the capture is
  out of order, clicking the aggregate can list a few neighbouring packets of the same key.
- In Split, the 2D view keeps its camera from the wider Topology view; press Fit.
- Frame rates are from the app's built-in browser (Chromium) on one machine.

## Redesign Phase 3B: Device Focus Mode ✅

Checked in the browser (sample capture and a 170k-packet capture, 2D and 3D) as well as by
tests (`tests/js/focus.test.mjs`). Numbers: [docs/BENCHMARKS.md](docs/BENCHMARKS.md#device-focus-mode).

| Item | Status |
|---|---|
| Single click on a node: eased 600 ms transition; camera centres the neighbourhood (beside the details panel), node and partners drawn 1.6× larger, partners on rings around it in their original directions, links highlighted, the rest faded; labels with an IP / MAC line | ✅ 2D and 3D (rings face the 3D camera) |
| Partners only from edges drawn after the protocol, scope and time-window filters; partner ↔ partner edges shown; nothing invented | ✅ |
| Click another node: transition from the current on-screen state (no jump, one transition at a time; rapid clicks retarget) | ✅ |
| Click an edge in the neighbourhood: its traffic in the panel, focus kept, edge emphasised | ✅ |
| Double click: investigate: Split with the node's packets, profile expanded, focus kept | ✅ |
| Empty space, Esc or **Reset view**: back to the exact layout positions, sizes and camera | ✅ (identical positions; identical 3D overlay pixels) |
| 1 hop / 2 hops, Hide others (isolate) | ✅ |
| Many partners: the 40 largest placed, the rest in one counted “+N” marker; click it (or Place all) to place everyone on more rings | ✅ |
| Layout never re-run, layout positions never written; the 3D library only syncs object positions (it stops before any simulation tick) | ✅ |
| Reduced-motion preference: instant transitions | ✅ |
| Playback: position kept, particles follow the arranged nodes, table chip (`node==`) synced, typed filter untouched; in *Active in window* mode the neighbourhood follows the playhead | ✅ |
| Focus enlargement labelled (status line and panel: same factor for all, relative sizes still follow traffic) | ✅ |
| Opening another capture or switching 2D/3D: focus cleared / re-applied without animation | ✅ |
| Release review: the panel lists the **complete** filtered neighbourhood from the analysis, not only drawn edges. Partners inside groups are named with their group, partners hidden by Show filters or not yet seen at the playhead are marked, and every packet is accounted for (partners + within the node + no endpoint). “Draw” pins a grouped partner as its own node. Rendering limits are unchanged | ✅ tests compare against drawn edges and a brute-force count |
| Release review: in narrow Split the details panel becomes a bottom sheet and the camera frames the neighbourhood above it (and below the toolbar); focus labels have a backing, face away from the centre and avoid each other and the nodes; at high speed `×N` labels are one per edge and direction, never overlap, at most 10 | ✅ checked in the browser |

**Known limitations (Phase 3B):**
- Second-hop nodes sit on a band near their first-hop partner; when several crowd together,
  some labels are dropped by collision avoidance (hover shows them).
- In a very short Split graph (under about 340 px of height) the bottom sheet leaves little
  room; collapse it with “–” and the neighbourhood is refitted.
- The complete partner list is capped at the 300 largest partners (the total and the rest
  are still counted).
- While focused, nodes can't be dragged (positions are arranged, not the layout).
- Leaving *Hide others* in 3D costs one frame of about 65 ms (the library rebuilds visibility).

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
- Very large captures (IndexedDB-backed indexes) and a static-hosting deployment (MIT
  licence and third-party notices are in place; see docs/RELEASE_CHECKLIST.md).

Out of scope: active scanning, exploitation, sending captured traffic anywhere, and AI features.

---

## Legacy live mode ([`legacy/`](legacy/README.md))

The original macOS live dashboard (Python + scapy), archived unchanged: Steps 1–5 plus Step 7
part 1 (live scan detection). Its 70 tests still pass. Its detection ideas (scans, ARP spoofing,
rogue DHCP) move to the offline findings engine in Redesign Phase 4.
