# PacketLens 2.0 roadmap

Goal: a privacy-first, evidence-driven, visual network forensics platform that runs entirely
in the browser. See [ARCHITECTURE.md](ARCHITECTURE.md) for the design.

Status legend: ✅ done and tested · 🟡 partly done (what's missing is listed) · ⬜ not started

Each phase is independently testable. It has to keep the app runnable and update this file
with what's done, what's pending and its known limitations.

---

## Phase 0: Assessment and planning ✅

- ✅ Assessment of the original live-capture code (ARCHITECTURE.md §1)
- ✅ Target architecture, technology choices, directory layout, worker protocol
- ✅ This roadmap

## Phase 1: PCAP analysis foundation ✅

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
| Logical communication topology (aggregated, draggable, pan/zoom, click for details) | ✅ |
| Tests: 60 `node --test` tests: parser, byte order, PCAPNG options, malformed/random input, decoders, aggregation, filter, pipeline. Packet-by-packet cross-check against scapy (36 packets) and tcpdump (7 files) | ✅ |
| Benchmarks with real measurements ([docs/BENCHMARKS.md](docs/BENCHMARKS.md)): 1M packets in 6.7 s, 126 MB | ✅ |
| README, SECURITY, CONTRIBUTING, docs/DEPLOYMENT | ✅ |

**Known limitations (Phase 1):**
- No IP fragment reassembly and no TCP stream reassembly. Application metadata split across
  segments (e.g. a ClientHello larger than one segment) is reported as partial, so SNI can be
  missing. Planned with Phase 8.
- TLS is metadata only, never decrypted. QUIC short-header packets are only labelled on port 443/80.
- No 802.11, PPP, USB or other non-IP link types (listed as unsupported). 802.3/LLC frames (STP,
  CDP) and LLDP are recognised but not decoded.
- Device identity is the MAC address. Devices behind a router appear only as the router's MAC,
  and randomised MACs can make one device look like several. There's no OUI vendor table yet
  (licence review pending, Phase 9).
- Gateway detection is a heuristic (forwarding for several external addresses) unless DHCP
  announces the router.
- The filter language is PacketLens's own, close to but not compatible with Wireshark's.
- The topology is logical. It can't show switches, access points or anything not in the capture.
- Benchmarks are Node-only; in-browser numbers are planned for Phase 14.

## Phase 2: Network Time Machine ⬜
Replay from capture timestamps: play/pause, seek, speed, step through events, and canvas
animation of packets between nodes, aggregated at high rates. Nodes appear when first
*observed* (worded as such). Filters by device/protocol/conversation/time. Click a dot to
open its packet. The table, graph, timeline and selection stay in sync.

## Phase 3: Detection engine ⬜
Passive, offline, modular rules with configurable parameters: network/port scanning (port of
`packetlens/scans.py`), ARP mapping anomalies, unexpected DHCP servers, IP conflicts,
abnormal volume, failed connections, unusual DNS, beaconing, possible exfiltration, unusual
internal communication, plaintext protocols, abnormal device behaviour.
Each alert has an ID, name, severity, confidence, first/last time, devices, conversations,
packet numbers, explanation, reasons, legitimate explanations, next steps and limitations.
Precision/recall are measured on labelled datasets where available.

## Phase 4: Investigation workspace ⬜
Correlated incidents (chronological, not causal), incident graph, notes, bookmarks,
acknowledgement, status, false-positive marking, summary. Evidence links jump to the packet,
flow, time and node. MITRE ATT&CK mappings only where the evidence supports them.
Saved in IndexedDB.

## Phase 5: Capture comparison ⬜
Two or more captures compared on devices, conversations, destinations, protocols,
normalised volume and rates, DNS, encryption metadata, findings and behaviour. Side-by-side
graphs plus a difference graph. Caveats about observation point and completeness.

## Phase 6: Capture visibility and blind-spot report ⬜
Classifies what's directly observable, inferred, partially observable, encrypted, unknown or
lacking evidence: truncation, gaps, incomplete handshakes, unsupported protocols, and the
limits of identification and topology. (Phase 1 already collects the raw counts.)

## Phase 7: Privacy exposure analyser ⬜
What an observer learns: addresses, names, DNS, SNI, service discovery, passive OS hints,
timing, and plaintext fields (flagged, never shown in reports). Encryption coverage,
recommendations, and sanitised export with pseudonymised identifiers.

## Phase 8: Protocol journeys ⬜
Sequence diagrams per conversation: ARP, DHCP, DNS, the TCP handshake and teardown, the TLS
handshake, HTTP and ICMP. Every step links to its packet and missing steps are marked as
missing.

## Phase 9: Device behaviour profiles ⬜
Per-device profile, periodicity, history across captures, and baseline deviations explained
in words (no unexplained risk scores). Optional OUI vendor table: needs a licence review of
the data source.

## Phase 10: Security log correlation ⬜
Local import of Zeek, Suricata EVE JSON, firewall logs and structured events. Correlation by
time (with clock-skew tolerance), addresses, ports, protocol and flow ID. One timeline that
shows the source of every finding.

## Phase 11: Reports ⬜
Summary, security assessment, incident, comparison, privacy and visibility reports as JSON,
CSV, HTML and print/PDF. Each includes the file hash, engine version, settings, evidence
references, limitations and timestamps.

## Phase 12: Investigation labs ⬜
Bundled synthetic captures: The Unknown Device, The Silent Scanner, The Suspicious Connection,
The Encrypted Network, The Missing Packets, Normal vs Suspicious, Understanding DNS,
Understanding TCP. Each has questions, hints, evidence selection and answer checking.
One is a recruiter-friendly demo that opens instantly.

## Phase 13: Explainable AI analyst (optional) ⬜
Only after the deterministic engine is reliable. It explains existing findings with citations
(packet numbers, flows, alert IDs), needs explicit consent before any data leaves the browser,
and treats packet contents as untrusted data.

## Phase 14: Performance and deployment ⬜
Profiling at 1M+ packets, IndexedDB-backed indexes for very large captures, a GitHub Pages /
Cloudflare Pages workflow, and a security header configuration. **Needs the owner's decision on
a LICENSE first.**

---

## Legacy live mode (`packetlens/`)

Kept working and unchanged: Steps 1–5 plus Step 7 part 1 (live scan detection). Step 6 (monitor
mode) and the rest of Step 7 (ARP spoofing, rogue DHCP) move into the offline detection engine
(Phase 3), where they apply to any capture.
