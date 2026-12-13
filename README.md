# PacketLens

> Wireshark shows you the packets. PacketLens helps you understand the story behind them.

PacketLens is a privacy-first network forensics tool that runs entirely in your browser. Open a
PCAP or PCAPNG file and you land on a 3D (or 2D) map of who talked to whom. Click a device to
see its traffic, peers and evidence, or open Split view to see the map and the packets side by
side, with selection kept in sync.
Everything links back to the packets it came from, and every conclusion says whether it was
**observed** in a packet or **inferred**.

**Your capture never leaves your computer.** The file is read and analysed in a Web Worker
inside the browser tab. There is no server-side processing, no upload, no analytics, and the
page's Content-Security-Policy blocks network requests to other sites.

![The topology of the synthetic sample capture](docs/images/topology.jpg)

| Landing screen | Device focus |
|---|---|
| ![Landing screen with drag-and-drop and the sample button](docs/images/landing.jpg) | ![Focus on the gateway: its partners arranged around it, details panel on the right](docs/images/focus.jpg) |

*Screenshots use the bundled synthetic capture (documentation addresses only).*

The original **live mode** (macOS, Python) is archived in [`legacy/`](legacy/README.md).

## Analyzer (browser)

### Run it locally

It's a static site with no build step and no dependencies. Any static file server works; it
needs to be served over http(s) (not opened as a file) because it uses a module Web Worker:

```bash
python3 -m http.server 8090 --bind 127.0.0.1 --directory app
```

Then open <http://127.0.0.1:8090/>, drop a capture on the page (or choose one), or click
*Try the interactive sample*. Deployment to GitHub Pages / Cloudflare Pages:
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

### What it does

The toolbar has four workspaces and a Tools menu:

| | What you get |
|---|---|
| **Topology** (default) | the communication graph in 3D (WebGL) or 2D. Nodes are MAC devices, IP endpoints, gateways (observed via DHCP or inferred) and groups; size = traffic, rings = protocol mix, edges coloured by main protocol. Click to inspect (traffic, peers, device profile with evidence), double-click to focus, search any IP/MAC/name (grouped ones too), filter by protocol and internal/external/multicast, expand groups, fit, full screen, keyboard-accessible node list. Limits are explicit: by default 150 local and 50 external endpoints drawn, the rest grouped and counted |
| **Time Machine** (under the topology) | replay the capture as it was recorded: play/pause, speeds 0.5×–100×, step packet by packet, jump to the first observation of a new endpoint, go to a time, skip idle stretches (says how long), zoomable traffic histogram, drag to select a range. Each recorded packet travels from its source to its destination node in its protocol's colour; busy stretches become labelled `×N` aggregates with exact counts. Click a dot to open its packet(s). Show the whole capture, only what was active in a window, or nodes as they were first observed. Offline and visual only: nothing is sent anywhere |
| **Focus** (click a node) | the node glides to the centre with its direct partners arranged around it (IP and name labels, links highlighted, the rest faded or hidden; 1 or 2 hops). The panel lists *every* partner under the current filters, with exact counts, including those drawn inside a group (one click draws them individually). Click another node to move to its neighbourhood, an edge for its traffic, double-click for its packets and profile; Esc or Reset view restores the exact layout. Works in 2D and 3D, during playback, and respects reduced motion |
| **Split** | topology + packet table + details/hex. Selecting a node or edge adds a filter chip to the table (`node==…`) without touching your own filter; selecting a packet highlights its two ends and moves the paused playhead there |
| **Packets** | a virtualised table that stays fast at millions of packets, a filter language (`dns`, `ip==192.0.2.0/24`, `tcp and port 443 and not syn`, `name~example.com`, `flow==12`, `node==d3`, ...), and packet details with a layer tree linked to the hex dump |
| **Overview** | packets, bytes, time span, devices, addresses, conversations, flows; traffic over time; protocol distribution; top talkers; internal vs external and *how* "internal" was decided; capture file facts with SHA-256; capture quality |
| **Tools** | Conversations & flows (with TCP handshake state), Device list, Capture file details, Settings |

**Formats:** PCAP (µs and ns, both byte orders) and PCAPNG (multiple interfaces and link types,
`if_tsresol`/`if_tsoffset`, comments, statistics). **Link layers:** Ethernet (+802.1Q / QinQ),
Linux cooked SLL and SLL2, BSD loopback, raw IPv4/IPv6. **Protocols:** ARP, IPv4, IPv6 with
extension headers, TCP, UDP, ICMP, ICMPv6 with NDP, DNS, mDNS, LLMNR, DHCP, HTTP/1.x, TLS
handshake metadata (version, SNI, ALPN, cipher; nothing is decrypted), QUIC long-header
metadata, SSH banners. Anything else is shown as *not supported* or *recognised but not
decoded*, never guessed. Protocol names that come only from a port number are marked `*`.

**Measured performance** (Node 24, Apple M1, see [docs/BENCHMARKS.md](docs/BENCHMARKS.md)):
1 million packets (432 MB) analysed in 6.7 s, with about 130 MB of index memory.

Playback stays at 60 fps on a 1-million-packet capture at 100× in 2D and 3D (built-in Chromium
browser, M1); every packet is accounted for. Next up are findings and investigation. The plan is in [ROADMAP.md](ROADMAP.md) and the design in
[ARCHITECTURE.md](ARCHITECTURE.md).

### How it works

```
capture file ──► analysis worker (js/worker.js → core/service.js)
                   reader (PCAP/PCAPNG) → decoders → columnar index → summaries, time index
                   answers queries: table rows, filters, graph, playback batches, neighbourhoods
             ◄── small results only (never the whole capture)
UI thread: packet table, topology (2D canvas / 3D WebGL), Time Machine, panels
layout worker (js/layout-worker.js): force layout, positions only
```

No build step and no server code: the site is static files. The engine (`js/core/`) has no DOM
access and is tested under Node. Details in [ARCHITECTURE.md](ARCHITECTURE.md).

### Measured benchmarks

All measured on an Apple M1 (engine under Node 24; frame rates in the built-in Chromium
browser). Full tables and methods: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Capture | Analyse | Index memory | Open to topology | Playback 100× |
|---|---|---|---|---|
| 10,000 packets | 0.11 s | 15 MB | – | – |
| 100,000 packets | 0.70 s | 46 MB | – | – |
| 170,000 packets | 1.12 s | – | 1.2 s | 60 fps (2D) |
| 1,000,000 packets | 6.69 s | 126 MB | 6.0 s | 60 fps (2D and 3D) |

The 170,000-packet row comes from the topology benchmark's capture, the others from the engine
benchmark's. Device focus transitions take 600 ms at 60 fps, including a hub with 71 partners.

### Known limitations

- **Browsers:** tested only in the Chromium engine built into the development app. Firefox and
  Safari have not been tested yet. 3D needs WebGL and falls back to 2D without it.
- **Size:** by default up to 3 million packets (about 130 MB of index memory per million). The
  file is read in one pass; very large captures are limited by the tab's memory.
- **Decoding:** no IP fragment or TCP stream reassembly; TLS is metadata only and never
  decrypted; no 802.11, PPP or USB link types. The filter language is PacketLens's own, close
  to but not compatible with Wireshark's.
- **Identity:** a device is a MAC address. Devices behind a router appear as the router, and
  randomised MACs can look like several devices. There is no vendor (OUI) lookup.
- **Graph:** 150 local and 50 external endpoints are drawn by default and the rest are grouped
  (counted, searchable, expandable).
- **Playback:** visual only; particle speed doesn't represent latency. At 10× and above dense
  captures become aggregates (exact counts).
- Everything per phase: [ROADMAP.md](ROADMAP.md).

### Tests

```bash
node --test 'tests/js/*.test.mjs'
```

The decoders are checked packet by packet against two independent tools: scapy (the expected
values in `tests/fixtures/expected.json`, written by `tools/make_fixtures.py`) and tcpdump:

```bash
node tools/crosscheck_tcpdump.mjs tests/fixtures/protocols.pcap samples/demo.pcap
```

Benchmarks: `node --expose-gc tools/bench.mjs` (engine) and
`node --expose-gc tools/bench_graph.mjs` (topology pipeline) and
`node --expose-gc tools/bench_timeline.mjs` (Time Machine queries).

Captures in this repository are synthetic and use documentation addresses only
(RFC 5737 / RFC 3849 / RFC 7042).

---

## Live mode (legacy)

The original macOS live Wi-Fi dashboard (Python + scapy) is archived, unchanged and still
tested, in [`legacy/`](legacy/README.md), with its full documentation.

## Project layout

```
app/            the browser analyzer, a static site
  js/core/      engine: reader, decoders, columnar index, filter, graph model, layout,
                time index, playback (all DOM-free, tested under Node)
  js/ui/        packet table, topology (3D/2D), timeline, overview and dialogs
  vendor/       3d-force-graph (MIT), vendored; see app/vendor/README.md
  LICENSE.txt, THIRD_PARTY_NOTICES.txt   licences, published with the site
docs/           benchmarks, deployment, release checklist and notes, screenshots
tools/          fixture generator, tcpdump cross-check, benchmarks
tests/js/       node --test suites; tests/fixtures: synthetic captures
samples/        synthetic demo capture (also copied to app/samples/)
legacy/         archived live mode (Python)
```

## Licence

PacketLens is released under the [MIT License](LICENSE), © 2026 Atharv Swapnil Patange.

Third-party code: the 3D view uses a vendored, unmodified build of
[3d-force-graph](https://github.com/vasturiano/3d-force-graph) 1.80.3, which bundles three.js,
d3 modules, ngraph modules and others under the MIT, ISC and BSD-3-Clause licences. Every
package, its version and its full licence text are in
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt); a copy is deployed with the site
(`app/THIRD_PARTY_NOTICES.txt`) and linked from its landing screen. The archived live mode in
`legacy/` uses scapy (GPL-2.0-only), installed separately; no scapy code is included here.

Only capture and scan networks you own or have permission to test.
