# PacketLens 1.0 (proposed release notes)

PacketLens is a visual, privacy-first packet capture analyzer that runs entirely in your
browser. Open a PCAP or PCAPNG file and see who talked to whom, replay the traffic over time,
and focus on everything one device did. Nothing is uploaded.

## Highlights

- **Topology:** devices and IP endpoints as a 2D or 3D map. Size shows traffic, rings show the
  protocol mix, and gateways are marked as observed (DHCP) or inferred. Large networks are
  grouped, with every grouped endpoint counted and searchable.
- **Network Time Machine:** replay the capture as recorded, at 0.5× to 100×. Step packet by
  packet, jump to new endpoints, skip idle stretches, and select a range on the traffic
  histogram. Busy moments become labelled aggregates with exact counts.
- **Device focus:** click a node and its partners gather around it. The panel lists every
  partner under the current filters, including those inside groups, with packet and byte
  counts. Esc restores the exact layout.
- **Split view:** the topology beside the packet table and hex dump, with selection kept in sync.
- **Packets:** a virtualised table for millions of packets, a filter language and a layer tree
  linked to the hex dump.
- **Overview:** totals, traffic over time, protocols, top talkers, how "internal" was decided,
  capture file facts with SHA-256, and capture quality.

## Privacy and security

- The file is read and analysed in a Web Worker in your tab. No upload, no server-side
  processing, no analytics.
- The Content-Security-Policy allows only same-origin requests. The one dependency
  (3d-force-graph) is vendored.
- Captures are treated as hostile input. Lengths are bounds-checked, decoders never throw, and
  decoded text is never parsed as HTML.
- Credential header values (Authorization, Cookie and similar) are not stored or displayed
  outside the raw hex dump.

## Formats

PCAP (µs/ns, both byte orders) and PCAPNG. Ethernet (802.1Q/QinQ), Linux SLL/SLL2, BSD
loopback and raw IP. ARP, IPv4/IPv6, TCP, UDP, ICMP/ICMPv6/NDP, DNS/mDNS/LLMNR, DHCP,
HTTP/1.x, plus TLS, QUIC and SSH metadata.

## Performance (Apple M1)

1,000,000 packets analysed in 6.7 s with about 126 MB of index memory, opened to the topology
in 6.0 s in the browser. Playback holds 60 fps at 100× in 2D and 3D. See docs/BENCHMARKS.md.

## Known limitations

- Tested in Chromium only; Firefox and Safari are untested.
- No IP fragment or TCP stream reassembly, and no decryption.
- No 802.11 link type and no MAC vendor lookup.
- Up to 3 million packets by default (configurable), limited by the tab's memory.

The full list is in README.md and ROADMAP.md.

## Licence

PacketLens is released under the MIT License. The 3D view uses 3d-force-graph and its
dependencies (MIT, ISC and BSD-3-Clause); their notices are in `THIRD_PARTY_NOTICES.txt`,
which is also published with the site.

## Not in this release

Findings and threat detection (Phase 4) and any AI features are planned separately and not
part of 1.0.
