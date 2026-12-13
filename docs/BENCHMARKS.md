# Benchmarks

All numbers below were **measured**, not estimated, with `node --expose-gc tools/bench.mjs`
on 2026-12-13.

**Machine:** Apple M1, 8 cores, 8 GB RAM, Node v24.13.1, engine `2.0.0-phase1`.

**Input:** synthetic Ethernet PCAPs written by the script, all with documentation addresses:
200 local hosts and 250 remote ones; 5 % ARP, 15 % DNS queries, 10 % UDP/443 and 70 % TCP/443
with 0–1,400-byte payloads. They are read back from disk with `fs.openAsBlob`, which uses the
same `Blob.slice()` path as the browser.

| Packets | File | Analyse (read + decode + index + summary) | Rate | Heap retained after analysis | Process RSS | Filter `tcp and ip==203.0.113.0/25 and not syn` | 200 table rows (re-read + re-decode) | Hosts / flows |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 10,000 | 4 MB | 0.11 s (summary 21 ms) | 91,235 pkt/s | 15 MB | 134 MB | 2 ms | 3 ms | 450 / 9,000 |
| 100,000 | 43 MB | 0.70 s (summary 61 ms) | 142,272 pkt/s | 46 MB | 448 MB | 6 ms | 7 ms | 450 / 60,500 |
| 1,000,000 | 432 MB | 6.69 s (summary 150 ms) | 149,583 pkt/s | 126 MB | 503 MB | 37 ms | 15 ms | 450 / 224,357 |

How to read the columns:

- **Heap retained** is what the analysis keeps for the open capture: the per-packet columns
  (about 60 bytes per packet), the host, device, conversation and flow tables, and statistics.
  It scales with the number of packets and flows, not with file size, because packet bytes
  aren't kept. They're re-read from the file when a table row or packet detail is shown.
- **RSS** includes Node itself and the read buffers.
- The **table rows** column is what scrolling costs: each visible page of 200 rows is read
  from the file and decoded again.

## Topology pipeline

`node --expose-gc tools/bench_graph.mjs` (Node 24.13.1, Apple M1, 8 GB). Raw-IP captures with a
skewed host popularity, so every internal address is an IP endpoint without a device (the case
that used to bypass the old topology budget). Default limits: 150 local, 50 external.

| Packets | IP endpoints | Drawn nodes | Edges | Grouped (local / ext) | Analyse | Mapping | Graph | Graph (DNS only) | Layout 3D | Layout 2D | Search | `node==` filter | All packets attributed |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:-:|
| 10,000 | 1,268 | 202 | 1,676 | 350 / 718 | 105 ms | 2 ms | 18 ms | 11 ms | 322 ms | 205 ms | 1 ms | 1 ms | yes |
| 170,000 | 5,324 | 202 | 4,598 | 4,406 / 718 | 1.12 s | 5 ms | 60 ms | 10 ms | 138 ms | 88 ms | 2 ms | 2 ms | yes |
| 1,000,000 | 8,046 | 202 | 6,338 | 7,128 / 718 | 9.63 s | 17 ms | 194 ms | 114 ms | 150 ms | 98 ms | 27 ms | 13 ms | yes |

- The drawn node count stays at the limit (150 + 50 + 2 groups) however many endpoints exist.
- *All packets attributed* checks that edge packets + same-node packets + unplaced packets equal
  the packet count.
- The 10k layout is slower than the 170k one because the first call includes JIT warm-up.
- Analysis of these captures is slower per packet than the mixed capture above (9.6 s vs 6.7 s
  for 1M) because each packet is a new IP pair far more often.

**In the browser** (the app's built-in browser pane, Chromium, same machine): the 170,000-packet
capture (33 MB) reached the packet table 0.9 s after the file was chosen and a fully laid-out
3D topology 3.2 s after; main-thread JS heap afterwards was 57 MB (the index lives in the worker).

## Not measured yet

- **Rendering frame rates** (3D orbit, 2D pan/zoom). The test browser pane throttles animation
  frames, so its numbers would be wrong; this needs a normal browser window and a profiler.

- **In-browser analysis at 1M+ packets.** Only the 170k load above was timed in a browser.
- **Real-world traffic mixes.** Captures dominated by many short flows (scans, DNS floods) create
  more flow records per packet than the mix above.
- **Captures above ~3 million packets.** The default limit is 3,000,000 indexed packets
  (Settings → Maximum packets). Above the limit analysis stops with a visible notice.

## A bug the benchmark found

The first run never finished: 2,000 packets took over 1,000 seconds. A CPU profile showed
`Columns.ensure` reallocating every column on every packet. The column named `cap` (captured
length) overwrote the capacity field of the same name, so the "do we need to grow?" check
compared a number with a typed array and always grew. The capacity now has a reserved name,
and a regression test indexes 70,000 packets past the initial capacity
(`tests/js/analysis.test.mjs`). Indexing 3,000 packets went from 3,365 ms to 54 ms.
