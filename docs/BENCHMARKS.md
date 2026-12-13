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

## Time Machine

`node --expose-gc tools/bench_timeline.mjs` (Node 24.13.1, Apple M1, 8 GB, 2026-12-13), with
the 200,000-packet scan limit per batch. Raw-IP synthetic captures (documentation and private
addresses); the 3-day capture has five 12-hour silent gaps; the out-of-order one has 10 % of
packets up to 200 ms early. Random positions; batch windows are what the player asks for
(2 s of wall time × speed).

| Capture | Packets | Span | In order | Index build | Index size | Heap Δ | Seek med / p95 | Events |
|---|---:|---:|:-:|---:|---:|---:|---:|---:|
| 10k | 10,000 | 3 s | yes | 2.02 ms | 0.18 MB (17.5 B/pkt) | 0.2 MB | 0.17 / 0.67 µs | 9,996 |
| 170k | 170,000 | 46 s | yes | 21 ms | 2.91 MB (17.1 B/pkt) | 2.9 MB | 0.21 / 0.58 µs | 169,912 |
| 1M | 1,000,000 | 270 s | yes | 132 ms | 17.02 MB (17.0 B/pkt) | 17.0 MB | 0.37 / 0.71 µs | 998,215 |
| 3 days, idle gaps | 200,000 | 3.00 d | yes | 47 ms | 3.41 MB (17.1 B/pkt) | 3.4 MB | 0.083 / 0.12 µs | 199,796 |
| 10% out of order | 170,000 | 46 s | no | 44 ms | 2.91 MB (17.1 B/pkt) | 2.9 MB | 0.58 / 1.21 µs | 169,917 |

| Capture | Histogram whole (800 bins) | 1% zoom | cached | DNS-filtered whole | Event lookup med / p95 | Idle gaps ≥ 1 h |
|---|---:|---:|---:|---:|---:|---:|
| 10k | 0.82 ms | 0.037 ms | 0.009 ms | 0.72 ms | 0.21 / 0.67 µs | 0 (0.27 ms) |
| 170k | 15 ms | 0.043 ms | 0.003 ms | 6.09 ms | 0.25 / 0.58 µs | 0 (0.82 ms) |
| 1M | 62 ms | 1.62 ms | 0.018 ms | 63 ms | 0.54 / 1.87 µs | 0 (38 ms) |
| 3 days, idle gaps | 20 ms | 0.051 ms | 0.003 ms | 22 ms | 0.13 / 0.17 µs | 6 (1.93 ms) |
| 10% out of order | 14 ms | 0.076 ms | 0.007 ms | 6.44 ms | 0.33 / 1.04 µs | 0 (6.56 ms) |

| Capture | Batch 1× (2 s) med / max | 10× (20 s) med / max | 100× (200 s) med / max | Max kept / mode at 100× | Window graph 1% / 10% / full |
|---|---:|---:|---:|---:|---:|
| 10k | 1.02 / 3.18 ms | 0.59 / 1.45 ms | 0.76 / 1.98 ms | 9793 / aggregate | 1.17 / 1.02 / 4.75 ms |
| 170k | 1.25 / 3.43 ms | 12 / 15 ms | 14 / 25 ms | 166150 / aggregate | 2.37 / 4.08 / 33 ms |
| 1M | 1.47 / 6.23 ms | 10 / 15 ms | 30 / 37 ms | 199824 / aggregate | 4.90 / 20 / 121 ms |
| 3 days, idle gaps | 0.000 / 0.004 ms | 0.000 / 0.002 ms | 0.000 / 0.002 ms | 0 / packets | 0.37 / 0.27 / 38 ms |
| 10% out of order | 1.37 / 3.79 ms | 12 / 215 ms | 14 / 28 ms | 165103 / aggregate | 3.44 / 6.26 / 30 ms |

- **Index size** is the extra memory for the timeline: about 17 bytes per packet (sorted order,
  times and event positions), confirmed by the heap difference.
- **Events** here are almost one per packet because every synthetic packet uses a new source
  port (a new flow). The timeline therefore jumps to *new endpoints* by default.
- **Batches at 100×** are capped by the 200k-packet scan limit (max kept 199,824 on 1M). Before
  the limit, the 1M worst case was 602 ms; now 37 ms. The 215 ms maximum at 10× on the
  out-of-order capture was a single outlier in 40 runs (the median is 12 ms), most likely
  garbage collection.
- **3-day capture batches** are near zero because most random positions fall in silent gaps.
- `tests/js/timeline.test.mjs` checks that consecutive bounded batches on a 30,000-packet capture
  (cut short more than 10 times) cover every packet exactly once.

### In the browser (playback)

The app's built-in browser pane (Chromium), same machine, window 1280 × 800 and visible. Frame
rates were counted with `requestAnimationFrame` over 3 s of playback, starting 5 s into the
capture. *Accounting* checks `packets = kept + no endpoint + same node + filtered` and
`kept = drawn + hidden + not animated`.

| Capture | Open (to topology) | Speed | 2D fps | 3D fps | Worst frame | Max particles in flight | Not animated | Accounting |
|---|---:|---:|---:|---:|---:|---:|---:|:-:|
| sample, 191 packets | – | 1× | 60.5 | – | 27 ms | 12 | 0 | yes |
| 170,000 packets, 33 MB | 1.2 s | 1× | 60.7 | – | 18 ms | 1,432 | 0 | yes |
| | | 10× | 60.3 | – | 27 ms | 3,000 | 312 | yes |
| | | 100× | 60.3 | – | 18 ms | 3,000 | 6,500 | yes |
| 1,000,000 packets, 204 MB | 6.0 s | 1× | 60.3 | 60.3 | 19 ms | 1,112 | 0 | yes |
| | | 10× | 60.3 | 60.3 | 17 ms | 2,719 | 0 | yes |
| | | 100× | 60.3 | 60.3 | 18 ms | 3,000 | 26,948 | yes |

With the 3D render loop running (pointer moving over the view) at 10× on 1M: 60.0 fps.
The display refresh rate is 60 Hz, so 60 fps is the ceiling.

Round trips to the worker during 1M-packet playback, measured at the message level:
seek (packets processed) median 0.5 ms, max 37 ms (n = 44); histogram zoom median 8.6 ms,
max 17.7 ms (n = 10); 100× batch median 45 ms, max 177 ms (n = 5). Switching to *Active in
window* rebuilt the window graph in 42–120 ms.

### Release review re-check (aggregate labels)

After the `×N` labels were limited to one per edge and direction, at most 10, without overlaps:
170,000-packet capture, 2D, 100×, 2.5 s sample in the built-in Chromium browser (M1):
**60.8 fps, worst frame 19 ms**, 1,500 particles in flight.

## Device Focus Mode

Built-in browser pane (Chromium), Apple M1, visible window, frame intervals counted with
`requestAnimationFrame` over 1 s per action. Transitions are 600 ms (eased).

| Capture / graph | Action | 2D fps · median · worst frame | 3D fps · median · worst frame |
|---|---|---|---|
| Sample (7 drawn nodes) | enter / switch / leave | 60 · 16.7 ms · 18 ms | 60 · 16.7 ms · 22–65 ms (65 ms once, leaving *Hide others*) |
| 170,000 packets, 71 drawn nodes, hub with 71 partners (40 placed, 31 folded) | enter | 63 · 16.7 ms · 21.5 ms | 62 · 16.7 ms · 24.6 ms |
| | place all 71 | 63 · 16.6 ms · 17.6 ms | – |
| | switch to another node | 62 · 16.7 ms · 18.3 ms | 63 · 16.7 ms · 17.5 ms |
| | playback at 10× while focused | 61 · 16.7 ms · 18.4 ms | 62 · 16.6 ms · 17.1 ms |
| | leave | 62 · 16.7 ms · 17.6 ms | 62 · 16.7 ms · 16.9 ms |

- Measured transition lengths: 558–600 ms. Six selections 80 ms apart never moved a node more
  than 12.6 layout units between two frames (no jumps).
- After leaving, every node's display position is the layout's own position object, and the 3D
  overlay was pixel-identical to before focusing.

## Not measured yet

- **Other browsers and slower machines.** All frame rates are from Chromium on an M1.
- **The embedded pane when hidden.** When it's behind another tab, the browser throttles
  animation frames to about 1 per second (measured with an empty loop), so playback crawls.
  That's the browser's background throttling, not the app.
- **Real-world traffic mixes.** Captures dominated by many short flows (scans, DNS floods) create
  more flow records per packet than the mixes above.
- **Captures above ~3 million packets.** The default limit is 3,000,000 indexed packets
  (Settings → Maximum packets). Above the limit analysis stops with a visible notice.

## A bug the benchmark found

The first run never finished: 2,000 packets took over 1,000 seconds. A CPU profile showed
`Columns.ensure` reallocating every column on every packet. The column named `cap` (captured
length) overwrote the capacity field of the same name, so the "do we need to grow?" check
compared a number with a typed array and always grew. The capacity now has a reserved name,
and a regression test indexes 70,000 packets past the initial capacity
(`tests/js/analysis.test.mjs`). Indexing 3,000 packets went from 3,365 ms to 54 ms.
