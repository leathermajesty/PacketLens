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

## Not measured yet

- **In-browser numbers.** The engine is the same code, but the worker, structured cloning and
  rendering add cost. Planned for Phase 14 together with a browser benchmark page.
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
