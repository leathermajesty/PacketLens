# Contributing

> PacketLens is under the [MIT License](LICENSE). By contributing you agree that your
> contribution is licensed under it too. Please open an issue before starting a larger
> contribution.

## Ground rules

- **No real network data.** Captures, screenshots, tests and docs use documentation
  addresses only: IPv4 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 (RFC 5737), IPv6
  2001:db8::/32 (RFC 3849), MACs 00:00:5e:00:53:xx (RFC 7042). Locally administered MACs like
  02:00:5e:00:53:xx are fine too.
- **Evidence first.** Anything the analyzer concludes carries its source (`observed` /
  `inferred`, the reason and the packet number). Don't present a guess as a fact. A device's
  first appearance in a capture is not when it joined the network.
- **Unsupported means unsupported.** If a protocol isn't decoded, say so; never make up
  fields. Port-based protocol names are flagged as such.
- **Untrusted input.** Check every length against the bytes available, never throw out of a
  decoder, and never put packet text into `innerHTML`.
- **No dependencies or build step** in `app/` without a discussion first. The analyzer has to
  stay deployable as plain static files.
- **Nothing leaves the browser.** No analytics, CDNs, fonts or remote calls.

## Layout

```
app/js/core/   engine, no DOM: reader (PCAP/PCAPNG), linktypes, decode (L2-L4), l7 (DNS, DHCP,
               TLS, QUIC, HTTP, SSH), analyzer (index + summary), filter, pipeline, sha256, addr
app/js/ui/     views: dom helpers, packets (virtual table + details), topology, overview/...
app/js/worker.js  worker message protocol (ARCHITECTURE.md §6)
tests/js/      node --test suites;  tests/fixtures/  generated captures + scapy expectations
tools/         make_fixtures.py, crosscheck_tcpdump.mjs, bench.mjs
legacy/        the archived Python live mode (tests in legacy/tests)
```

## Before sending a change

```bash
node --test 'tests/js/*.test.mjs'                      # analyzer tests
node tools/crosscheck_tcpdump.mjs tests/fixtures/protocols.pcap samples/demo.pcap
(cd legacy && ../.venv/bin/python -m unittest discover -s tests)   # live-mode tests
```

To add a protocol:

1. Add packets to `tools/make_fixtures.py`, including what scapy decodes into `expected.json`.
2. Run `.venv/bin/python tools/make_fixtures.py`.
3. Extend the decoder, add assertions in `tests/js/crosscheck.test.mjs` or
   `tests/js/decode.test.mjs`, and add a truncation/malformed case.
4. Update the protocol list in README.md and the status in ROADMAP.md.

If a change affects speed, run `node --expose-gc tools/bench.mjs` and update
docs/BENCHMARKS.md with the measured numbers.
