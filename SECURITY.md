# Security

## Reporting a vulnerability

Please report security problems privately via GitHub's *Report a vulnerability*
(Security → Advisories) on this repository rather than in a public issue. Include a capture
that triggers the problem **only if it's synthetic** or you have the right to share it.

## Privacy model of the analyzer

- Captures are read and analysed **in the browser** (in a Web Worker). There is no upload,
  no server-side processing and no telemetry. The one third-party library (3d-force-graph,
  MIT, for the 3D view) is vendored in `app/vendor/` with its version, licence and SHA-256
  recorded, and is loaded from the same origin only when 3D is used.
- The page's Content-Security-Policy sets `connect-src 'self'`, so the page can't make
  requests to other origins.
- The capture file is only read. The analysis lives in memory and is gone when the tab is
  closed or another file is opened. The only things stored are the settings (local subnets,
  limits, theme) and the 2D/3D choice, in `localStorage`. *Settings → Clear all local data* removes them.
- The SHA-256 of the file is computed while reading, so findings can be tied to an exact file.

## Captures are untrusted input

Packet contents are attacker-controlled. The engine is written on that assumption:

- Every length field is checked against the bytes that are actually there. Records over
  16 MiB, or packets over 1 MiB, are rejected, never allocated. DNS name compression is
  loop-guarded and record counts are capped.
- Decoders never throw on bad data. Problems become *malformed*, *truncated*, *unsupported* or
  *recognised but not decoded* notes on the packet, with the file offset for container errors.
  Tests feed random bytes and every byte-truncation of every fixture packet through the
  decoders.
- Text from packets is always inserted with `textContent` and DOM APIs. The UI never assigns
  `innerHTML` or uses `eval`, and printable-text extraction caps lengths.
- Parsing runs in a worker and can be cancelled. Tables are virtualised, so a large capture
  can't freeze the page.
- Packet contents are never treated as instructions.

## Secrets in captures

- HTTP `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key` and
  `X-Auth-Token` headers are recorded as *present*. Their values aren't stored in the
  analysis, shown in the details tree or used in filters.
- The **hex dump** shows the raw bytes of the packet you open, as Wireshark does, so a
  plaintext secret in a packet is visible there. Planned reports and exports will
  not include packet bytes or plaintext credentials.
- TLS is never decrypted. A PCAPNG Decryption Secrets Block is counted and reported, not used.

## Known limitations

- There is no sandboxing beyond the browser's own. A bug in a decoder could at worst produce
  wrong analysis results or exhaust the tab's memory. It can't reach other sites (CSP) or
  your file system.
- `localStorage` settings are readable by anything served from the same origin. Host the
  analyzer on an origin of its own.

- The CSP is unchanged by the 3D view: no `unsafe-eval` (the library's code-generating layout
  engine is never selected) and no `unsafe-inline` styles (its injected stylesheet is blocked,
  which the browser console reports; the rules it needs are in `app.css`). Decoded strings reach
  the graph only as canvas text or `textContent`; the library's HTML tooltips are disabled.

## Release review (December 2026, before v1.0)

What was checked, and how:

| Check | Result |
|---|---|
| Network use in `app/js` | One `fetch`, for the bundled synthetic sample (`samples/demo.pcap`, same origin, only when that button is pressed). No `XMLHttpRequest`, `WebSocket`, `sendBeacon`, `EventSource` or remote imports. |
| Network use in the browser | During a session that opened the sample, a 170k-packet and a 1M-packet capture, used 2D, 3D, playback and focus mode: 264 requests, all `GET`s of the site's own files. Nothing was sent anywhere. |
| Remote URLs | None in `index.html`, `css/` or `js/`. The vendored bundle contains only documentation links in comments and error messages (no requests to them). |
| Content-Security-Policy | `default-src 'self'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'`, with no `unsafe-inline` or `unsafe-eval`. |
| HTML injection | No `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` or `new Function` in PacketLens code. The library's HTML tooltips are switched off. |
| Malformed captures | The unit tests (random bytes, every byte truncation of every fixture packet) pass. A mutation run over the 6 test fixtures (720 cases: random byte flips, truncation, appended garbage) produced no unexpected exception, no hang and no impossible packet count. 43 of the cases were reported with *malformed* notes, as intended. |
| Clearing data | Opening another file or closing the capture terminates the analysis worker and drops its state. The layout worker is terminated too. Only the settings and the 2D/3D choice persist, in `localStorage`. |
| Dependency licences | All 35 packages inside the vendored bundle identified (MIT, ISC, BSD-3-Clause) and their licence files copied verbatim, after an integrity check, into `THIRD_PARTY_NOTICES.txt`, deployed with the site. PacketLens itself is MIT. See `app/vendor/README.md`. |

## Live mode (`legacy/`)

The live dashboard captures on your own interface, listens on 127.0.0.1 only, and actively
sends ARP requests for discovery and check-ins (use `--no-scan --checkin 0` to stay
passive). Only use it on networks you own or are allowed to test.
