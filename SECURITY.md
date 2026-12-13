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

## Live mode (`legacy/`)

The live dashboard captures on your own interface, listens on 127.0.0.1 only, and actively
sends ARP requests for discovery and check-ins (use `--no-scan --checkin 0` to stay
passive). Only use it on networks you own or are allowed to test.
