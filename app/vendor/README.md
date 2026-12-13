# Vendored dependencies

Served from this folder so the analyzer makes no network requests. The files are unmodified copies of
published releases.

| File | Package | Version | Source | Licence | SHA-256 |
|---|---|---|---|---|---|
| `3d-force-graph.min.js` | [3d-force-graph](https://github.com/vasturiano/3d-force-graph) | 1.80.3 | npm registry tarball, `dist/` | MIT (`3d-force-graph.LICENSE`) | `fd64043e151d161e2d88dcd6caeddabf55a314ee8b98f64f0db5d9d02596f634` |

## Licences of the bundled code

The bundle is one file that contains 3d-force-graph and its whole runtime dependency tree:
35 packages, 21 under MIT, 10 under ISC (d3) and 4 under BSD-3-Clause (ngraph). The minified
file carries no copyright headers, so the notices are shipped next to it:

- `app/THIRD_PARTY_NOTICES.txt` (deployed with the site; identical to the repository root's
  `THIRD_PARTY_NOTICES.txt`) lists every package, version and declared licence, followed by
  each package's licence file **copied verbatim** from the package published on the npm
  registry. Each tarball was checked against the registry's integrity hash.
- `3d-force-graph.LICENSE`, the upstream licence file, stays here unchanged.

The build doesn't record which dependency versions went into it. The versions are
reconstructed from the registry as the newest release of each range published no later than
3d-force-graph 1.80.3 (27 November 2026). The three.js revision stamped in the bundle (187)
matches the resolved `three@0.187.0`. The same file was verified as byte-identical to the
published 1.80.3 `dist/3d-force-graph.min.js`.

Regenerate with `node tools/third_party_notices.mjs` (network access to registry.npmjs.org)
whenever the bundle is updated. `tests/js/notices.test.mjs` fails if the notices no longer
match the vendored file or the copies differ.

## How PacketLens uses it (security notes)

- Loaded on demand with a `<script>` tag from `'self'`, only when 3D mode is used. The 2D view
  and the fallback when WebGL is unavailable don't load it.
- Positions are computed by PacketLens (`js/core/layout.js` in a worker) and passed in fixed;
  the library's own simulation is not run. Its ngraph engine generates code with `new Function`,
  which the Content Security Policy blocks (no `'unsafe-eval'`); PacketLens never selects it.
- Its hover labels set `innerHTML`; PacketLens disables them (`nodeLabel`/`linkLabel` empty) and
  draws its own labels with `textContent`, so decoded capture strings never reach HTML parsing.
- It injects a `<style>` element, which the CSP (`style-src 'self'`) blocks; the few rules it needs
  are in `css/app.css`.

To update: download the new release tarball, check its licence and dependency list, replace the
two files, update the table above (version and SHA-256), set the version in
`tools/third_party_notices.mjs` and run it, then re-run the tests and the browser checks.
