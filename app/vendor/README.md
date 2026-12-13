# Vendored dependencies

Served from this folder so the analyzer makes no network requests. The files are unmodified copies of
published releases.

| File | Package | Version | Source | Licence | SHA-256 |
|---|---|---|---|---|---|
| `3d-force-graph.min.js` | [3d-force-graph](https://github.com/vasturiano/3d-force-graph) | 1.80.3 | npm registry tarball, `dist/` | MIT (`3d-force-graph.LICENSE`) | `fd64043e151d161e2d88dcd6caeddabf55a314ee8b98f64f0db5d9d02596f634` |

The bundle includes its dependencies: three.js (MIT), three-forcegraph, three-render-objects,
kapsule, float-tooltip, d3-force-3d, d3-* (ISC), ngraph.* (BSD-3-Clause), polished (MIT),
preact (MIT), tinycolor2 (MIT), accessor-fn, index-array-by, data-bind-mapper (MIT). All are
permissive licences that allow redistribution **with their notices**.

**Open item before a public release:** the minified bundle does *not* carry those notices (it has
no copyright headers), and only `3d-force-graph.LICENSE` is in this folder. A
`THIRD_PARTY_NOTICES.md` with the licence text and copyright line of each bundled package is
still needed. The direct dependencies of 3d-force-graph 1.80.3 are `accessor-fn`, `kapsule`,
`three`, `three-forcegraph` and `three-render-objects`; their own dependencies make up the rest
of the list above. Collecting the texts means downloading those packages' licence files, which
hasn't been done yet.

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
two files, update the table above (version and SHA-256), and re-run the browser checks.
