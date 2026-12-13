# Release checklist: v1.0

Status as of 14 December 2026. ✅ done · ⬜ open · ⛔ blocks the release.

## Licensing

- ✅ `LICENSE`: MIT, © 2026 Atharv Swapnil Patange (owner's choice), also deployed as
  `app/LICENSE.txt`
- ✅ `THIRD_PARTY_NOTICES.txt`: all 35 packages inside the vendored bundle, with licence files
  copied verbatim from the npm registry (integrity-checked); also deployed in `app/`; linked
  from the landing screen. Regenerate with `node tools/third_party_notices.mjs`
- ✅ `tests/js/notices.test.mjs` keeps the copies identical and tied to the vendored file's hash
- ✅ No other third-party code or assets are committed. The legacy live mode *uses* scapy
  (GPL-2.0-only), installed separately from `legacy/requirements.txt`; no scapy code is
  distributed

## Code and tests

- ✅ Phase 3A (`0674127`) and Phase 3B (`223e894`) committed separately
- ✅ `node --test 'tests/js/*.test.mjs'` passes
- ✅ Legacy suite passes: `cd legacy && ../.venv/bin/python -m unittest discover -s tests`
- ✅ No debug hooks (`TEMP-DEBUG`, `__pl`, `debugger`) in `app/js`
- ✅ No real captures in the repository: only synthetic ones, with documentation addresses
- ✅ Clean checkout: clone, run the tests, serve `app/`, open the sample

## Privacy and security (see SECURITY.md, "Release review")

- ✅ No network APIs except the same-origin sample fetch; requests checked in the browser
- ✅ CSP without `unsafe-inline` / `unsafe-eval`; vendored dependency loaded from `'self'`
- ✅ No HTML sinks for decoded strings; malformed-input tests and a 720-case mutation run
- ✅ The analysis worker is terminated and its state dropped when a capture is closed or replaced

## Browsers

- ✅ Chromium (the engine in the app's built-in browser, macOS, Apple M1)
- ⬜ Chrome, Edge (expected to match Chromium, but not tested yet)
- ⬜ Firefox (module workers, WebGL, `roundRect`, `:has()`)
- ⬜ Safari (module workers need Safari 15+, `:has()` needs 15.4+)

## Deployment

- ⬜ Pick a host: GitHub Pages, Cloudflare Pages or AWS Amplify (docs/DEPLOYMENT.md)
- ⬜ Send the security headers where the host allows it (`frame-ancestors` only works as a header)
- ⬜ After deploying, open DevTools → Network: only the site's own files are requested
- ⬜ Check that the SHA-256 shown in Overview matches `shasum -a 256` of a test file

## Publishing

- ⬜ Push the commits (the owner pushes)
- ⬜ Tag `v1.0.0` and create the GitHub release from docs/RELEASE_NOTES_v1.0.md
- ⬜ Add the site's URL to the repository description and README
