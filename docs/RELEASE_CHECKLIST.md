# Release checklist: v1.0

Status as of 13 December 2026. ✅ done · ⬜ open · ⛔ blocks the release.

## Blockers (owner decisions)

- ⛔ **Choose a licence and add `LICENSE`.** Without one the code isn't open source, even if
  the repository is public. This is the owner's decision; nothing has been chosen for you.
- ⛔ **Third-party notices for the vendored bundle.** `app/vendor/3d-force-graph.min.js`
  contains three.js and other MIT / ISC / BSD-3-Clause packages whose licences require their
  notices. Only 3d-force-graph's licence is included. Add `app/vendor/THIRD_PARTY_NOTICES.md`
  with each package's licence text and copyright line (needs those licence files to be
  downloaded; see `app/vendor/README.md`).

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
