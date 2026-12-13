# Deploying the analyzer

The analyzer (`app/`) is a static site: HTML, CSS and ES modules, with no build step and
no server-side code. Deploying it means serving the `app/` directory over HTTPS.

> **Licences travel with the site.** `app/` contains `LICENSE.txt` (PacketLens, MIT) and
> `THIRD_PARTY_NOTICES.txt` (the libraries inside `vendor/3d-force-graph.min.js`). Deploy the
> whole `app/` directory so both are published; the landing screen links to them.

## Requirements of the hosting

- **Serve over http(s).** Opening `index.html` from disk doesn't work, because browsers don't
  start module Web Workers from `file://` URLs.
- **`.js` files served as `text/javascript`.** Every common static host does this.
- **Nothing else.** No server code, no database, no environment variables.

## Locally

```bash
python3 -m http.server 8090 --bind 127.0.0.1 --directory app
```

## GitHub Pages

1. Repository → Settings → Pages → Source: *GitHub Actions*.
2. Add `.github/workflows/pages.yml` (not in the repository yet; adding it is the owner's call):

```yaml
name: Deploy analyzer to GitHub Pages
on:
  push:
    branches: [main]
  workflow_dispatch:
permissions:
  contents: read
  pages: write
  id-token: write
concurrency:
  group: pages
  cancel-in-progress: true
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment:
      name: github-pages
      url: ${{ steps.deployment.outputs.page_url }}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/configure-pages@v5
      - uses: actions/upload-pages-artifact@v3
        with:
          path: app
      - id: deployment
        uses: actions/deploy-pages@v4
```

   Pin the actions to commit SHAs if you want to rule out a moved tag.

The site is then served from `https://<user>.github.io/<repo>/`. All paths in the app are
relative, so a sub-path works.

GitHub Pages can't set custom response headers. The app's Content-Security-Policy is
therefore also delivered in a `<meta>` tag in `index.html` (see below).

## Cloudflare Pages

- Build command: none. Output directory: `app`.
- To add response headers, create `app/_headers` (Cloudflare reads it; other hosts ignore it):

```
/*
  Content-Security-Policy: default-src 'self'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=()
```

## AWS Amplify (static hosting)

Connect the repository (or upload a zip of `app/` with *Deploy without Git*). With a
repository, use this build settings file (`amplify.yml` at the root, or paste it in the console):

```yaml
version: 1
frontend:
  phases:
    build:
      commands: []
  artifacts:
    baseDirectory: app
    files:
      - '**/*'
```

Add the same headers under *Hosting → Custom headers* (pattern `**/*`). Amplify serves `.js`
with a JavaScript MIME type by default.

## Security headers

`index.html` already carries a CSP `<meta>` tag. It allows only the site's own scripts,
styles and worker, and `connect-src 'self'`, so the page can't send capture data to another
origin even if a bug tried to. Hosts that support response headers should also send the
headers above. `frame-ancestors` only works as a header, not in the meta tag.

## Checking a clean checkout before deploying

This was done for the v1.0 release preparation (see docs/RELEASE_CHECKLIST.md):

```bash
git clone <repository> packetlens-check
cd packetlens-check
node --test 'tests/js/*.test.mjs'
python3 -m http.server 8090 --bind 127.0.0.1 --directory app
```

Then open the site, press *Try the interactive sample*, and use 2D, 3D, playback and focus.
Only the files under `app/` are deployed. `tests/`, `tools/`, `legacy/` and `docs/` are not needed by the site.

## Checking a deployment

1. Open the site and the browser's developer tools → Network.
2. Open a capture. No requests should appear apart from the site's own files, and the
   synthetic sample if you clicked it.
3. Confirm that the SHA-256 shown in Overview → Capture file matches `shasum -a 256 <file>`.
