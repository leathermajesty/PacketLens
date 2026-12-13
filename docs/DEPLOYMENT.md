# Deploying the analyzer

The analyzer (`app/`) is a static site: HTML, CSS and ES modules, with no build step and
no server-side code. Deploying it means serving the `app/` directory over HTTPS.

> **Before a public deployment:** the repository has no LICENSE file yet. The owner needs to
> choose one (see ARCHITECTURE.md, L11) before publishing the site or accepting contributions.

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
2. Add `.github/workflows/pages.yml` that uploads the `app/` directory with
   `actions/upload-pages-artifact` (with `path: app`) and deploys it with
   `actions/deploy-pages`.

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

Connect the repository, set the base directory to `app` and leave the build commands empty.
Add the same headers under *Custom headers*.

## Security headers

`index.html` already carries a CSP `<meta>` tag. It allows only the site's own scripts,
styles and worker, and `connect-src 'self'`, so the page can't send capture data to another
origin even if a bug tried to. Hosts that support response headers should also send the
headers above. `frame-ancestors` only works as a header, not in the meta tag.

## Checking a deployment

1. Open the site and the browser's developer tools → Network.
2. Open a capture. No requests should appear apart from the site's own files, and the
   synthetic sample if you clicked it.
3. Confirm that the SHA-256 shown in Overview → Capture file matches `shasum -a 256 <file>`.
