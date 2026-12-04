# Wardlab website

Static site for https://wardlab.lol (Cloudflare Worker + static assets).

- `public/` is the site: home, `/firewall` (live pre-sign demo) and `/quantum` (free key audit). Shared theme in `public/ward.css`.
- `src/worker.js` forwards `/api/*` to the Wardlab server, so the page never calls the backend host directly. Set `WARD_API_ORIGIN` in `wrangler.jsonc`.
- `dev.mjs` runs the same worker locally under Node: `node website/dev.mjs` (serves :8788, proxies to the server on :8787).
- On launch day, set `WARD_CA` at the bottom of `public/index.html` to the mint address.
