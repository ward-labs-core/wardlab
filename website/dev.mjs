// Local preview: runs the real Cloudflare worker (src/worker.js) under Node.
// Static files come from ./public (with Cloudflare's /quantum -> quantum.html style routing);
// /api/* goes through the worker to the WARD server at WARD_API_ORIGIN (default http://localhost:8787).
//   node website/dev.mjs        -> http://localhost:8788
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import worker from "./src/worker.js";

const ROOT = fileURLToPath(new URL("./public/", import.meta.url));
const PORT = Number(process.env.PORT || 8788);
const TYPES = { ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".json": "application/json" };

const ASSETS = {
  async fetch(request) {
    let path = decodeURIComponent(new URL(request.url).pathname);
    if (path.endsWith("/")) path += "index.html";
    else if (!extname(path)) path += ".html";
    const file = normalize(join(ROOT, path));
    if (!file.startsWith(ROOT)) return new Response("Not found", { status: 404 });
    try {
      return new Response(await readFile(file), { headers: { "content-type": TYPES[extname(file)] || "application/octet-stream" } });
    } catch {
      return new Response("Not found", { status: 404 });
    }
  },
};
const env = { ASSETS, WARD_API_ORIGIN: process.env.WARD_API_ORIGIN || "http://localhost:8787" };

createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = chunks.length ? Buffer.concat(chunks) : undefined;
  const request = new Request(`http://localhost:${PORT}${req.url}`, {
    method: req.method,
    headers: { ...req.headers, "cf-connecting-ip": "127.0.0.1" },
    body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
  });
  const out = await worker.fetch(request, env);
  res.writeHead(out.status, Object.fromEntries(out.headers));
  res.end(Buffer.from(await out.arrayBuffer()));
}).listen(PORT, () => console.log(`WARD site on http://localhost:${PORT} (api -> ${env.WARD_API_ORIGIN})`));
