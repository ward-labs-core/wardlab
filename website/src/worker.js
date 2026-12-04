// Serves the static site, and forwards /api/* to the Wardlab server so the page never
// talks to the backend host directly.
// Public site path -> Wardlab server path.
const ROUTES = {
  "/api/quantum-audit": "/v1/public/quantum-audit",
  "/api/firewall-demo": "/v1/public/firewall-demo",
};

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const route = ROUTES[url.pathname];
    if (route) {
      if (request.method !== "POST") return json({ error: "Use POST." }, 405);
      const body = await request.text();
      if (body.length > 2000) return json({ error: "Request too large." }, 413);
      try {
        const upstream = await fetch(`${env.WARD_API_ORIGIN}${route}`, {
          method: "POST",
          headers: { "content-type": "application/json", "x-ward-client-ip": request.headers.get("cf-connecting-ip") || "" },
          body,
        });
        return new Response(upstream.body, {
          status: upstream.status,
          headers: { "content-type": "application/json", "cache-control": "no-store" },
        });
      } catch {
        return json({ error: "Couldn't reach Wardlab. Try again in a minute." }, 502);
      }
    }
    if (url.pathname.startsWith("/api/")) return json({ error: "Not found." }, 404);
    return env.ASSETS.fetch(request);
  },
};

const json = (data, status) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
