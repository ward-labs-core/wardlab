// On startup, create or update the Helius webhook so it points at this server and
// watches every address in the config. Uses Railway's public domain automatically.
import type { WardConfig } from "./types.ts";

export async function ensureWebhook(config: WardConfig): Promise<void> {
  const key = process.env.HELIUS_API_KEY;
  const secret = process.env.WEBHOOK_SECRET;
  const host = process.env.PUBLIC_URL || (process.env.RAILWAY_PUBLIC_DOMAIN ? `https://${process.env.RAILWAY_PUBLIC_DOMAIN}` : "");
  if (!key || !secret || !host) {
    console.warn("[webhook] Skipping Helius setup: need HELIUS_API_KEY, WEBHOOK_SECRET and a public domain.");
    return;
  }
  const url = `${host.replace(/\/$/, "")}/webhook`;
  const api = "https://api.helius.xyz/v0/webhooks";
  const body = {
    webhookURL: url,
    transactionTypes: ["ANY"],
    accountAddresses: config.watch.map((w) => w.address),
    webhookType: "enhanced",
    authHeader: secret,
  };
  try {
    const listRes = await fetch(`${api}?api-key=${key}`);
    const existing = listRes.ok ? ((await listRes.json()) as { webhookID: string; webhookURL: string }[]) : [];
    const match = Array.isArray(existing) ? existing.find((w) => w.webhookURL === url) : undefined;
    const res = await fetch(match ? `${api}/${match.webhookID}?api-key=${key}` : `${api}?api-key=${key}`, {
      method: match ? "PUT" : "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const text = await res.text();
    if (!res.ok) {
      console.error(`[webhook] Helius returned ${res.status}: ${text.slice(0, 300)}`);
      return;
    }
    console.log(`[webhook] ${match ? "Updated" : "Created"} Helius webhook -> ${url} watching ${body.accountAddresses.length} addresses`);
  } catch (e) {
    console.error("[webhook] Setup failed:", (e as Error).message);
  }
}
