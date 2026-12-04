// Registers (or updates) a Helius enhanced webhook for every address in ward.config.json.
import "../src/env.ts";
// Usage: npm run register-webhook -- https://your-server.example.com/webhook
import { loadConfig } from "../src/config.ts";

const url = process.argv[2];
const key = process.env.HELIUS_API_KEY;
const secret = process.env.WEBHOOK_SECRET;
if (!url || !key || !secret) {
  console.error("Usage: HELIUS_API_KEY=… WEBHOOK_SECRET=… npm run register-webhook -- https://your-server/webhook");
  process.exit(1);
}

const config = loadConfig();
const body = {
  webhookURL: url,
  transactionTypes: ["ANY"],
  accountAddresses: config.watch.map((w) => w.address),
  webhookType: "enhanced",
  authHeader: secret,
};

const api = `https://api.helius.xyz/v0/webhooks`;
const existing = (await (await fetch(`${api}?api-key=${key}`)).json()) as { webhookID: string; webhookURL: string }[];
const match = Array.isArray(existing) ? existing.find((w) => w.webhookURL === url) : undefined;

const res = await fetch(match ? `${api}/${match.webhookID}?api-key=${key}` : `${api}?api-key=${key}`, {
  method: match ? "PUT" : "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});
const out = await res.json();
if (!res.ok) {
  console.error("Helius error:", out);
  process.exit(1);
}
console.log(`${match ? "Updated" : "Created"} webhook ${out.webhookID} watching ${body.accountAddresses.length} addresses.`);
