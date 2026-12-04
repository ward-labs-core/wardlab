import "./env.ts";
import express from "express";
import { timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
// Read at startup (works from source with tsx and from the esbuild bundle in dist/).
const dashboardHtml = readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
import { loadConfig } from "./config.ts";
import { createContext } from "./rules/index.ts";
import { AlertStore } from "./store.ts";
import { processTx } from "./pipeline.ts";
import { ensureWebhook } from "./webhookSetup.ts";
import type { EnhancedTx } from "./types.ts";
import { Connection, PublicKey } from "@solana/web3.js";
import { auditAddress, auditFleet, quantumRpcFromConnection, NOTES as QUANTUM_NOTES, type AddressReport, type AuditTarget } from "./quantum.ts";
import { PublicAuditGuard } from "./publicAudit.ts";
import { checkTransaction, rpcFromConnection, type CheckRequest } from "./check.ts";
import { parseDemoRequest, runFirewallDemo } from "./firewallDemo.ts";

const PORT = Number(process.env.PORT || 8787);
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || "";
const DASHBOARD_TOKEN = process.env.DASHBOARD_TOKEN || "";

const config = loadConfig();
const ctx = createContext(config);
const store = new AlertStore();
const app = express();
app.use(express.json({ limit: "5mb" }));

const safeEq = (a: string, b: string) => {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

// Process sequentially so the drain window sees transactions in order.
let queue: Promise<unknown> = Promise.resolve();

// Delivery stats since this process started, shown on /health, so a stalled webhook is visible.
const deliveries = { started: new Date().toISOString(), webhooks: 0, txs: 0, failed: 0, lastAt: null as string | null, lastTxAt: null as string | null };

app.post("/webhook", (req, res) => {
  if (!WEBHOOK_SECRET || !safeEq(req.get("authorization") ?? "", WEBHOOK_SECRET)) {
    return res.status(401).json({ error: "unauthorized" });
  }
  const txs: EnhancedTx[] = Array.isArray(req.body) ? req.body : [req.body];
  res.json({ ok: true, received: txs.length }); // ack fast; Helius retries slow endpoints
  deliveries.webhooks++;
  deliveries.txs += txs.length;
  deliveries.lastAt = new Date().toISOString();
  const newest = Math.max(...txs.map((t) => t?.timestamp ?? 0));
  if (newest > 0) deliveries.lastTxAt = new Date(newest * 1000).toISOString();
  console.log(`[webhook] received ${txs.length} tx${txs.length === 1 ? "" : "s"}: ${txs.map((t) => t?.signature?.slice(0, 8)).join(", ")}`);
  const ordered = [...txs].sort((a, b) => a.timestamp - b.timestamp);
  queue = queue.then(async () => {
    for (const tx of ordered) {
      try {
        await processTx(tx, { ctx, store });
      } catch (e) {
        deliveries.failed++;
        console.error("[webhook] failed on", tx?.signature, e);
      }
    }
  });
});

// ---- Pre-sign check API (the agent firewall) ----
const CHECK_API_KEY = process.env.CHECK_API_KEY || "";
const RPC_URL =
  process.env.SOLANA_RPC_URL ||
  (process.env.HELIUS_API_KEY ? `https://mainnet.helius-rpc.com/?api-key=${process.env.HELIUS_API_KEY}` : "https://api.mainnet-beta.solana.com");
const checkRpc = rpcFromConnection(new Connection(RPC_URL, "confirmed"));

app.post("/v1/check", async (req, res) => {
  if (!CHECK_API_KEY || !safeEq(req.get("x-api-key") ?? "", CHECK_API_KEY)) return res.status(401).json({ error: "unauthorized" });
  const body = req.body as CheckRequest;
  if (typeof body?.wallet !== "string" || typeof body?.transaction !== "string") {
    return res.status(400).json({ error: "send { wallet, transaction (base64, unsigned), policy? }" });
  }
  try {
    res.json(await checkTransaction(body, checkRpc, config));
  } catch (e) {
    // Fail closed: if we can't read the transaction, the agent should not sign it.
    res.status(422).json({ verdict: "block", reasons: [`Could not analyze transaction: ${(e as Error).message}`] });
  }
});

// ---- Wardlab Quantum: exposure audit ----
const quantumRpc = quantumRpcFromConnection(new Connection(RPC_URL, "confirmed"));
const BASE58_ADDR = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

app.post("/v1/quantum-audit", async (req, res) => {
  if (!CHECK_API_KEY || !safeEq(req.get("x-api-key") ?? "", CHECK_API_KEY)) return res.status(401).json({ error: "unauthorized" });
  const body = req.body as { addresses?: (string | AuditTarget)[] };
  const targets = (body?.addresses ?? []).map((a) => (typeof a === "string" ? { address: a } : a));
  if (!targets.length || targets.length > 25 || !targets.every((t) => BASE58_ADDR.test(t?.address ?? ""))) {
    return res.status(400).json({ error: "send { addresses: [ up to 25 Solana addresses ] }" });
  }
  try {
    res.json(await auditFleet(targets, quantumRpc));
  } catch (e) {
    res.status(502).json({ error: `audit failed: ${(e as Error).message}` });
  }
});

// Free public audit for wardlab.lol/quantum: one address at a time, rate-limited and cached.
const publicGuard = new PublicAuditGuard<AddressReport>();
const clientIp = (req: express.Request) =>
  req.get("x-ward-client-ip") || req.get("cf-connecting-ip") || (req.get("x-forwarded-for") ?? "").split(",")[0].trim() || req.ip || "unknown";

app.post("/v1/public/quantum-audit", async (req, res) => {
  const address = String((req.body as { address?: unknown })?.address ?? "").trim();
  let valid = BASE58_ADDR.test(address);
  if (valid) {
    try {
      new PublicKey(address);
    } catch {
      valid = false;
    }
  }
  if (!valid) return res.status(400).json({ error: "That doesn't look like a Solana address." });

  const hit = publicGuard.cached(address);
  if (hit) return res.json({ report: hit, notes: QUANTUM_NOTES, cached: true });

  const ip = clientIp(req);
  const blocked = publicGuard.check(ip);
  if (blocked) return res.status(429).json({ error: blocked });
  try {
    const report = await publicGuard.run(
      ip,
      address,
      async () => {
        // Full token-program scans are refused by most RPCs, so the public page checks mints only when a mint is pasted.
        const r = await auditAddress({ address }, quantumRpc, { reverseMintLookups: false });
        if (r.incomplete.some((i) => i.startsWith("account:"))) throw new Error("rpc unreachable");
        return r;
      },
      (r) => r.incomplete.length === 0, // only cache complete audits
    );
    res.json({ report, notes: QUANTUM_NOTES, cached: false });
  } catch {
    res.status(502).json({ error: "The audit couldn't reach Solana. Try again in a minute." });
  }
});

// Free firewall demo for wardlab.lol/firewall: a sandboxed demo agent, no RPC calls, so it is cheap to serve.
app.post("/v1/public/firewall-demo", async (req, res) => {
  const parsed = parseDemoRequest(req.body);
  if (typeof parsed === "string") return res.status(400).json({ error: parsed });
  try {
    res.json(await runFirewallDemo(parsed));
  } catch (e) {
    res.status(422).json({ verdict: "block", reasons: [`Could not analyze transaction: ${(e as Error).message}`] });
  }
});

const requireToken: express.RequestHandler = (req, res, next) => {
  if (!DASHBOARD_TOKEN) return next();
  const token = (req.query.token as string) || req.get("x-dashboard-token") || "";
  if (safeEq(token, DASHBOARD_TOKEN)) return next();
  res.status(401).send("Add ?token=YOUR_DASHBOARD_TOKEN to the URL");
};

app.get("/api/alerts", requireToken, (_req, res) => res.json({ project: config.project, watch: config.watch, alerts: store.list() }));
app.get("/health", (_req, res) => res.json({ ok: true, watching: config.watch.length, deliveries }));

app.get("/", requireToken, (_req, res) => res.type("html").send(dashboardHtml));

app.listen(PORT, () => {
  void ensureWebhook(config);
  console.log(`Wardlab watching ${config.watch.length} addresses for "${config.project}" on :${PORT}`);
  if (!WEBHOOK_SECRET) console.warn("WEBHOOK_SECRET is not set: all webhook deliveries will be rejected.");
  if (!process.env.ANTHROPIC_API_KEY) console.warn("ANTHROPIC_API_KEY not set: using rule-based explanations.");
  if (!process.env.TELEGRAM_BOT_TOKEN && !process.env.DISCORD_WEBHOOK_URL) console.warn("No Telegram/Discord configured: alerts go to the console only.");
});
