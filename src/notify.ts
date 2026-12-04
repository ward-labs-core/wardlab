// Send alerts to Telegram and/or Discord. Both optional; logs to console always.
import type { Alert, TraceHop } from "./types.ts";
import { short } from "./solana.ts";

const ICON = { low: "🟢", medium: "🟡", high: "🟠", critical: "🔴" } as const;

export function formatAlert(a: Alert, project: string): string {
  const lines = [
    `${ICON[a.triage.severity]} ${a.triage.severity.toUpperCase()}: ${project}`,
    ...a.findings.map((f) => `• ${f.title} (${f.watched})`),
    "",
    a.triage.summary,
  ];
  if (a.triage.actions.length) {
    lines.push("", "What to do:", ...a.triage.actions.map((x, i) => `${i + 1}. ${x}`));
  }
  lines.push("", `Tx: https://solscan.io/tx/${a.signature}`);
  return lines.join("\n");
}

export function formatTrace(hops: TraceHop[], signature: string): string {
  if (!hops.length) return `🔎 Trace for ${short(signature)}: no onward movement found yet.`;
  return [
    `🔎 Fund trace for ${short(signature)}`,
    ...hops.map((h) => `• ${short(h.from)} → ${short(h.to)}  ${h.amount}${h.label ? `  ⚠️ ${h.label}` : ""}`),
  ].join("\n");
}

export async function send(text: string): Promise<void> {
  console.log(`\n${text}\n`);
  const jobs: Promise<unknown>[] = [];

  const tgToken = process.env.TELEGRAM_BOT_TOKEN;
  const tgChat = process.env.TELEGRAM_CHAT_ID;
  if (tgToken && tgChat) {
    jobs.push(
      fetch(`https://api.telegram.org/bot${tgToken}/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: tgChat, text: text.slice(0, 4000), disable_web_page_preview: true }),
      }),
    );
  }

  const discord = process.env.DISCORD_WEBHOOK_URL;
  if (discord) {
    jobs.push(
      fetch(discord, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ content: text.slice(0, 1900) }),
      }),
    );
  }

  const results = await Promise.allSettled(jobs);
  for (const r of results) {
    if (r.status === "rejected") console.warn("[notify] send failed:", r.reason);
    else if (r.value instanceof Response && !r.value.ok) console.warn("[notify] send failed:", r.value.status);
  }
}
