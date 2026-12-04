// Rule 2: a single large SOL or token outflow from a watched address.
import type { Finding } from "../types.ts";
import type { Rule } from "./index.ts";
import { LAMPORTS_PER_SOL, short, sol } from "../solana.ts";

export const outflowRule: Rule = (tx, ctx) => {
  const findings: Finding[] = [];

  for (const w of ctx.config.watch) {
    // Agents: spend limits apply even to allowlisted recipients (a hijacked agent can dump into a DEX).
      const allow = new Set(w.kind === "agent" ? [] : w.allowlist ?? []);

    if (w.maxSolPerTx !== undefined) {
      const out = (tx.nativeTransfers ?? []).filter(
        (t) => t.fromUserAccount === w.address && t.toUserAccount !== w.address && !allow.has(t.toUserAccount),
      );
      const total = out.reduce((s, t) => s + t.amount, 0);
      if (total > w.maxSolPerTx * LAMPORTS_PER_SOL) {
        const recipients = [...new Set(out.map((t) => t.toUserAccount))];
        findings.push({
          rule: "large-outflow",
          severity: total > w.maxSolPerTx * 5 * LAMPORTS_PER_SOL ? "critical" : "high",
          title: `${sol(total)} SOL left ${w.label}`,
          details: `Above the ${w.maxSolPerTx} SOL per-transaction limit. Sent to ${recipients.map(short).join(", ")}.`,
          watched: w.label,
          counterparties: recipients,
        });
      }
    }

    for (const [mint, limit] of Object.entries(w.maxTokenPerTx ?? {})) {
      const out = (tx.tokenTransfers ?? []).filter(
        (t) => t.mint === mint && t.fromUserAccount === w.address && t.toUserAccount !== w.address && !allow.has(t.toUserAccount),
      );
      const total = out.reduce((s, t) => s + t.tokenAmount, 0);
      if (total > limit) {
        const recipients = [...new Set(out.map((t) => t.toUserAccount))];
        findings.push({
          rule: "large-outflow",
          severity: total > limit * 5 ? "critical" : "high",
          title: `${total.toLocaleString("en-US")} of token ${short(mint)} left ${w.label}`,
          details: `Above the ${limit.toLocaleString("en-US")} per-transaction limit. Sent to ${recipients.map(short).join(", ")}.`,
          watched: w.label,
          counterparties: recipients,
        });
      }
    }
  }
  return findings;
};
