// Rule 6 (agentic age): an AI agent's wallet sent funds somewhere it was never meant to.
// Agents can be prompt-injected or hijacked; an allowlist of expected counterparties
// (the DEXes, vaults or x402 merchants it should pay) turns "off-script" into an alert.
import type { Finding } from "../types.ts";
import type { Rule } from "./index.ts";
import { short, sol } from "../solana.ts";

export const agentWalletRule: Rule = (tx, ctx) => {
  const findings: Finding[] = [];
  for (const w of ctx.config.watch) {
    if (w.kind !== "agent" || !w.allowlist?.length) continue;
    const allow = new Set([...w.allowlist, w.address]);

    const solOut = (tx.nativeTransfers ?? []).filter((t) => t.fromUserAccount === w.address && !allow.has(t.toUserAccount));
    const tokOut = (tx.tokenTransfers ?? []).filter((t) => t.fromUserAccount === w.address && !allow.has(t.toUserAccount));
    // Ignore dust (e.g. rent/fee-sized transfers) so normal activity doesn't page anyone.
    const lamports = solOut.reduce((s, t) => s + t.amount, 0);
    if (lamports < 10_000_000 && !tokOut.length) continue;

    const recipients = [...new Set([...solOut, ...tokOut].map((t) => t.toUserAccount))];
    const what = [lamports ? `${sol(lamports)} SOL` : "", tokOut.length ? `${tokOut.length} token transfer(s)` : ""].filter(Boolean).join(" + ");
    findings.push({
      rule: "agent-off-script",
      severity: "high",
      title: `Agent wallet paid an unknown address`,
      details: `${w.label} sent ${what} to ${recipients.map(short).join(", ")}, which is not on its allowlist. Possible prompt injection or key compromise.`,
      watched: w.label,
      counterparties: recipients,
    });
  }
  return findings;
};
