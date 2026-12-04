// Rule 5: rapid drain — many outflows or a large total leaving within a short window.
import type { EnhancedTx, Finding } from "../types.ts";
import type { RuleContext } from "./index.ts";
import { LAMPORTS_PER_SOL, sol } from "../solana.ts";

interface Event {
  ts: number; // unix seconds
  lamports: number;
  signature: string;
}

export class DrainTracker {
  private events = new Map<string, Event[]>();
  private alerted = new Map<string, number>(); // address -> ts of last drain alert (cooldown)

  record(tx: EnhancedTx, ctx: RuleContext): Finding[] {
    const findings: Finding[] = [];
    for (const w of ctx.config.watch) {
      if (!w.drain) continue;
      // Agents: spend limits apply even to allowlisted recipients (a hijacked agent can dump into a DEX).
      const allow = new Set(w.kind === "agent" ? [] : w.allowlist ?? []);
      const lamports = (tx.nativeTransfers ?? [])
        .filter((t) => t.fromUserAccount === w.address && t.toUserAccount !== w.address && !allow.has(t.toUserAccount))
        .reduce((s, t) => s + t.amount, 0);
      const tokenOut = (tx.tokenTransfers ?? []).some(
        (t) => t.fromUserAccount === w.address && t.toUserAccount !== w.address && !allow.has(t.toUserAccount),
      );
      if (lamports === 0 && !tokenOut) continue;

      const windowSec = w.drain.windowMinutes * 60;
      const list = (this.events.get(w.address) ?? []).filter((e) => tx.timestamp - e.ts <= windowSec);
      if (!list.some((e) => e.signature === tx.signature)) {
        list.push({ ts: tx.timestamp, lamports, signature: tx.signature });
      }
      this.events.set(w.address, list);

      const totalLamports = list.reduce((s, e) => s + e.lamports, 0);
      const overSol = w.drain.maxSol !== undefined && totalLamports > w.drain.maxSol * LAMPORTS_PER_SOL;
      const overTxs = w.drain.maxTxs !== undefined && list.length > w.drain.maxTxs;
      const last = this.alerted.get(w.address);
      const cooling = last !== undefined && tx.timestamp - last < windowSec;

      if ((overSol || overTxs) && !cooling) {
        this.alerted.set(w.address, tx.timestamp);
        findings.push({
          rule: "rapid-drain",
          severity: "critical",
          title: `Possible drain in progress on ${w.label}`,
          details: `${list.length} outflow transactions totaling ${sol(totalLamports)} SOL (plus any tokens) in the last ${w.drain.windowMinutes} min.`,
          watched: w.label,
        });
      }
    }
    return findings;
  }
}
