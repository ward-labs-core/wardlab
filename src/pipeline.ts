// tx -> rules -> triage -> store -> notify -> (trace)
import type { Alert, EnhancedTx } from "./types.ts";
import { SEVERITY_RANK } from "./types.ts";
import { evaluate, type RuleContext } from "./rules/index.ts";
import { triage } from "./triage.ts";
import { formatAlert, formatTrace, send } from "./notify.ts";
import { traceFunds, type Fetcher } from "./trace.ts";
import type { AlertStore } from "./store.ts";

export interface PipelineDeps {
  ctx: RuleContext;
  store: AlertStore;
  notify?: (text: string) => Promise<void>;
  fetcher?: Fetcher;
}

export async function processTx(tx: EnhancedTx, deps: PipelineDeps): Promise<Alert | null> {
  const findings = evaluate(tx, deps.ctx);
  if (!findings.length) return null;

  const id = tx.signature;
  if (deps.store.has(id)) return null; // Helius may retry deliveries

  const alert: Alert = {
    id,
    signature: tx.signature,
    timestamp: tx.timestamp,
    findings,
    triage: await triage(tx, findings, deps.ctx.config.project),
    createdAt: new Date().toISOString(),
  };
  deps.store.save(alert);
  const notify = deps.notify ?? send;
  await notify(formatAlert(alert, deps.ctx.config.project));

  // Trace funds for serious outflows.
  const targets = [...new Set(findings.filter((f) => f.rule === "large-outflow" || f.rule === "agent-off-script").flatMap((f) => f.counterparties ?? []))];
  if (targets.length && SEVERITY_RANK[alert.triage.severity] >= SEVERITY_RANK.high) {
    alert.trace = await traceFunds(targets, tx.timestamp, { fetcher: deps.fetcher });
    deps.store.save(alert);
    await notify(formatTrace(alert.trace, tx.signature));
  }
  return alert;
}
