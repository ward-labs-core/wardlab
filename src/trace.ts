// Follow funds a few hops from the recipients of a flagged outflow, using Helius'
// enhanced transactions API. Flags hops that land on labeled addresses (exchanges, bridges).
import { readFileSync, existsSync } from "node:fs";
import type { EnhancedTx, TraceHop } from "./types.ts";
import { sol } from "./solana.ts";

const LABELS_PATH = process.env.WARD_LABELS || "labels.json";

export function loadLabels(): Record<string, string> {
  if (!existsSync(LABELS_PATH)) return {};
  try {
    return JSON.parse(readFileSync(LABELS_PATH, "utf8")).addresses ?? {};
  } catch {
    return {};
  }
}

export type Fetcher = (address: string, afterTs: number) => Promise<EnhancedTx[]>;

export const heliusFetcher: Fetcher = async (address, afterTs) => {
  const key = process.env.HELIUS_API_KEY;
  if (!key) return [];
  const res = await fetch(`https://api.helius.xyz/v0/addresses/${address}/transactions?api-key=${key}&limit=50`);
  if (!res.ok) throw new Error(`Helius ${res.status}`);
  const txs = (await res.json()) as EnhancedTx[];
  return txs.filter((t) => t.timestamp >= afterTs && !t.transactionError);
};

/**
 * Breadth-first trace. At each hop, follow the largest outgoing transfers (up to `fanout`)
 * that happened after the funds arrived. Stops at labeled addresses.
 */
export async function traceFunds(
  starts: string[],
  fromTs: number,
  opts: { maxHops?: number; fanout?: number; fetcher?: Fetcher; labels?: Record<string, string> } = {},
): Promise<TraceHop[]> {
  const { maxHops = 3, fanout = 3, fetcher = heliusFetcher, labels = loadLabels() } = opts;
  const hops: TraceHop[] = [];
  const seen = new Set<string>(starts);
  let frontier = starts.map((a) => ({ address: a, ts: fromTs }));

  for (let depth = 0; depth < maxHops && frontier.length; depth++) {
    const next: typeof frontier = [];
    for (const node of frontier) {
      if (labels[node.address]) continue; // reached an exchange/bridge; stop here
      let txs: EnhancedTx[] = [];
      try {
        txs = await fetcher(node.address, node.ts);
      } catch (e) {
        console.warn("[trace]", (e as Error).message);
        continue;
      }
      const outs: { to: string; value: number; amount: string; sig: string; ts: number }[] = [];
      for (const tx of txs) {
        for (const t of tx.nativeTransfers ?? []) {
          if (t.fromUserAccount === node.address && t.toUserAccount !== node.address)
            outs.push({ to: t.toUserAccount, value: t.amount / 1e9, amount: `${sol(t.amount)} SOL`, sig: tx.signature, ts: tx.timestamp });
        }
        for (const t of tx.tokenTransfers ?? []) {
          if (t.fromUserAccount === node.address && t.toUserAccount && t.toUserAccount !== node.address)
            outs.push({ to: t.toUserAccount, value: 0, amount: `${t.tokenAmount.toLocaleString("en-US")} ${t.mint.slice(0, 4)}…`, sig: tx.signature, ts: tx.timestamp });
        }
      }
      outs.sort((a, b) => b.value - a.value);
      for (const o of outs.slice(0, fanout)) {
        hops.push({ from: node.address, to: o.to, amount: o.amount, signature: o.sig, label: labels[o.to] });
        if (!seen.has(o.to)) {
          seen.add(o.to);
          next.push({ address: o.to, ts: o.ts });
        }
      }
    }
    frontier = next;
  }
  return hops;
}
