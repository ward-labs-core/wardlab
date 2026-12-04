// Pre-sign check: an agent (or wallet) sends an UNSIGNED transaction before signing it.
// Wardlab decodes it, simulates it, runs the same detection rules, and returns
// safe / risky / block with plain-English reasons. This is the firewall for AI agents.
import bs58 from "bs58";
import {
  Connection,
  PublicKey,
  VersionedTransaction,
  type AddressLookupTableAccount,
} from "@solana/web3.js";
import type { EnhancedTx, Finding, Instruction, WardConfig, Severity, TokenTransfer, WatchedAddress } from "./types.ts";
import { SEVERITY_RANK, maxSeverity } from "./types.ts";
import { createContext, evaluate } from "./rules/index.ts";
import { PROGRAMS, short, sol } from "./solana.ts";

export type Verdict = "safe" | "risky" | "block";

export interface CheckPolicy {
  allowlist?: string[]; // recipients the wallet may pay
  allowedPrograms?: string[]; // programs the wallet may call (agents)
  maxSolPerTx?: number;
  maxTokenPerTx?: Record<string, number>;
}

export interface CheckRequest {
  wallet: string; // the signer we are protecting
  transaction: string; // base64 serialized (unsigned) VersionedTransaction or legacy tx
  policy?: CheckPolicy;
}

export interface CheckResult {
  verdict: Verdict;
  severity: Severity | "none";
  reasons: string[];
  findings: Finding[];
  simulation: { ok: boolean; error?: string; solChange?: number; logsTail?: string[] };
  programs: string[];
}

/** RPC surface we need; injectable for tests. */
export interface CheckRpc {
  getLookupTables(keys: PublicKey[]): Promise<AddressLookupTableAccount[]>;
  simulate(tx: VersionedTransaction, wallet: PublicKey): Promise<{ err: unknown; logs: string[]; postLamports?: number }>;
  getBalance(wallet: PublicKey): Promise<number>;
  tokenAccountOwners(accounts: PublicKey[]): Promise<Record<string, string>>; // token account -> owner
}

export function rpcFromConnection(conn: Connection): CheckRpc {
  return {
    async getLookupTables(keys) {
      const res = await Promise.all(keys.map((k) => conn.getAddressLookupTable(k)));
      return res.map((r) => r.value).filter((v): v is AddressLookupTableAccount => !!v);
    },
    async simulate(tx, wallet) {
      const r = await conn.simulateTransaction(tx, {
        sigVerify: false,
        replaceRecentBlockhash: true,
        accounts: { encoding: "base64", addresses: [wallet.toBase58()] },
      });
      return { err: r.value.err, logs: r.value.logs ?? [], postLamports: r.value.accounts?.[0]?.lamports };
    },
    getBalance: (w) => conn.getBalance(w),
    async tokenAccountOwners(accounts) {
      const out: Record<string, string> = {};
      if (!accounts.length) return out;
      const infos = await conn.getMultipleParsedAccounts(accounts);
      infos.value.forEach((info, i) => {
        const owner = (info?.data as { parsed?: { info?: { owner?: string } } })?.parsed?.info?.owner;
        if (owner) out[accounts[i].toBase58()] = owner;
      });
      return out;
    },
  };
}

const KNOWN_SAFE_PROGRAMS = new Set([
  "11111111111111111111111111111111", // System
  "ComputeBudget111111111111111111111111111111",
  "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", // Associated Token
  "MemoSq4gqABAXKb96qnH8TuhwzfvK7j6XjaTRdZAKmy", // Memo
  PROGRAMS.SPL_TOKEN,
  PROGRAMS.TOKEN_2022,
]);

function readU64(data: Uint8Array, offset: number): bigint {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(data[offset + i] ?? 0);
  return v;
}

export async function checkTransaction(req: CheckRequest, rpc: CheckRpc, config?: WardConfig): Promise<CheckResult> {
  const wallet = new PublicKey(req.wallet);
  const tx = VersionedTransaction.deserialize(Buffer.from(req.transaction, "base64"));
  const msg = tx.message;

  // Resolve address lookup tables so we see every account the tx touches.
  const altKeys = msg.addressTableLookups.map((l) => l.accountKey);
  const alts = altKeys.length ? await rpc.getLookupTables(altKeys) : [];
  const keys = msg.getAccountKeys({ addressLookupTableAccounts: alts });
  const key = (i: number) => keys.get(i)?.toBase58() ?? "?";

  const instructions: Instruction[] = msg.compiledInstructions.map((ix) => ({
    programId: key(ix.programIdIndex),
    accounts: ix.accountKeyIndexes.map(key),
    data: bs58.encode(ix.data),
  }));
  const programs = [...new Set(instructions.map((i) => i.programId))];

  // Token transfers out of the wallet (top-level only; CPIs are covered by simulation).
  const pendingTokens: { dest: string; mint?: string; raw: bigint; decimals?: number }[] = [];
  for (const ix of instructions) {
    if (ix.programId !== PROGRAMS.SPL_TOKEN && ix.programId !== PROGRAMS.TOKEN_2022) continue;
    const d = bs58.decode(ix.data);
    if (d[0] === 3 && ix.accounts[2] === req.wallet) pendingTokens.push({ dest: ix.accounts[1], raw: readU64(d, 1) });
    if (d[0] === 12 && ix.accounts[3] === req.wallet)
      pendingTokens.push({ dest: ix.accounts[2], mint: ix.accounts[1], raw: readU64(d, 1), decimals: d[9] });
  }
  const owners = await rpc.tokenAccountOwners(pendingTokens.map((t) => new PublicKey(t.dest)));
  const tokenTransfers: TokenTransfer[] = pendingTokens.map((t) => ({
    fromUserAccount: req.wallet,
    toUserAccount: owners[t.dest] ?? t.dest,
    toTokenAccount: t.dest,
    mint: t.mint ?? "unknown",
    tokenAmount: t.decimals !== undefined ? Number(t.raw) / 10 ** t.decimals : Number(t.raw),
  }));

  // Simulate to learn the real SOL effect (catches transfers buried in CPIs).
  const reasons: string[] = [];
  let simulation: CheckResult["simulation"];
  try {
    const [pre, sim] = await Promise.all([rpc.getBalance(wallet), rpc.simulate(tx, wallet)]);
    const solChange = sim.postLamports !== undefined ? sim.postLamports - pre : undefined;
    simulation = { ok: !sim.err, error: sim.err ? JSON.stringify(sim.err) : undefined, solChange, logsTail: sim.logs.slice(-5) };
  } catch (e) {
    simulation = { ok: false, error: `simulation unavailable: ${(e as Error).message}` };
  }

  // Native outflow. Two views, and we trust whichever is larger:
  //  1. static: System transfers out of the wallet, decoded straight from the instructions
  //     (still works when simulation fails, so a failing sim can't hide a drain), and
  //  2. simulated: the real balance drop minus a fee allowance (catches SOL moved inside CPIs).
  const nativeTransfers: EnhancedTx["nativeTransfers"] = [];
  for (const ix of instructions) {
    if (ix.programId !== "11111111111111111111111111111111" || ix.accounts[0] !== req.wallet) continue;
    const d = bs58.decode(ix.data);
    if (d.length >= 12 && d[0] === 2 && d[1] === 0 && d[2] === 0 && d[3] === 0) {
      nativeTransfers.push({ fromUserAccount: req.wallet, toUserAccount: ix.accounts[1], amount: Number(readU64(d, 4)) });
    }
  }
  const staticOut = nativeTransfers.reduce((s, t) => s + t.amount, 0);
  const simLoss = simulation.solChange !== undefined ? -simulation.solChange - 10_000 : 0;
  if (simLoss > staticOut) nativeTransfers.push({ fromUserAccount: req.wallet, toUserAccount: "unknown-recipient", amount: simLoss - staticOut });
  const loss = Math.max(staticOut, simLoss);

  const preview: EnhancedTx = {
    signature: "preview",
    timestamp: Math.floor(Date.now() / 1000),
    instructions,
    nativeTransfers,
    tokenTransfers,
  };

  // Policy: the configured watch entry for this wallet, overridden by the request policy.
  const fromConfig = config?.watch.find((w) => w.address === req.wallet);
  const entry: WatchedAddress = {
    label: fromConfig?.label ?? `Wallet ${short(req.wallet)}`,
    address: req.wallet,
    kind: fromConfig?.kind ?? "agent",
    allowlist: req.policy?.allowlist ?? fromConfig?.allowlist,
    maxSolPerTx: req.policy?.maxSolPerTx ?? fromConfig?.maxSolPerTx,
    maxTokenPerTx: req.policy?.maxTokenPerTx ?? fromConfig?.maxTokenPerTx,
  };
  const others = (config?.watch ?? []).filter((w) => w.address !== req.wallet);
  const ctx = createContext({ project: config?.project ?? "pre-sign check", watch: [entry, ...others] });
  const findings = evaluate(preview, ctx).filter((f) => f.rule !== "rapid-drain");

  // Program allowlist for agents.
  const allowedPrograms = req.policy?.allowedPrograms;
  if (allowedPrograms?.length) {
    const unknown = programs.filter((p) => !KNOWN_SAFE_PROGRAMS.has(p) && !allowedPrograms.includes(p));
    if (unknown.length)
      findings.push({
        rule: "unknown-program",
        severity: "high",
        title: "Calls a program this wallet is not allowed to use",
        details: `Unexpected program(s): ${unknown.map(short).join(", ")}.`,
        watched: entry.label,
        counterparties: unknown,
      });
  }

  if (!simulation.ok) reasons.push(`Simulation ${simulation.error?.startsWith("simulation unavailable") ? "could not run" : "failed"}: ${simulation.error}`);
  if (loss > 0) reasons.push(`Wallet would lose about ${sol(loss)} SOL.`);
  reasons.unshift(...findings.map((f) => `${f.title}: ${f.details}`));

  const severity = findings.length ? maxSeverity(findings.map((f) => f.severity)) : "none";
  let verdict: Verdict = "safe";
  const blockAt = entry.kind === "agent" ? SEVERITY_RANK.high : SEVERITY_RANK.critical; // agents get a stricter firewall
  if (severity !== "none" && SEVERITY_RANK[severity] >= blockAt) verdict = "block";
  else if (severity !== "none" && SEVERITY_RANK[severity] >= SEVERITY_RANK.medium) verdict = "risky";
  else if (!simulation.ok) verdict = "risky";
  if (verdict === "safe" && !reasons.length) reasons.push("No risky actions found.");

  return { verdict, severity, reasons, findings, simulation, programs };
}
