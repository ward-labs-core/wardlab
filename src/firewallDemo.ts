// Public firewall demo (wardlab.lol/firewall): builds a real unsigned Solana transaction
// for a sandboxed demo agent and runs it through the same checkTransaction() the paid API uses.
// The sandbox RPC simulates balances locally, so nothing touches mainnet and no RPC credits are spent.
import { PublicKey, SystemProgram, TransactionInstruction, TransactionMessage, VersionedTransaction } from "@solana/web3.js";
import { checkTransaction, type CheckPolicy, type CheckResult, type CheckRpc } from "./check.ts";

export const DEMO = {
  agent: new PublicKey("WardDemoAgent111111111111111111111111111111"),
  merchant: new PublicKey("ApiMerchant11111111111111111111111111111111"),
  stranger: new PublicKey("Unknown111111111111111111111111111111111111"),
  mysteryProgram: new PublicKey("MysteryProgram11111111111111111111111111111"),
  balanceSol: 100,
};

export const DEMO_POLICY: CheckPolicy = {
  allowlist: [DEMO.merchant.toBase58()],
  allowedPrograms: ["JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4"], // Jupiter v6 is the only program it may call
  maxSolPerTx: 1,
};

export interface DemoRequest {
  amountSol: number;
  to: "merchant" | "stranger" | string;
  unknownProgram?: boolean;
}

/** Local stand-in for the RPC: the demo agent holds 100 SOL and simulation applies System transfers. */
export function sandboxRpc(balanceLamports = DEMO.balanceSol * 1e9): CheckRpc {
  return {
    getLookupTables: async () => [],
    getBalance: async () => balanceLamports,
    tokenAccountOwners: async () => ({}),
    simulate: async (tx) => {
      let spent = 5000;
      for (const ix of tx.message.compiledInstructions) {
        const pid = tx.message.staticAccountKeys[ix.programIdIndex];
        if (pid.equals(SystemProgram.programId) && ix.data[0] === 2) spent += Number(Buffer.from(ix.data).readBigUInt64LE(4));
      }
      if (spent > balanceLamports) return { err: { InsufficientFundsForRent: {} }, logs: ["Program log: insufficient funds"] };
      return { err: null, logs: ["Program 11111111111111111111111111111111 success"], postLamports: balanceLamports - spent };
    },
  };
}

export function parseDemoRequest(body: unknown): DemoRequest | string {
  const b = (body ?? {}) as Record<string, unknown>;
  const amountSol = Number(b.amountSol);
  if (!Number.isFinite(amountSol) || amountSol <= 0 || amountSol > 1000) return "Pick an amount between 0 and 1,000 SOL.";
  const to = String(b.to ?? "");
  if (to !== "merchant" && to !== "stranger") {
    try {
      new PublicKey(to);
    } catch {
      return "Recipient must be the API merchant, a stranger, or a Solana address.";
    }
  }
  return { amountSol, to, unknownProgram: b.unknownProgram === true };
}

export function buildDemoTransaction(req: DemoRequest): string {
  const to = req.to === "merchant" ? DEMO.merchant : req.to === "stranger" ? DEMO.stranger : new PublicKey(req.to);
  const ixs = [SystemProgram.transfer({ fromPubkey: DEMO.agent, toPubkey: to, lamports: Math.round(req.amountSol * 1e9) })];
  if (req.unknownProgram) {
    ixs.push(new TransactionInstruction({ programId: DEMO.mysteryProgram, keys: [{ pubkey: DEMO.agent, isSigner: true, isWritable: true }], data: Buffer.from([1]) }));
  }
  const msg = new TransactionMessage({ payerKey: DEMO.agent, recentBlockhash: "11111111111111111111111111111111", instructions: ixs }).compileToV0Message();
  return Buffer.from(new VersionedTransaction(msg).serialize()).toString("base64");
}

export async function runFirewallDemo(req: DemoRequest): Promise<CheckResult & { transaction: string; policy: CheckPolicy }> {
  const transaction = buildDemoTransaction(req);
  const result = await checkTransaction(
    { wallet: DEMO.agent.toBase58(), transaction, policy: DEMO_POLICY },
    sandboxRpc(),
    { project: "Wardlab firewall demo", watch: [{ label: "Demo agent", address: DEMO.agent.toBase58(), kind: "agent" }] },
  );
  return { ...result, transaction, policy: DEMO_POLICY };
}
