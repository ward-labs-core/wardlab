import { test } from "node:test";
import assert from "node:assert/strict";
import {
  Keypair,
  PublicKey,
  SystemProgram,
  TransactionMessage,
  VersionedTransaction,
  TransactionInstruction,
} from "@solana/web3.js";
import { checkTransaction, type CheckRpc } from "../src/check.ts";
import { PROGRAMS } from "../src/solana.ts";

const agent = Keypair.generate().publicKey;
const dex = Keypair.generate().publicKey;
const attacker = Keypair.generate().publicKey;

function build(ixs: TransactionInstruction[]): string {
  const msg = new TransactionMessage({ payerKey: agent, recentBlockhash: "11111111111111111111111111111111", instructions: ixs }).compileToV0Message();
  return Buffer.from(new VersionedTransaction(msg).serialize()).toString("base64");
}

/** Fake RPC: wallet has 100 SOL; simulation subtracts whatever System transfers move. */
function fakeRpc(opts: { simErr?: unknown; owners?: Record<string, string> } = {}): CheckRpc {
  return {
    getLookupTables: async () => [],
    getBalance: async () => 100e9,
    tokenAccountOwners: async () => opts.owners ?? {},
    simulate: async (tx) => {
      let spent = 5000;
      for (const ix of tx.message.compiledInstructions) {
        const pid = tx.message.staticAccountKeys[ix.programIdIndex];
        if (pid.equals(SystemProgram.programId) && ix.data[0] === 2) spent += Number(Buffer.from(ix.data).readBigUInt64LE(4));
      }
      return { err: opts.simErr ?? null, logs: ["Program log: ok"], postLamports: 100e9 - spent };
    },
  };
}

const pay = (to: PublicKey, sol: number) => SystemProgram.transfer({ fromPubkey: agent, toPubkey: to, lamports: sol * 1e9 });
const policy = { allowlist: [dex.toBase58()], maxSolPerTx: 20 };

test("agent paying its DEX within limits is safe", async () => {
  const r = await checkTransaction({ wallet: agent.toBase58(), transaction: build([pay(dex, 5)]), policy }, fakeRpc());
  assert.equal(r.verdict, "safe", r.reasons.join("; "));
});

test("prompt-injected agent paying an attacker is blocked", async () => {
  const r = await checkTransaction({ wallet: agent.toBase58(), transaction: build([pay(attacker, 3)]), policy }, fakeRpc());
  assert.equal(r.verdict, "block");
  assert.ok(r.findings.some((f) => f.rule === "agent-off-script"));
});

test("overspend to an allowed address is blocked by the SOL limit", async () => {
  const r = await checkTransaction({ wallet: agent.toBase58(), transaction: build([pay(dex, 50)]), policy }, fakeRpc());
  assert.equal(r.verdict, "block");
  assert.ok(r.findings.some((f) => f.rule === "large-outflow"));
});

test("token approval to an attacker is blocked", async () => {
  const approve = new TransactionInstruction({
    programId: new PublicKey(PROGRAMS.SPL_TOKEN),
    keys: [
      { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
      { pubkey: attacker, isSigner: false, isWritable: false },
      { pubkey: agent, isSigner: true, isWritable: false },
    ],
    data: Buffer.from([4, 255, 255, 255, 255, 255, 255, 255, 255]),
  });
  const r = await checkTransaction({ wallet: agent.toBase58(), transaction: build([approve]), policy }, fakeRpc());
  assert.equal(r.verdict, "block");
  assert.ok(r.findings.some((f) => f.rule === "token-delegate"));
});

test("token transfer resolves the destination owner against the allowlist", async () => {
  const destAta = Keypair.generate().publicKey;
  const mint = Keypair.generate().publicKey;
  const data = Buffer.alloc(10);
  data[0] = 12;
  data.writeBigUInt64LE(1_000_000n, 1);
  data[9] = 6;
  const transfer = new TransactionInstruction({
    programId: new PublicKey(PROGRAMS.SPL_TOKEN),
    keys: [
      { pubkey: Keypair.generate().publicKey, isSigner: false, isWritable: true },
      { pubkey: mint, isSigner: false, isWritable: false },
      { pubkey: destAta, isSigner: false, isWritable: true },
      { pubkey: agent, isSigner: true, isWritable: false },
    ],
    data,
  });
  const tx = build([transfer]);
  const toDex = await checkTransaction({ wallet: agent.toBase58(), transaction: tx, policy }, fakeRpc({ owners: { [destAta.toBase58()]: dex.toBase58() } }));
  assert.equal(toDex.verdict, "safe", toDex.reasons.join("; "));
  const toAttacker = await checkTransaction({ wallet: agent.toBase58(), transaction: tx, policy }, fakeRpc({ owners: { [destAta.toBase58()]: attacker.toBase58() } }));
  assert.equal(toAttacker.verdict, "block");
});

test("unknown program is blocked when a program allowlist is set", async () => {
  const weird = new TransactionInstruction({ programId: Keypair.generate().publicKey, keys: [], data: Buffer.from([1]) });
  const r = await checkTransaction(
    { wallet: agent.toBase58(), transaction: build([weird]), policy: { ...policy, allowedPrograms: [] } },
    fakeRpc(),
  );
  // empty allowedPrograms = no program policy; now set one:
  assert.equal(r.verdict, "safe");
  const r2 = await checkTransaction(
    { wallet: agent.toBase58(), transaction: build([weird]), policy: { ...policy, allowedPrograms: [dex.toBase58()] } },
    fakeRpc(),
  );
  assert.equal(r2.verdict, "block");
});

test("failed simulation makes a clean-looking tx risky", async () => {
  const r = await checkTransaction({ wallet: agent.toBase58(), transaction: build([pay(dex, 1)]), policy }, fakeRpc({ simErr: { InstructionError: [0, "Custom"] } }));
  assert.equal(r.verdict, "risky");
});
