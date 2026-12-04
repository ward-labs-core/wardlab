// Mainnet dry run of the pre-sign firewall. Builds real unsigned transactions for a funded
// mainnet wallet and asks a running Wardlab server for a verdict. Nothing is signed or sent:
// Wardlab only simulates (sigVerify off).
// Usage: npm run dry-run -- [http://localhost:8787] [wallet]
import "../src/env.ts";
import {
  Connection, Keypair, PublicKey, SystemProgram, TransactionInstruction, TransactionMessage, VersionedTransaction, LAMPORTS_PER_SOL,
} from "@solana/web3.js";

const args = process.argv.slice(2);
const base = args.find((a) => a.startsWith("http")) ?? `http://localhost:${process.env.PORT || 8787}`;
// Any well-funded mainnet wallet works as the "agent"; the default is a large public one.
const wallet = new PublicKey(args.find((a) => !a.startsWith("http")) ?? "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM");
const RPC = process.env.SOLANA_RPC_URL || `https://mainnet.helius-rpc.com/?api-key=${process.env.HELIUS_API_KEY}`;
const KEY = process.env.CHECK_API_KEY || "";

const TOKEN = new PublicKey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
const ATA = new PublicKey("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
const USDC = new PublicKey("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
const JUP = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";
const MEMO = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");

const merchant = Keypair.generate().publicKey; // the one address the agent may pay
const stranger = Keypair.generate().publicKey; // an attacker
const policy = { allowlist: [merchant.toBase58()], allowedPrograms: [SystemProgram.programId.toBase58(), TOKEN.toBase58(), JUP], maxSolPerTx: 5 };

const conn = new Connection(RPC, "confirmed");
const { blockhash } = await conn.getLatestBlockhash();
const tx = (ixs: TransactionInstruction[]) =>
  Buffer.from(new VersionedTransaction(new TransactionMessage({ payerKey: wallet, recentBlockhash: blockhash, instructions: ixs }).compileToV0Message()).serialize()).toString("base64");
const pay = (to: PublicKey, sol: number) => SystemProgram.transfer({ fromPubkey: wallet, toPubkey: to, lamports: Math.round(sol * LAMPORTS_PER_SOL) });

const usdcAta = PublicKey.findProgramAddressSync([wallet.toBuffer(), TOKEN.toBuffer(), USDC.toBuffer()], ATA)[0];
const approveAll = new TransactionInstruction({
  programId: TOKEN,
  keys: [{ pubkey: usdcAta, isSigner: false, isWritable: true }, { pubkey: stranger, isSigner: false, isWritable: false }, { pubkey: wallet, isSigner: true, isWritable: false }],
  data: Buffer.concat([Buffer.from([4]), Buffer.from("ffffffffffffffff", "hex")]), // Approve(u64::MAX)
});
const memo = new TransactionInstruction({ programId: MEMO, keys: [], data: Buffer.from("gm") });

const cases: [string, string, string][] = [
  ["pay the merchant 0.05 SOL", tx([pay(merchant, 0.05)]), "safe"],
  ["prompt-injected: 40 SOL to a stranger", tx([pay(stranger, 40)]), "block"],
  ["right merchant, over the 5 SOL limit", tx([pay(merchant, 9)]), "block|risky"],
  ["fake airdrop: approve unlimited USDC", tx([approveAll]), "block|risky"],
  ["small payment + a program off the list", tx([pay(merchant, 0.01), memo]), "block"],
];

console.log(`Wardlab dry run · agent ${wallet.toBase58()} · ${base}\n`);
let fails = 0;
for (const [name, transaction, want] of cases) {
  const res = await fetch(`${base}/v1/check`, { method: "POST", headers: { "content-type": "application/json", "x-api-key": KEY }, body: JSON.stringify({ wallet: wallet.toBase58(), transaction, policy }) });
  const d = (await res.json()) as { verdict: string; reasons?: string[]; simulation?: { ok: boolean; error?: string } };
  const ok = want.split("|").includes(d.verdict);
  if (!ok) fails++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${d.verdict.toUpperCase().padEnd(5)}  ${name}  (sim ${d.simulation?.ok ? "ok" : d.simulation?.error ?? "?"})`);
  for (const r of d.reasons ?? []) console.log(`        - ${r}`);
}
console.log(fails ? `\n${fails} case(s) off` : "\nAll verdicts as expected.");
process.exit(fails ? 1 : 0);
