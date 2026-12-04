import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, SystemProgram, TransactionMessage, VersionedTransaction } from "@solana/web3.js";
import { runFirewallDemo, parseDemoRequest } from "../src/firewallDemo.ts";
import { checkTransaction, type CheckRpc } from "../src/check.ts";

test("demo: small payment to the allowlisted merchant is safe", async () => {
  const r = await runFirewallDemo({ amountSol: 0.05, to: "merchant" });
  assert.equal(r.verdict, "safe");
});

test("demo: prompt-injected payment to a stranger is blocked", async () => {
  const r = await runFirewallDemo({ amountSol: 0.5, to: "stranger" });
  assert.equal(r.verdict, "block");
  assert.ok(r.findings.some((f) => f.rule === "agent-off-script"));
});

test("demo: over the spend limit is blocked even to the merchant", async () => {
  const r = await runFirewallDemo({ amountSol: 3, to: "merchant" });
  assert.equal(r.verdict, "block");
  assert.ok(r.findings.some((f) => f.rule === "large-outflow"));
});

test("demo: calling a program outside the allowlist is blocked", async () => {
  const r = await runFirewallDemo({ amountSol: 0.05, to: "merchant", unknownProgram: true });
  assert.equal(r.verdict, "block");
  assert.ok(r.findings.some((f) => f.rule === "unknown-program"));
});

test("demo: rejects bad input", () => {
  assert.equal(typeof parseDemoRequest({ amountSol: -1, to: "merchant" }), "string");
  assert.equal(typeof parseDemoRequest({ amountSol: 1, to: "not-an-address" }), "string");
});

test("check: a drain is still caught when simulation fails", async () => {
  const agent = Keypair.generate().publicKey;
  const thief = Keypair.generate().publicKey;
  const msg = new TransactionMessage({
    payerKey: agent,
    recentBlockhash: "11111111111111111111111111111111",
    instructions: [SystemProgram.transfer({ fromPubkey: agent, toPubkey: thief, lamports: 50e9 })],
  }).compileToV0Message();
  const tx = Buffer.from(new VersionedTransaction(msg).serialize()).toString("base64");
  const failingRpc: CheckRpc = {
    getLookupTables: async () => [],
    getBalance: async () => 100e9,
    tokenAccountOwners: async () => ({}),
    simulate: async () => ({ err: { InstructionError: [0, "Custom"] }, logs: [] }),
  };
  const r = await checkTransaction(
    { wallet: agent.toBase58(), transaction: tx, policy: { maxSolPerTx: 1, allowlist: [] } },
    failingRpc,
    { project: "t", watch: [{ label: "Agent", address: agent.toBase58(), kind: "agent" }] },
  );
  assert.equal(r.verdict, "block");
});
