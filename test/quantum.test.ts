import { test } from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey } from "@solana/web3.js";
import { auditAddress, auditFleet, formatReport, type QuantumRpc, type AccountSummary } from "../src/quantum.ts";
import { PROGRAMS } from "../src/solana.ts";

const key = () => Keypair.generate().publicKey.toBase58();
const pda = () => PublicKey.findProgramAddressSync([Buffer.from("vault"), Keypair.generate().publicKey.toBytes()], new PublicKey(PROGRAMS.SQUADS_V4))[0].toBase58();

function mintData(mintAuth: string | null, freezeAuth: string | null): Uint8Array {
  const d = new Uint8Array(82);
  if (mintAuth) { d.set([1, 0, 0, 0], 0); d.set(new PublicKey(mintAuth).toBytes(), 4); }
  if (freezeAuth) { d.set([1, 0, 0, 0], 46); d.set(new PublicKey(freezeAuth).toBytes(), 50); }
  return d;
}

function fakeRpc(over: Partial<QuantumRpc> & { accounts?: Record<string, AccountSummary> } = {}): QuantumRpc {
  return {
    getAccount: async (a) => over.accounts?.[a] ?? { lamports: 0, owner: "11111111111111111111111111111111", executable: false, data: new Uint8Array() },
    programUpgradeAuthority: over.programUpgradeAuthority ?? (async () => null),
    tokenHoldings: over.tokenHoldings ?? (async () => []),
    programsUpgradableBy: over.programsUpgradableBy ?? (async () => []),
    mintsWithMintAuthority: over.mintsWithMintAuthority ?? (async () => []),
    mintsWithFreezeAuthority: over.mintsWithFreezeAuthority ?? (async () => []),
  };
}

test("a key that can upgrade a program is critical", async () => {
  const dev = key();
  const prog = key();
  const r = await auditAddress({ address: dev, label: "Deployer" }, fakeRpc({ programsUpgradableBy: async () => [prog] }));
  assert.equal(r.keyType, "ed25519");
  assert.equal(r.exposure, "critical");
  assert.deepEqual(r.controls.programs, [prog]);
  assert.ok(r.actions.some((a) => a.includes("multisig")));
});

test("an agent wallet with a balance is graded high and told to use session keys", async () => {
  const agent = key();
  const r = await auditAddress(
    { address: agent, kind: "agent" },
    fakeRpc({ accounts: { [agent]: { lamports: 5e9, owner: "11111111111111111111111111111111", executable: false, data: new Uint8Array() } } }),
  );
  assert.equal(r.exposure, "high");
  assert.equal(r.sol, 5);
  assert.ok(r.actions.some((a) => a.includes("session keys")));
});

test("a PDA has no private key and is info", async () => {
  const r = await auditAddress({ address: pda() }, fakeRpc());
  assert.equal(r.keyType, "pda");
  assert.equal(r.exposure, "info");
});

test("an immutable program is info; one upgradable by a single key is critical", async () => {
  const prog = key();
  const accounts = { [prog]: { lamports: 1, owner: PROGRAMS.BPF_UPGRADEABLE_LOADER, executable: true, data: new Uint8Array(36) } };
  const immutable = await auditAddress({ address: prog }, fakeRpc({ accounts, programUpgradeAuthority: async () => null }));
  assert.equal(immutable.role, "program");
  assert.equal(immutable.exposure, "info");
  const upgradable = await auditAddress({ address: prog }, fakeRpc({ accounts, programUpgradeAuthority: async () => key() }));
  assert.equal(upgradable.exposure, "critical");
  const multisig = await auditAddress({ address: prog }, fakeRpc({ accounts, programUpgradeAuthority: async () => pda() }));
  assert.equal(multisig.exposure, "medium");
});

test("a mint with revoked authorities is info; a live mint authority on a key is critical", async () => {
  const mint = key();
  const owner = PROGRAMS.SPL_TOKEN;
  const revoked = await auditAddress({ address: mint }, fakeRpc({ accounts: { [mint]: { lamports: 1, owner, executable: false, data: mintData(null, null) } } }));
  assert.equal(revoked.role, "mint");
  assert.equal(revoked.exposure, "info");
  const live = await auditAddress({ address: mint }, fakeRpc({ accounts: { [mint]: { lamports: 1, owner, executable: false, data: mintData(key(), null) } } }));
  assert.equal(live.exposure, "critical");
});

test("RPC failures are reported as not checked, not as clean", async () => {
  const r = await auditAddress({ address: key() }, fakeRpc({ programsUpgradableBy: async () => { throw new Error("getProgramAccounts disabled"); } }));
  assert.ok(r.incomplete.some((i) => i.includes("program authorities")));
});

test("fleet report sorts worst first and summarises", async () => {
  const dev = key();
  const rep = await auditFleet([{ address: pda() }, { address: dev }], fakeRpc({ mintsWithMintAuthority: async (a) => (a === dev ? [key()] : []) }));
  assert.equal(rep.reports[0].address, dev);
  assert.equal(rep.summary.byExposure.critical, 1);
  assert.equal(rep.summary.authoritiesOnKeys, 1);
  assert.match(formatReport(rep, { shorten: true }), /CRITICAL/);
});

test("reverse mint lookups can be switched off for RPCs that refuse full scans", async () => {
  let called = false;
  const r = await auditAddress({ address: key() }, fakeRpc({ mintsWithMintAuthority: async () => { called = true; return []; } }), { reverseMintLookups: false });
  assert.equal(called, false);
  assert.equal(r.incomplete.length, 0);
});
