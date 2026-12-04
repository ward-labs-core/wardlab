// Wardlab Quantum: exposure audit.
//
// On Solana every address is an Ed25519 public key (or a program-derived address with no key).
// A large enough quantum computer could recover the private key behind any Ed25519 address,
// so every key-backed wallet is exposed the same way. What differs is what each key controls:
// funds, program upgrades, token minting. This audit maps that, grades it, and says what to do.
//
// Solana targets 31 March 2027 for post-quantum recovery keys on mainnet. Until then the
// strongest moves are removing authorities you don't need and keeping value off hot keys.

import { Connection, PublicKey } from "@solana/web3.js";
import bs58 from "bs58";
import { PROGRAMS, LAMPORTS_PER_SOL, short } from "./solana.ts";
import type { WatchKind } from "./types.ts";

export type Exposure = "critical" | "high" | "medium" | "low" | "info";
const RANK: Record<Exposure, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export interface AuditTarget {
  address: string;
  label?: string;
  kind?: WatchKind;
}

export interface AccountSummary {
  lamports: number;
  owner: string;
  executable: boolean;
  data: Uint8Array; // first bytes only (enough to read program / mint headers)
}

/** RPC surface the audit needs; injectable for tests. */
export interface QuantumRpc {
  getAccount(address: string): Promise<AccountSummary | null>;
  /** For a program id: its upgrade authority, null if immutable. */
  programUpgradeAuthority(programId: string): Promise<string | null>;
  tokenHoldings(owner: string): Promise<{ mint: string; uiAmount: number }[]>;
  /** Program ids whose upgrade authority is `authority`. */
  programsUpgradableBy(authority: string): Promise<string[]>;
  mintsWithMintAuthority(authority: string): Promise<string[]>;
  mintsWithFreezeAuthority(authority: string): Promise<string[]>;
}

export interface AuditFinding {
  exposure: Exposure;
  title: string;
  detail: string;
}

export interface AddressReport {
  address: string;
  label?: string;
  kind?: WatchKind;
  keyType: "ed25519" | "pda";
  role: "wallet" | "program" | "mint";
  exposure: Exposure;
  sol: number;
  tokenAccounts: number;
  controls: { programs: string[]; mintAuthorityOf: string[]; freezeAuthorityOf: string[] };
  findings: AuditFinding[];
  actions: string[];
  incomplete: string[]; // checks that could not run (e.g. RPC limits)
}

export interface AuditReport {
  generatedAt: string;
  summary: {
    addresses: number;
    byExposure: Record<Exposure, number>;
    solOnKeyBackedWallets: number;
    authoritiesOnKeys: number; // program upgrade + mint + freeze authorities held by Ed25519 keys
  };
  reports: AddressReport[];
  notes: string[];
}

export const PQ_TARGET_DATE = "2027-03-31";

export const NOTES = [
  "On Solana every wallet address is a public key, so every key-backed wallet is equally exposed to a future quantum computer. The grade reflects what each key controls.",
  "Solana says assets are safe today against all known attacks. Its post-quantum recovery keys are targeted for mainnet by 31 March 2027.",
  "Removing an authority you don't need (making a program immutable, revoking mint authority) removes that risk completely, today.",
];

const isOnCurve = (a: string) => {
  try {
    return PublicKey.isOnCurve(new PublicKey(a).toBytes());
  } catch {
    return false;
  }
};

const worst = (fs: AuditFinding[]): Exposure =>
  fs.reduce<Exposure>((w, f) => (RANK[f.exposure] > RANK[w] ? f.exposure : w), "info");

const SPL_MINT_SIZE = 82;
const isTokenProgram = (owner: string) => owner === PROGRAMS.SPL_TOKEN || owner === PROGRAMS.TOKEN_2022;

/** Read COption<Pubkey> at offset (u32 tag + 32 bytes). */
function readCOptionKey(data: Uint8Array, offset: number): string | null | undefined {
  if (data.length < offset + 36) return undefined;
  const tag = data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24);
  if (tag === 0) return null;
  return bs58.encode(data.subarray(offset + 4, offset + 36));
}

function describeAuthority(who: string): { onKey: boolean; text: string } {
  return isOnCurve(who)
    ? { onKey: true, text: `a single Ed25519 key on-chain (${short(who)}). It may be protected off-chain, for example by hardware or multi-party signing, but a quantum attacker would only need to break this one key` }
    : { onKey: false, text: `a program-controlled account (${short(who)}), such as a multisig vault` };
}

async function attempt<T>(label: string, fn: () => Promise<T>, fallback: T, incomplete: string[]): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    incomplete.push(`${label}: ${(e as Error).message.slice(0, 120)}`);
    return fallback;
  }
}

export interface AuditOptions {
  /** Look up which mints a wallet can mint or freeze. Needs an RPC that allows full scans of the token programs. */
  reverseMintLookups?: boolean;
}

export async function auditAddress(t: AuditTarget, rpc: QuantumRpc, opts: AuditOptions = {}): Promise<AddressReport> {
  const reverseMints = opts.reverseMintLookups ?? true;
  const incomplete: string[] = [];
  const findings: AuditFinding[] = [];
  const actions = new Set<string>();
  const keyType = isOnCurve(t.address) ? "ed25519" : "pda";
  const acct = await attempt("account", () => rpc.getAccount(t.address), null, incomplete);

  const base = {
    address: t.address,
    label: t.label,
    kind: t.kind,
    keyType,
    sol: (acct?.lamports ?? 0) / LAMPORTS_PER_SOL,
    tokenAccounts: 0,
    controls: { programs: [] as string[], mintAuthorityOf: [] as string[], freezeAuthorityOf: [] as string[] },
  } as const;

  // ---- A program id: who can upgrade it? ----
  if (acct?.executable) {
    const auth = await attempt("upgrade authority", () => rpc.programUpgradeAuthority(t.address), undefined as string | null | undefined, incomplete);
    if (auth === null) {
      findings.push({ exposure: "info", title: "Program is immutable", detail: "No upgrade authority exists, so there is no key to steal." });
    } else if (auth) {
      const a = describeAuthority(auth);
      if (a.onKey) {
        findings.push({
          exposure: "critical",
          title: "Upgrade authority is a single key",
          detail: `This program can be upgraded by ${a.text}. Recovering it would let an attacker replace the program's code.`,
        });
        actions.add("Move the upgrade authority to a multisig, or make the program immutable if it no longer needs upgrades.");
      } else {
        findings.push({
          exposure: "medium",
          title: "Upgrade authority is program-controlled",
          detail: `Upgrades go through ${a.text}. Its signers still use Ed25519 keys, so an attacker would need to break several.`,
        });
      }
      actions.add(`Register post-quantum recovery keys for the upgrade authority when Solana's recovery program ships (target ${PQ_TARGET_DATE}).`);
    }
    const exposure = worst(findings);
    return { ...base, role: "program", exposure, tokenAccounts: 0, findings, actions: [...actions], incomplete };
  }

  // ---- A token mint: who can mint or freeze? ----
  if (acct && isTokenProgram(acct.owner) && acct.data.length >= SPL_MINT_SIZE) {
    const mintAuth = readCOptionKey(acct.data, 0);
    const freezeAuth = readCOptionKey(acct.data, 46);
    if (mintAuth === null) findings.push({ exposure: "info", title: "Mint authority revoked", detail: "No new tokens can ever be minted." });
    else if (mintAuth) {
      const a = describeAuthority(mintAuth);
      findings.push({
        exposure: a.onKey ? "critical" : "medium",
        title: a.onKey ? "Mint authority is a single key" : "Mint authority is program-controlled",
        detail: `New supply can be minted by ${a.text}.`,
      });
      actions.add("Revoke the mint authority if supply is meant to be fixed, or move it to a multisig.");
    }
    if (freezeAuth === null) findings.push({ exposure: "info", title: "Freeze authority revoked", detail: "Holders' accounts cannot be frozen." });
    else if (freezeAuth) {
      const a = describeAuthority(freezeAuth);
      findings.push({
        exposure: a.onKey ? "high" : "medium",
        title: a.onKey ? "Freeze authority is a single key" : "Freeze authority is program-controlled",
        detail: `Holders' token accounts can be frozen by ${a.text}.`,
      });
      actions.add("Revoke the freeze authority unless you need it for compliance.");
    }
    const exposure = worst(findings);
    return { ...base, role: "mint", exposure, findings, actions: [...actions], incomplete };
  }

  // ---- A wallet: what does its key hold and control? ----
  const [tokens, programs, mintOf, freezeOf] = await Promise.all([
    attempt("token holdings", () => rpc.tokenHoldings(t.address), [], incomplete),
    attempt("program authorities", () => rpc.programsUpgradableBy(t.address), [], incomplete),
    reverseMints ? attempt("mint authorities", () => rpc.mintsWithMintAuthority(t.address), [], incomplete) : Promise.resolve([] as string[]),
    reverseMints ? attempt("freeze authorities", () => rpc.mintsWithFreezeAuthority(t.address), [], incomplete) : Promise.resolve([] as string[]),
  ]);
  const controls = { programs, mintAuthorityOf: mintOf, freezeAuthorityOf: freezeOf };

  if (keyType === "pda") {
    findings.push({
      exposure: "info",
      title: "No private key",
      detail: "This is a program-derived address. It is protected by the program and signers that control it, not by a key of its own.",
    });
  } else {
    if (programs.length)
      findings.push({
        exposure: "critical",
        title: `Can upgrade ${programs.length} program${programs.length > 1 ? "s" : ""}`,
        detail: `This key is the upgrade authority for ${programs.map(short).join(", ")}. Recovering it would let an attacker replace that code.`,
      });
    if (mintOf.length)
      findings.push({
        exposure: "critical",
        title: `Can mint ${mintOf.length} token${mintOf.length > 1 ? "s" : ""}`,
        detail: `This key is the mint authority for ${mintOf.map(short).join(", ")}.`,
      });
    if (freezeOf.length)
      findings.push({
        exposure: "high",
        title: `Can freeze ${freezeOf.length} token${freezeOf.length > 1 ? "s" : ""}`,
        detail: `This key is the freeze authority for ${freezeOf.map(short).join(", ")}.`,
      });
    if (programs.length || mintOf.length || freezeOf.length)
      actions.add("Move every authority this key holds to a multisig, or revoke the ones you no longer need.");

    const s = base.sol;
    if (s >= 100)
      findings.push({ exposure: "high", title: "Large balance on one key", detail: `${s.toLocaleString("en-US", { maximumFractionDigits: 2 })} SOL sits behind a single Ed25519 key.` });
    else if (s >= 1)
      findings.push({ exposure: "medium", title: "Balance on one key", detail: `${s.toLocaleString("en-US", { maximumFractionDigits: 2 })} SOL sits behind a single Ed25519 key.` });
    else findings.push({ exposure: "low", title: "Small balance", detail: "Little value sits behind this key." });
    if (s >= 100) actions.add("Keep long-term reserves in cold storage or a hash-based vault rather than a hot key.");

    if (t.kind === "agent") {
      findings.push({
        exposure: RANK[worst(findings)] >= RANK.medium ? "high" : "medium",
        title: "Agent hot key",
        detail: "An AI agent signs with this key continuously. Long-lived agent keys with standing balances are the first thing to shrink.",
      });
      actions.add("Give the agent short-lived session keys with small balances, and keep its spending rules outside the agent (Wardlab's pre-sign check).");
    }
    actions.add(`Register post-quantum recovery keys for this wallet when Solana's recovery program ships (target ${PQ_TARGET_DATE}).`);
  }

  const exposure = worst(findings);
  return { ...base, role: "wallet", exposure, tokenAccounts: tokens.length, controls, findings, actions: [...actions], incomplete };
}

export async function auditFleet(targets: AuditTarget[], rpc: QuantumRpc, now = new Date()): Promise<AuditReport> {
  const reports: AddressReport[] = [];
  for (const t of targets) reports.push(await auditAddress(t, rpc)); // sequential: friendlier to RPC limits
  reports.sort((a, b) => RANK[b.exposure] - RANK[a.exposure]);
  const byExposure: Record<Exposure, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const r of reports) byExposure[r.exposure]++;
  const keyed = reports.filter((r) => r.keyType === "ed25519" && r.role === "wallet");
  return {
    generatedAt: now.toISOString(),
    summary: {
      addresses: reports.length,
      byExposure,
      solOnKeyBackedWallets: Math.round(keyed.reduce((s, r) => s + r.sol, 0) * 1e4) / 1e4,
      authoritiesOnKeys:
        keyed.reduce((n, r) => n + r.controls.programs.length + r.controls.mintAuthorityOf.length + r.controls.freezeAuthorityOf.length, 0) +
        reports.filter((r) => r.role !== "wallet" && r.findings.some((f) => f.title.includes("single key"))).length,
    },
    reports,
    notes: NOTES,
  };
}

export function formatReport(rep: AuditReport, opts: { shorten?: boolean } = {}): string {
  const s = (a: string) => (opts.shorten ? short(a) : a);
  const lines: string[] = [];
  const b = rep.summary.byExposure;
  lines.push(`Wardlab Quantum exposure audit · ${rep.generatedAt.slice(0, 10)}`);
  lines.push(
    `${rep.summary.addresses} addresses · critical ${b.critical} · high ${b.high} · medium ${b.medium} · low ${b.low} · info ${b.info}`,
  );
  lines.push(`${rep.summary.solOnKeyBackedWallets} SOL on key-backed wallets · ${rep.summary.authoritiesOnKeys} authorities held by single keys`);
  for (const r of rep.reports) {
    lines.push("");
    lines.push(`[${r.exposure.toUpperCase()}] ${r.label ? `${r.label} ` : ""}${s(r.address)} · ${r.role}, ${r.keyType === "ed25519" ? "Ed25519 key" : "no private key"}`);
    for (const f of r.findings) lines.push(`  - ${f.title}: ${opts.shorten ? f.detail : f.detail}`);
    for (const a of r.actions) lines.push(`  > ${a}`);
    for (const i of r.incomplete) lines.push(`  ! not checked: ${i}`);
  }
  lines.push("");
  for (const n of rep.notes) lines.push(`Note: ${n}`);
  return lines.join("\n");
}

// ---- Live RPC ----

const enc = (bytes: number[] | Uint8Array) => bs58.encode(Uint8Array.from(bytes));
const SOME = [1, 0, 0, 0];

export function quantumRpcFromConnection(conn: Connection): QuantumRpc {
  const loader = new PublicKey(PROGRAMS.BPF_UPGRADEABLE_LOADER);
  return {
    async getAccount(address) {
      const info = await conn.getAccountInfo(new PublicKey(address), { dataSlice: { offset: 0, length: 400 } });
      if (!info) return null;
      return { lamports: info.lamports, owner: info.owner.toBase58(), executable: info.executable, data: Uint8Array.from(info.data) };
    },
    async programUpgradeAuthority(programId) {
      const prog = await conn.getAccountInfo(new PublicKey(programId));
      if (!prog || !prog.owner.equals(loader) || prog.data.length < 36) return null;
      const programData = new PublicKey(prog.data.subarray(4, 36));
      const pd = await conn.getAccountInfo(programData, { dataSlice: { offset: 0, length: 45 } });
      if (!pd) return null;
      return pd.data[12] === 1 ? new PublicKey(pd.data.subarray(13, 45)).toBase58() : null;
    },
    async tokenHoldings(owner) {
      const pk = new PublicKey(owner);
      const out: { mint: string; uiAmount: number }[] = [];
      for (const programId of [PROGRAMS.SPL_TOKEN, PROGRAMS.TOKEN_2022]) {
        const r = await conn.getParsedTokenAccountsByOwner(pk, { programId: new PublicKey(programId) });
        for (const a of r.value) {
          const info = (a.account.data as { parsed?: { info?: { mint?: string; tokenAmount?: { uiAmount?: number } } } }).parsed?.info;
          const ui = info?.tokenAmount?.uiAmount ?? 0;
          if (info?.mint && ui > 0) out.push({ mint: info.mint, uiAmount: ui });
        }
      }
      return out;
    },
    async programsUpgradableBy(authority) {
      const auth = new PublicKey(authority).toBytes();
      const pds = await conn.getProgramAccounts(loader, {
        dataSlice: { offset: 0, length: 0 },
        filters: [{ memcmp: { offset: 0, bytes: enc([3, 0, 0, 0]) } }, { memcmp: { offset: 12, bytes: enc([1, ...auth]) } }],
      });
      const programs: string[] = [];
      for (const pd of pds) {
        const progs = await conn.getProgramAccounts(loader, {
          dataSlice: { offset: 0, length: 0 },
          filters: [{ dataSize: 36 }, { memcmp: { offset: 4, bytes: pd.pubkey.toBase58() } }],
        });
        programs.push(...progs.map((p) => p.pubkey.toBase58()));
      }
      return programs;
    },
    async mintsWithMintAuthority(authority) {
      return mintsWhere(conn, 0, authority);
    },
    async mintsWithFreezeAuthority(authority) {
      return mintsWhere(conn, 46, authority);
    },
  };
}

async function mintsWhere(conn: Connection, offset: number, authority: string): Promise<string[]> {
  const match = { memcmp: { offset, bytes: enc([...SOME, ...new PublicKey(authority).toBytes()]) } };
  const slice = { offset: 0, length: 0 };
  const [classic, t22base, t22ext] = await Promise.all([
    conn.getProgramAccounts(new PublicKey(PROGRAMS.SPL_TOKEN), { dataSlice: slice, filters: [{ dataSize: SPL_MINT_SIZE }, match] }),
    conn.getProgramAccounts(new PublicKey(PROGRAMS.TOKEN_2022), { dataSlice: slice, filters: [{ dataSize: SPL_MINT_SIZE }, match] }),
    // Token-2022 mints with extensions: account type byte 1 (Mint) at offset 165.
    conn.getProgramAccounts(new PublicKey(PROGRAMS.TOKEN_2022), { dataSlice: slice, filters: [{ memcmp: { offset: 165, bytes: enc([1]) } }, match] }),
  ]);
  return [...new Set([...classic, ...t22base, ...t22ext].map((a) => a.pubkey.toBase58()))];
}
