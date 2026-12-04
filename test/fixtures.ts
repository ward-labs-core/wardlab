// Synthetic Helius-shaped transactions that mimic real attack patterns.
import { createHash, randomBytes } from "node:crypto";
import bs58 from "bs58";
import type { EnhancedTx, Instruction, WardConfig } from "../src/types.ts";
import { PROGRAMS, anchorDiscriminator } from "../src/solana.ts";

export const addr = () => bs58.encode(randomBytes(32));
// Deterministic so a config written by one process matches scenarios in another.
const named = (name: string) => bs58.encode(createHash("sha256").update(`ward-demo:${name}`).digest());
export const sig = () => bs58.encode(randomBytes(64));

export const A = {
  treasury: named("treasury"),
  program: named("program"),
  programData: named("programData"),
  authority: named("authority"),
  multisig: named("multisig"),
  mint: named("mint"),
  agent: named("agent"),
  dex: named("dex"),
  attacker: named("attacker"),
  attacker2: named("attacker2"),
  exchange: named("exchange"),
  usdc: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
};

export const config: WardConfig = {
  project: "Demo Protocol",
  watch: [
    { label: "Treasury", address: A.treasury, kind: "treasury", maxSolPerTx: 25, maxTokenPerTx: { [A.usdc]: 10_000 }, drain: { windowMinutes: 10, maxSol: 50, maxTxs: 5 } },
    { label: "Main program", address: A.program, kind: "program" },
    { label: "Upgrade authority", address: A.authority, kind: "authority" },
    { label: "Squads multisig", address: A.multisig, kind: "multisig" },
    { label: "Token mint", address: A.mint, kind: "mint" },
    { label: "Trading agent", address: A.agent, kind: "agent", allowlist: [A.dex] },
  ],
};

const u32 = (n: number) => bs58.encode(Uint8Array.from([n & 255, (n >> 8) & 255, 0, 0]));
let clock = 1_764_600_000;
const tx = (partial: Partial<EnhancedTx>): EnhancedTx => ({ signature: sig(), timestamp: (clock += 30), ...partial });
const ix = (programId: string, accounts: string[], data: Uint8Array | string): Instruction => ({
  programId,
  accounts,
  data: typeof data === "string" ? data : bs58.encode(data),
});

export const scenarios = {
  programUpgrade: () =>
    tx({ instructions: [ix(PROGRAMS.BPF_UPGRADEABLE_LOADER, [A.programData, A.program, addr(), addr(), addr(), addr(), A.authority], u32(3))] }),

  authorityHijack: () =>
    tx({ instructions: [ix(PROGRAMS.BPF_UPGRADEABLE_LOADER, [A.programData, A.authority, A.attacker], u32(4))] }),

  // Hidden inside a CPI, as attackers often do.
  delegateApprovalCpi: () =>
    tx({
      instructions: [
        { ...ix(addr(), [A.treasury], "1"), innerInstructions: [ix(PROGRAMS.SPL_TOKEN, [addr(), A.attacker, A.treasury], Uint8Array.from([4, 0, 0, 0, 0, 0, 0, 0, 1]))] },
      ],
    }),

  mintAuthorityTransfer: () =>
    tx({ instructions: [ix(PROGRAMS.SPL_TOKEN, [A.mint, A.authority], Uint8Array.from([6, 0, 1, ...bs58.decode(A.attacker)]))] }),

  surpriseMint: () => tx({ instructions: [ix(PROGRAMS.SPL_TOKEN, [A.mint, addr(), A.authority], Uint8Array.from([7, 0, 0, 0, 0, 0, 0, 0, 1]))] }),

  // pump.fun-style launch: the mint is initialised, the whole supply minted to the bonding curve and mint authority revoked
  tokenLaunch: () => {
    const curve = addr();
    return tx({
      instructions: [
        ix(PROGRAMS.SPL_TOKEN, [A.mint], Uint8Array.from([20, 6, ...bs58.decode(curve), 0])),
        ix(PROGRAMS.SPL_TOKEN, [A.mint, addr(), curve], Uint8Array.from([7, 0, 0x10, 0xa5, 0xd4, 0xe8, 0, 0, 0])),
        ix(PROGRAMS.SPL_TOKEN, [A.mint, curve], Uint8Array.from([6, 0, 0])),
      ],
    });
  },

  multisigThreshold: () =>
    tx({ instructions: [ix(PROGRAMS.SQUADS_V4, [A.multisig, addr()], Uint8Array.from([...anchorDiscriminator("multisig_change_threshold"), 1, 0]))] }),

  largeSolOutflow: () => tx({ nativeTransfers: [{ fromUserAccount: A.treasury, toUserAccount: A.attacker, amount: 300 * 1e9 }] }),

  largeUsdcOutflow: () =>
    tx({ tokenTransfers: [{ fromUserAccount: A.treasury, toUserAccount: A.attacker, tokenAmount: 25_000, mint: A.usdc }] }),

  smallPayment: () => tx({ nativeTransfers: [{ fromUserAccount: A.treasury, toUserAccount: addr(), amount: 2 * 1e9 }] }),

  drainStep: () => tx({ nativeTransfers: [{ fromUserAccount: A.treasury, toUserAccount: A.attacker2, amount: 15 * 1e9 }] }),

  agentToDex: () => tx({ nativeTransfers: [{ fromUserAccount: A.agent, toUserAccount: A.dex, amount: 5 * 1e9 }] }),

  agentHijacked: () => tx({ nativeTransfers: [{ fromUserAccount: A.agent, toUserAccount: A.attacker, amount: 40 * 1e9 }] }),

  failedAttack: () => ({ ...scenarios.largeSolOutflow(), transactionError: { InstructionError: [0, "Custom"] } }),
};

/** Fake Helius history for the tracer: attacker -> attacker2 -> exchange. */
export const traceHistory: Record<string, EnhancedTx[]> = {
  [A.attacker]: [{ signature: sig(), timestamp: 1_900_000_000, nativeTransfers: [{ fromUserAccount: A.attacker, toUserAccount: A.attacker2, amount: 299 * 1e9 }] }],
  [A.attacker2]: [{ signature: sig(), timestamp: 1_900_000_100, nativeTransfers: [{ fromUserAccount: A.attacker2, toUserAccount: A.exchange, amount: 298 * 1e9 }] }],
};
export const traceLabels = { [A.exchange]: "Exchange hot wallet (demo)" };
