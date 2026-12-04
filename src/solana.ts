import { createHash } from "node:crypto";
import bs58 from "bs58";
import type { EnhancedTx, Instruction } from "./types.ts";

export const PROGRAMS = {
  BPF_UPGRADEABLE_LOADER: "BPFLoaderUpgradeab1e11111111111111111111111",
  SPL_TOKEN: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
  TOKEN_2022: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
  SQUADS_V4: "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf",
} as const;

export const LAMPORTS_PER_SOL = 1_000_000_000;

export function decodeData(data: string): Uint8Array {
  try {
    return bs58.decode(data);
  } catch {
    return new Uint8Array();
  }
}

/** Upgradeable loader uses a u32 little-endian instruction tag. */
export function loaderTag(data: Uint8Array): number | undefined {
  if (data.length < 4) return undefined;
  return data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24);
}

/** Anchor instruction discriminator: first 8 bytes of sha256("global:<name>"). */
export function anchorDiscriminator(name: string): Uint8Array {
  return createHash("sha256").update(`global:${name}`).digest().subarray(0, 8);
}

export function startsWith(data: Uint8Array, prefix: Uint8Array): boolean {
  if (data.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) if (data[i] !== prefix[i]) return false;
  return true;
}

/** Top-level plus inner (CPI) instructions, flattened. */
export function allInstructions(tx: EnhancedTx): Instruction[] {
  const out: Instruction[] = [];
  const walk = (ixs: Instruction[] | undefined) => {
    for (const ix of ixs ?? []) {
      out.push(ix);
      walk(ix.innerInstructions);
    }
  };
  walk(tx.instructions);
  return out;
}

export const short = (a: string) => (a.length > 12 ? `${a.slice(0, 4)}…${a.slice(-4)}` : a);
export const sol = (lamports: number) => (lamports / LAMPORTS_PER_SOL).toLocaleString("en-US", { maximumFractionDigits: 4 });
