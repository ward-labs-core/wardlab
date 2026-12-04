// Shapes of Helius "enhanced" webhook transactions (only the fields Wardlab uses).

export interface NativeTransfer {
  fromUserAccount: string;
  toUserAccount: string;
  amount: number; // lamports
}

export interface TokenTransfer {
  fromUserAccount: string;
  toUserAccount: string;
  fromTokenAccount?: string;
  toTokenAccount?: string;
  tokenAmount: number; // UI amount (decimals applied)
  mint: string;
}

export interface Instruction {
  programId: string;
  accounts: string[];
  data: string; // base58
  innerInstructions?: Instruction[];
}

export interface EnhancedTx {
  signature: string;
  timestamp: number; // unix seconds
  slot?: number;
  type?: string;
  source?: string;
  description?: string;
  feePayer?: string;
  transactionError?: unknown;
  nativeTransfers?: NativeTransfer[];
  tokenTransfers?: TokenTransfer[];
  instructions?: Instruction[];
}

// ---- Config ----

// "agent" = a wallet controlled by an AI agent (trading bot, x402 payer, etc.)
export type WatchKind = "treasury" | "program" | "authority" | "multisig" | "mint" | "wallet" | "agent";

export interface DrainConfig {
  windowMinutes: number;
  maxSol?: number; // total SOL leaving in the window
  maxTxs?: number; // number of outflow txs in the window
}

export interface WatchedAddress {
  label: string;
  address: string;
  kind: WatchKind;
  maxSolPerTx?: number;
  maxTokenPerTx?: Record<string, number>; // mint -> UI amount
  drain?: DrainConfig;
  allowlist?: string[]; // recipients that never trigger outflow alerts
}

export interface WardConfig {
  project: string;
  watch: WatchedAddress[];
}

// ---- Findings / alerts ----

export type Severity = "low" | "medium" | "high" | "critical";

export interface Finding {
  rule: string;
  severity: Severity;
  title: string;
  details: string;
  watched: string; // label of the watched address involved
  counterparties?: string[]; // e.g. recipients of an outflow, new authority
}

export interface Triage {
  summary: string;
  severity: Severity;
  actions: string[];
  source: "ai" | "rules";
}

export interface TraceHop {
  from: string;
  to: string;
  amount: string;
  signature: string;
  label?: string;
}

export interface Alert {
  id: string;
  signature: string;
  timestamp: number;
  findings: Finding[];
  triage: Triage;
  trace?: TraceHop[];
  createdAt: string;
}

export const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

export function maxSeverity(list: Severity[]): Severity {
  return list.reduce<Severity>((a, b) => (SEVERITY_RANK[b] > SEVERITY_RANK[a] ? b : a), "low");
}
