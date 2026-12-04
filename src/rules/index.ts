import type { EnhancedTx, Finding, WardConfig, WatchedAddress } from "../types.ts";
import { programAuthorityRule } from "./programAuthority.ts";
import { tokenAuthorityRule } from "./tokenAuthority.ts";
import { multisigRule } from "./multisig.ts";
import { outflowRule } from "./outflow.ts";
import { DrainTracker } from "./drain.ts";
import { agentWalletRule } from "./agentWallet.ts";

export interface RuleContext {
  config: WardConfig;
  byAddress: Map<string, WatchedAddress>;
  drain: DrainTracker;
}

export type Rule = (tx: EnhancedTx, ctx: RuleContext) => Finding[];

export function createContext(config: WardConfig): RuleContext {
  return {
    config,
    byAddress: new Map(config.watch.map((w) => [w.address, w])),
    drain: new DrainTracker(),
  };
}

const RULES: Rule[] = [programAuthorityRule, tokenAuthorityRule, multisigRule, outflowRule, agentWalletRule];

export function evaluate(tx: EnhancedTx, ctx: RuleContext): Finding[] {
  // Failed transactions changed nothing on-chain; skip them.
  if (tx.transactionError) return [];
  const findings = RULES.flatMap((rule) => rule(tx, ctx));
  findings.push(...ctx.drain.record(tx, ctx));
  return findings;
}
