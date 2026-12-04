// Rule 3: token delegate approvals, token authority changes, and unexpected mints.
import type { Finding, Severity } from "../types.ts";
import type { Rule } from "./index.ts";
import { PROGRAMS, allInstructions, decodeData, short } from "../solana.ts";

// SPL Token / Token-2022 instruction indexes (1-byte tag)
const INITIALIZE_MINT = 0;
const INITIALIZE_MINT2 = 20;
const APPROVE = 4;
const SET_AUTHORITY = 6;
const MINT_TO = 7;
const APPROVE_CHECKED = 13;
const MINT_TO_CHECKED = 14;

const AUTHORITY_TYPES = ["mint", "freeze", "account owner", "close account"];

export const tokenAuthorityRule: Rule = (tx, ctx) => {
  const findings: Finding[] = [];
  const ixs = allInstructions(tx).filter((ix) => ix.programId === PROGRAMS.SPL_TOKEN || ix.programId === PROGRAMS.TOKEN_2022);
  // A watched mint created in this very transaction (a pump.fun launch mints the supply and revokes authority in the
  // same transaction): report the launch once, and don't flag its first mint or its authority revokes as attacks.
  const created = new Set<string>();
  for (const ix of ixs) {
    const tag = decodeData(ix.data)[0];
    const mint = ix.accounts[0];
    if ((tag === INITIALIZE_MINT || tag === INITIALIZE_MINT2) && mint && ctx.byAddress.get(mint)?.kind === "mint") created.add(mint);
  }
  for (const mint of created) {
    const watched = ctx.byAddress.get(mint)!;
    findings.push({
      rule: "token-created",
      severity: "low",
      title: "Token created",
      details: `${short(mint)} was created in this transaction. Its first supply and any authority revokes here are part of the launch.`,
      watched: watched.label,
    });
  }
  for (const ix of ixs) {
    const data = decodeData(ix.data);
    const tag = data[0];
    const acc = ix.accounts;

    if (tag === APPROVE || tag === APPROVE_CHECKED) {
      // Approve: [source, delegate, owner]   ApproveChecked: [source, mint, delegate, owner]
      const [source, delegate, owner] = tag === APPROVE ? [acc[0], acc[1], acc[2]] : [acc[0], acc[2], acc[3]];
      const watched = ctx.byAddress.get(owner ?? "") ?? ctx.byAddress.get(source ?? "");
      if (!watched || !delegate) continue;
      findings.push({
        rule: "token-delegate",
        severity: "high",
        title: "Token spending approval granted",
        details: `${short(delegate)} can now move tokens out of ${short(source ?? "?")} without another signature.`,
        watched: watched.label,
        counterparties: [delegate],
      });
    } else if (tag === SET_AUTHORITY) {
      // [account or mint, current authority]; data: [6, authorityType, option<newAuthority>]
      const watched = ctx.byAddress.get(acc[0] ?? "") ?? ctx.byAddress.get(acc[1] ?? "");
      if (!watched) continue;
      const type = AUTHORITY_TYPES[data[1]] ?? "unknown";
      const hasNew = data[2] === 1 && data.length >= 35;
      if (!hasNew && created.has(acc[0] ?? "")) continue; // revoked at launch
      const severity: Severity = type === "mint" || type === "account owner" ? "critical" : "high";
      findings.push({
        rule: "token-authority-change",
        severity: hasNew ? severity : "medium", // revoking an authority is usually a safety move
        title: hasNew ? `Token ${type} authority transferred` : `Token ${type} authority revoked`,
        details: hasNew
          ? `The ${type} authority on ${short(acc[0] ?? "?")} was handed to a new address.`
          : `The ${type} authority on ${short(acc[0] ?? "?")} was removed. Confirm this was planned.`,
        watched: watched.label,
      });
    } else if (tag === MINT_TO || tag === MINT_TO_CHECKED) {
      // [mint, destination, authority]
      const watched = ctx.byAddress.get(acc[0] ?? "") ?? ctx.byAddress.get(acc[2] ?? "");
      if (!watched || created.has(acc[0] ?? "")) continue; // the launch supply, not a surprise mint
      findings.push({
        rule: "token-mint",
        severity: watched.kind === "mint" ? "critical" : "high",
        title: "New tokens were minted",
        details: `Supply of ${short(acc[0] ?? "?")} increased; new tokens sent to ${short(acc[1] ?? "?")}.`,
        watched: watched.label,
        counterparties: [acc[1]].filter(Boolean),
      });
    }
  }
  return findings;
};
