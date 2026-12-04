// Rule 1: program upgraded, upgrade authority changed, or program closed.
import type { Finding } from "../types.ts";
import type { Rule } from "./index.ts";
import { PROGRAMS, allInstructions, decodeData, loaderTag, short } from "../solana.ts";

// UpgradeableLoaderInstruction tags
const UPGRADE = 3;
const SET_AUTHORITY = 4;
const CLOSE = 5;
const SET_AUTHORITY_CHECKED = 7;

export const programAuthorityRule: Rule = (tx, ctx) => {
  const findings: Finding[] = [];
  for (const ix of allInstructions(tx)) {
    if (ix.programId !== PROGRAMS.BPF_UPGRADEABLE_LOADER) continue;
    const watched = ix.accounts.map((a) => ctx.byAddress.get(a)).find(Boolean);
    if (!watched) continue;
    const tag = loaderTag(decodeData(ix.data));

    if (tag === UPGRADE) {
      // accounts: [programdata, program, buffer, spill, rent, clock, authority]
      findings.push({
        rule: "program-upgrade",
        severity: "critical",
        title: "Program code was upgraded",
        details: `New code deployed to ${short(ix.accounts[1] ?? "?")} signed by authority ${short(ix.accounts[6] ?? "?")}.`,
        watched: watched.label,
        counterparties: [ix.accounts[6]].filter(Boolean),
      });
    } else if (tag === SET_AUTHORITY || tag === SET_AUTHORITY_CHECKED) {
      // accounts: [programdata|buffer, current authority, new authority?]
      const next = ix.accounts[2];
      findings.push({
        rule: "program-authority-change",
        severity: "critical",
        title: next ? "Program upgrade authority was transferred" : "Program made immutable (authority removed)",
        details: next
          ? `Upgrade authority moved from ${short(ix.accounts[1] ?? "?")} to ${short(next)}.`
          : `Upgrade authority ${short(ix.accounts[1] ?? "?")} was removed. Program can no longer be upgraded.`,
        watched: watched.label,
        counterparties: next ? [next] : [],
      });
    } else if (tag === CLOSE) {
      findings.push({
        rule: "program-closed",
        severity: "critical",
        title: "Program or buffer account was closed",
        details: `Account ${short(ix.accounts[0] ?? "?")} closed; rent sent to ${short(ix.accounts[1] ?? "?")}.`,
        watched: watched.label,
        counterparties: [ix.accounts[1]].filter(Boolean),
      });
    }
  }
  return findings;
};
