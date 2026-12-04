// Rule 4: Squads v4 multisig membership / threshold / config changes.
import type { Finding, Severity } from "../types.ts";
import type { Rule } from "./index.ts";
import { PROGRAMS, allInstructions, anchorDiscriminator, decodeData, startsWith } from "../solana.ts";

const WATCHED_IXS: { name: string; severity: Severity; title: string }[] = [
  { name: "config_transaction_create", severity: "medium", title: "Multisig config change proposed" },
  { name: "config_transaction_execute", severity: "critical", title: "Multisig config change executed" },
  { name: "multisig_add_member", severity: "critical", title: "Multisig member added" },
  { name: "multisig_remove_member", severity: "critical", title: "Multisig member removed" },
  { name: "multisig_change_threshold", severity: "critical", title: "Multisig signing threshold changed" },
  { name: "multisig_set_time_lock", severity: "high", title: "Multisig time lock changed" },
  { name: "multisig_set_config_authority", severity: "critical", title: "Multisig config authority changed" },
  { name: "multisig_add_spending_limit", severity: "high", title: "Multisig spending limit added" },
];

const DISCRIMINATORS = WATCHED_IXS.map((w) => ({ ...w, disc: anchorDiscriminator(w.name) }));

export const multisigRule: Rule = (tx, ctx) => {
  const findings: Finding[] = [];
  for (const ix of allInstructions(tx)) {
    if (ix.programId !== PROGRAMS.SQUADS_V4) continue;
    const watched = ix.accounts.map((a) => ctx.byAddress.get(a)).find(Boolean);
    if (!watched) continue;
    const data = decodeData(ix.data);
    const match = DISCRIMINATORS.find((d) => startsWith(data, d.disc));
    if (!match) continue;
    findings.push({
      rule: "multisig-change",
      severity: match.severity,
      title: match.title,
      details: `Squads instruction \`${match.name}\` touched ${watched.label}. Verify every signer approved this.`,
      watched: watched.label,
    });
  }
  return findings;
};
