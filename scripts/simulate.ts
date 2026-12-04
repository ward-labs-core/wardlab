// Fire a series of simulated attacks at a running Wardlab (for demos and testing).
// Writes a matching demo config first if you pass --write-config.
// Usage: npm run simulate -- [--write-config] [http://localhost:8787]
import "../src/env.ts";
import { writeFileSync } from "node:fs";
import { config, scenarios } from "../test/fixtures.ts";

const args = process.argv.slice(2);
if (args.includes("--write-config")) {
  writeFileSync("ward.config.json", JSON.stringify(config, null, 2));
  console.log("Wrote demo ward.config.json. Restart the server, then run simulate again without --write-config.");
  process.exit(0);
}
const base = args.find((a) => a.startsWith("http")) ?? `http://localhost:${process.env.PORT || 8787}`;

const batch = [
  scenarios.smallPayment(),
  scenarios.agentToDex(),
  scenarios.multisigThreshold(),
  scenarios.authorityHijack(),
  scenarios.programUpgrade(),
  scenarios.mintAuthorityTransfer(),
  scenarios.delegateApprovalCpi(),
  scenarios.agentHijacked(),
  scenarios.largeUsdcOutflow(),
];

// Stamp the demo attacks as happening over the last few minutes.
const now = Math.floor(Date.now() / 1000);
batch.forEach((tx, i) => (tx.timestamp = now - (batch.length - i) * 20));

const res = await fetch(`${base}/webhook`, {
  method: "POST",
  headers: { "content-type": "application/json", authorization: process.env.WEBHOOK_SECRET ?? "" },
  body: JSON.stringify(batch),
});
console.log(res.status, await res.text());
