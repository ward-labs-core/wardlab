// Wardlab Quantum exposure audit.
//
//   npm run quantum-audit                      # audits every address in your Wardlab config
//   npm run quantum-audit -- <address> [...]   # audits the addresses you pass
//   add --json for machine-readable output, --short to shorten addresses for screenshots
import "../src/env.ts";
import { Connection } from "@solana/web3.js";
import { loadConfig } from "../src/config.ts";
import { auditFleet, formatReport, quantumRpcFromConnection, type AuditTarget } from "../src/quantum.ts";

const args = process.argv.slice(2);
const json = args.includes("--json");
const shorten = args.includes("--short");
const addresses = args.filter((a) => !a.startsWith("--"));

const targets: AuditTarget[] = addresses.length
  ? addresses.map((address) => ({ address }))
  : loadConfig().watch.map((w) => ({ address: w.address, label: w.label, kind: w.kind }));

const rpcUrl =
  process.env.SOLANA_RPC_URL ||
  (process.env.HELIUS_API_KEY ? `https://mainnet.helius-rpc.com/?api-key=${process.env.HELIUS_API_KEY}` : "https://api.mainnet-beta.solana.com");

const report = await auditFleet(targets, quantumRpcFromConnection(new Connection(rpcUrl, "confirmed")));
console.log(json ? JSON.stringify(report, null, 2) : formatReport(report, { shorten }));
