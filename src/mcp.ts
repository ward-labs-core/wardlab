// Wardlab MCP server: lets any MCP-capable AI agent ask "is this transaction safe to sign?"
// Runs locally next to the agent (stdio) and calls your hosted Wardlab /v1/check API.
//
// Agent config example:
//   { "command": "npx", "args": ["tsx", "/path/to/wardlab/src/mcp.ts"],
//     "env": { "WARD_URL": "https://your-ward.example.com", "WARD_API_KEY": "…" } }
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const URL_BASE = process.env.WARD_URL || "http://localhost:8787";
const API_KEY = process.env.WARD_API_KEY || "";

const server = new McpServer({ name: "ward", version: "0.1.0" });

server.registerTool(
  "ward_check_transaction",
  {
    title: "Check a Solana transaction before signing",
    description:
      "Call this BEFORE signing any Solana transaction. Returns verdict safe | risky | block with reasons. " +
      "Never sign when the verdict is block. For risky, stop and ask your operator.",
    inputSchema: {
      wallet: z.string().describe("The signer's public key (your wallet)"),
      transaction: z.string().describe("Unsigned transaction, base64-serialized"),
      allowlist: z.array(z.string()).optional().describe("Addresses this wallet is expected to pay"),
      allowedPrograms: z.array(z.string()).optional().describe("Program IDs this wallet is expected to call"),
      maxSolPerTx: z.number().optional(),
    },
  },
  async ({ wallet, transaction, allowlist, allowedPrograms, maxSolPerTx }) => {
    try {
      const res = await fetch(`${URL_BASE}/v1/check`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-api-key": API_KEY },
        body: JSON.stringify({ wallet, transaction, policy: { allowlist, allowedPrograms, maxSolPerTx } }),
      });
      const out = (await res.json()) as { verdict?: string; reasons?: string[] };
      const verdict = out.verdict ?? "block";
      const text = `VERDICT: ${verdict.toUpperCase()}\n${(out.reasons ?? []).map((r) => `- ${r}`).join("\n")}`;
      return { content: [{ type: "text", text }], structuredContent: out as Record<string, unknown> };
    } catch (e) {
      // Fail closed.
      return { content: [{ type: "text", text: `VERDICT: BLOCK\n- Wardlab unreachable (${(e as Error).message}). Do not sign.` }] };
    }
  },
);

server.registerTool(
  "ward_quantum_audit",
  {
    title: "Audit Solana addresses for quantum exposure",
    description:
      "Grades how exposed Solana wallets, programs and mints are to a future quantum computer: which single Ed25519 keys " +
      "hold funds, program upgrade authority, or mint and freeze authority, and what to do about each.",
    inputSchema: {
      addresses: z.array(z.string()).min(1).max(25).describe("Wallet, program or mint addresses to audit"),
    },
  },
  async ({ addresses }) => {
    try {
      const res = await fetch(`${URL_BASE}/v1/quantum-audit`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-api-key": API_KEY },
        body: JSON.stringify({ addresses }),
      });
      const out = (await res.json()) as {
        error?: string;
        reports?: { address: string; exposure: string; findings: { title: string }[]; actions: string[] }[];
      };
      if (!res.ok || !out.reports) return { content: [{ type: "text", text: `Audit failed: ${out.error ?? res.status}` }], isError: true };
      const text = out.reports
        .map((r) => `[${r.exposure.toUpperCase()}] ${r.address}\n${r.findings.map((f) => `- ${f.title}`).join("\n")}\n${r.actions.map((a) => `> ${a}`).join("\n")}`)
        .join("\n\n");
      return { content: [{ type: "text", text }], structuredContent: out as Record<string, unknown> };
    } catch (e) {
      return { content: [{ type: "text", text: `Wardlab unreachable: ${(e as Error).message}` }], isError: true };
    }
  },
);

await server.connect(new StdioServerTransport());
